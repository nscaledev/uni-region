/*
Copyright 2026 Nscale.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package openstack_test

import (
	"context"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	corev1 "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	idstest "github.com/unikorn-cloud/region/pkg/ids/idstest"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack/mock"
	"github.com/unikorn-cloud/region/pkg/providers/types"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TestCreateServerRunsThePreconditionsBeforeCreating pins where the provider
// asks the server provisioner's authoritative check: once Nova has said it has no
// such server, and before anything is written for it. The mocks have no
// expectation for any write, so a failing check that lets one through fails the
// test.
func TestCreateServerRunsThePreconditionsBeforeCreating(t *testing.T) {
	t.Parallel()

	network := networkFixture()
	client := getClient(t, []client.Object{network})

	newServer := func() *regionv1.Server {
		server := serverFixture(withNetwork(network))
		server.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(rebuildNewImageID)}

		return server
	}

	t.Run("FailureStopsBeforeAnyWrite", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		server := newServer()

		verdict := provisioners.UserActionRequired(corev1.ConditionReasonErrored, "image has failed")

		// No expectation but the read: a port, a floating IP or a POST fails the mock.
		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().GetServer(t.Context(), server).Return(nil, coreerrors.ErrResourceNotFound)

		networking := mock.NewMockNetworkingInterface(c)

		options := &types.ServerCreateOptions{CreatePreconditions: func(context.Context) error { return verdict }}

		p := openstack.NewTestProvider(client, regionFixture())

		result, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, options, "")
		require.Same(t, verdict, err, "the verdict must come back as it is, not wrapped or made a wait")
		require.False(t, result.PortConverged)
	})

	t.Run("RunsAfterTheReadAndBeforeThePort", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		server := newServer()

		openstackNetwork := openstackNetworkFixture(network)
		openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)

		var order []string

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().GetServer(t.Context(), server).DoAndReturn(func(context.Context, *regionv1.Server) (*servers.Server, error) {
			order = append(order, "read")

			return nil, coreerrors.ErrResourceNotFound
		})
		compute.EXPECT().CreateServer(t.Context(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			Return(novaRebuildServer("BUILD", rebuildNewImageID), nil)

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).DoAndReturn(func(context.Context, *regionv1.Network) (*openstack.NetworkExt, error) {
			order = append(order, "port")

			return openstackNetwork, nil
		})
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{*openstackServerPort}, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(nil, coreerrors.ErrResourceNotFound).AnyTimes()

		options := &types.ServerCreateOptions{CreatePreconditions: func(context.Context) error {
			order = append(order, "preconditions")

			return nil
		}}

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, options, "")
		require.NoError(t, err)
		require.Equal(t, []string{"read", "preconditions", "port"}, order)
	})

	t.Run("FoundServerNeverRunsThem", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		server := newServer()

		openstackNetwork := openstackNetworkFixture(network)
		openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().GetServer(t.Context(), server).Return(novaRebuildServer("ACTIVE", rebuildNewImageID), nil)

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{*openstackServerPort}, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(nil, coreerrors.ErrResourceNotFound)

		options := &types.ServerCreateOptions{CreatePreconditions: func(context.Context) error {
			require.FailNow(t, "a server Nova has is converged, not created")

			return nil
		}}

		p := openstack.NewTestProvider(client, regionFixture())

		result, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, options, "")
		require.NoError(t, err)
		require.True(t, result.PortConverged)
	})
}
