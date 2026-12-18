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

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreclient "github.com/unikorn-cloud/core/pkg/client"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	mockproviders "github.com/unikorn-cloud/region/pkg/providers/mock"
	serverprovisioner "github.com/unikorn-cloud/region/pkg/provisioners/managers/server"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const testReference = "server.region.unikorn-cloud.org/test"

func referencedNetwork() *regionv1.Network {
	network := &regionv1.Network{}
	network.Name = "network-1"
	network.Namespace = "default"
	network.Finalizers = []string{"other", testReference}

	return network
}

// conflictingUpdates fails the first count updates with a conflict, as a bulk
// delete does when every worker removes its reference from the same network.
func conflictingUpdates(count int) interceptor.Funcs {
	return interceptor.Funcs{
		Update: func(ctx context.Context, cli client.WithWatch, object client.Object, opts ...client.UpdateOption) error {
			if count > 0 {
				count--

				return kerrors.NewConflict(schema.GroupResource{}, object.GetName(), errCAConflict)
			}

			return cli.Update(ctx, object, opts...)
		},
	}
}

func TestClearResourceReferencesRetriesConflict(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()
	cli := testProvisionClientWithInterceptor(t, conflictingUpdates(2), network)

	require.NoError(t, serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference))

	require.NoError(t, cli.Get(t.Context(), client.ObjectKeyFromObject(network), network))
	require.Equal(t, []string{"other"}, network.Finalizers)
}

func TestClearResourceReferencesYieldsWhenConflictsPersist(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()
	cli := testProvisionClientWithInterceptor(t, conflictingUpdates(100), network)

	err := serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference)
	require.ErrorIs(t, err, provisioners.ErrYield)

	require.NoError(t, cli.Get(t.Context(), client.ObjectKeyFromObject(network), network))
	require.Equal(t, []string{"other", testReference}, network.Finalizers, "still held, for the next pass to release")
}

// TestClearResourceReferencesToleratesADeletedResource pins that a network
// deleted between the list and the update counts as released.
func TestClearResourceReferencesToleratesADeletedResource(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()

	deleted := interceptor.Funcs{
		Update: func(_ context.Context, _ client.WithWatch, object client.Object, _ ...client.UpdateOption) error {
			return kerrors.NewNotFound(schema.GroupResource{}, object.GetName())
		},
	}

	cli := testProvisionClientWithInterceptor(t, deleted, network)

	require.NoError(t, serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference))
}

func TestClearResourceReferencesSkipsUnreferencedResources(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()
	network.Finalizers = []string{"other"}

	unexpected := interceptor.Funcs{
		Update: func(_ context.Context, _ client.WithWatch, _ client.Object, _ ...client.UpdateOption) error {
			t.Error("unexpected update of a resource this server does not reference")

			return nil
		},
	}

	cli := testProvisionClientWithInterceptor(t, unexpected, network)

	require.NoError(t, serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference))
}

func TestDeprovisionYieldsWhenDeleteSlotsAreHeld(t *testing.T) {
	t.Parallel()

	options := serverprovisioner.NewOptions()
	options.MaxConcurrentDeletes = 1
	options.SetDeleteSlots()

	release, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
	require.True(t, ok)

	// No provider expectations: a capped pass must not reach the cloud.
	server := testProvisionServer()
	prov := serverprovisioner.NewForTest(server, mockproviders.NewMockProviders(gomock.NewController(t)), options)

	err := prov.Deprovision(coreclient.NewContext(t.Context(), testProvisionClient(t, server)))
	require.ErrorIs(t, err, provisioners.ErrYield)

	_, ok = serverprovisioner.AcquireDeleteSlotForTest(options)
	require.False(t, ok, "a yielded pass holds no slot")

	release()

	release, ok = serverprovisioner.AcquireDeleteSlotForTest(options)
	require.True(t, ok)

	release()
}

func TestDeleteSlotsDefaultTo32(t *testing.T) {
	t.Parallel()

	options := serverprovisioner.NewOptions()
	options.SetDeleteSlots()

	for range 32 {
		_, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
		require.True(t, ok)
	}

	_, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
	require.False(t, ok)
}
