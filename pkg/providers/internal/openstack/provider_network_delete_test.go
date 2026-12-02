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
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/go-logr/logr/funcr"
	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack/mock"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// TestDeleteNetworkYieldsWhileInUse pins that Neutron refusing a subnet or
// network delete because ports remain is retried quietly, and that every
// blocking port, apart from the ones Neutron removes itself, is logged.
func TestDeleteNetworkYieldsWhileInUse(t *testing.T) {
	t.Parallel()

	conflict := gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusConflict}

	blocking := ports.Port{ID: "blocking-port", DeviceOwner: "compute:nova", DeviceID: "some-instance"}
	dhcp := ports.Port{ID: "dhcp-port", DeviceOwner: "network:dhcp"}

	tests := []struct {
		name             string
		withSubnet       bool
		deleteSubnetErr  error
		deleteNetworkErr error
		listErr          error
		wantYield        bool
		wantLoggedPort   bool
	}{
		{
			name:            "SubnetInUse",
			withSubnet:      true,
			deleteSubnetErr: conflict,
			wantYield:       true,
			wantLoggedPort:  true,
		},
		{
			name:             "NetworkInUse",
			deleteNetworkErr: conflict,
			wantYield:        true,
			wantLoggedPort:   true,
		},
		{
			name:            "PortListFails",
			withSubnet:      true,
			deleteSubnetErr: conflict,
			listErr:         gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusInternalServerError},
			wantYield:       true,
		},
		{
			name:            "OtherFailure",
			withSubnet:      true,
			deleteSubnetErr: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusInternalServerError},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			network := networkFixture()
			openstackNetwork := openstackNetworkFixture(network)
			subnet := openstackSubnetFixture(network, openstackNetwork)

			c := gomock.NewController(t)

			networking := mock.NewMockNetworkingInterface(c)
			networking.EXPECT().GetNetwork(gomock.Any(), network).Return(openstackNetwork, nil)
			networking.EXPECT().GetRouter(gomock.Any(), network).Return(nil, coreerrors.ErrResourceNotFound)

			if test.withSubnet {
				networking.EXPECT().GetSubnet(gomock.Any(), network).Return(subnet, nil)
				networking.EXPECT().DeleteSubnet(gomock.Any(), subnet.ID).Return(test.deleteSubnetErr)
			} else {
				networking.EXPECT().GetSubnet(gomock.Any(), network).Return(nil, coreerrors.ErrResourceNotFound)
				networking.EXPECT().DeleteNetwork(gomock.Any(), openstackNetwork.ID).Return(test.deleteNetworkErr)
			}

			if test.wantYield {
				networkPorts := []ports.Port{dhcp, blocking}
				if test.listErr != nil {
					networkPorts = nil
				}

				networking.EXPECT().ListNetworkPorts(gomock.Any(), openstackNetwork.ID).Return(networkPorts, test.listErr)
			}

			var (
				lock  sync.Mutex
				lines []string
			)

			logger := funcr.NewJSON(func(obj string) {
				lock.Lock()
				defer lock.Unlock()

				lines = append(lines, obj)
			}, funcr.Options{})

			ctx := log.IntoContext(t.Context(), logger)

			p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

			err := openstack.DeleteNetworkWithClient(ctx, p, networking, network)
			require.Error(t, err)

			if !test.wantYield {
				require.NotErrorIs(t, err, provisioners.ErrYield)

				return
			}

			require.ErrorIs(t, err, provisioners.ErrYield)

			var provisioningError *provisioners.Error

			require.ErrorAs(t, err, &provisioningError)
			require.Equal(t, unikornv1core.ConditionReasonDeprovisioning, provisioningError.Reason())
			require.Equal(t, "network is still in use by a port", provisioningError.Message())

			logged := strings.Join(lines, "\n")

			require.NotContains(t, logged, dhcp.ID, "Neutron removes its own DHCP port, so it is not a blocker")

			if test.wantLoggedPort {
				require.Contains(t, logged, `"portID":"`+blocking.ID+`"`)
				require.Contains(t, logged, `"deviceID":"`+blocking.DeviceID+`"`)
			}
		})
	}
}
