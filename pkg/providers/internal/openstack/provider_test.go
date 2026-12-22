/*
Copyright 2025 the Unikorn Authors.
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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/blockstorage/v3/volumes"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/listeners"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/loadbalancers"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/monitors"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/pools"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	corev1 "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreclient "github.com/unikorn-cloud/core/pkg/client"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	"github.com/unikorn-cloud/core/pkg/util/cache"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	idstest "github.com/unikorn-cloud/region/pkg/ids/idstest"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack/mock"
	"github.com/unikorn-cloud/region/pkg/providers/types"

	k8score "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var (
	errNeutronConflict    = errors.New("409 Conflict: port still attached")
	errNeutronServerError = errors.New("500 Internal Server Error")
	errNovaListFailed     = errors.New("503 Service Unavailable")
	errOctaviaUnavailable = errors.New("503 Service Unavailable")
	errOctaviaQuota       = errors.New("403 Forbidden: quota exceeded")
)

func mustConvertImage(t *testing.T, in *images.Image) *types.Image {
	t.Helper()

	out, err := openstack.ConvertImage(in)
	require.NoError(t, err)

	return out
}

// TestImageFiltering checks that when filtering images we only get those
// that are public or scoped to the organization.
func TestImageFiltering(t *testing.T) {
	t.Parallel()

	const (
		catsOrgID = "cccccccc-0000-0000-0000-000000000001"
		dogsOrgID = "cccccccc-0000-0000-0000-000000000002"
	)

	public1 := mustConvertImage(t, imageFixtureWithID("foo"))
	public2 := mustConvertImage(t, withStatus(imageFixtureWithID("foo"), images.ImageStatusQueued))
	private1 := mustConvertImage(t, withOrganizationID(imageFixtureWithID("felix"), catsOrgID))
	private2 := mustConvertImage(t, withOrganizationID(imageFixtureWithID("rover"), dogsOrgID))

	//nolint:unparam // lint doesn't know this needs to be this func type
	listimages := func() (*cache.ListSnapshot[types.Image], error) {
		return &cache.ListSnapshot[types.Image]{
			Items: []*types.Image{
				public1,
				public2,
				private1,
				private2,
			},
		}, nil
	}

	t.Run("filter by available to organization", func(t *testing.T) {
		t.Parallel()

		query := openstack.NewImageQuery(listimages)
		images, err := query.AvailableToOrganization(identityids.MustParseOrganizationID(catsOrgID)).List(t.Context())
		require.NoError(t, err)

		require.ElementsMatch(t, images.Items, []*types.Image{
			public1,
			public2,
			private1,
		})
	})

	t.Run("filter by status", func(t *testing.T) {
		t.Parallel()

		query := openstack.NewImageQuery(listimages)
		images, err := query.StatusIn(types.ImageStatusReady).List(t.Context())
		require.NoError(t, err)

		require.ElementsMatch(t, images.Items, []*types.Image{
			public1,
			private1,
			private2,
		})
	})

	t.Run("filter by available to org and ready", func(t *testing.T) {
		t.Parallel()

		query := openstack.NewImageQuery(listimages)
		images, err := query.
			StatusIn(types.ImageStatusReady).
			AvailableToOrganization(identityids.MustParseOrganizationID(catsOrgID)).
			List(t.Context())
		require.NoError(t, err)

		require.ElementsMatch(t, images.Items, []*types.Image{
			public1,
			private1,
		})
	})
}

// TestGatewayIP tests we allocate .1 as the gateway so we can set the DHCP
// range in relative safety.
func TestGatewayIP(t *testing.T) {
	t.Parallel()

	prefix := net.IPNet{
		IP:   net.IP{192, 168, 10, 0},
		Mask: net.IPMask{255, 255, 255, 0},
	}

	gateway := openstack.GatewayIP(prefix)
	require.Equal(t, "192.168.10.1", gateway)
}

// TestDHCPRange checks that the DHCP range starts after the reservation.
func TestDHCPRange(t *testing.T) {
	t.Parallel()

	prefix := net.IPNet{
		IP:   net.IP{192, 168, 10, 0},
		Mask: net.IPMask{255, 255, 255, 0},
	}

	reservations := &regionv1.NetworkReservations{
		PrefixLength: 25,
	}

	start, end := openstack.DHCPRange(prefix, reservations)
	require.Equal(t, "192.168.10.128", start)
	require.Equal(t, "192.168.10.254", end)
}

// TestStorageRange checks that the storage range is allocated from the reservation.
func TestStorageRange(t *testing.T) {
	t.Parallel()

	prefix := net.IPNet{
		IP:   net.IP{192, 168, 10, 0},
		Mask: net.IPMask{255, 255, 255, 0},
	}

	// /25 starts at .2 and ends at .127.
	reservations := &regionv1.NetworkReservations{
		PrefixLength: 25,
	}

	r := openstack.StorageRange(prefix, reservations)
	require.NotNil(t, r)
	require.Equal(t, "192.168.10.2", r.Start.String())
	require.Equal(t, "192.168.10.127", r.End.String())

	// /25 with a /29 infrastructure pool starts storage at .16 and ends at .127.
	reservations = &regionv1.NetworkReservations{
		PrefixLength:                 25,
		ProviderReservedPrefixLength: ptr.To(29),
	}

	r = openstack.StorageRange(prefix, reservations)
	require.NotNil(t, r)
	require.Equal(t, "192.168.10.8", r.Start.String())
	require.Equal(t, "192.168.10.127", r.End.String())

	// /29 with a /29 infrastructure pool opts out of storage entirely.
	reservations = &regionv1.NetworkReservations{
		PrefixLength:                 29,
		ProviderReservedPrefixLength: ptr.To(29),
	}

	r = openstack.StorageRange(prefix, reservations)
	require.Nil(t, r)
}

const (
	organizationID = "spectre"
	projectID      = "manhattan"
	regionID       = "africa"
	identityID     = "1792e5ca-5127-4a16-bfb6-bb8a309d0688"
	serverName     = "server-abcdef"
	sshKeyName     = "skeleton"
)

// regionFixture creates a region definition.
func regionFixture() *regionv1.Region {
	return &regionv1.Region{
		Spec: regionv1.RegionSpec{
			Openstack: &regionv1.RegionOpenstackSpec{},
		},
	}
}

func providerNetworkRegionFixture() *regionv1.Region {
	region := regionFixture()
	region.Name = "region"
	region.Namespace = "default"
	region.Spec.Provider = regionv1.ProviderOpenstack
	region.Spec.Openstack.Network = &regionv1.RegionOpenstackNetworkSpec{
		ProviderNetworks: &regionv1.ProviderNetworks{
			Network: ptr.To("physnet1"),
		},
	}

	return region
}

// networkFixture creates a basic network definition.
func networkFixture() *regionv1.Network {
	return &regionv1.Network{
		ObjectMeta: metav1.ObjectMeta{
			Name: string(uuid.NewUUID()),
		},
		Spec: regionv1.NetworkSpec{
			Prefix: &corev1.IPv4Prefix{
				IPNet: net.IPNet{
					IP:   net.IP{192, 168, 0, 0},
					Mask: net.IPMask{255, 255, 255, 0},
				},
			},
			DNSNameservers: []corev1.IPv4Address{
				{
					IP: net.IP{8, 8, 4, 4},
				},
			},
		},
		Status: regionv1.NetworkStatus{
			Openstack: &regionv1.NetworkStatusOpenstack{},
		},
	}
}

func TestDeleteNetworkFreesVLANByNetworkIDWhenOpenStackNetworkMissing(t *testing.T) {
	t.Parallel()

	const vlanID = 607

	region := providerNetworkRegionFixture()
	network := networkFixture()

	allocation := &regionv1.VLANAllocation{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: region.Namespace,
			Name:      region.StaticName(),
		},
		Spec: regionv1.VLANAllocationSpec{
			Allocations: []regionv1.VLANAllocationEntry{
				{
					ID:        vlanID,
					NetworkID: network.Name,
				},
			},
		},
	}

	client := getClient(t, []client.Object{allocation})

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetRouter(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)

	p := openstack.NewTestProvider(client, region)

	require.NoError(t, openstack.DeleteNetworkWithClient(t.Context(), p, networking, network))

	result := &regionv1.VLANAllocation{}
	require.NoError(t, client.Get(t.Context(), k8stypes.NamespacedName{
		Namespace: region.Namespace,
		Name:      region.StaticName(),
	}, result))
	require.Empty(t, result.Spec.Allocations)
}

func TestDeleteNetworkIgnoresMissingVLANAllocation(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	network := networkFixture()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetRouter(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)

	p := openstack.NewTestProvider(client, region)

	require.NoError(t, openstack.DeleteNetworkWithClient(t.Context(), p, networking, network))
}

// TestDeleteNetworkPreservesVLANWhenDeleteNetworkFails verifies that a VLAN
// allocation is NOT freed if the Neutron network deletion fails. This prevents
// the allocator from handing out a VLAN that is still in use on OpenStack,
// which would cause VlanIdInUse on the next provision attempt.
func TestDeleteNetworkPreservesVLANWhenDeleteNetworkFails(t *testing.T) {
	t.Parallel()

	const vlanID = 1101

	region := providerNetworkRegionFixture()
	network := networkFixture()

	allocation := &regionv1.VLANAllocation{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: region.Namespace,
			Name:      region.StaticName(),
		},
		Spec: regionv1.VLANAllocationSpec{
			Allocations: []regionv1.VLANAllocationEntry{
				{
					ID:        vlanID,
					NetworkID: network.Name,
				},
			},
		},
	}

	k8sClient := getClient(t, []client.Object{allocation})

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	openstackNetwork := openstackNetworkFixture(network)
	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), network).Return(openstackNetwork, nil)
	networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetRouter(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().DeleteNetwork(t.Context(), openstackNetwork.ID).Return(errNeutronConflict)

	p := openstack.NewTestProvider(k8sClient, region)

	require.Error(t, openstack.DeleteNetworkWithClient(t.Context(), p, networking, network))

	// VLAN must still be allocated — the Neutron network is still alive.
	result := &regionv1.VLANAllocation{}
	require.NoError(t, k8sClient.Get(t.Context(), k8stypes.NamespacedName{
		Namespace: region.Namespace,
		Name:      region.StaticName(),
	}, result))
	require.Len(t, result.Spec.Allocations, 1)
	assert.Equal(t, vlanID, result.Spec.Allocations[0].ID)
}

// TestReconcileNetworkPreservesVLANWhenCreateNetworkFails verifies that a VLAN
// allocated to a Network stays assigned to that Network when CreateNetwork
// fails. It is freed only when the Network is deleted.
func TestReconcileNetworkPreservesVLANWhenCreateNetworkFails(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	network := networkFixture()

	k8sClient := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	networking := mock.NewMockNetworkInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().CreateNetwork(t.Context(), networkMatcher(network), gomock.Any()).Return(nil, errNeutronServerError)

	p := openstack.NewTestProvider(k8sClient, region)

	_, err := openstack.ReconcileNetwork(t.Context(), p, networking, network)
	require.Error(t, err)

	result := &regionv1.VLANAllocation{}
	require.NoError(t, k8sClient.Get(t.Context(), k8stypes.NamespacedName{
		Namespace: region.Namespace,
		Name:      region.StaticName(),
	}, result))
	assert.Len(t, result.Spec.Allocations, 1)
	assert.Equal(t, network.Name, result.Spec.Allocations[0].NetworkID)
}

// TestDeleteNetworkFreesVLANAfterSuccessfulDeleteNetwork is the positive
// counterpart to TestDeleteNetworkPreservesVLANWhenDeleteNetworkFails: when the
// Neutron network exists and DeleteNetwork succeeds, the VLAN must be freed. This
// pins the post-#559 ordering (delete Neutron network first, free VLAN second) so
// a future refactor cannot silently regress to freeing while the network lingers.
func TestDeleteNetworkFreesVLANAfterSuccessfulDeleteNetwork(t *testing.T) {
	t.Parallel()

	const vlanID = 1101

	region := providerNetworkRegionFixture()
	network := networkFixture()

	allocation := &regionv1.VLANAllocation{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: region.Namespace,
			Name:      region.StaticName(),
		},
		Spec: regionv1.VLANAllocationSpec{
			Allocations: []regionv1.VLANAllocationEntry{
				{
					ID:        vlanID,
					NetworkID: network.Name,
				},
			},
		},
	}

	k8sClient := getClient(t, []client.Object{allocation})

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	// Arrange: the Neutron network exists and DeleteNetwork will succeed.
	openstackNetwork := openstackNetworkFixture(network)
	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), network).Return(openstackNetwork, nil)
	networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetRouter(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	// The network is deleted from Neutron first; the VLAN is only freed afterwards.
	networking.EXPECT().DeleteNetwork(t.Context(), openstackNetwork.ID).Return(nil)

	p := openstack.NewTestProvider(k8sClient, region)

	// Act: delete succeeds end to end.
	require.NoError(t, openstack.DeleteNetworkWithClient(t.Context(), p, networking, network))

	// Assert: VLAN must be freed — Neutron confirmed the network is gone.
	result := &regionv1.VLANAllocation{}
	require.NoError(t, k8sClient.Get(t.Context(), k8stypes.NamespacedName{
		Namespace: region.Namespace,
		Name:      region.StaticName(),
	}, result))
	assert.Empty(t, result.Spec.Allocations)
}

// TestDeleteNetworkSkipsVLANFreeWithoutProviderNetworks verifies that for a
// region that does not use provider networks, deletion still removes the Neutron
// network but never touches the VLAN allocator. This exercises the
// region.Spec.Openstack != nil && UseProviderNetworks() guard on the delete path.
func TestDeleteNetworkSkipsVLANFreeWithoutProviderNetworks(t *testing.T) {
	t.Parallel()

	region := regionFixture()
	region.Name = "region"
	region.Namespace = "default"
	network := networkFixture()

	// Seed an allocation under the same name; a non-provider-network delete must
	// leave it untouched (FreeByNetworkID must not be called).
	allocation := &regionv1.VLANAllocation{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: region.Namespace,
			Name:      region.StaticName(),
		},
		Spec: regionv1.VLANAllocationSpec{
			Allocations: []regionv1.VLANAllocationEntry{
				{
					ID:        1101,
					NetworkID: network.Name,
				},
			},
		},
	}

	k8sClient := getClient(t, []client.Object{allocation})

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	// Arrange: the network exists and is deleted, but the region has no provider
	// networks, so the VLAN-free branch must be skipped entirely. No allocator
	// call is mocked because none should occur.
	openstackNetwork := openstackNetworkFixture(network)
	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), network).Return(openstackNetwork, nil)
	networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetRouter(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().DeleteNetwork(t.Context(), openstackNetwork.ID).Return(nil)

	p := openstack.NewTestProvider(k8sClient, region)

	// Act: delete the network on a non-provider-network region.
	require.NoError(t, openstack.DeleteNetworkWithClient(t.Context(), p, networking, network))

	// Assert: the seeded allocation must be left exactly as it was — FreeByNetworkID
	// was never called.
	result := &regionv1.VLANAllocation{}
	require.NoError(t, k8sClient.Get(t.Context(), k8stypes.NamespacedName{
		Namespace: region.Namespace,
		Name:      region.StaticName(),
	}, result))
	require.Len(t, result.Spec.Allocations, 1)
	assert.Equal(t, network.Name, result.Spec.Allocations[0].NetworkID)
}

// identityFixture builds an abstract identity whose namespace/name key the
// lookup of the backing OpenstackIdentity.
func identityFixture() *regionv1.Identity {
	return &regionv1.Identity{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "test-identity",
		},
	}
}

// unrealizedOpenstackIdentityFixture builds a backing OpenstackIdentity for the
// given identity that has no project allocated yet, modelling a service
// principal that has not finished provisioning.
func unrealizedOpenstackIdentityFixture(identity *regionv1.Identity) *regionv1.OpenstackIdentity {
	return &regionv1.OpenstackIdentity{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: identity.Namespace,
			Name:      identity.Name,
		},
	}
}

// TestDeleteNetworkNoopsWhenIdentityAbsent verifies the delete is a clean no-op
// when the backing OpenstackIdentity does not exist: nothing could have been
// created provider-side, so cleanup must not error or block.
func TestDeleteNetworkNoopsWhenIdentityAbsent(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	identity := identityFixture()
	network := networkFixture()

	p := openstack.NewTestProvider(getClient(t, nil), region)

	require.NoError(t, p.DeleteNetwork(t.Context(), identity, network))
}

// TestDeleteNetworkNoopsWhenIdentityUnrealized verifies the delete is a clean
// no-op when the backing OpenstackIdentity exists but has no project allocated
// yet (still provisioning).
func TestDeleteNetworkNoopsWhenIdentityUnrealized(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	identity := identityFixture()
	network := networkFixture()

	k8sClient := getClient(t, []client.Object{unrealizedOpenstackIdentityFixture(identity)})
	p := openstack.NewTestProvider(k8sClient, region)

	require.NoError(t, p.DeleteNetwork(t.Context(), identity, network))
}

// TestDeleteSecurityGroupNoopsWhenIdentityUnrealized is a regression guard: the
// delete previously dereferenced a nil project ID and panicked. An unrealized
// identity must be a clean no-op.
func TestDeleteSecurityGroupNoopsWhenIdentityUnrealized(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	identity := identityFixture()
	securityGroup := securityGroupFixture()

	k8sClient := getClient(t, []client.Object{unrealizedOpenstackIdentityFixture(identity)})
	p := openstack.NewTestProvider(k8sClient, region)

	require.NoError(t, p.DeleteSecurityGroup(t.Context(), identity, securityGroup))
}

// TestDeleteServerNoopsWhenIdentityUnrealized verifies the delete is a clean
// no-op when the backing identity has no project allocated yet.
func TestDeleteServerNoopsWhenIdentityUnrealized(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	identity := identityFixture()
	server := serverFixture()

	k8sClient := getClient(t, []client.Object{unrealizedOpenstackIdentityFixture(identity)})
	p := openstack.NewTestProvider(k8sClient, region)

	require.NoError(t, p.DeleteServer(t.Context(), identity, server))
}

func TestDeleteVolumeNoopsWhenIdentityUnrealized(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	identity := identityFixture()
	volume := volumeFixture()

	k8sClient := getClient(t, []client.Object{unrealizedOpenstackIdentityFixture(identity)})
	p := openstack.NewTestProvider(k8sClient, region)

	require.NoError(t, p.DeleteVolume(t.Context(), identity, volume))
}

// TestDeleteLoadBalancerNoopsWhenIdentityUnrealized verifies the delete is a
// clean no-op when the backing identity has no project allocated yet.
func TestDeleteLoadBalancerNoopsWhenIdentityUnrealized(t *testing.T) {
	t.Parallel()

	region := providerNetworkRegionFixture()
	identity := identityFixture()
	loadBalancer := loadBalancerFixture(loadBalancerNetworkFixture())

	k8sClient := getClient(t, []client.Object{unrealizedOpenstackIdentityFixture(identity)})
	p := openstack.NewTestProvider(k8sClient, region)

	require.NoError(t, p.DeleteLoadBalancer(t.Context(), identity, loadBalancer))
}

// TestReconcileNetworkSkipsVLANBookkeepingWhenCreateFailsWithoutProviderNetworks
// verifies that when no VLAN was allocated (region does not use provider
// networks), a CreateNetwork failure does not trigger any extra VLAN-related
// lookups or cleanup. The strict mock fails if a second GetNetwork is issued.
func TestReconcileNetworkSkipsVLANBookkeepingWhenCreateFailsWithoutProviderNetworks(t *testing.T) {
	t.Parallel()

	region := regionFixture()
	network := networkFixture()

	k8sClient := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	// Arrange: network does not exist, and CreateNetwork fails. Because the region
	// uses no provider networks, vlanID is nil and only ONE GetNetwork is expected.
	// A second call would be an unexpected mock call and fail.
	networking := mock.NewMockNetworkInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().CreateNetwork(t.Context(), networkMatcher(network), nil).Return(nil, errNeutronServerError)

	p := openstack.NewTestProvider(k8sClient, region)

	// Act + assert: create fails and no VLAN bookkeeping is attempted.
	_, err := openstack.ReconcileNetwork(t.Context(), p, networking, network)
	require.Error(t, err)
}

// TestDeleteNetworkDeletesRouterWhenSubnetMissing covers a subnet deleted
// out of band while the router stays. Neutron refuses to delete a subnet that
// still has a router interface, so only the gateway port can remain: the
// router is deleted without removing an interface, and the delete goes on.
func TestDeleteNetworkDeletesRouterWhenSubnetMissing(t *testing.T) {
	t.Parallel()

	network := networkFixture()
	openstackNetwork := openstackNetworkFixture(network)
	router := openstackRouterFixture(network)
	gateway := []ports.Port{{ID: string(uuid.NewUUID()), DeviceOwner: "network:router_gateway", DeviceID: router.ID}}

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	// RemoveRouterInterface is not expected: gomock fails the test if it is called.
	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), network).Return(openstackNetwork, nil)
	networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
	networking.EXPECT().GetRouter(t.Context(), network).Return(router, nil)
	networking.EXPECT().ListRouterPorts(t.Context(), router.ID).Return(gateway, nil)
	networking.EXPECT().DeleteRouter(t.Context(), router.ID).Return(nil)
	networking.EXPECT().DeleteNetwork(t.Context(), openstackNetwork.ID).Return(nil)

	p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

	require.NoError(t, openstack.DeleteNetworkWithClient(t.Context(), p, networking, network))
}

// networkMatcher is used to check mock function call parameters, as the object
// may have been copied, and it may have been mutated.
func networkMatcher(network *regionv1.Network) gomock.Matcher {
	return gomock.Cond(func(x *regionv1.Network) bool {
		return x.Name == network.Name
	})
}

func openstackNetworkFixture(network *regionv1.Network) *openstack.NetworkExt {
	return &openstack.NetworkExt{
		Network: networks.Network{
			ID:   string(uuid.NewUUID()),
			Name: openstack.NetworkName(network),
		},
	}
}

func openstackSubnetFixture(network *regionv1.Network, openstackNetwork *openstack.NetworkExt) *subnets.Subnet {
	return &subnets.Subnet{
		ID:        string(uuid.NewUUID()),
		Name:      openstack.NetworkName(network),
		NetworkID: openstackNetwork.ID,
		DNSNameservers: []string{
			"8.8.4.4",
		},
	}
}

func openstackRouterFixture(network *regionv1.Network) *routers.Router {
	return &routers.Router{
		ID:   string(uuid.NewUUID()),
		Name: openstack.NetworkName(network),
	}
}

func openstackRouterPortsFixture(openstackRouter *routers.Router, openstackSubnet *subnets.Subnet) []ports.Port {
	return []ports.Port{
		{
			ID:          string(uuid.NewUUID()),
			DeviceOwner: "network:router_interface",
			DeviceID:    openstackRouter.ID,
			FixedIPs: []ports.IP{
				{
					SubnetID: openstackSubnet.ID,
				},
			},
		},
	}
}

func securityGroupRuleFixtureSingle(t *testing.T, dir regionv1.SecurityGroupRuleDirection, proto regionv1.SecurityGroupRuleProtocol, port int, prefix string) regionv1.SecurityGroupRule {
	t.Helper()

	var p *corev1.IPv4Prefix

	if prefix != "" {
		_, cidr, err := net.ParseCIDR(prefix)
		require.NoError(t, err)

		p = &corev1.IPv4Prefix{
			IPNet: *cidr,
		}
	}

	return regionv1.SecurityGroupRule{
		Direction: dir,
		Protocol:  proto,
		Port: &regionv1.SecurityGroupRulePort{
			Number: ptr.To(port),
		},
		CIDR: p,
	}
}

// securityGroupFixture creates a basic security group definition.
func securityGroupFixture(rules ...regionv1.SecurityGroupRule) *regionv1.SecurityGroup {
	return &regionv1.SecurityGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name: string(uuid.NewUUID()),
		},
		Spec: regionv1.SecurityGroupSpec{
			Rules: rules,
		},
	}
}

// securityGroupMatcher is used to check mock function call parameters, as the object
// may have been copied, and it may have been mutated.
func securityGroupMatcher(securityGroup *regionv1.SecurityGroup) gomock.Matcher {
	return gomock.Cond(func(x *regionv1.SecurityGroup) bool {
		return x.Name == securityGroup.Name
	})
}

func openstackSecurityGroupRuleFixtureSingle(dir rules.RuleDirection, proto rules.RuleProtocol, port int, prefix string) rules.SecGroupRule {
	return rules.SecGroupRule{
		ID:             string(uuid.NewUUID()),
		Direction:      string(dir),
		Protocol:       string(proto),
		PortRangeMin:   port,
		PortRangeMax:   port,
		RemoteIPPrefix: prefix,
	}
}

func openstackSecurityGroupRuleFixtureDefault() rules.SecGroupRule {
	return openstackSecurityGroupRuleFixtureSingle(rules.DirEgress, rules.ProtocolAny, 0, "")
}

func openstackSecurityGroupFixture(securityGroup *regionv1.SecurityGroup, rules ...rules.SecGroupRule) *groups.SecGroup {
	return &groups.SecGroup{
		ID:    string(uuid.NewUUID()),
		Name:  openstack.SecurityGroupName(securityGroup),
		Rules: rules,
	}
}

// withFloatingIP allows a server to have a floating IP set.
func withFloatingIP(s *regionv1.Server) {
	s.Spec.PublicIPAllocation = &regionv1.ServerPublicIPAllocationSpec{
		Enabled: true,
	}
}

const providerTestImageID = "11111111-1111-4111-a111-111111111111"

func withImage(s *regionv1.Server) {
	s.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(providerTestImageID)}
}

func withSecurityGroup(securityGroup *regionv1.SecurityGroup) func(*regionv1.Server) {
	return func(s *regionv1.Server) {
		s.Spec.SecurityGroups = append(s.Spec.SecurityGroups, regionv1.ServerSecurityGroupSpec{
			ID: idstest.MustParseSecurityGroupID(securityGroup.Name),
		})
	}
}

func withNetwork(network *regionv1.Network) func(*regionv1.Server) {
	return func(s *regionv1.Server) {
		s.Spec.Networks = append(s.Spec.Networks, regionv1.ServerNetworkSpec{
			ID: idstest.MustParseNetworkID(network.Name),
		})
	}
}

func serverNetworkAddressPair(t *testing.T, cidr, macAddress string) regionv1.ServerNetworkAddressPair {
	t.Helper()

	_, prefix, err := net.ParseCIDR(cidr)
	require.NoError(t, err)

	return regionv1.ServerNetworkAddressPair{
		CIDR: corev1.IPv4Prefix{
			IPNet: *prefix,
		},
		MACAddress: macAddress,
	}
}

func withTags(tags ...corev1.Tag) func(*regionv1.Server) {
	return func(s *regionv1.Server) {
		s.Spec.Tags = append(s.Spec.Tags, tags...)
	}
}

func volumeFixture() *regionv1.Volume {
	return &regionv1.Volume{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      string(uuid.NewUUID()),
			Labels: map[string]string{
				coreconstants.OrganizationLabel: organizationID,
				coreconstants.ProjectLabel:      projectID,
				constants.RegionLabel:           regionID,
			},
		},
		Spec: regionv1.VolumeSpec{
			Tags: corev1.TagList{
				{
					Name:  "example.unikorn-cloud.org/owner",
					Value: "storage-team",
				},
				{
					Name:  "region.unikorn-cloud.org/volume-id",
					Value: "must-be-overwritten",
				},
			},
			NetworkID:     "22222222-2222-2222-2222-222222222222",
			VolumeClassID: "fast",
			Size:          resource.MustParse("20Gi"),
		},
	}
}

// serverFixture creates a basic server definition.
func serverFixture(opts ...func(*regionv1.Server)) *regionv1.Server {
	s := &regionv1.Server{
		ObjectMeta: metav1.ObjectMeta{
			Name: string(uuid.NewUUID()),
			Labels: map[string]string{
				coreconstants.NameLabel:         serverName,
				coreconstants.OrganizationLabel: organizationID,
				coreconstants.ProjectLabel:      projectID,
				constants.RegionLabel:           regionID,
			},
		},
	}

	for _, o := range opts {
		o(s)
	}

	return s
}

const serverPortIP = "192.168.0.42"
const serverPortMAC = "fa:16:3e:12:34:56"

func openstackServerPortFixture(server *regionv1.Server, openstackNetwork *openstack.NetworkExt, openstackSubnet *subnets.Subnet) *ports.Port {
	return &ports.Port{
		ID:          string(uuid.NewUUID()),
		Name:        openstack.ServerName(server),
		MACAddress:  serverPortMAC,
		DeviceOwner: "compute:nova",
		NetworkID:   openstackNetwork.ID,
		FixedIPs: []ports.IP{
			{
				SubnetID:  openstackSubnet.ID,
				IPAddress: serverPortIP,
			},
		},
	}
}

func openstackFloatingIPFixture(port *ports.Port) *floatingips.FloatingIP {
	return &floatingips.FloatingIP{
		ID:         string(uuid.NewUUID()),
		FloatingIP: "12.34.56.78",
		PortID:     port.ID,
	}
}

func openstackServerFixture(server *regionv1.Server) *servers.Server {
	srv := &servers.Server{
		ID:   string(uuid.NewUUID()),
		Name: server.Labels[coreconstants.NameLabel],
	}

	if server.Spec.Image != nil {
		srv.Image = map[string]any{"id": server.Spec.Image.ID.String()}
	}

	return srv
}

func sshCertificateAuthorityFixture() *regionv1.SSHCertificateAuthority {
	return &regionv1.SSHCertificateAuthority{
		ObjectMeta: metav1.ObjectMeta{
			Name:      string(uuid.NewUUID()),
			Namespace: "default",
		},
		Spec: regionv1.SSHCertificateAuthoritySpec{
			PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMI0BxP3V7j7iB5nV5d8zWwM9W4a8W2R7x5gNBy3M2Q7 test-ca",
		},
	}
}

func withSSHCertificateAuthority(sshCertificateAuthority *regionv1.SSHCertificateAuthority) func(*regionv1.Server) {
	return func(s *regionv1.Server) {
		s.Namespace = sshCertificateAuthority.Namespace
		s.Spec.SSHCertificateAuthorityID = ptr.To(sshCertificateAuthority.Name)
	}
}

func withSSHInjectionNone() func(*regionv1.Server) {
	return func(s *regionv1.Server) {
		s.Spec.SSHInjection = ptr.To(regionv1.ServerSSHInjectionNone)
	}
}

// loadBalancerNetworkFixture creates a Network CRD with a populated
// Status.Openstack.SubnetID, suitable for seeding the fake client when the
// load balancer reconciler resolves its parent network.
func loadBalancerNetworkFixture() *regionv1.Network {
	return &regionv1.Network{
		ObjectMeta: metav1.ObjectMeta{
			Name:      string(uuid.NewUUID()),
			Namespace: "default",
		},
		Status: regionv1.NetworkStatus{
			Openstack: &regionv1.NetworkStatusOpenstack{
				SubnetID: ptr.To(string(uuid.NewUUID())),
			},
		},
	}
}

// loadBalancerMember encodes a CRD pool member.
func loadBalancerMember(address string, port int) regionv1.LoadBalancerMember {
	return regionv1.LoadBalancerMember{
		Address: corev1.IPv4Address{IP: net.ParseIP(address).To4()},
		Port:    port,
	}
}

// withRequestedVIP sets Spec.RequestedVIPAddress on a load balancer fixture.
func withRequestedVIP(addr string) func(*regionv1.LoadBalancer) {
	return func(lb *regionv1.LoadBalancer) {
		lb.Spec.RequestedVIPAddress = &corev1.IPv4Address{IP: net.ParseIP(addr).To4()}
	}
}

// withSize sets Spec.Size on a load balancer fixture.
func withSize(size regionv1.LoadBalancerSize) func(*regionv1.LoadBalancer) {
	return func(lb *regionv1.LoadBalancer) {
		lb.Spec.Size = size
	}
}

// loadBalancerSizesRegionFixture creates a region that maps every load
// balancer size to a flavor named for it.
func loadBalancerSizesRegionFixture() *regionv1.Region {
	region := regionFixture()
	region.Spec.Openstack.LoadBalancer = &regionv1.RegionOpenstackLoadBalancerSpec{
		DefaultSize: regionv1.LoadBalancerSizeSmall,
		Flavors: regionv1.LoadBalancerFlavors{
			Small:  "small-flavor",
			Medium: "medium-flavor",
			Large:  "large-flavor",
		},
	}

	return region
}

// withPublicIP enables Spec.PublicIP on a load balancer fixture.
func withPublicIP() func(*regionv1.LoadBalancer) {
	return func(lb *regionv1.LoadBalancer) {
		lb.Spec.PublicIP = true
	}
}

// listenerFixture creates a CRD listener with the given name/protocol/port and
// applies any per-listener mutators. IdleTimeoutSeconds is preset to 60 for TCP
// listeners (mirroring the handler default) and left nil for UDP; opts may
// override either.
func listenerFixture(name string, protocol regionv1.LoadBalancerListenerProtocol, port int, opts ...func(*regionv1.LoadBalancerListener)) regionv1.LoadBalancerListener {
	listener := regionv1.LoadBalancerListener{
		Name:     name,
		Protocol: protocol,
		Port:     port,
		Pool: regionv1.LoadBalancerPool{
			Members: []regionv1.LoadBalancerMember{},
		},
	}

	if protocol == regionv1.LoadBalancerListenerProtocolTCP {
		listener.IdleTimeoutSeconds = ptr.To(60)
	}

	for _, o := range opts {
		o(&listener)
	}

	return listener
}

// withMember appends a member to a listener's pool.
func withMember(addr string, port int) func(*regionv1.LoadBalancerListener) {
	return func(l *regionv1.LoadBalancerListener) {
		l.Pool.Members = append(l.Pool.Members, loadBalancerMember(addr, port))
	}
}

// withHealthCheck attaches a HealthCheck to the listener's pool.
//
//nolint:unparam
func withHealthCheck(interval, timeout, healthy, unhealthy int) func(*regionv1.LoadBalancerListener) {
	return func(l *regionv1.LoadBalancerListener) {
		l.Pool.HealthCheck = &regionv1.LoadBalancerHealthCheck{
			IntervalSeconds:    interval,
			TimeoutSeconds:     timeout,
			HealthyThreshold:   healthy,
			UnhealthyThreshold: unhealthy,
		}
	}
}

// withProxyProtocolV2 enables PROXYV2 on a TCP listener's pool.
func withProxyProtocolV2() func(*regionv1.LoadBalancerListener) {
	return func(l *regionv1.LoadBalancerListener) {
		l.Pool.ProxyProtocolV2 = true
	}
}

// withIdleTimeoutSeconds overrides the listener's idle timeout.
func withIdleTimeoutSeconds(seconds int) func(*regionv1.LoadBalancerListener) {
	return func(l *regionv1.LoadBalancerListener) {
		l.IdleTimeoutSeconds = ptr.To(seconds)
	}
}

// withAllowedCIDRs sets the listener's allow list.
func withAllowedCIDRs(cidrs ...string) func(*regionv1.LoadBalancerListener) {
	return func(l *regionv1.LoadBalancerListener) {
		l.AllowedCIDRs = make([]corev1.IPv4Prefix, len(cidrs))

		for i, c := range cidrs {
			_, ipnet, err := net.ParseCIDR(c)
			if err != nil {
				panic(err)
			}

			l.AllowedCIDRs[i] = corev1.IPv4Prefix{IPNet: *ipnet}
		}
	}
}

// loadBalancerFixture creates a basic load balancer pinned to the given
// network. The default listener is "http" tcp/80 with a single member.
func loadBalancerFixture(network *regionv1.Network, opts ...func(*regionv1.LoadBalancer)) *regionv1.LoadBalancer {
	lb := &regionv1.LoadBalancer{
		ObjectMeta: metav1.ObjectMeta{
			Name:      string(uuid.NewUUID()),
			Namespace: network.Namespace,
			Labels: map[string]string{
				constants.NetworkLabel: network.Name,
			},
		},
		Spec: regionv1.LoadBalancerSpec{
			Listeners: []regionv1.LoadBalancerListener{
				listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
					withMember("10.0.0.5", 8080),
				),
			},
		},
	}

	for _, o := range opts {
		o(lb)
	}

	return lb
}

// loadBalancerMatcher matches a LoadBalancer argument by Name.
func loadBalancerMatcher(lb *regionv1.LoadBalancer) gomock.Matcher {
	return gomock.Cond(func(x *regionv1.LoadBalancer) bool {
		return x.Name == lb.Name
	})
}

// listenerCRDMatcher matches a CRD listener argument by Name.
func listenerCRDMatcher(name string) gomock.Matcher {
	return gomock.Cond(func(x *regionv1.LoadBalancerListener) bool {
		return x.Name == name
	})
}

// withProvisioningStatus sets the openstack load balancer's ProvisioningStatus.
func withProvisioningStatus(s string) func(*loadbalancers.LoadBalancer) {
	return func(lb *loadbalancers.LoadBalancer) {
		lb.ProvisioningStatus = s
	}
}

// withVip sets the openstack load balancer's VipAddress.
func withVip(addr string) func(*loadbalancers.LoadBalancer) {
	return func(lb *loadbalancers.LoadBalancer) {
		lb.VipAddress = addr
	}
}

// withSizeTag tags the openstack load balancer with the size it was built at.
func withSizeTag(size regionv1.LoadBalancerSize) func(*loadbalancers.LoadBalancer) {
	return func(lb *loadbalancers.LoadBalancer) {
		lb.Tags = []string{openstack.LoadBalancerSizeTag(size)}
	}
}

// withVipPortID sets the openstack load balancer's VipPortID.
func withVipPortID(id string) func(*loadbalancers.LoadBalancer) {
	return func(lb *loadbalancers.LoadBalancer) {
		lb.VipPortID = id
	}
}

// openstackLoadBalancerFixture builds a default ACTIVE load balancer with the
// canonical VIP, optionally tweaked. VipPortID defaults to a fresh UUID so the
// orchestrator's VIP-port guard always passes; tests that need to exercise the
// guard should use withVipPortID("").
func openstackLoadBalancerFixture(lb *regionv1.LoadBalancer, opts ...func(*loadbalancers.LoadBalancer)) *loadbalancers.LoadBalancer {
	osLB := &loadbalancers.LoadBalancer{
		ID:                 string(uuid.NewUUID()),
		Name:               openstack.LoadBalancerName(lb),
		ProvisioningStatus: "ACTIVE",
		VipAddress:         "10.0.0.42",
		VipPortID:          string(uuid.NewUUID()),
	}

	for _, o := range opts {
		o(osLB)
	}

	return osLB
}

// expectNoFloatingIP records the default no-public-IP convergence — neither
// the description nor the VIP port finds a floating IP and no Create/Delete is
// invoked.
func expectNoFloatingIP(t *testing.T, c *gomock.Controller, lb *regionv1.LoadBalancer, vipPortID string) *mock.MockNetworkingInterface {
	t.Helper()

	m := mock.NewMockNetworkingInterface(c)
	m.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil)
	m.EXPECT().GetFloatingIP(t.Context(), vipPortID).Return(nil, coreerrors.ErrResourceNotFound)

	return m
}

// openstackListenerFixture builds an ACTIVE listener live representation. The
// timeout fields default to the 60s admission default in millis so steady-state
// tests don't need to repeat them.
func openstackListenerFixture(lb *regionv1.LoadBalancer, listener *regionv1.LoadBalancerListener) *listeners.Listener {
	return &listeners.Listener{
		ID:                 string(uuid.NewUUID()),
		Name:               openstack.LoadBalancerListenerName(lb, listener),
		ProvisioningStatus: "ACTIVE",
		Protocol:           string(openstack.OctaviaListenerProtocol(listener.Protocol)),
		ProtocolPort:       listener.Port,
		TimeoutClientData:  60000,
		TimeoutMemberData:  60000,
	}
}

// openstackPoolFixture builds an ACTIVE pool live representation.
func openstackPoolFixture(lb *regionv1.LoadBalancer, listener *regionv1.LoadBalancerListener) *pools.Pool {
	return &pools.Pool{
		ID:                 string(uuid.NewUUID()),
		Name:               openstack.LoadBalancerPoolName(lb, listener),
		ProvisioningStatus: "ACTIVE",
		Protocol:           string(openstack.OctaviaPoolProtocol(listener.Protocol, listener.Pool.ProxyProtocolV2)),
		LBMethod:           string(pools.LBMethodRoundRobin),
	}
}

// openstackMonitorFixture builds an ACTIVE health monitor live representation.
func openstackMonitorFixture(lb *regionv1.LoadBalancer, listener *regionv1.LoadBalancerListener) *monitors.Monitor {
	hc := listener.Pool.HealthCheck

	return &monitors.Monitor{
		ID:                 string(uuid.NewUUID()),
		Name:               openstack.LoadBalancerMonitorName(lb, listener),
		ProvisioningStatus: "ACTIVE",
		Type:               openstack.OctaviaMonitorType(listener.Protocol),
		Delay:              hc.IntervalSeconds,
		Timeout:            hc.TimeoutSeconds,
		MaxRetries:         hc.HealthyThreshold,
		MaxRetriesDown:     hc.UnhealthyThreshold,
	}
}

// openstackMemberFixture builds a live pool.Member for a (address, port) pair.
func openstackMemberFixture(address string, port int) pools.Member {
	return pools.Member{
		ID:           string(uuid.NewUUID()),
		Address:      address,
		ProtocolPort: port,
	}
}

// getClient is a terse way to create a Kubernetes client.
func getClient(t *testing.T, objects []client.Object) client.Client {
	t.Helper()

	scheme, err := coreclient.NewScheme(regionv1.AddToScheme)
	require.NoError(t, err)

	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
}

// TestReconcileNetwork tests a resource is created when one isn't present.
func TestReconcileNetwork(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	network := networkFixture()

	openStackNetwork := openstackNetworkFixture(network)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockNetworkInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
		networking.EXPECT().CreateNetwork(t.Context(), network, nil).Return(openStackNetwork, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileNetwork(t.Context(), p, networking, network)
		require.NoError(t, err)
		require.NotNil(t, network.Status.Openstack.NetworkID)
		require.Equal(t, openStackNetwork.ID, *network.Status.Openstack.NetworkID)
	})

	t.Run("IfExists", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockNetworkInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), network).Return(openStackNetwork, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileNetwork(t.Context(), p, networking, network)
		require.NoError(t, err)
		require.NotNil(t, network.Status.Openstack.NetworkID)
		require.Equal(t, openStackNetwork.ID, *network.Status.Openstack.NetworkID)
	})
}

// TestReconcileSubnet tests a resource is created when one isn't present.
func TestReconcileSubnet(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	network := networkFixture()

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)

	allocationPools := []subnets.AllocationPool{
		{
			Start: "192.168.0.128",
			End:   "192.168.0.254",
		},
	}

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockSubnetInterface(c)
		networking.EXPECT().GetSubnet(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
		networking.EXPECT().CreateSubnet(t.Context(), network, openstackNetwork.ID, "192.168.0.0/24", gomock.Any(), []string{"8.8.4.4"}, []subnets.HostRoute{}, allocationPools).Return(openstackSubnet, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileSubnet(t.Context(), p, networking, network, openstackNetwork)
		require.NoError(t, err)
		require.NotNil(t, network.Status.Openstack.SubnetID)
		require.Equal(t, openstackSubnet.ID, *network.Status.Openstack.SubnetID)
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockSubnetInterface(c)
		networking.EXPECT().GetSubnet(t.Context(), network).Return(openstackSubnet, nil)
		networking.EXPECT().UpdateSubnet(t.Context(), openstackSubnet.ID, []string{"8.8.4.4"}, []subnets.HostRoute{}).Return(openstackSubnet, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileSubnet(t.Context(), p, networking, network, openstackNetwork)
		require.NoError(t, err)
		require.NotNil(t, network.Status.Openstack.SubnetID)
		require.Equal(t, openstackSubnet.ID, *network.Status.Openstack.SubnetID)
	})

	t.Run("ItUpdatesSubnets", func(t *testing.T) {
		t.Parallel()

		updatedNetwork := network.DeepCopy()
		updatedNetwork.Spec.DNSNameservers = nil

		networking := mock.NewMockSubnetInterface(c)
		networking.EXPECT().GetSubnet(t.Context(), updatedNetwork).Return(openstackSubnet, nil)
		networking.EXPECT().UpdateSubnet(t.Context(), openstackSubnet.ID, nil, []subnets.HostRoute{}).Return(openstackSubnet, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileSubnet(t.Context(), p, networking, updatedNetwork, openstackNetwork)

		require.NoError(t, err)
		require.NotNil(t, updatedNetwork.Status.Openstack.SubnetID)
		require.Equal(t, openstackSubnet.ID, *updatedNetwork.Status.Openstack.SubnetID)
	})
}

// TestReconcileRouter tests a resource is created when one isn't present.
func TestReconcileRouter(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	network := networkFixture()

	openstackRouter := openstackRouterFixture(network)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockRouterInterface(c)
		networking.EXPECT().GetRouter(t.Context(), network).Return(nil, coreerrors.ErrResourceNotFound)
		networking.EXPECT().CreateRouter(t.Context(), network).Return(openstackRouter, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileRouter(t.Context(), p, networking, network)
		require.NoError(t, err)
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockRouterInterface(c)
		networking.EXPECT().GetRouter(t.Context(), network).Return(openstackRouter, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileRouter(t.Context(), p, networking, network)
		require.NoError(t, err)
	})
}

// TestReconcileRouterInterface tests a resource is created when one isn't present.
func TestReconcileRouterInterface(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	network := networkFixture()

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackRouter := openstackRouterFixture(network)
	openstackRouterPorts := openstackRouterPortsFixture(openstackRouter, openstackSubnet)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().ListRouterPorts(t.Context(), openstackRouter.ID).Return([]ports.Port{}, nil)
		networking.EXPECT().AddRouterInterface(t.Context(), openstackRouter.ID, openstackSubnet.ID).Return(nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileRouterInterface(t.Context(), p, networking, openstackRouter, openstackSubnet))
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().ListRouterPorts(t.Context(), openstackRouter.ID).Return(openstackRouterPorts, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileRouterInterface(t.Context(), p, networking, openstackRouter, openstackSubnet))
	})
}

// TestReconcileSecurityGroup tests a resource is created when one isn't present.
func TestReconcileSecurityGroup(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	securityGroup := securityGroupFixture(
		securityGroupRuleFixtureSingle(t, regionv1.Ingress, regionv1.TCP, 22, "172.16.0.0/12"),
	)

	openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockSecurityGroupInterface(c)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroup).Return(nil, coreerrors.ErrResourceNotFound)
		networking.EXPECT().CreateSecurityGroup(t.Context(), securityGroup).Return(openstackSecurityGroup, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileSecurityGroup(t.Context(), p, networking, securityGroup)
		require.NoError(t, err)
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		networking := mock.NewMockSecurityGroupInterface(c)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroup).Return(openstackSecurityGroup, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileSecurityGroup(t.Context(), p, networking, securityGroup)
		require.NoError(t, err)
	})
}

// TestReconcileSecurityGroupRules tests a resource is created when one isn't present.
func TestReconcileSecurityGroupRules(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		securityGroup := securityGroupFixture(
			securityGroupRuleFixtureSingle(t, regionv1.Ingress, regionv1.TCP, 22, "172.16.0.0/12"),
			securityGroupRuleFixtureSingle(t, regionv1.Ingress, regionv1.Any, 0, ""),
		)

		openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup, openstackSecurityGroupRuleFixtureDefault())

		networking := mock.NewMockSecurityGroupInterface(c)
		networking.EXPECT().ListSecurityGroupRules(t.Context(), openstackSecurityGroup.ID).Return(openstackSecurityGroup.Rules, nil)
		networking.EXPECT().CreateSecurityGroupRule(t.Context(), openstackSecurityGroup.ID, rules.DirIngress, rules.ProtocolTCP, 22, 22, "172.16.0.0/12").Return(nil, nil)
		networking.EXPECT().CreateSecurityGroupRule(t.Context(), openstackSecurityGroup.ID, rules.DirIngress, rules.ProtocolAny, 0, 0, "").Return(nil, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileSecurityGroupRules(t.Context(), p, networking, securityGroup, openstackSecurityGroup))
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		securityGroup := securityGroupFixture(
			securityGroupRuleFixtureSingle(t, regionv1.Ingress, regionv1.TCP, 22, "172.16.0.0/12"),
		)

		openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup,
			openstackSecurityGroupRuleFixtureDefault(),
			openstackSecurityGroupRuleFixtureSingle(rules.DirIngress, rules.ProtocolTCP, 22, "172.16.0.0/12"),
		)

		networking := mock.NewMockSecurityGroupInterface(c)
		networking.EXPECT().ListSecurityGroupRules(t.Context(), openstackSecurityGroup.ID).Return(openstackSecurityGroup.Rules, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileSecurityGroupRules(t.Context(), p, networking, securityGroup, openstackSecurityGroup))
	})

	t.Run("ItShouldntExist", func(t *testing.T) {
		t.Parallel()

		securityGroup := securityGroupFixture()

		openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup,
			openstackSecurityGroupRuleFixtureDefault(),
			openstackSecurityGroupRuleFixtureSingle(rules.DirIngress, rules.ProtocolTCP, 22, "172.16.0.0/12"),
		)

		networking := mock.NewMockSecurityGroupInterface(c)
		networking.EXPECT().ListSecurityGroupRules(t.Context(), openstackSecurityGroup.ID).Return(openstackSecurityGroup.Rules, nil)
		networking.EXPECT().DeleteSecurityGroupRule(t.Context(), openstackSecurityGroup.ID, openstackSecurityGroup.Rules[1].ID).Return(nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileSecurityGroupRules(t.Context(), p, networking, securityGroup, openstackSecurityGroup))
	})

	t.Run("ItOverridesImplicitEgress", func(t *testing.T) {
		t.Parallel()

		securityGroup := securityGroupFixture(
			securityGroupRuleFixtureSingle(t, regionv1.Egress, regionv1.Any, 0, ""),
			securityGroupRuleFixtureSingle(t, regionv1.Egress, regionv1.Any, 0, "0.0.0.0/0"),
		)

		openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup,
			openstackSecurityGroupRuleFixtureDefault(),
		)

		networking := mock.NewMockSecurityGroupInterface(c)
		networking.EXPECT().ListSecurityGroupRules(t.Context(), openstackSecurityGroup.ID).Return(openstackSecurityGroup.Rules, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileSecurityGroupRules(t.Context(), p, networking, securityGroup, openstackSecurityGroup))
	})
}

// TestReconcileServerPort tests a resource is created when one isn't present.
func TestReconcileServerPort(t *testing.T) {
	t.Parallel()

	network := networkFixture()
	securityGroup := securityGroupFixture()
	securityGroup2 := securityGroupFixture()

	objects := []client.Object{
		network,
		securityGroup,
		securityGroup2,
	}

	client := getClient(t, objects)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	// Must clone me in tests as they will update the status,
	server := serverFixture(withNetwork(network), withSecurityGroup(securityGroup))

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup)
	openstackSecurityGroup2 := openstackSecurityGroupFixture(securityGroup2)
	openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return(nil, nil)
		networking.EXPECT().CreateServerPort(t.Context(), server, openstackNetwork.ID, []string{openstackSecurityGroup.ID}, []ports.AddressPair{}).Return(openstackServerPort, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
		require.NotNil(t, server.Status.PrivateIP)
		require.Equal(t, serverPortIP, *server.Status.PrivateIP)
		// The port MAC at create time is the ephemeral Neutron one for
		// baremetal, so reconcileServerPort must not record it.
		require.Nil(t, server.Status.MACAddress)
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		currentPort := *openstackServerPort
		currentPort.SecurityGroups = []string{openstackSecurityGroup.ID}

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{currentPort}, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
		require.NotNil(t, server.Status.PrivateIP)
		require.Equal(t, serverPortIP, *server.Status.PrivateIP)
		// Port reconciliation must not record a MAC; see the package README.
		require.Nil(t, server.Status.MACAddress)
	})

	t.Run("SeveralUsesTheFirstAndDeletesNothing", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		first := *openstackServerPort
		first.SecurityGroups = []string{openstackSecurityGroup.ID}

		late := first
		late.ID = "late-port"
		late.FixedIPs = []ports.IP{{IPAddress: "10.0.0.99"}}

		// No delete expectation is set, so deleting either port fails the mock.
		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{first, late}, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		port, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
		require.Equal(t, first.ID, port.ID)
		require.Equal(t, serverPortIP, *server.Status.PrivateIP)
	})

	t.Run("ItIgnoresSecurityGroupAndAddressPairOrder", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		server.Spec.SecurityGroups = append(server.Spec.SecurityGroups, regionv1.ServerSecurityGroupSpec{
			ID: idstest.MustParseSecurityGroupID(securityGroup2.Name),
		})

		desiredAddressPairs := []ports.AddressPair{
			{IPAddress: "10.0.0.0/24"},
			{IPAddress: "192.168.10.10/32", MACAddress: "fa:16:3e:ab:cd:ef"},
		}
		server.Spec.Networks[0].AllowedAddressPairs = []regionv1.ServerNetworkAddressPair{
			serverNetworkAddressPair(t, desiredAddressPairs[0].IPAddress, desiredAddressPairs[0].MACAddress),
			serverNetworkAddressPair(t, desiredAddressPairs[1].IPAddress, desiredAddressPairs[1].MACAddress),
		}

		currentPort := *openstackServerPort
		currentPort.SecurityGroups = []string{openstackSecurityGroup2.ID, openstackSecurityGroup.ID}
		currentPort.AllowedAddressPairs = []ports.AddressPair{
			{IPAddress: desiredAddressPairs[1].IPAddress, MACAddress: desiredAddressPairs[1].MACAddress},
			{IPAddress: desiredAddressPairs[0].IPAddress, MACAddress: currentPort.MACAddress},
		}
		originalDesiredAddressPairs := server.DeepCopy().Spec.Networks[0].AllowedAddressPairs
		originalCurrentAddressPairs := append([]ports.AddressPair(nil), currentPort.AllowedAddressPairs...)

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup2)).Return(openstackSecurityGroup2, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{currentPort}, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
		require.Equal(t, ptr.To(serverPortIP), server.Status.PrivateIP)
		// Address-pair normalization compares effective values using local copies;
		// it must not rewrite the desired specification or observed port state.
		require.Equal(t, originalDesiredAddressPairs, server.Spec.Networks[0].AllowedAddressPairs)
		require.Equal(t, originalCurrentAddressPairs, currentPort.AllowedAddressPairs)
	})

	t.Run("ItIgnoresMACAddressFormatting", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		server.Spec.Networks[0].AllowedAddressPairs = []regionv1.ServerNetworkAddressPair{
			serverNetworkAddressPair(t, "192.168.10.10/32", "FA:16:3E:AB:CD:EF"),
		}

		currentPort := *openstackServerPort
		currentPort.SecurityGroups = []string{openstackSecurityGroup.ID}
		currentPort.AllowedAddressPairs = []ports.AddressPair{
			{IPAddress: "192.168.10.10/32", MACAddress: "fa:16:3e:ab:cd:ef"},
		}

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{currentPort}, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
		require.Equal(t, ptr.To(serverPortIP), server.Status.PrivateIP)
	})

	t.Run("ItUpdatesSecurityGroups", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		server.Spec.SecurityGroups = append(server.Spec.SecurityGroups, regionv1.ServerSecurityGroupSpec{
			ID: idstest.MustParseSecurityGroupID(securityGroup2.Name),
		})
		currentPort := *openstackServerPort
		currentPort.SecurityGroups = []string{openstackSecurityGroup.ID}

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup2)).Return(openstackSecurityGroup2, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{currentPort}, nil)
		networking.EXPECT().UpdatePort(t.Context(), openstackServerPort.ID, []string{openstackSecurityGroup.ID, openstackSecurityGroup2.ID}, []ports.AddressPair{}).Return(openstackServerPort, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
	})

	t.Run("ItUpdatesAllowedAddressPairs", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		desiredAddressPairs := []ports.AddressPair{
			{IPAddress: "10.0.0.0/24"},
		}
		server.Spec.Networks[0].AllowedAddressPairs = []regionv1.ServerNetworkAddressPair{
			serverNetworkAddressPair(t, desiredAddressPairs[0].IPAddress, desiredAddressPairs[0].MACAddress),
		}

		currentPort := *openstackServerPort
		currentPort.SecurityGroups = []string{openstackSecurityGroup.ID}

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().GetSecurityGroup(t.Context(), securityGroupMatcher(securityGroup)).Return(openstackSecurityGroup, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{currentPort}, nil)
		networking.EXPECT().UpdatePort(t.Context(), openstackServerPort.ID, []string{openstackSecurityGroup.ID}, desiredAddressPairs).Return(openstackServerPort, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		_, err := openstack.ReconcileServerPort(t.Context(), p, networking, server)
		require.NoError(t, err)
	})
}

// TestTransient pins which failures say OpenStack could not be reached, rather
// than giving an answer.  Core leaves the condition alone for those, so a blip
// does not turn every resource it touches Errored.  Any 5xx counts: a service
// that failed to answer says nothing about the resource.  A 4xx is an answer.  A
// token refresh wraps the failure in gophercloud types with no Unwrap.
func TestTransient(t *testing.T) {
	t.Parallel()

	unavailable := gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusServiceUnavailable}
	unauthorized := gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusUnauthorized}
	transport := &url.Error{Op: "Post", URL: "http://keystone", Err: errNovaListFailed}

	for name, tc := range map[string]struct {
		err       error
		transient bool
	}{
		"429":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusTooManyRequests}, transient: true},
		"502":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusBadGateway}, transient: true},
		"503":                 {err: unavailable, transient: true},
		"504":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusGatewayTimeout}, transient: true},
		"transport":           {err: transport, transient: true},
		"body cut off":        {err: fmt.Errorf("reading body: %w", io.ErrUnexpectedEOF), transient: true},
		"refresh unreachable": {err: &gophercloud.ErrUnableToReauthenticate{ErrOriginal: unauthorized, ErrReauth: transport}, transient: true},
		"refresh 503":         {err: &gophercloud.ErrUnableToReauthenticate{ErrOriginal: unauthorized, ErrReauth: unavailable}, transient: true},
		"503 after refresh":   {err: &gophercloud.ErrErrorAfterReauthentication{ErrOriginal: unavailable}, transient: true},
		"500":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusInternalServerError}, transient: true},
		"refresh refused":     {err: &gophercloud.ErrUnableToReauthenticate{ErrOriginal: unauthorized, ErrReauth: unauthorized}},
		"400 after refresh":   {err: &gophercloud.ErrErrorAfterReauthentication{ErrOriginal: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusBadRequest}}},
		"400":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusBadRequest}},
		"404":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusNotFound}},
		"409":                 {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusConflict}},
		"not found":           {err: coreerrors.ErrResourceNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.transient, openstack.Transient(tc.err))
		})
	}
}

// TestDeleteSecurityGroupYieldsWhileInUse verifies Neutron's 409
// SecurityGroupInUse becomes a quiet retry with a message that says why,
// while any other delete failure is still returned as an error.
func TestDeleteSecurityGroupYieldsWhileInUse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		deleteErr error
		wantYield bool
	}{
		{
			name:      "InUse",
			deleteErr: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusConflict},
			wantYield: true,
		},
		{
			name:      "OtherFailure",
			deleteErr: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusInternalServerError},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			securityGroup := securityGroupFixture()
			openstackSecurityGroup := openstackSecurityGroupFixture(securityGroup)

			c := gomock.NewController(t)

			networking := mock.NewMockNetworkingInterface(c)
			networking.EXPECT().GetSecurityGroup(t.Context(), securityGroup).Return(openstackSecurityGroup, nil)
			networking.EXPECT().DeleteSecurityGroup(t.Context(), openstackSecurityGroup.ID).Return(test.deleteErr)

			err := openstack.DeleteSecurityGroupWithClient(t.Context(), networking, securityGroup)
			require.Error(t, err)

			if !test.wantYield {
				require.NotErrorIs(t, err, provisioners.ErrYield)

				return
			}

			require.ErrorIs(t, err, provisioners.ErrYield)

			var provisioningError *provisioners.Error

			require.ErrorAs(t, err, &provisioningError)
			require.Equal(t, corev1.ConditionReasonDeprovisioning, provisioningError.Reason())
			require.Equal(t, "security group is still in use by a port", provisioningError.Message())
		})
	}
}

// TestReconcileFloatingIP tests a resource is created when one isn't present.
func TestReconcileFloatingIP(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	// Must clone me in tests as they will update the status,
	server := serverFixture(withFloatingIP)
	network := networkFixture()

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
	openstackFloatingIP := openstackFloatingIPFixture(openstackServerPort)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(nil, coreerrors.ErrResourceNotFound)
		networking.EXPECT().CreateFloatingIP(t.Context(), openstackServerPort.ID, "").Return(openstackFloatingIP, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileFloatingIP(t.Context(), p, networking, server, openstackServerPort))
		require.NotNil(t, server.Status.PublicIP)
		require.Equal(t, openstackFloatingIP.FloatingIP, *server.Status.PublicIP)
	})

	// A failed read says nothing about the address, so it must not blank it: a
	// Neutron blip would otherwise wipe every server's public IP for a period.
	t.Run("ItKeepsTheAddressWhenTheReadFails", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		server.Status.PublicIP = ptr.To(openstackFloatingIP.FloatingIP)

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(nil, errNovaListFailed)

		p := openstack.NewTestProvider(client, regionFixture())

		require.ErrorIs(t, openstack.ReconcileFloatingIP(t.Context(), p, networking, server, openstackServerPort), errNovaListFailed)
		require.Equal(t, ptr.To(openstackFloatingIP.FloatingIP), server.Status.PublicIP)
	})

	t.Run("ItExists", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(openstackFloatingIP, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileFloatingIP(t.Context(), p, networking, server, openstackServerPort))
		require.NotNil(t, server.Status.PublicIP)
		require.Equal(t, openstackFloatingIP.FloatingIP, *server.Status.PublicIP)
	})

	// The two confirmed absences clear the address: after deleting it, and on
	// finding none. Each starts from a stale address, or it could not fail.
	t.Run("ItShouldntExist", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		server.Spec.PublicIPAllocation = nil
		server.Status.PublicIP = ptr.To(openstackFloatingIP.FloatingIP)

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(openstackFloatingIP, nil)
		networking.EXPECT().DeleteFloatingIP(t.Context(), openstackFloatingIP.ID).Return(nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileFloatingIP(t.Context(), p, networking, server, openstackServerPort))
		require.Nil(t, server.Status.PublicIP)
	})

	t.Run("ItIsAlreadyGone", func(t *testing.T) {
		t.Parallel()

		server := server.DeepCopy()
		server.Spec.PublicIPAllocation = nil
		server.Status.PublicIP = ptr.To(openstackFloatingIP.FloatingIP)

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(nil, coreerrors.ErrResourceNotFound)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileFloatingIP(t.Context(), p, networking, server, openstackServerPort))
		require.Nil(t, server.Status.PublicIP)
	})
}

// loadBalancerFloatingIPFixture builds a floating IP described as the load
// balancer's, on the given port.
func loadBalancerFloatingIPFixture(lb *regionv1.LoadBalancer, portID string) *floatingips.FloatingIP {
	floatingip := openstackFloatingIPFixture(&ports.Port{ID: portID})
	floatingip.Description = openstack.LoadBalancerName(lb)

	return floatingip
}

// TestReconcileLoadBalancerFloatingIP exercises the floating-IP convergence on
// the Octavia VIP port.
func TestReconcileLoadBalancerFloatingIP(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	network := loadBalancerNetworkFixture()
	lb := loadBalancerFixture(network)
	name := openstack.LoadBalancerName(lb)
	vipPortID := string(uuid.NewUUID())
	described := loadBalancerFloatingIPFixture(lb, vipPortID)

	t.Run("ItDoesntExistAndDisabled", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return(nil, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), vipPortID).Return(nil, coreerrors.ErrResourceNotFound)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID}))
		require.Nil(t, lb.Status.PublicIP)
	})

	t.Run("ItDoesntExistAndEnabled", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return(nil, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), vipPortID).Return(nil, coreerrors.ErrResourceNotFound)
		networking.EXPECT().CreateFloatingIP(t.Context(), vipPortID, name).Return(described, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID}))
		require.NotNil(t, lb.Status.PublicIP)
		require.Equal(t, described.FloatingIP, lb.Status.PublicIP.String())
	})

	t.Run("ItExistsAndEnabled", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return([]floatingips.FloatingIP{*described}, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID}))
		require.NotNil(t, lb.Status.PublicIP)
		require.Equal(t, described.FloatingIP, lb.Status.PublicIP.String())
	})

	// A floating IP created before descriptions were set is found by its port
	// and described, so it can later be found without the port.
	t.Run("ItAdoptsALegacyFloatingIP", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true

		legacy := openstackFloatingIPFixture(&ports.Port{ID: vipPortID})

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return(nil, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), vipPortID).Return(legacy, nil)
		networking.EXPECT().UpdateFloatingIP(t.Context(), legacy.ID, vipPortID, name).Return(described, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID}))
		require.NotNil(t, lb.Status.PublicIP)
		require.Equal(t, described.FloatingIP, lb.Status.PublicIP.String())
	})

	t.Run("ItMovesAFloatingIPOnAnotherPort", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true

		elsewhere := loadBalancerFloatingIPFixture(lb, string(uuid.NewUUID()))

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return([]floatingips.FloatingIP{*elsewhere}, nil)
		networking.EXPECT().UpdateFloatingIP(t.Context(), elsewhere.ID, vipPortID, name).Return(described, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID}))
		require.NotNil(t, lb.Status.PublicIP)
		require.Equal(t, described.FloatingIP, lb.Status.PublicIP.String())
	})

	t.Run("ItExistsAndDisabled", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Status.PublicIP = &corev1.IPv4Address{IP: net.ParseIP("99.88.77.66").To4()}

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return([]floatingips.FloatingIP{*described}, nil)
		networking.EXPECT().DeleteFloatingIP(t.Context(), described.ID).Return(nil)

		p := openstack.NewTestProvider(client, regionFixture())

		require.NoError(t, openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID}))
		require.Nil(t, lb.Status.PublicIP)
	})

	t.Run("ItErrorsOnAmbiguousDescription", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return([]floatingips.FloatingIP{*described, *loadBalancerFloatingIPFixture(lb, vipPortID)}, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID})
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
		require.Nil(t, lb.Status.PublicIP)
	})

	t.Run("ItErrorsOnAmbiguousPort", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return(nil, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), vipPortID).Return(nil, coreerrors.ErrConsistency)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID})
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
		require.Nil(t, lb.Status.PublicIP)
	})

	t.Run("ItKeepsPublicIPOnLookupError", func(t *testing.T) {
		t.Parallel()

		lb := lb.DeepCopy()
		lb.Spec.PublicIP = true
		publicIP := &corev1.IPv4Address{IP: net.ParseIP("99.88.77.66").To4()}
		lb.Status.PublicIP = publicIP.DeepCopy()

		networking := mock.NewMockFloatingIPInterface(c)
		networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return(nil, errNeutronServerError)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID})
		require.ErrorIs(t, err, errNeutronServerError)
		require.Equal(t, publicIP, lb.Status.PublicIP)
	})

	for _, address := range []string{"", "not-an-ip", "2001:db8::1"} {
		t.Run("ItErrorsOnFloatingIP/"+address, func(t *testing.T) {
			t.Parallel()

			lb := lb.DeepCopy()
			lb.Spec.PublicIP = true

			floatingip := loadBalancerFloatingIPFixture(lb, vipPortID)
			floatingip.FloatingIP = address

			networking := mock.NewMockFloatingIPInterface(c)
			networking.EXPECT().ListFloatingIPsByDescription(t.Context(), name).Return([]floatingips.FloatingIP{*floatingip}, nil)

			p := openstack.NewTestProvider(client, regionFixture())

			err := openstack.ReconcileLoadBalancerFloatingIP(t.Context(), p, networking, lb, vipPortID, []string{vipPortID})
			require.ErrorIs(t, err, coreerrors.ErrConsistency)
			require.Nil(t, lb.Status.PublicIP)
		})
	}
}

func TestReconcileVolume(t *testing.T) {
	t.Parallel()

	identity := identityFixture()
	volume := volumeFixture()
	openstackVolume := &volumes.Volume{
		ID:     "provider-volume-id",
		Name:   "volume-" + volume.Name,
		Status: "available",
	}
	metadata := map[string]string{
		"example:owner":            "storage-team",
		"region:volume_id":         volume.Name,
		"identity:organization_id": organizationID,
		"identity:project_id":      projectID,
		"region:region_id":         regionID,
		"region:network_id":        volume.Spec.NetworkID,
		"region:identity_id":       identity.Name,
	}

	t.Run("ItDoesNotExist", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(nil, coreerrors.ErrResourceNotFound)
		blockStorage.EXPECT().CreateVolume(t.Context(), volume, metadata).Return(openstackVolume, nil)

		err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume)
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.Nil(t, volume.Status.ProvisionedAt)
	})

	t.Run("ItIsAvailable", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(openstackVolume, nil)

		require.NoError(t, openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume))
		require.NotNil(t, volume.Status.ProvisionedAt)
	})

	t.Run("ItIsInUse", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(&volumes.Volume{
			ID:     openstackVolume.ID,
			Name:   openstackVolume.Name,
			Status: "in-use",
		}, nil)

		require.NoError(t, openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume))
	})

	t.Run("ItIsCreating", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(&volumes.Volume{
			ID:     openstackVolume.ID,
			Name:   openstackVolume.Name,
			Status: "creating",
		}, nil)

		err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	// A bare "error" is rechecked like the rest of the family: once restarted, a
	// failed create cannot be told from a working volume gone to "error", and the
	// second may hold data, so it must never park or advise replacing it.
	t.Run("ItIsErrored", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(&volumes.Volume{
			ID:     openstackVolume.ID,
			Name:   openstackVolume.Name,
			Status: "error",
		}, nil)

		err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume)
		require.ErrorIs(t, err, provisioners.ErrRecheck)
		require.False(t, provisioners.IsTerminal(err))

		var provisioningError *provisioners.Error

		require.ErrorAs(t, err, &provisioningError)
		require.Equal(t, corev1.ConditionReasonErrored, provisioningError.Reason())
		require.Equal(t, "the provider reports the volume in an error state", provisioningError.Message())
	})

	// The error_* sub-states are a failed operation on a volume that exists and
	// can clear on its own, so they are rechecked rather than parked: a polling
	// controller has no watch on Cinder, and a park has no requeue. Not a plain
	// yield either, which would read every errored volume every ten seconds.
	for _, status := range []string{"error_extending", "error_restoring", "error_backing-up"} {
		t.Run("ItRechecks_"+status, func(t *testing.T) {
			t.Parallel()

			volume := volume.DeepCopy()
			volume.Status.ProvisionedAt = ptr.To(metav1.Now())

			c := gomock.NewController(t)
			blockStorage := mock.NewMockVolumeInterface(c)
			blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(&volumes.Volume{
				ID:     openstackVolume.ID,
				Name:   openstackVolume.Name,
				Size:   1,
				Status: status,
			}, nil)

			err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume)
			require.ErrorIs(t, err, provisioners.ErrRecheck, "a recoverable Cinder state must be rechecked")
			require.False(t, provisioners.IsTerminal(err))
			require.NotNil(t, volume.Status.Size, "a yielding pass still projects what it read")
		})
	}

	// Reconciliation cleared the size for a volume whose backing storage has gone;
	// the pass must too, or a stale size outlives the volume it described.
	t.Run("ItClearsTheSizeWhenMissing", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		volume.Status.ProvisionedAt = ptr.To(metav1.Now())
		volume.Status.Size = ptr.To(resource.MustParse("1Gi"))

		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(nil, coreerrors.ErrResourceNotFound)

		err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume)
		require.True(t, provisioners.IsTerminal(err))
		require.Nil(t, volume.Status.Size, "a size that describes storage that has gone must not stand")
	})

	t.Run("ItWasProvisionedButIsMissing", func(t *testing.T) {
		t.Parallel()

		missingVolume := volumeFixture()
		provisionedAt := metav1.Now()
		missingVolume.Status.ProvisionedAt = &provisionedAt

		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), missingVolume).Return(nil, coreerrors.ErrResourceNotFound)

		err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, missingVolume)
		require.ErrorIs(t, err, provisioners.ErrUserActionRequired)

		health, healthErr := corev1.GetHealthyCondition(missingVolume)
		require.NoError(t, healthErr)
		require.Equal(t, k8score.ConditionFalse, health.Status)
		require.Equal(t, corev1.ConditionReasonDegraded, health.Reason)
	})

	t.Run("ItHasAnUnknownProviderStatus", func(t *testing.T) {
		t.Parallel()

		volume := volume.DeepCopy()
		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(&volumes.Volume{
			ID:     openstackVolume.ID,
			Name:   openstackVolume.Name,
			Status: "unexpected",
		}, nil)

		err := openstack.ReconcileVolume(t.Context(), blockStorage, identity, volume)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})
}

func TestDeleteVolumeWithClient(t *testing.T) {
	t.Parallel()

	volume := volumeFixture()
	openstackVolume := &volumes.Volume{
		ID:   "provider-volume-id",
		Name: "volume-" + volume.Name,
	}

	t.Run("AlreadyAbsentSucceeds", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(nil, coreerrors.ErrResourceNotFound)

		require.NoError(t, openstack.DeleteVolumeWithClient(t.Context(), blockStorage, volume))
	})

	t.Run("AcceptedDeleteYields", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(openstackVolume, nil)
		blockStorage.EXPECT().DeleteVolume(t.Context(), openstackVolume.ID).Return(nil)

		require.ErrorIs(t, openstack.DeleteVolumeWithClient(t.Context(), blockStorage, volume), provisioners.ErrYield)
	})

	t.Run("DisappearsBeforeDeleteSucceeds", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		blockStorage := mock.NewMockVolumeInterface(c)
		blockStorage.EXPECT().GetVolume(t.Context(), volume).Return(openstackVolume, nil)
		blockStorage.EXPECT().DeleteVolume(t.Context(), openstackVolume.ID).Return(gophercloud.ErrUnexpectedResponseCode{
			Actual: http.StatusNotFound,
		})

		require.NoError(t, openstack.DeleteVolumeWithClient(t.Context(), blockStorage, volume))
	})
}

// TestReconcileServer tests a resource is created when one isn't present.
func TestReconcileServer(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	server := serverFixture(withImage)
	server.Generation = 7
	network := networkFixture()

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
	openstackServer := openstackServerFixture(server)

	openstackNetworks := []servers.Network{
		{
			UUID: openstackNetwork.ID,
			Port: openstackServerPort.ID,
		},
	}

	metadata := map[string]string{
		// Legacy camelCase keys.
		"serverID":       server.Name,
		"organizationID": organizationID,
		"projectID":      projectID,
		"regionID":       regionID,
		// Namespaced duplicates.
		"region:server_id":         server.Name,
		"identity:organization_id": organizationID,
		"identity:project_id":      projectID,
		"region:region_id":         regionID,
		// SHA-256 of the fixture's empty user data and the Server generation,
		// spelled out because Nova persists them.
		"region:system:user_data_hash":       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"region:system:user_data_generation": "7",
	}

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().CreateServer(t.Context(), server, sshKeyName, openstackNetworks, nil, metadata).Return(openstackServer, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileServer(t.Context(), p, compute, server, openstackServerPort, sshKeyName)
		require.NoError(t, err)
	})

	// An ambiguous read must fail closed: GetServer resolves by name via a
	// list, so any failure other than a positive not-found must surface rather
	// than fall through to a create and mint a duplicate. The read comes first
	// in the pass, so it also touches no Neutron. Neither mock has any other
	// expectation, so a fall-through, or a Neutron call, fails it.
	t.Run("AmbiguousReadDoesNotCreate", func(t *testing.T) {
		t.Parallel()

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().GetServer(t.Context(), server).Return(nil, errNovaListFailed)

		networking := mock.NewMockNetworkingInterface(c)

		p := openstack.NewTestProvider(client, regionFixture())

		result, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, nil, sshKeyName)
		require.ErrorIs(t, err, errNovaListFailed)
		require.False(t, result.PortConverged)
	})
}

// TestReconcileServerPreflight tests the optional preflight hook runs only
// immediately before server create.
func TestReconcileServerPreflight(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	server := serverFixture(withImage)
	network := networkFixture()

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
	openstackServer := openstackServerFixture(server)

	openstackNetworks := []servers.Network{
		{
			UUID: openstackNetwork.ID,
			Port: openstackServerPort.ID,
		},
	}

	metadata := map[string]string{
		// Legacy camelCase keys.
		"serverID":       server.Name,
		"organizationID": organizationID,
		"projectID":      projectID,
		"regionID":       regionID,
		// Namespaced duplicates.
		"region:server_id":                   server.Name,
		"identity:organization_id":           organizationID,
		"identity:project_id":                projectID,
		"region:region_id":                   regionID,
		"region:system:user_data_hash":       types.UserDataHash(server.Spec.UserData),
		"region:system:user_data_generation": "0",
	}

	t.Run("ItYieldsBeforeCreate", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		t.Cleanup(c.Finish)

		compute := mock.NewMockServerObservationInterface(c)

		p := openstack.NewTestProvider(client, regionFixture())

		preflightCalled := false

		err := openstack.ReconcileServerWithPreflight(t.Context(), p, compute, server, openstackServerPort, sshKeyName, func(_ context.Context, got *regionv1.Server) error {
			preflightCalled = true

			require.Same(t, server, got)

			return provisioners.ErrYield
		})
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.True(t, preflightCalled)
	})

	t.Run("ItCreatesAfterPreflight", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		t.Cleanup(c.Finish)

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().CreateServer(t.Context(), server, sshKeyName, openstackNetworks, nil, metadata).Return(openstackServer, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		preflightCalled := false

		err := openstack.ReconcileServerWithPreflight(t.Context(), p, compute, server, openstackServerPort, sshKeyName, func(_ context.Context, got *regionv1.Server) error {
			preflightCalled = true

			require.Same(t, server, got)

			return nil
		})
		require.NoError(t, err)
		require.True(t, preflightCalled)
	})
}

// TestCreateServerCopyBackPreservesPortAndFloatingIPStatus pins the status
// copy-back on the one path that takes the augmented copy: creating a server
// with managed user data. Port and floating IP reconciliation write
// Status.PrivateIP/PublicIP onto the caller's server BEFORE the copy is taken,
// so the full copy-back must both (a) preserve those writes and (b) carry the
// create's lifecycle stamp back to the caller. Taking the copy before port and
// floating IP reconciliation silently reverts PrivateIP/PublicIP.
func TestCreateServerCopyBackPreservesPortAndFloatingIPStatus(t *testing.T) {
	t.Parallel()

	network := networkFixture()
	client := getClient(t, []client.Object{network})

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	server := serverFixture(withNetwork(network), withFloatingIP)
	server.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(rebuildNewImageID)}

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
	openstackFloatingIP := openstackFloatingIPFixture(openstackServerPort)

	options := &types.ServerCreateOptions{UserData: []byte("#cloud-config\nssh_authorized_keys: []\n")}
	require.NotSame(t, server, openstack.ServerForCreate(server, options), "test setup requires user-data augmentation to force a deep copy")

	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
	networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{*openstackServerPort}, nil)
	networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(openstackFloatingIP, nil)

	compute := mock.NewMockServerObservationInterface(c)
	compute.EXPECT().GetServer(t.Context(), server).Return(nil, coreerrors.ErrResourceNotFound)
	compute.EXPECT().CreateServer(t.Context(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(novaRebuildServer("BUILD", rebuildNewImageID), nil)

	p := openstack.NewTestProvider(client, regionFixture())

	result, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, options, "")
	require.NoError(t, err)
	require.True(t, result.PortConverged)

	// (a) the port/FIP status writes must survive the copy-back.
	require.Equal(t, ptr.To(serverPortIP), server.Status.PrivateIP, "copy-back must not revert PrivateIP written by port reconciliation")
	require.Equal(t, ptr.To(openstackFloatingIP.FloatingIP), server.Status.PublicIP, "copy-back must not revert PublicIP written by floating IP reconciliation")

	// (b) the create's lifecycle stamp must reach the caller.
	active, err := server.StatusConditionRead(corev1.ConditionActive)
	require.NoError(t, err)
	require.Equal(t, string(regionv1.ActiveConditionReasonBuilding), active.Reason)
}

// TestCreateServerObservesFirst pins the order of a pass over a server Nova
// already has. The read and its projection come first, so a Neutron fault cannot
// stop the lifecycle, health and latches being observed; and a found server goes
// to the image rows, never to a create or its preflight.
func TestCreateServerObservesFirst(t *testing.T) {
	t.Parallel()

	network := networkFixture()
	client := getClient(t, []client.Object{network})

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)

	newServer := func() *regionv1.Server {
		server := serverFixture(withNetwork(network))
		server.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(rebuildNewImageID)}

		return server
	}

	t.Run("NeutronFailureStillProjects", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		server := newServer()

		observed := novaRebuildServer("ACTIVE", rebuildNewImageID)
		observed.PowerState = servers.RUNNING

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().GetServer(t.Context(), server).Return(observed, nil)

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(nil, errNovaListFailed)

		p := openstack.NewTestProvider(client, regionFixture())

		result, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, nil, "")
		require.ErrorIs(t, err, errNovaListFailed)
		require.False(t, result.PortConverged, "a pass that failed on the network has not touched the port")

		active, err := server.StatusConditionRead(corev1.ConditionActive)
		require.NoError(t, err, "the read must be projected before Neutron is touched")
		require.Equal(t, string(regionv1.ActiveConditionReasonRunning), active.Reason)
		require.NotNil(t, server.Status.ProvisionedAt, "the create-retry guard reads this latch")
	})

	t.Run("FoundServerNeverCreates", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		server := newServer()
		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)

		// Converged and quiescent: the image rows are done, and no create or
		// preflight expectation is set, so reaching either fails the mock.
		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().GetServer(t.Context(), server).Return(novaRebuildServer("ACTIVE", rebuildNewImageID), nil)

		networking := mock.NewMockNetworkingInterface(c)
		networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
		networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{*openstackServerPort}, nil)
		networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(nil, coreerrors.ErrResourceNotFound)

		p := openstack.NewTestProvider(client, regionFixture())

		result, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, nil, "")
		require.NoError(t, err)
		require.True(t, result.PortConverged)
	})
}

func TestRebuildCopyBackPreservesPortAndFloatingIPStatus(t *testing.T) {
	t.Parallel()

	network := networkFixture()
	client := getClient(t, []client.Object{network})

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	server := serverFixture(withNetwork(network), withFloatingIP)
	server.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(rebuildNewImageID)}
	server.Status.ProvisionedAt = ptr.To(metav1.Now())

	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)
	openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
	openstackFloatingIP := openstackFloatingIPFixture(openstackServerPort)

	options := &types.ServerCreateOptions{UserData: []byte("#cloud-config\nssh_authorized_keys: []\n"), RebuildOnUserData: true}

	networking := mock.NewMockNetworkingInterface(c)
	networking.EXPECT().GetNetwork(t.Context(), networkMatcher(network)).Return(openstackNetwork, nil)
	networking.EXPECT().FindServerPorts(t.Context(), server).Return([]ports.Port{*openstackServerPort}, nil)
	networking.EXPECT().GetFloatingIP(t.Context(), openstackServerPort.ID).Return(openstackFloatingIP, nil)

	rebuild := rebuildOptionsFor(options.UserData)
	rebuild.UseUserData = false
	rebuild.Metadata = rebuildMetadata(server.Spec.UserData)

	compute := mock.NewMockServerObservationInterface(c)
	compute.EXPECT().GetServer(t.Context(), gomock.Any()).Return(novaRebuildServer("ACTIVE", rebuildOldImageID), nil)
	compute.EXPECT().RebuildServer(t.Context(), "server-1", rebuild).Return(novaRebuildServer("REBUILD", rebuildNewImageID), nil)

	p := openstack.NewTestProvider(client, regionFixture())

	_, err := openstack.CreateServerWithClients(t.Context(), p, networking, compute, identityFixture(), server, options, "")
	require.ErrorIs(t, err, provisioners.ErrYield, "the accepted rebuild is in flight, so the pass yields")

	// (a) the port/FIP status writes must survive the copy-back.
	require.Equal(t, ptr.To(serverPortIP), server.Status.PrivateIP, "copy-back must not revert PrivateIP written by port reconciliation")
	require.Equal(t, ptr.To(openstackFloatingIP.FloatingIP), server.Status.PublicIP, "copy-back must not revert PublicIP written by floating IP reconciliation")

	// (b) the rebuild's accepted status stamp must propagate back to the caller.
	requireRebuildAcceptedStamp(t, server)
	requireUserDataRecorded(t, server, true)
}

// TestImageTagRoundTrip tests the round-trip conversion of tags:
// types.Image.Tags -> createImageMetadata -> Glance properties -> imageTags -> map[string]string.
func TestImageTagRoundTrip(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		image *types.Image
	}{
		{
			name: "image with multiple tags",
			image: &types.Image{
				Name: "my-snapshot",
				Tags: map[string]string{
					"name":         "server-xyz", // verify it doesn't collide with the field Name
					"snapshotType": "manual",
					"requestId":    "req-789",
				},
				OS: types.ImageOS{
					Kernel:  types.Linux,
					Family:  "debian",
					Distro:  "ubuntu",
					Version: "24.04",
				},
			},
		},
		{
			name: "image with no tags",
			image: &types.Image{
				Name: "base-image",
				Tags: nil,
				OS: types.ImageOS{
					Kernel:  types.Linux,
					Family:  "redhat",
					Distro:  "rocky",
					Version: "9.3",
				},
			},
		},
		{
			name: "image with special characters in tag keys",
			image: &types.Image{
				Name: "test-image",
				Tags: map[string]string{
					"backup-id":   "daily-2025-01-23",
					"env.type":    "production",
					"owner_email": "user@example.com",
				},
				OS: types.ImageOS{
					Kernel:  types.Linux,
					Family:  "debian",
					Distro:  "ubuntu",
					Version: "22.04",
				},
			},
		},
		{
			name: "image with single tag",
			image: &types.Image{
				Name: "single-tag-image",
				Tags: map[string]string{
					"instanceId": "abc-123",
				},
				OS: types.ImageOS{
					Kernel:  types.Linux,
					Family:  "debian",
					Distro:  "ubuntu",
					Version: "24.04",
				},
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			properties, err := openstack.CreateImageMetadata(c.image)
			require.NoError(t, err)

			// We send map[string]string to the Glance client, but it returns map[string]any,
			// containing any properties it didn't recognise as its own.
			glanceProperties := make(map[string]any)
			for k, v := range properties {
				glanceProperties[k] = v
			}

			glanceImage := &images.Image{
				Properties: glanceProperties,
			}

			extractedTags := openstack.ImageTags(glanceImage)

			require.Equal(t, c.image.Tags, extractedTags)
		})
	}
}

// TestReconcileServerTags verifies that server tags are correctly forwarded to
// OpenStack instance metadata, invalid keys are silently dropped, and system keys
// are always present and cannot be overwritten by user tags.
func TestReconcileServerTags(t *testing.T) {
	t.Parallel()

	client := getClient(t, nil)

	network := networkFixture()
	openstackNetwork := openstackNetworkFixture(network)
	openstackSubnet := openstackSubnetFixture(network, openstackNetwork)

	t.Run("ValidTagsForwarded", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		t.Cleanup(c.Finish)

		server := serverFixture(withTags(
			corev1.Tag{Name: "compute.unikorn-cloud.org/instance-type", Value: "large"},
			corev1.Tag{Name: "app.unikorn-cloud.org/env", Value: "prod"},
			// Invalid key — should be silently dropped.
			corev1.Tag{Name: "not-a-valid-key", Value: "ignored"},
		))
		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
		openstackNetworks := []servers.Network{
			{
				UUID: openstackNetwork.ID,
				Port: openstackServerPort.ID,
			},
		}
		openstackServer := openstackServerFixture(server)

		expectedMetadata := map[string]string{
			// User tags.
			"compute:instance_type": "large",
			"app:env":               "prod",
			// Legacy system keys.
			"serverID":       server.Name,
			"organizationID": organizationID,
			"projectID":      projectID,
			"regionID":       regionID,
			// Namespaced system keys.
			"region:server_id":                   server.Name,
			"identity:organization_id":           organizationID,
			"identity:project_id":                projectID,
			"region:region_id":                   regionID,
			"region:system:user_data_hash":       types.UserDataHash(server.Spec.UserData),
			"region:system:user_data_generation": "0",
		}

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().CreateServer(t.Context(), server, sshKeyName, openstackNetworks, nil, expectedMetadata).Return(openstackServer, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileServer(t.Context(), p, compute, server, openstackServerPort, sshKeyName)
		require.NoError(t, err)
	})

	t.Run("SystemKeysOverwriteCollision", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		t.Cleanup(c.Finish)

		// A user tag that collides with the namespaced system key "identity:organization_id".
		server := serverFixture(withTags(
			corev1.Tag{Name: "identity.unikorn-cloud.org/organization-id", Value: "attacker"},
		))
		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
		openstackNetworks := []servers.Network{
			{
				UUID: openstackNetwork.ID,
				Port: openstackServerPort.ID,
			},
		}
		openstackServer := openstackServerFixture(server)

		// The system key must win — value must be the real organizationID.
		expectedMetadata := map[string]string{
			"serverID":                           server.Name,
			"organizationID":                     organizationID,
			"projectID":                          projectID,
			"regionID":                           regionID,
			"region:server_id":                   server.Name,
			"identity:organization_id":           organizationID,
			"identity:project_id":                projectID,
			"region:region_id":                   regionID,
			"region:system:user_data_hash":       types.UserDataHash(server.Spec.UserData),
			"region:system:user_data_generation": "0",
		}

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().CreateServer(t.Context(), server, sshKeyName, openstackNetworks, nil, expectedMetadata).Return(openstackServer, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileServer(t.Context(), p, compute, server, openstackServerPort, sshKeyName)
		require.NoError(t, err)
	})

	t.Run("GateOutputsPublishedBetweenTagsAndSystemKeys", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		t.Cleanup(c.Finish)

		server := serverFixture(withTags(
			// A tenant tag colliding with the gate's output: the gate wins.
			corev1.Tag{Name: "fabric.unikorn-cloud.org/pkey", Value: "tenant"},
		))
		server.Spec.ProviderCreateGates = []regionv1.ServerProviderCreateGate{
			{ConditionType: "fabric.unikorn-cloud.org/partition-ready"},
			{ConditionType: "storage.unikorn-cloud.org/pending"},
			{ConditionType: "region.unikorn-cloud.org/ready"},
		}
		server.ProviderCreateGateStatusWrite("fabric.unikorn-cloud.org/partition-ready", k8score.ConditionTrue, "hfm", "Programmed", "ready", map[string]string{"pkey": "0x0600"})
		// Not satisfied: its outputs are not published.
		server.ProviderCreateGateStatusWrite("storage.unikorn-cloud.org/pending", k8score.ConditionUnknown, "s", "Waiting", "waiting", map[string]string{"volume": "v"})
		// A system key's name: the system key still wins.
		server.ProviderCreateGateStatusWrite("region.unikorn-cloud.org/ready", k8score.ConditionTrue, "x", "Ready", "ready", map[string]string{"server-id": "evil"})

		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
		openstackNetworks := []servers.Network{{UUID: openstackNetwork.ID, Port: openstackServerPort.ID}}
		openstackServer := openstackServerFixture(server)

		expectedMetadata := map[string]string{
			"fabric:pkey":                        "0x0600",
			"serverID":                           server.Name,
			"organizationID":                     organizationID,
			"projectID":                          projectID,
			"regionID":                           regionID,
			"region:server_id":                   server.Name,
			"identity:organization_id":           organizationID,
			"identity:project_id":                projectID,
			"region:region_id":                   regionID,
			"region:system:user_data_hash":       types.UserDataHash(server.Spec.UserData),
			"region:system:user_data_generation": "0",
		}

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().CreateServer(t.Context(), server, sshKeyName, openstackNetworks, nil, expectedMetadata).Return(openstackServer, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileServer(t.Context(), p, compute, server, openstackServerPort, sshKeyName)
		require.NoError(t, err)
	})

	t.Run("LaterGateWinsACollision", func(t *testing.T) {
		t.Parallel()

		c := gomock.NewController(t)
		t.Cleanup(c.Finish)

		server := serverFixture()
		server.Spec.ProviderCreateGates = []regionv1.ServerProviderCreateGate{
			{ConditionType: "fabric.unikorn-cloud.org/b-ready"},
			{ConditionType: "fabric.unikorn-cloud.org/a-ready"},
		}
		server.ProviderCreateGateStatusWrite("fabric.unikorn-cloud.org/a-ready", k8score.ConditionTrue, "a", "Ready", "ready", map[string]string{"pkey": "0x0a00"})
		server.ProviderCreateGateStatusWrite("fabric.unikorn-cloud.org/b-ready", k8score.ConditionTrue, "b", "Ready", "ready", map[string]string{"pkey": "0x0b00"})

		openstackServerPort := openstackServerPortFixture(server, openstackNetwork, openstackSubnet)
		openstackNetworks := []servers.Network{{UUID: openstackNetwork.ID, Port: openstackServerPort.ID}}
		openstackServer := openstackServerFixture(server)

		expectedMetadata := map[string]string{
			"fabric:pkey":                        "0x0a00",
			"serverID":                           server.Name,
			"organizationID":                     organizationID,
			"projectID":                          projectID,
			"regionID":                           regionID,
			"region:server_id":                   server.Name,
			"identity:organization_id":           organizationID,
			"identity:project_id":                projectID,
			"region:region_id":                   regionID,
			"region:system:user_data_hash":       types.UserDataHash(server.Spec.UserData),
			"region:system:user_data_generation": "0",
		}

		compute := mock.NewMockServerObservationInterface(c)
		compute.EXPECT().CreateServer(t.Context(), server, sshKeyName, openstackNetworks, nil, expectedMetadata).Return(openstackServer, nil)

		p := openstack.NewTestProvider(client, regionFixture())

		err := openstack.ReconcileServer(t.Context(), p, compute, server, openstackServerPort, sshKeyName)
		require.NoError(t, err)
	})
}

func TestResolveServerKeyName(t *testing.T) {
	t.Parallel()

	t.Run("UsesImplicitKeyWithoutSSHCertificateAuthority", func(t *testing.T) {
		t.Parallel()

		server := serverFixture()
		identity := &regionv1.OpenstackIdentity{
			Spec: regionv1.OpenstackIdentitySpec{
				SSHKeyName: ptr.To(sshKeyName),
			},
		}

		require.Equal(t, sshKeyName, openstack.ResolveServerKeyName(server, identity))
	})

	t.Run("SuppressesImplicitKeyWithSSHCertificateAuthority", func(t *testing.T) {
		t.Parallel()

		sshCertificateAuthority := sshCertificateAuthorityFixture()
		server := serverFixture(withSSHCertificateAuthority(sshCertificateAuthority))
		identity := &regionv1.OpenstackIdentity{
			Spec: regionv1.OpenstackIdentitySpec{
				SSHKeyName: ptr.To(sshKeyName),
			},
		}

		require.Empty(t, openstack.ResolveServerKeyName(server, identity))
	})

	t.Run("SuppressesImplicitKeyWithSSHInjectionNone", func(t *testing.T) {
		t.Parallel()

		server := serverFixture(withSSHInjectionNone())
		identity := &regionv1.OpenstackIdentity{
			Spec: regionv1.OpenstackIdentitySpec{
				SSHKeyName: ptr.To(sshKeyName),
			},
		}

		require.Empty(t, openstack.ResolveServerKeyName(server, identity))
	})
}

func TestServerForCreate(t *testing.T) {
	t.Parallel()

	t.Run("ReturnsOriginalServerWithoutInjectedUserData", func(t *testing.T) {
		t.Parallel()

		server := serverFixture()

		result := openstack.ServerForCreate(server, nil)

		require.Same(t, server, result)
		require.Nil(t, server.Spec.UserData)
	})

	t.Run("ReturnsCopyWhenInjectedUserDataIsPresent", func(t *testing.T) {
		t.Parallel()

		sshCertificateAuthority := sshCertificateAuthorityFixture()
		server := serverFixture(withSSHCertificateAuthority(sshCertificateAuthority))
		server.Status.PrivateIP = ptr.To(serverPortIP)
		server.Status.PublicIP = ptr.To("12.34.56.78")
		server.Status.MACAddress = ptr.To(serverPortMAC)

		options := &types.ServerCreateOptions{
			UserData: []byte("#cloud-config\nusers: []\n"),
		}

		result := openstack.ServerForCreate(server, options)

		require.NotSame(t, server, result)
		require.Equal(t, options.UserData, result.Spec.UserData)
		require.Nil(t, server.Spec.UserData)
		require.Equal(t, ptr.To(serverPortIP), server.Status.PrivateIP)
		require.Equal(t, ptr.To("12.34.56.78"), server.Status.PublicIP)
		require.Equal(t, ptr.To(serverPortMAC), server.Status.MACAddress)
	})
}

func TestLoadBalancerNetwork(t *testing.T) {
	t.Parallel()

	t.Run("ItHasNoNetworkLabel", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		delete(lb.Labels, constants.NetworkLabel)

		c := getClient(t, []client.Object{network})
		p := openstack.NewTestProvider(c, regionFixture())

		_, err := openstack.LoadBalancerNetwork(t.Context(), p, lb)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("ItReferencesMissingNetwork", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		c := getClient(t, nil)
		p := openstack.NewTestProvider(c, regionFixture())

		_, err := openstack.LoadBalancerNetwork(t.Context(), p, lb)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("ItFindsTheNetwork", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		c := getClient(t, []client.Object{network})
		p := openstack.NewTestProvider(c, regionFixture())

		got, err := openstack.LoadBalancerNetwork(t.Context(), p, lb)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, network.Name, got.Name)
	})
}

func TestReconcileLoadBalancer(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network,
			withRequestedVIP("10.0.0.42"),
		)

		osLB := openstackLoadBalancerFixture(lb)

		expectedOpts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return(nil, nil)
		lbClient.EXPECT().CreateLoadBalancer(t.Context(), expectedOpts).Return(osLB, nil)

		client := getClient(t, []client.Object{network})
		p := openstack.NewTestProvider(client, regionFixture())

		got, _, err := openstack.ReconcileLoadBalancer(t.Context(), p, lbClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Equal(t, osLB.ID, got.ID)
		require.NotNil(t, lb.Status.VIPAddress)
		require.Equal(t, osLB.VipAddress, lb.Status.VIPAddress.String())
	})

	t.Run("ItCreatesASizedLoadBalancer", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withSize(regionv1.LoadBalancerSizeLarge))

		osLB := openstackLoadBalancerFixture(lb)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return(nil, nil)
		lbClient.EXPECT().CreateLoadBalancer(t.Context(), gomock.Cond(func(opts loadbalancers.CreateOpts) bool {
			return opts.FlavorID == "large-flavor" && slices.Equal(opts.Tags, []string{"size=large"})
		})).Return(osLB, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		_, _, err := openstack.ReconcileLoadBalancer(t.Context(), p, lbClient, loadBalancerSizesRegionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
	})

	t.Run("ItCannotCreateASizeTheRegionDoesNotConfigure", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withSize(regionv1.LoadBalancerSizeSmall))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return(nil, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		_, _, err := openstack.ReconcileLoadBalancer(t.Context(), p, lbClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("ItIsAlreadyCorrect", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		client := getClient(t, []client.Object{network})
		p := openstack.NewTestProvider(client, regionFixture())

		got, _, err := openstack.ReconcileLoadBalancer(t.Context(), p, lbClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Equal(t, osLB.ID, got.ID)
		require.Equal(t, "ACTIVE", got.ProvisioningStatus)
		require.NotNil(t, lb.Status.VIPAddress)
		require.Equal(t, osLB.VipAddress, lb.Status.VIPAddress.String())
	})

	t.Run("ItIsPending", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withProvisioningStatus("PENDING_UPDATE"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		client := getClient(t, []client.Object{network})
		p := openstack.NewTestProvider(client, regionFixture())

		got, _, err := openstack.ReconcileLoadBalancer(t.Context(), p, lbClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Equal(t, "PENDING_UPDATE", got.ProvisioningStatus)
		require.NotNil(t, lb.Status.VIPAddress)
		require.Equal(t, osLB.VipAddress, lb.Status.VIPAddress.String())
	})

	t.Run("ItHasMismatchedVIP", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withRequestedVIP("10.0.0.5"))

		osLB := openstackLoadBalancerFixture(lb, withVip("10.0.0.7"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		client := getClient(t, []client.Object{network})
		p := openstack.NewTestProvider(client, regionFixture())

		_, _, err := openstack.ReconcileLoadBalancer(t.Context(), p, lbClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
		require.NotNil(t, lb.Status.VIPAddress)
		require.Equal(t, "10.0.0.7", lb.Status.VIPAddress.String())
	})
}

func TestBuildLoadBalancerCreateOpts(t *testing.T) {
	t.Parallel()

	t.Run("Minimal", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)

		require.Equal(t, openstack.LoadBalancerName(lb), opts.Name)
		require.Equal(t, *network.Status.Openstack.SubnetID, opts.VipSubnetID)
		require.Empty(t, opts.VipAddress)
		require.Empty(t, opts.FlavorID)
		require.Empty(t, opts.Tags)
		require.Len(t, opts.Listeners, 1)

		listener := opts.Listeners[0]
		require.Equal(t, listeners.ProtocolTCP, listener.Protocol)
		require.Equal(t, 80, listener.ProtocolPort)
		require.Nil(t, listener.AllowedCIDRs)
		require.Equal(t, ptr.To(60000), listener.TimeoutClientData)
		require.Equal(t, ptr.To(60000), listener.TimeoutMemberData)

		require.NotNil(t, listener.DefaultPool)
		require.Equal(t, pools.ProtocolTCP, listener.DefaultPool.Protocol)
		require.Equal(t, pools.LBMethodRoundRobin, listener.DefaultPool.LBMethod)

		require.Len(t, listener.DefaultPool.Members, 1)
		require.Equal(t, "10.0.0.5", listener.DefaultPool.Members[0].Address)
		require.Equal(t, 8080, listener.DefaultPool.Members[0].ProtocolPort)
		require.Empty(t, listener.DefaultPool.Members[0].SubnetID)
		require.Nil(t, listener.DefaultPool.Members[0].Weight)

		require.Nil(t, listener.DefaultPool.Monitor)
	})

	t.Run("WithSize", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withSize(regionv1.LoadBalancerSizeMedium))

		opts, err := openstack.BuildLoadBalancerCreateOpts(loadBalancerSizesRegionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Equal(t, "medium-flavor", opts.FlavorID)
		require.Equal(t, []string{"size=medium"}, opts.Tags)
	})

	// Only reachable if the region's sizes were removed after the load
	// balancer was given one.
	t.Run("WithSizeTheRegionDoesNotConfigure", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withSize(regionv1.LoadBalancerSizeSmall))

		_, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("WithRequestedVIP", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withRequestedVIP("10.0.0.42"))

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Equal(t, "10.0.0.42", opts.VipAddress)
	})

	t.Run("WithProxyProtocolV2", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("proxy", regionv1.LoadBalancerListenerProtocolTCP, 443,
				withMember("10.0.0.5", 8443),
				withProxyProtocolV2(),
			),
		}

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Len(t, opts.Listeners, 1)
		require.Equal(t, pools.ProtocolPROXYV2, opts.Listeners[0].DefaultPool.Protocol)
	})

	t.Run("WithHealthCheck", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
		}

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.NotNil(t, opts.Listeners[0].DefaultPool.Monitor)

		monitorOpts, ok := opts.Listeners[0].DefaultPool.Monitor.(monitors.CreateOpts)
		require.True(t, ok)
		require.Equal(t, monitors.TypeTCP, monitorOpts.Type)
		require.Equal(t, 10, monitorOpts.Delay)
		require.Equal(t, 5, monitorOpts.Timeout)
		require.Equal(t, 3, monitorOpts.MaxRetries)
		require.Equal(t, 3, monitorOpts.MaxRetriesDown)
	})

	t.Run("WithIdleTimeout", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withIdleTimeoutSeconds(60),
			),
		}

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Equal(t, ptr.To(60000), opts.Listeners[0].TimeoutClientData)
		require.Equal(t, ptr.To(60000), opts.Listeners[0].TimeoutMemberData)
	})

	t.Run("MultipleListeners", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
			),
			listenerFixture("dns", regionv1.LoadBalancerListenerProtocolUDP, 53,
				withMember("10.0.0.6", 53),
			),
		}

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Len(t, opts.Listeners, 2)
		require.Equal(t, listeners.ProtocolTCP, opts.Listeners[0].Protocol)
		require.Equal(t, listeners.ProtocolUDP, opts.Listeners[1].Protocol)
		require.Equal(t, pools.ProtocolUDP, opts.Listeners[1].DefaultPool.Protocol)
	})

	t.Run("UDPListenerHasNilTimeouts", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("dns", regionv1.LoadBalancerListenerProtocolUDP, 53,
				withMember("10.0.0.6", 53),
			),
		}

		opts, err := openstack.BuildLoadBalancerCreateOpts(regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.Len(t, opts.Listeners, 1)
		require.Nil(t, opts.Listeners[0].TimeoutClientData)
		require.Nil(t, opts.Listeners[0].TimeoutMemberData)
	})
}

func TestReconcileListener(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withIdleTimeoutSeconds(60),
				withAllowedCIDRs("10.0.0.0/8"),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)

		expectedOpts := openstack.BuildListenerCreateOpts(lb, listener, osLB.ID, osPool.ID)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(nil, coreerrors.ErrResourceNotFound)
		lbClient.EXPECT().CreateListener(t.Context(), expectedOpts).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
		require.Equal(t, osListener.ID, got.ID)
	})

	t.Run("ItIsAlreadyCorrect", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withAllowedCIDRs("10.0.0.0/8"),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.AllowedCIDRs = []string{"10.0.0.0/8"}
		osListener.DefaultPoolID = osPool.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
		require.Equal(t, osListener.ID, got.ID)
	})

	t.Run("ItUpdatesAllowedCIDRsOnly", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withAllowedCIDRs("10.0.0.0/8"),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.AllowedCIDRs = []string{"172.16.0.0/12"}
		osListener.DefaultPoolID = osPool.ID

		expectedUpdate := listeners.UpdateOpts{
			AllowedCIDRs: &[]string{"10.0.0.0/8"},
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().UpdateListener(t.Context(), osListener.ID, expectedUpdate).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
	})

	t.Run("ItClearsAllowedCIDRs", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.AllowedCIDRs = []string{"10.0.0.0/8"}
		osListener.DefaultPoolID = osPool.ID

		expectedUpdate := listeners.UpdateOpts{
			AllowedCIDRs: &[]string{},
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().UpdateListener(t.Context(), osListener.ID, expectedUpdate).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
	})

	t.Run("ItUpdatesDefaultPoolIDOnly", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = string(uuid.NewUUID())

		expectedUpdate := listeners.UpdateOpts{
			DefaultPoolID: ptr.To(osPool.ID),
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().UpdateListener(t.Context(), osListener.ID, expectedUpdate).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
	})

	t.Run("ItUpdatesTimeoutToDefaultWhenSpecOmitted", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID
		osListener.TimeoutClientData = 30000
		osListener.TimeoutMemberData = 30000

		expectedUpdate := listeners.UpdateOpts{
			TimeoutClientData: ptr.To(60000),
			TimeoutMemberData: ptr.To(60000),
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().UpdateListener(t.Context(), osListener.ID, expectedUpdate).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
	})

	t.Run("ItSkipsTimeoutUpdateWhenSpecIsNil", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("dns", regionv1.LoadBalancerListenerProtocolUDP, 53,
				withMember("10.0.0.6", 53),
			),
		}
		listener := &lb.Spec.Listeners[0]
		require.Nil(t, listener.IdleTimeoutSeconds)

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("dns")).Return(osListener, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcileListener(t.Context(), p, lbClient, lb, listener, osLB.ID, osPool.ID)
		require.NoError(t, err)
		require.Equal(t, osListener.ID, got.ID)
	})
}

func TestReconcilePool(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		expectedOpts := openstack.BuildPoolCreateOpts(lb, listener)
		expectedOpts.LoadbalancerID = osLB.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(nil, coreerrors.ErrResourceNotFound)
		lbClient.EXPECT().CreatePool(t.Context(), expectedOpts).Return(osPool, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcilePool(t.Context(), p, lbClient, lb, listener, osLB.ID)
		require.NoError(t, err)
		require.Equal(t, osPool.ID, got.ID)
	})

	t.Run("ItHasProxyProtocolV2", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("proxy", regionv1.LoadBalancerListenerProtocolTCP, 443,
				withMember("10.0.0.5", 8443),
				withProxyProtocolV2(),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		expectedOpts := openstack.BuildPoolCreateOpts(lb, listener)
		expectedOpts.LoadbalancerID = osLB.ID
		require.Equal(t, pools.ProtocolPROXYV2, expectedOpts.Protocol)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("proxy")).Return(nil, coreerrors.ErrResourceNotFound)
		lbClient.EXPECT().CreatePool(t.Context(), expectedOpts).Return(osPool, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcilePool(t.Context(), p, lbClient, lb, listener, osLB.ID)
		require.NoError(t, err)
	})

	t.Run("ItIsUDP", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("dns", regionv1.LoadBalancerListenerProtocolUDP, 53,
				withMember("10.0.0.6", 53),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		expectedOpts := openstack.BuildPoolCreateOpts(lb, listener)
		expectedOpts.LoadbalancerID = osLB.ID
		require.Equal(t, pools.ProtocolUDP, expectedOpts.Protocol)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("dns")).Return(nil, coreerrors.ErrResourceNotFound)
		lbClient.EXPECT().CreatePool(t.Context(), expectedOpts).Return(osPool, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcilePool(t.Context(), p, lbClient, lb, listener, osLB.ID)
		require.NoError(t, err)
	})

	t.Run("ItIsAlreadyCorrect", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcilePool(t.Context(), p, lbClient, lb, listener, osLB.ID)
		require.NoError(t, err)
		require.Equal(t, osPool.ID, got.ID)
	})
}

func TestReconcileMembers(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItIsIdempotent", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)

		liveMembers := []pools.Member{
			openstackMemberFixture("10.0.0.5", 8080),
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(liveMembers, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		members, mutated, err := openstack.ReconcileMembers(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
		require.False(t, mutated)
		require.Equal(t, liveMembers, members)
	})

	t.Run("ItIsIdempotentRegardlessOfOrder", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withMember("10.0.0.6", 8080),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)

		liveMembers := []pools.Member{
			openstackMemberFixture("10.0.0.6", 8080),
			openstackMemberFixture("10.0.0.5", 8080),
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(liveMembers, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		members, mutated, err := openstack.ReconcileMembers(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
		require.False(t, mutated)
		require.Equal(t, liveMembers, members)
	})

	t.Run("ItHasNewMembers", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withMember("10.0.0.6", 8080),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)

		expectedPayload := []pools.BatchUpdateMemberOpts{
			{Address: "10.0.0.5", ProtocolPort: 8080},
			{Address: "10.0.0.6", ProtocolPort: 8080},
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(nil, nil)
		lbClient.EXPECT().BatchUpdateMembers(t.Context(), osPool.ID, expectedPayload).Return(nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		members, mutated, err := openstack.ReconcileMembers(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
		require.True(t, mutated)
		require.Nil(t, members)
	})

	t.Run("ItHasRemovedMember", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)

		liveMembers := []pools.Member{
			openstackMemberFixture("10.0.0.5", 8080),
			openstackMemberFixture("10.0.0.99", 8080),
		}

		expectedPayload := []pools.BatchUpdateMemberOpts{
			{Address: "10.0.0.5", ProtocolPort: 8080},
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(liveMembers, nil)
		lbClient.EXPECT().BatchUpdateMembers(t.Context(), osPool.ID, expectedPayload).Return(nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		members, mutated, err := openstack.ReconcileMembers(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
		require.True(t, mutated)
		require.Nil(t, members)
	})
}

func TestReconcileMonitor(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItDoesntExist", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)
		osMonitor := openstackMonitorFixture(lb, listener)

		expectedOpts := openstack.BuildMonitorCreateOpts(lb, listener, osPool.ID)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetMonitor(t.Context(), osPool.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(nil, coreerrors.ErrResourceNotFound)
		lbClient.EXPECT().CreateMonitor(t.Context(), expectedOpts).Return(osMonitor, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcileMonitor(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
		require.Equal(t, osMonitor.ID, got.ID)
	})

	t.Run("ItIsAlreadyCorrect", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)
		osMonitor := openstackMonitorFixture(lb, listener)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetMonitor(t.Context(), osPool.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osMonitor, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		got, err := openstack.ReconcileMonitor(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
		require.Equal(t, osMonitor.ID, got.ID)
	})

	t.Run("ItUpdatesDelayOnly", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)
		osMonitor := openstackMonitorFixture(lb, listener)
		osMonitor.Delay = 5

		expectedUpdate := monitors.UpdateOpts{
			Delay: 10,
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetMonitor(t.Context(), osPool.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osMonitor, nil)
		lbClient.EXPECT().UpdateMonitor(t.Context(), osMonitor.ID, expectedUpdate).Return(osMonitor, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcileMonitor(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
	})

	t.Run("ItUpdatesAllFourFields", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
		}
		listener := &lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(lb, listener)
		osMonitor := openstackMonitorFixture(lb, listener)
		osMonitor.Delay = 1
		osMonitor.Timeout = 1
		osMonitor.MaxRetries = 1
		osMonitor.MaxRetriesDown = 1

		expectedUpdate := monitors.UpdateOpts{
			Delay:          10,
			Timeout:        5,
			MaxRetries:     3,
			MaxRetriesDown: 3,
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetMonitor(t.Context(), osPool.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osMonitor, nil)
		lbClient.EXPECT().UpdateMonitor(t.Context(), osMonitor.ID, expectedUpdate).Return(osMonitor, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		_, err := openstack.ReconcileMonitor(t.Context(), p, lbClient, lb, listener, osPool.ID)
		require.NoError(t, err)
	})
}

//nolint:dupl // distinct mock surfaces and assertions; sharing would obscure intent.
func TestPruneOrphanedListenersOnce(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItHasNothingToPrune", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osListener := openstackListenerFixture(lb, listener)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		mutated, err := openstack.PruneOrphanedListenersOnce(t.Context(), p, lbClient, lb, osLB.ID)
		require.NoError(t, err)
		require.False(t, mutated)
	})

	t.Run("ItDeletesRenamedListener", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		oldListener := listeners.Listener{
			ID:   string(uuid.NewUUID()),
			Name: openstack.LoadBalancerName(lb) + "-old-listener",
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{oldListener}, nil)
		lbClient.EXPECT().DeleteListener(t.Context(), oldListener.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		mutated, err := openstack.PruneOrphanedListenersOnce(t.Context(), p, lbClient, lb, osLB.ID)
		require.NoError(t, err)
		require.True(t, mutated)
	})
}

//nolint:dupl // distinct mock surfaces and assertions; sharing would obscure intent.
func TestPruneOrphanedPoolsAndMonitorsOnce(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItHasNothingToPrune", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool}, nil)
		lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return([]monitors.Monitor{}, nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		mutated, err := openstack.PruneOrphanedPoolsAndMonitorsOnce(t.Context(), p, lbClient, lb, osLB.ID)
		require.NoError(t, err)
		require.False(t, mutated)
	})

	t.Run("ItDeletesOrphanedPool", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		oldPool := pools.Pool{
			ID:   string(uuid.NewUUID()),
			Name: openstack.LoadBalancerName(lb) + "-old-pool",
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{oldPool}, nil)
		lbClient.EXPECT().DeletePool(t.Context(), oldPool.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		mutated, err := openstack.PruneOrphanedPoolsAndMonitorsOnce(t.Context(), p, lbClient, lb, osLB.ID)
		require.NoError(t, err)
		require.True(t, mutated)
	})

	t.Run("ItDeletesOrphanedMonitor", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		oldMonitor := monitors.Monitor{
			ID:   string(uuid.NewUUID()),
			Name: openstack.LoadBalancerName(lb) + "-old-monitor",
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool}, nil)
		lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return([]monitors.Monitor{oldMonitor}, nil)
		lbClient.EXPECT().DeleteMonitor(t.Context(), oldMonitor.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		mutated, err := openstack.PruneOrphanedPoolsAndMonitorsOnce(t.Context(), p, lbClient, lb, osLB.ID)
		require.NoError(t, err)
		require.True(t, mutated)
	})

	t.Run("ItDeletesMonitorWhenHealthCheckRemoved", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)

		// The live monitor is owned by the desired pool but the spec listener
		// no longer declares a HealthCheck — desiredLoadBalancerNames omits the
		// monitor, and pruneOrphanedMonitor should delete it.
		liveMonitor := monitors.Monitor{
			ID:   string(uuid.NewUUID()),
			Name: openstack.LoadBalancerMonitorName(lb, listener),
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool}, nil)
		lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return([]monitors.Monitor{liveMonitor}, nil)
		lbClient.EXPECT().DeleteMonitor(t.Context(), liveMonitor.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, nil), regionFixture())

		mutated, err := openstack.PruneOrphanedPoolsAndMonitorsOnce(t.Context(), p, lbClient, lb, osLB.ID)
		require.NoError(t, err)
		require.True(t, mutated)
	})
}

func TestClassifyOctaviaStatus(t *testing.T) {
	t.Parallel()

	t.Run("Active", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, openstack.ClassifyOctaviaStatus("loadbalancer", "name", "ACTIVE"))
	})

	pendings := []string{"PENDING_CREATE", "PENDING_UPDATE", "PENDING_DELETE"}
	for _, status := range pendings {
		t.Run("Pending/"+status, func(t *testing.T) {
			t.Parallel()

			err := openstack.ClassifyOctaviaStatus("pool", "name", status)
			require.ErrorIs(t, err, provisioners.ErrYield)
		})
	}

	terminals := []string{"ERROR", "DELETED", ""}
	for _, status := range terminals {
		t.Run("Terminal/"+status, func(t *testing.T) {
			t.Parallel()

			err := openstack.ClassifyOctaviaStatus("listener", "name", status)
			require.ErrorIs(t, err, coreerrors.ErrConsistency)
		})
	}
}

//nolint:maintidx // table of focused subtests; splitting would fragment the reconcile contract.
func TestCreateLoadBalancer(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("MissingVIP_Errors", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withVip(""))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, expectNoFloatingIP(t, c, lb, osLB.VipPortID), regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("MalformedVIP_Errors", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withVip("not-an-ip"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, expectNoFloatingIP(t, c, lb, osLB.VipPortID), regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("LBPending_Yields", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withProvisioningStatus("PENDING_UPDATE"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, expectNoFloatingIP(t, c, lb, osLB.VipPortID), regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("LBTerminal_Errors", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withProvisioningStatus("ERROR"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, expectNoFloatingIP(t, c, lb, osLB.VipPortID), regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("ZeroMembers_Provisioned", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(nil, nil)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool}, nil)
		lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return(nil, nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
	})

	t.Run("MembersChanged_Yields", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		expectedPayload := []pools.BatchUpdateMemberOpts{
			{Address: "10.0.0.5", ProtocolPort: 8080},
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return([]pools.Member{
			openstackMemberFixture("10.0.0.99", 8080),
		}, nil)
		lbClient.EXPECT().BatchUpdateMembers(t.Context(), osPool.ID, expectedPayload).Return(nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("OrphanListenerPruned_Yields", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		oldListener := listeners.Listener{
			ID:   string(uuid.NewUUID()),
			Name: openstack.LoadBalancerName(lb) + "-old",
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		gomock.InOrder(
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil),
			lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{oldListener}, nil),
			lbClient.EXPECT().DeleteListener(t.Context(), oldListener.ID).Return(nil),
		)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("ListenerRename_PruneFirst", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("api", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
			),
		}

		osLB := openstackLoadBalancerFixture(lb)

		// Live listener uses the old "http" name on the same TCP/80 port —
		// without prune-first, a CreateListener for "api" would conflict.
		oldListener := listeners.Listener{
			ID:           string(uuid.NewUUID()),
			Name:         openstack.LoadBalancerName(lb) + "-http",
			Protocol:     string(listeners.ProtocolTCP),
			ProtocolPort: 80,
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		gomock.InOrder(
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil),
			lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{oldListener}, nil),
			lbClient.EXPECT().DeleteListener(t.Context(), oldListener.ID).Return(nil),
		)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("OrphanPoolPruned_Yields", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		oldPool := pools.Pool{
			ID:   string(uuid.NewUUID()),
			Name: openstack.LoadBalancerName(lb) + "-old-pool",
		}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return([]pools.Member{
			openstackMemberFixture("10.0.0.5", 8080),
		}, nil)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool, oldPool}, nil)
		lbClient.EXPECT().DeletePool(t.Context(), oldPool.ID).Return(nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("PoolLBMethodDrift_Updated_Yields", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osPool.LBMethod = string(pools.LBMethodLeastConnections)
		osListener := openstackListenerFixture(lb, listener)

		// UpdatePool returns the pool in PENDING_UPDATE — the classify gate
		// then yields without invoking reconcileListener.
		updatedPool := *osPool
		updatedPool.ProvisioningStatus = "PENDING_UPDATE"
		updatedPool.LBMethod = string(pools.LBMethodRoundRobin)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().UpdatePool(t.Context(), osPool.ID, pools.UpdateOpts{LBMethod: pools.LBMethodRoundRobin}).Return(&updatedPool, nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("Steady_State_NoMutations_NoYield", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return([]pools.Member{
			openstackMemberFixture("10.0.0.5", 8080),
		}, nil)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool}, nil)
		lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return(nil, nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
	})

	t.Run("PublicIP_Reconciled", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80),
		}
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		openstackFloatingIP := openstackFloatingIPFixture(&ports.Port{ID: osLB.VipPortID})

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(nil, nil)
		lbClient.EXPECT().ListPools(t.Context(), osLB.ID, "").Return([]pools.Pool{*osPool}, nil)
		lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return(nil, nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)
		networkClient.EXPECT().CreateFloatingIP(t.Context(), osLB.VipPortID, openstack.LoadBalancerName(lb)).Return(openstackFloatingIP, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.NoError(t, err)
		require.NotNil(t, lb.Status.PublicIP)
		require.Equal(t, openstackFloatingIP.FloatingIP, lb.Status.PublicIP.String())
	})

	t.Run("EmptyVipPortID_Errors", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withVipPortID(""))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		// Without a VIP port only the description is searched.
		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})
}

// openstackMemberWithStatus builds a live pool.Member reporting an Octavia
// operating status.
func openstackMemberWithStatus(address string, port int, status string) pools.Member {
	member := openstackMemberFixture(address, port)
	member.OperatingStatus = status

	return member
}

// memberStatus builds an observed member status.
func memberStatus(address string, port int, status regionv1.LoadBalancerMemberOperatingStatus) regionv1.LoadBalancerMemberStatus {
	member := loadBalancerMember(address, port)

	return regionv1.LoadBalancerMemberStatus{
		Address:         member.Address,
		Port:            member.Port,
		OperatingStatus: status,
	}
}

// expectConvergedLoadBalancer expects a pass over an already converged load
// balancer whose pools report the given live members, keyed by listener name.
func expectConvergedLoadBalancer(t *testing.T, c *gomock.Controller, lb *regionv1.LoadBalancer, live map[string][]pools.Member) (*mock.MockLoadBalancingInterface, *mock.MockNetworkingInterface) {
	t.Helper()

	osLB := openstackLoadBalancerFixture(lb)

	lbClient := mock.NewMockLoadBalancingInterface(c)
	lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

	expectConvergedTopology(t, lbClient, lb, osLB.ID, live)

	return lbClient, expectNoFloatingIP(t, c, lb, osLB.VipPortID)
}

// topologyCalls are the first and last calls a converged topology pass makes.
type topologyCalls struct {
	first, last *gomock.Call
}

// expectConvergedTopology expects a pass over an Octavia load balancer whose
// topology has already converged, with pools reporting the given live
// members, keyed by listener name.
func expectConvergedTopology(t *testing.T, lbClient *mock.MockLoadBalancingInterface, lb *regionv1.LoadBalancer, osLBID string, live map[string][]pools.Member) topologyCalls {
	t.Helper()

	osListeners := make([]listeners.Listener, 0, len(lb.Spec.Listeners))
	osPools := make([]pools.Pool, 0, len(lb.Spec.Listeners))

	var calls topologyCalls

	for i := range lb.Spec.Listeners {
		listener := &lb.Spec.Listeners[i]

		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		lbClient.EXPECT().GetPool(t.Context(), osLBID, loadBalancerMatcher(lb), listenerCRDMatcher(listener.Name)).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLBID, loadBalancerMatcher(lb), listenerCRDMatcher(listener.Name)).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(live[listener.Name], nil)

		var osMonitors []monitors.Monitor

		if listener.Pool.HealthCheck != nil {
			osMonitor := openstackMonitorFixture(lb, listener)
			osMonitors = append(osMonitors, *osMonitor)

			lbClient.EXPECT().GetMonitor(t.Context(), osPool.ID, loadBalancerMatcher(lb), listenerCRDMatcher(listener.Name)).Return(osMonitor, nil)
		}

		calls.last = lbClient.EXPECT().ListMonitors(t.Context(), osPool.ID, "").Return(osMonitors, nil)

		osListeners = append(osListeners, *osListener)
		osPools = append(osPools, *osPool)
	}

	calls.first = lbClient.EXPECT().ListListeners(t.Context(), osLBID, "").Return(osListeners, nil)
	lbClient.EXPECT().ListPools(t.Context(), osLBID, "").Return(osPools, nil)

	return calls
}

func TestCreateLoadBalancerMemberHealth(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItProjectsHealthInSpecOrder", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withMember("10.0.0.6", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
			listenerFixture("https", regionv1.LoadBalancerListenerProtocolTCP, 443,
				withMember("10.0.0.7", 8443),
			),
		}

		lbClient, networkClient := expectConvergedLoadBalancer(t, c, lb, map[string][]pools.Member{
			"http": {
				openstackMemberWithStatus("10.0.0.6", 8080, "ERROR"),
				openstackMemberWithStatus("10.0.0.5", 8080, "ONLINE"),
			},
			"https": {
				openstackMemberWithStatus("10.0.0.7", 8443, "NO_MONITOR"),
			},
		})

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		require.NoError(t, openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID))

		expected := []regionv1.LoadBalancerListenerStatus{
			{
				Name: "http",
				Members: []regionv1.LoadBalancerMemberStatus{
					memberStatus("10.0.0.5", 8080, regionv1.LoadBalancerMemberOperatingStatusOnline),
					memberStatus("10.0.0.6", 8080, regionv1.LoadBalancerMemberOperatingStatusError),
				},
			},
			{
				Name: "https",
				Members: []regionv1.LoadBalancerMemberStatus{
					memberStatus("10.0.0.7", 8443, regionv1.LoadBalancerMemberOperatingStatusNoMonitor),
				},
			},
		}

		require.Equal(t, expected, lb.Status.Listeners)
	})

	t.Run("ItReportsNoMonitorOnAHealthCheckedListener", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withHealthCheck(10, 5, 3, 3),
			),
		}

		lbClient, networkClient := expectConvergedLoadBalancer(t, c, lb, map[string][]pools.Member{
			"http": {openstackMemberWithStatus("10.0.0.5", 8080, "NO_MONITOR")},
		})

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		require.NoError(t, openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID))
		require.Equal(t, []regionv1.LoadBalancerMemberStatus{
			memberStatus("10.0.0.5", 8080, regionv1.LoadBalancerMemberOperatingStatusNoMonitor),
		}, lb.Status.Listeners[0].Members)
	})

	t.Run("ItKeysMembersByAddressAndPort", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withMember("10.0.0.5", 8081),
			),
		}

		lbClient, networkClient := expectConvergedLoadBalancer(t, c, lb, map[string][]pools.Member{
			"http": {
				openstackMemberWithStatus("10.0.0.5", 8081, "OFFLINE"),
				openstackMemberWithStatus("10.0.0.5", 8080, "DRAINING"),
			},
		})

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		require.NoError(t, openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID))
		require.Equal(t, []regionv1.LoadBalancerMemberStatus{
			memberStatus("10.0.0.5", 8080, regionv1.LoadBalancerMemberOperatingStatusDraining),
			memberStatus("10.0.0.5", 8081, regionv1.LoadBalancerMemberOperatingStatusOffline),
		}, lb.Status.Listeners[0].Members)
	})

	t.Run("ItOmitsAnUnrecognisedStatus", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Spec.Listeners = []regionv1.LoadBalancerListener{
			listenerFixture("http", regionv1.LoadBalancerListenerProtocolTCP, 80,
				withMember("10.0.0.5", 8080),
				withMember("10.0.0.6", 8080),
			),
		}

		lbClient, networkClient := expectConvergedLoadBalancer(t, c, lb, map[string][]pools.Member{
			"http": {
				openstackMemberWithStatus("10.0.0.5", 8080, "DEGRADED"),
				openstackMemberWithStatus("10.0.0.6", 8080, "ONLINE"),
			},
		})

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		require.NoError(t, openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID))
		require.Equal(t, []regionv1.LoadBalancerMemberStatus{
			memberStatus("10.0.0.6", 8080, regionv1.LoadBalancerMemberOperatingStatusOnline),
		}, lb.Status.Listeners[0].Members)
	})

	previous := []regionv1.LoadBalancerListenerStatus{
		{
			Name: "http",
			Members: []regionv1.LoadBalancerMemberStatus{
				memberStatus("10.0.0.5", 8080, regionv1.LoadBalancerMemberOperatingStatusOnline),
			},
		},
	}

	t.Run("ItKeepsTheObservationWhenMembersChange", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Status.Listeners = previous
		listener := &lb.Spec.Listeners[0]

		osLB := openstackLoadBalancerFixture(lb)
		osPool := openstackPoolFixture(lb, listener)
		osListener := openstackListenerFixture(lb, listener)
		osListener.DefaultPoolID = osPool.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return([]pools.Member{
			openstackMemberWithStatus("10.0.0.99", 8080, "ONLINE"),
		}, nil)
		lbClient.EXPECT().BatchUpdateMembers(t.Context(), osPool.ID, gomock.Any()).Return(nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.Equal(t, previous, lb.Status.Listeners)
	})

	t.Run("ItKeepsTheObservationOnError", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Status.Listeners = previous

		osLB := openstackLoadBalancerFixture(lb)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), osLB.ID, "").Return(nil, nil)
		lbClient.EXPECT().GetPool(t.Context(), osLB.ID, loadBalancerMatcher(lb), listenerCRDMatcher("http")).Return(nil, errOctaviaUnavailable)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, regionFixture(), lb, *network.Status.Openstack.SubnetID)
		require.ErrorIs(t, err, errOctaviaUnavailable)
		require.Equal(t, previous, lb.Status.Listeners)
	})
}

// resizeFixture is a load balancer resized from small to medium: the original
// still serving at 10.0.0.42 and its replacement at 10.0.0.43.
type resizeFixture struct {
	network     *regionv1.Network
	lb          *regionv1.LoadBalancer
	original    *loadbalancers.LoadBalancer
	replacement *loadbalancers.LoadBalancer
	previous    []regionv1.LoadBalancerListenerStatus
}

func newResizeFixture(opts ...func(*regionv1.LoadBalancer)) *resizeFixture {
	network := loadBalancerNetworkFixture()
	lb := loadBalancerFixture(network, append([]func(*regionv1.LoadBalancer){withSize(regionv1.LoadBalancerSizeMedium)}, opts...)...)

	previous := []regionv1.LoadBalancerListenerStatus{
		{
			Name: "http",
			Members: []regionv1.LoadBalancerMemberStatus{
				memberStatus("10.0.0.5", 8080, regionv1.LoadBalancerMemberOperatingStatusOnline),
			},
		},
	}

	lb.Status.VIPAddress = &corev1.IPv4Address{IP: net.ParseIP("10.0.0.42").To4()}
	lb.Status.Listeners = previous

	return &resizeFixture{
		network:     network,
		lb:          lb,
		original:    openstackLoadBalancerFixture(lb, withSizeTag(regionv1.LoadBalancerSizeSmall)),
		replacement: openstackLoadBalancerFixture(lb, withSizeTag(regionv1.LoadBalancerSizeMedium), withVip("10.0.0.43")),
		previous:    previous,
	}
}

func (f *resizeFixture) create(t *testing.T, lbClient openstack.LoadBalancingInterface, networkClient openstack.FloatingIPInterface) error {
	t.Helper()

	p := openstack.NewTestProvider(getClient(t, []client.Object{f.network}), regionFixture())

	return openstack.CreateLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, loadBalancerSizesRegionFixture(), f.lb, *f.network.Status.Openstack.SubnetID)
}

// members are the live members of a converged pool for the fixture's
// listener.
func (f *resizeFixture) members() map[string][]pools.Member {
	return map[string][]pools.Member{
		"http": {openstackMemberWithStatus("10.0.0.5", 8080, "ONLINE")},
	}
}

// requireServingOriginal asserts the status still describes the original.
func (f *resizeFixture) requireServingOriginal(t *testing.T) {
	t.Helper()

	require.Equal(t, "10.0.0.42", f.lb.Status.VIPAddress.String())
	require.Equal(t, f.previous, f.lb.Status.Listeners)
}

//nolint:maintidx // table of focused subtests; splitting would fragment the resize contract.
func TestCreateLoadBalancerResize(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("ItBuildsAReplacementAndLeavesTheOriginalServing", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP())

		created := *f.replacement
		created.ProvisioningStatus = "PENDING_CREATE"

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original}, nil)
		lbClient.EXPECT().CreateLoadBalancer(t.Context(), gomock.Cond(func(opts loadbalancers.CreateOpts) bool {
			return opts.FlavorID == "medium-flavor" && opts.VipAddress == ""
		})).Return(&created, nil)

		err := f.create(t, lbClient, mock.NewMockNetworkingInterface(c))
		require.ErrorIs(t, err, provisioners.ErrYield)
		f.requireServingOriginal(t)
	})

	t.Run("ItKeepsTheFloatingIPUntilTheReplacementConverges", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP())
		listener := &f.lb.Spec.Listeners[0]

		osPool := openstackPoolFixture(f.lb, listener)
		osListener := openstackListenerFixture(f.lb, listener)
		osListener.DefaultPoolID = osPool.ID

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), f.replacement.ID, "").Return([]listeners.Listener{*osListener}, nil)
		lbClient.EXPECT().GetPool(t.Context(), f.replacement.ID, loadBalancerMatcher(f.lb), listenerCRDMatcher("http")).Return(osPool, nil)
		lbClient.EXPECT().GetListener(t.Context(), f.replacement.ID, loadBalancerMatcher(f.lb), listenerCRDMatcher("http")).Return(osListener, nil)
		lbClient.EXPECT().ListMembers(t.Context(), osPool.ID).Return(nil, nil)
		lbClient.EXPECT().BatchUpdateMembers(t.Context(), osPool.ID, gomock.Any()).Return(nil)

		err := f.create(t, lbClient, mock.NewMockNetworkingInterface(c))
		require.ErrorIs(t, err, provisioners.ErrYield)
		f.requireServingOriginal(t)
	})

	t.Run("ItMovesTheFloatingIPThenDeletesTheOriginal", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP())
		floatingip := loadBalancerFloatingIPFixture(f.lb, f.original.VipPortID)
		moved := loadBalancerFloatingIPFixture(f.lb, f.replacement.VipPortID)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)

		topology := expectConvergedTopology(t, lbClient, f.lb, f.replacement.ID, f.members())

		networkClient := mock.NewMockNetworkingInterface(c)
		list := networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(f.lb)).Return([]floatingips.FloatingIP{*floatingip}, nil).After(topology.last)
		update := networkClient.EXPECT().UpdateFloatingIP(t.Context(), floatingip.ID, f.replacement.VipPortID, openstack.LoadBalancerName(f.lb)).Return(moved, nil).After(list)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), f.original.ID, true).Return(nil).After(update)

		err := f.create(t, lbClient, networkClient)
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.Equal(t, "10.0.0.43", f.lb.Status.VIPAddress.String())
		require.Equal(t, moved.FloatingIP, f.lb.Status.PublicIP.String())
		require.Equal(t, f.previous, f.lb.Status.Listeners)
	})

	// Taking a load balancer off the internet never waits for a replacement.
	t.Run("ItDeletesTheFloatingIPBeforeTheTopology", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture()
		floatingip := loadBalancerFloatingIPFixture(f.lb, f.original.VipPortID)

		osPool := openstackPoolFixture(f.lb, &f.lb.Spec.Listeners[0])
		osPool.ProvisioningStatus = "ERROR"

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)
		lbClient.EXPECT().ListListeners(t.Context(), f.replacement.ID, "").Return(nil, nil)
		lbClient.EXPECT().GetPool(t.Context(), f.replacement.ID, loadBalancerMatcher(f.lb), listenerCRDMatcher("http")).Return(osPool, nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(f.lb)).Return([]floatingips.FloatingIP{*floatingip}, nil)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil)

		err := f.create(t, lbClient, networkClient)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
		f.requireServingOriginal(t)
	})

	// A client that cannot see the VIP change, such as a Kubernetes cloud
	// controller, reads the VIP once provisioned: no pass may succeed while a
	// replaced load balancer remains, and from the cut-over the status holds
	// the replacement's VIP.
	for _, status := range []string{"ACTIVE", "ERROR", "PENDING_DELETE"} {
		t.Run("ItYieldsWhileTheReplacedRemains/"+status, func(t *testing.T) {
			t.Parallel()

			f := newResizeFixture()
			f.original.ProvisioningStatus = status

			lbClient := mock.NewMockLoadBalancingInterface(c)
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)

			expectConvergedTopology(t, lbClient, f.lb, f.replacement.ID, f.members())

			if status != "PENDING_DELETE" {
				lbClient.EXPECT().DeleteLoadBalancer(t.Context(), f.original.ID, true).Return(nil)
			}

			networkClient := mock.NewMockNetworkingInterface(c)
			networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(f.lb)).Return(nil, nil)
			networkClient.EXPECT().GetFloatingIP(t.Context(), f.original.VipPortID).Return(nil, coreerrors.ErrResourceNotFound)
			networkClient.EXPECT().GetFloatingIP(t.Context(), f.replacement.VipPortID).Return(nil, coreerrors.ErrResourceNotFound)

			err := f.create(t, lbClient, networkClient)
			require.ErrorIs(t, err, provisioners.ErrYield)
			require.Equal(t, "10.0.0.43", f.lb.Status.VIPAddress.String())
		})
	}

	t.Run("ItSucceedsOnceOnlyTheReplacementRemains", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture()

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.replacement}, nil)

		expectConvergedTopology(t, lbClient, f.lb, f.replacement.ID, f.members())

		require.NoError(t, f.create(t, lbClient, expectNoFloatingIP(t, c, f.lb, f.replacement.VipPortID)))
		require.Equal(t, "10.0.0.43", f.lb.Status.VIPAddress.String())
	})

	t.Run("ItRequiresTheUserToRecoverAFailedReplacement", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP())
		f.replacement.ProvisioningStatus = "ERROR"

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)

		err := f.create(t, lbClient, mock.NewMockNetworkingInterface(c))
		require.ErrorIs(t, err, provisioners.ErrUserActionRequired)

		var provisioningError *provisioners.Error

		require.ErrorAs(t, err, &provisioningError)
		require.Equal(t, "resizing the load balancer failed; it is still serving at its previous size; change the size to recover", provisioningError.Message())
		f.requireServingOriginal(t)
	})

	// The failed replacement stays until the size changes, so turning the
	// public IP off cannot wait for it.
	t.Run("ItDeletesTheFloatingIPBehindAFailedReplacement", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture()
		f.replacement.ProvisioningStatus = "ERROR"
		floatingip := loadBalancerFloatingIPFixture(f.lb, f.original.VipPortID)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(f.lb)).Return([]floatingips.FloatingIP{*floatingip}, nil)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil)

		err := f.create(t, lbClient, networkClient)
		require.ErrorIs(t, err, provisioners.ErrUserActionRequired)
		require.Nil(t, f.lb.Status.PublicIP)
		f.requireServingOriginal(t)
	})

	// Octavia can refuse the replacement outright, such as for quota, which
	// must not keep the original on the internet.
	t.Run("ItDeletesTheFloatingIPWhenTheReplacementIsRefused", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture()
		floatingip := loadBalancerFloatingIPFixture(f.lb, f.original.VipPortID)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(f.lb)).Return([]floatingips.FloatingIP{*floatingip}, nil)
		remove := networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original}, nil)
		lbClient.EXPECT().CreateLoadBalancer(t.Context(), gomock.Any()).Return(nil, errOctaviaQuota).After(remove)

		err := f.create(t, lbClient, networkClient)
		require.ErrorIs(t, err, errOctaviaQuota)
		require.Nil(t, f.lb.Status.PublicIP)
		f.requireServingOriginal(t)
	})

	t.Run("ItDeletesAFailedReplacementWhenResizedBack", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP(), withSize(regionv1.LoadBalancerSizeSmall))
		f.replacement.ProvisioningStatus = "ERROR"
		floatingip := loadBalancerFloatingIPFixture(f.lb, f.original.VipPortID)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original, *f.replacement}, nil)

		expectConvergedTopology(t, lbClient, f.lb, f.original.ID, f.members())
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), f.replacement.ID, true).Return(nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(f.lb)).Return([]floatingips.FloatingIP{*floatingip}, nil)

		err := f.create(t, lbClient, networkClient)
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.Equal(t, "10.0.0.42", f.lb.Status.VIPAddress.String())
	})

	t.Run("ItRefusesTwoLoadBalancersOfTheSameSize", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP())
		duplicate := openstackLoadBalancerFixture(f.lb, withSizeTag(regionv1.LoadBalancerSizeMedium))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.replacement, *duplicate}, nil)

		err := f.create(t, lbClient, mock.NewMockNetworkingInterface(c))
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	// The handler refuses this; it is reachable only through a load balancer
	// created while the API knew sizes and the controller did not.
	t.Run("ItCannotReplaceALoadBalancerWithARequestedVIP", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP(), withRequestedVIP("10.0.0.42"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.original}, nil)

		err := f.create(t, lbClient, mock.NewMockNetworkingInterface(c))
		require.ErrorIs(t, err, provisioners.ErrTerminal)
		f.requireServingOriginal(t)
	})

	// Without a resize the floating IP converges before the topology, so a
	// public IP does not wait on listener changes.
	t.Run("ItConvergesTheFloatingIPBeforeTheTopology", func(t *testing.T) {
		t.Parallel()

		f := newResizeFixture(withPublicIP())

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(f.lb)).Return([]loadbalancers.LoadBalancer{*f.replacement}, nil)

		topology := expectConvergedTopology(t, lbClient, f.lb, f.replacement.ID, f.members())

		networkClient := expectNoFloatingIP(t, c, f.lb, f.replacement.VipPortID)
		create := networkClient.EXPECT().CreateFloatingIP(t.Context(), f.replacement.VipPortID, openstack.LoadBalancerName(f.lb)).Return(loadBalancerFloatingIPFixture(f.lb, f.replacement.VipPortID), nil)
		topology.first.After(create)

		require.NoError(t, f.create(t, lbClient, networkClient))
	})
}

func TestOctaviaMemberOperatingStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		octavia  string
		expected regionv1.LoadBalancerMemberOperatingStatus
		ok       bool
	}{
		{"ONLINE", regionv1.LoadBalancerMemberOperatingStatusOnline, true},
		{"OFFLINE", regionv1.LoadBalancerMemberOperatingStatusOffline, true},
		{"ERROR", regionv1.LoadBalancerMemberOperatingStatusError, true},
		{"NO_MONITOR", regionv1.LoadBalancerMemberOperatingStatusNoMonitor, true},
		{"DRAINING", regionv1.LoadBalancerMemberOperatingStatusDraining, true},
		{"DEGRADED", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.octavia, func(t *testing.T) {
			t.Parallel()

			status, ok := openstack.OctaviaMemberOperatingStatus(tc.octavia)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.expected, status)
		})
	}
}

//nolint:maintidx // table of focused subtests; splitting would fragment the delete contract.
func TestDeleteLoadBalancer(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("LBNotFound_NoOp", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Status.PublicIP = &corev1.IPv4Address{IP: net.ParseIP("12.34.56.78").To4()}
		lb.Status.VIPAddress = &corev1.IPv4Address{IP: net.ParseIP("10.0.0.42").To4()}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return(nil, nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.NoError(t, err)
		require.Nil(t, lb.Status.PublicIP)
		require.Nil(t, lb.Status.VIPAddress)
	})

	// The floating IP is found by its description, so it is not leaked when its
	// load balancer, and with it the VIP port, is already gone.
	t.Run("LBNotFound_DeletesDescribedFloatingIP", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())

		floatingip := loadBalancerFloatingIPFixture(lb, string(uuid.NewUUID()))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return(nil, nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return([]floatingips.FloatingIP{*floatingip}, nil)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		require.NoError(t, openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb))
	})

	// A resize leaves more than one load balancer, each of which may anchor a
	// legacy floating IP.
	t.Run("EveryLoadBalancer_Deleted", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())

		original := openstackLoadBalancerFixture(lb)
		replacement := openstackLoadBalancerFixture(lb, withSizeTag(regionv1.LoadBalancerSizeSmall))
		floatingip := openstackFloatingIPFixture(&ports.Port{ID: original.VipPortID})

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*original, *replacement}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), original.ID, true).Return(nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), replacement.ID, true).Return(nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil)
		networkClient.EXPECT().GetFloatingIP(t.Context(), original.VipPortID).Return(floatingip, nil)
		networkClient.EXPECT().GetFloatingIP(t.Context(), replacement.VipPortID).Return(nil, coreerrors.ErrResourceNotFound)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("PendingLoadBalancer_OthersDeleted", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		pending := openstackLoadBalancerFixture(lb, withProvisioningStatus("PENDING_CREATE"), withVipPortID(""))
		active := openstackLoadBalancerFixture(lb, withSizeTag(regionv1.LoadBalancerSizeSmall))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*pending, *active}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), active.ID, true).Return(nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, expectNoFloatingIP(t, c, lb, active.VipPortID), lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("DuplicateFloatingIPs_AllDeleted", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())

		osLB := openstackLoadBalancerFixture(lb)
		first := loadBalancerFloatingIPFixture(lb, osLB.VipPortID)
		second := loadBalancerFloatingIPFixture(lb, string(uuid.NewUUID()))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return([]floatingips.FloatingIP{*first, *second}, nil)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), first.ID).Return(nil)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), second.ID).Return(nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	pendingStates := []struct {
		name   string
		status string
	}{
		{"LBPendingCreate_Yields", "PENDING_CREATE"},
		{"LBPendingUpdate_Yields", "PENDING_UPDATE"},
		{"LBPendingDelete_Yields", "PENDING_DELETE"},
	}
	for _, tc := range pendingStates {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			network := loadBalancerNetworkFixture()
			lb := loadBalancerFixture(network)

			osLB := openstackLoadBalancerFixture(lb, withProvisioningStatus(tc.status))

			lbClient := mock.NewMockLoadBalancingInterface(c)
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

			networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

			p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

			err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
			require.ErrorIs(t, err, provisioners.ErrYield)
		})
	}

	t.Run("LBError_StillCascades", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withProvisioningStatus("ERROR"))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("WithFloatingIP_DeletesFIPThenLB", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())
		lb.Status.PublicIP = &corev1.IPv4Address{IP: net.ParseIP("12.34.56.78").To4()}

		osLB := openstackLoadBalancerFixture(lb)
		floatingip := loadBalancerFloatingIPFixture(lb, osLB.VipPortID)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		networkClient := mock.NewMockNetworkingInterface(c)

		gomock.InOrder(
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil),
			networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return([]floatingips.FloatingIP{*floatingip}, nil),
			networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil),
			lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil),
		)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.Nil(t, lb.Status.PublicIP)
	})

	t.Run("WithLegacyFloatingIP_DeletesFIPThenLB", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())

		osLB := openstackLoadBalancerFixture(lb)
		floatingip := openstackFloatingIPFixture(&ports.Port{ID: osLB.VipPortID})

		lbClient := mock.NewMockLoadBalancingInterface(c)
		networkClient := mock.NewMockNetworkingInterface(c)

		gomock.InOrder(
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil),
			networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil),
			networkClient.EXPECT().GetFloatingIP(t.Context(), osLB.VipPortID).Return(floatingip, nil),
			networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(nil),
			lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil),
		)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("NoFloatingIP_CascadesLB", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("EmptyVipPortID_SkipsPortProbe", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb, withVipPortID(""))

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
	})

	t.Run("GetFloatingIPConsistency_Propagates", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return(nil, nil)
		networkClient.EXPECT().GetFloatingIP(t.Context(), osLB.VipPortID).Return(nil, coreerrors.ErrConsistency)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("GetLoadBalancerConsistency_Propagates", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return(nil, coreerrors.ErrConsistency)

		networkClient := mock.NewMockNetworkingInterface(c)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("DeleteFloatingIPError_Propagates", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network, withPublicIP())

		osLB := openstackLoadBalancerFixture(lb)
		floatingip := loadBalancerFloatingIPFixture(lb, osLB.VipPortID)

		// FIP delete failure must short-circuit before cascade — no DeleteLoadBalancer expectation.
		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)

		networkClient := mock.NewMockNetworkingInterface(c)
		networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return([]floatingips.FloatingIP{*floatingip}, nil)
		networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(assert.AnError)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, assert.AnError)
	})

	t.Run("DeleteLoadBalancerError_Propagates", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)

		osLB := openstackLoadBalancerFixture(lb)

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(assert.AnError)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, assert.AnError)
	})
}

func TestDeleteLoadBalancerRaces(t *testing.T) {
	t.Parallel()

	c := gomock.NewController(t)
	t.Cleanup(c.Finish)

	t.Run("DeleteFloatingIPRaces_404_Swallowed", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Status.PublicIP = &corev1.IPv4Address{IP: net.ParseIP("12.34.56.78").To4()}

		osLB := openstackLoadBalancerFixture(lb)
		floatingip := loadBalancerFloatingIPFixture(lb, osLB.VipPortID)

		notFound := gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusNotFound}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		networkClient := mock.NewMockNetworkingInterface(c)

		gomock.InOrder(
			lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil),
			networkClient.EXPECT().ListFloatingIPsByDescription(t.Context(), openstack.LoadBalancerName(lb)).Return([]floatingips.FloatingIP{*floatingip}, nil),
			networkClient.EXPECT().DeleteFloatingIP(t.Context(), floatingip.ID).Return(notFound),
			lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(nil),
		)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.ErrorIs(t, err, provisioners.ErrYield)
		require.Nil(t, lb.Status.PublicIP)
	})

	t.Run("DeleteLoadBalancerRaces_404_Success", func(t *testing.T) {
		t.Parallel()

		network := loadBalancerNetworkFixture()
		lb := loadBalancerFixture(network)
		lb.Status.PublicIP = &corev1.IPv4Address{IP: net.ParseIP("12.34.56.78").To4()}
		lb.Status.VIPAddress = &corev1.IPv4Address{IP: net.ParseIP("10.0.0.42").To4()}

		osLB := openstackLoadBalancerFixture(lb)

		notFound := gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusNotFound}

		lbClient := mock.NewMockLoadBalancingInterface(c)
		lbClient.EXPECT().GetLoadBalancers(t.Context(), loadBalancerMatcher(lb)).Return([]loadbalancers.LoadBalancer{*osLB}, nil)
		lbClient.EXPECT().DeleteLoadBalancer(t.Context(), osLB.ID, true).Return(notFound)

		networkClient := expectNoFloatingIP(t, c, lb, osLB.VipPortID)

		p := openstack.NewTestProvider(getClient(t, []client.Object{network}), regionFixture())

		err := openstack.DeleteLoadBalancerWithClient(t.Context(), p, lbClient, networkClient, lb)
		require.NoError(t, err)
		require.Nil(t, lb.Status.PublicIP)
		require.Nil(t, lb.Status.VIPAddress)
	})
}
