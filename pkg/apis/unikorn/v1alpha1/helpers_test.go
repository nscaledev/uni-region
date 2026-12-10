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

package v1alpha1_test

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

func TestEffectiveReservations(t *testing.T) {
	t.Parallel()

	t.Run("UsesDefaultWhenReservationsOmitted", func(t *testing.T) {
		t.Parallel()

		network := &regionv1.Network{}
		require.NotNil(t, network.EffectiveReservations())
		require.Equal(t, constants.DefaultNetworkReservationPrefixLength, network.EffectiveReservations().PrefixLength)
		require.Equal(t, ptr.To(constants.DefaultNetworkProviderReservedPrefixLength), network.EffectiveReservations().ProviderReservedPrefixLength)
	})

	t.Run("PrefersExplicitReservations", func(t *testing.T) {
		t.Parallel()

		network := &regionv1.Network{
			Spec: regionv1.NetworkSpec{
				Reservations: &regionv1.NetworkReservations{
					PrefixLength:                 25,
					ProviderReservedPrefixLength: ptr.To(28),
				},
			},
		}

		require.Equal(t, 25, network.EffectiveReservations().PrefixLength)
		require.Equal(t, ptr.To(28), network.EffectiveReservations().ProviderReservedPrefixLength)
	})
}

func TestUseProviderNetworks(t *testing.T) {
	t.Parallel()

	t.Run("FalseWhenReceiverNil", func(t *testing.T) {
		t.Parallel()

		var spec *regionv1.RegionOpenstackNetworkSpec

		require.False(t, spec.UseProviderNetworks())
	})

	t.Run("FalseWhenProviderNetworksNil", func(t *testing.T) {
		t.Parallel()

		spec := &regionv1.RegionOpenstackNetworkSpec{}
		require.False(t, spec.UseProviderNetworks())
	})

	t.Run("FalseWhenInnerNetworkNil", func(t *testing.T) {
		t.Parallel()

		spec := &regionv1.RegionOpenstackNetworkSpec{
			ProviderNetworks: &regionv1.ProviderNetworks{},
		}
		require.False(t, spec.UseProviderNetworks())
	})

	t.Run("TrueWhenAllFieldsSet", func(t *testing.T) {
		t.Parallel()

		spec := &regionv1.RegionOpenstackNetworkSpec{
			ProviderNetworks: &regionv1.ProviderNetworks{
				Network: ptr.To("physnet1"),
			},
		}
		require.True(t, spec.UseProviderNetworks())
	})
}

func TestStaticName(t *testing.T) {
	t.Parallel()

	t.Run("OpenstackProvider", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{
			ObjectMeta: metav1.ObjectMeta{Name: "region-a"},
			Spec:       regionv1.RegionSpec{Provider: regionv1.ProviderOpenstack},
		}
		require.Equal(t, "openstack.region-a", region.StaticName())
	})

	t.Run("KubernetesProvider", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{
			ObjectMeta: metav1.ObjectMeta{Name: "region-a"},
			Spec:       regionv1.RegionSpec{Provider: regionv1.ProviderKubernetes},
		}
		require.Equal(t, "kubernetes.region-a", region.StaticName())
	})

	t.Run("SimulatedProvider", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{
			ObjectMeta: metav1.ObjectMeta{Name: "region-a"},
			Spec:       regionv1.RegionSpec{Provider: regionv1.ProviderSimulated},
		}
		require.Equal(t, "simulated.region-a", region.StaticName())
	})
}

func TestVLANSpec(t *testing.T) {
	t.Parallel()

	t.Run("NilForKubernetesProvider", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{Spec: regionv1.RegionSpec{Provider: regionv1.ProviderKubernetes}}
		require.Nil(t, region.VLANSpec())
	})

	t.Run("NilForSimulatedProvider", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{Spec: regionv1.RegionSpec{Provider: regionv1.ProviderSimulated}}
		require.Nil(t, region.VLANSpec())
	})

	t.Run("NilWhenOpenstackConfigAbsent", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{Spec: regionv1.RegionSpec{Provider: regionv1.ProviderOpenstack}}
		require.Nil(t, region.VLANSpec())
	})

	t.Run("NilWhenNetworkAbsent", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{
			Spec: regionv1.RegionSpec{
				Provider:  regionv1.ProviderOpenstack,
				Openstack: &regionv1.RegionOpenstackSpec{},
			},
		}
		require.Nil(t, region.VLANSpec())
	})

	t.Run("NilWhenProviderNetworksAbsent", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{
			Spec: regionv1.RegionSpec{
				Provider: regionv1.ProviderOpenstack,
				Openstack: &regionv1.RegionOpenstackSpec{
					Network: &regionv1.RegionOpenstackNetworkSpec{},
				},
			},
		}
		require.Nil(t, region.VLANSpec())
	})

	t.Run("NilWhenVLANAbsent", func(t *testing.T) {
		t.Parallel()

		region := &regionv1.Region{
			Spec: regionv1.RegionSpec{
				Provider: regionv1.ProviderOpenstack,
				Openstack: &regionv1.RegionOpenstackSpec{
					Network: &regionv1.RegionOpenstackNetworkSpec{
						ProviderNetworks: &regionv1.ProviderNetworks{},
					},
				},
			},
		}
		require.Nil(t, region.VLANSpec())
	})

	t.Run("ReturnsSpecWhenVLANConfigured", func(t *testing.T) {
		t.Parallel()

		vlan := &regionv1.VLANSpec{
			Segments: []regionv1.VLANSegment{
				{StartID: 1, EndID: 4094},
			},
		}

		region := &regionv1.Region{
			Spec: regionv1.RegionSpec{
				Provider: regionv1.ProviderOpenstack,
				Openstack: &regionv1.RegionOpenstackSpec{
					Network: &regionv1.RegionOpenstackNetworkSpec{
						ProviderNetworks: &regionv1.ProviderNetworks{
							VLAN: vlan,
						},
					},
				},
			},
		}

		got := region.VLANSpec()
		require.NotNil(t, got)
		require.Equal(t, vlan, got)
	})
}

func mustParsePrefix(t *testing.T, s string) *net.IPNet {
	t.Helper()

	_, prefix, err := net.ParseCIDR(s)
	require.NoError(t, err)

	return prefix
}

func TestBlockedNetworkPrefix(t *testing.T) {
	t.Parallel()

	region := &regionv1.Region{
		Spec: regionv1.RegionSpec{
			BlockedNetworkPrefixes: []unikornv1core.IPv4Prefix{
				{IPNet: *mustParsePrefix(t, "172.16.0.0/12")},
				{IPNet: *mustParsePrefix(t, "10.0.0.0/8")},
			},
		},
	}

	blocked := []struct {
		name   string
		prefix string
		want   string
	}{
		{name: "Exact", prefix: "10.0.0.0/8", want: "10.0.0.0/8"},
		{name: "Inside", prefix: "10.100.101.0/24", want: "10.0.0.0/8"},
		{name: "LastInside", prefix: "10.255.255.0/24", want: "10.0.0.0/8"},
		{name: "Supernet", prefix: "10.0.0.0/7", want: "10.0.0.0/8"},
		{name: "SupernetLowerBase", prefix: "8.0.0.0/6", want: "10.0.0.0/8"},
		{name: "DefaultRoute", prefix: "0.0.0.0/0", want: "172.16.0.0/12"},
		{name: "SecondEntry", prefix: "172.31.0.0/16", want: "172.16.0.0/12"},
	}

	for _, test := range blocked {
		t.Run("Blocks"+test.name, func(t *testing.T) {
			t.Parallel()

			got := region.BlockedNetworkPrefix(mustParsePrefix(t, test.prefix))
			require.NotNil(t, got)
			require.Equal(t, test.want, got.String())
		})
	}

	allowed := []struct {
		name   string
		prefix string
	}{
		{name: "BelowNeighbour", prefix: "9.255.255.0/24"},
		{name: "AboveNeighbour", prefix: "11.0.0.0/8"},
		{name: "Unrelated", prefix: "192.168.0.0/16"},
	}

	for _, test := range allowed {
		t.Run("Allows"+test.name, func(t *testing.T) {
			t.Parallel()

			require.Nil(t, region.BlockedNetworkPrefix(mustParsePrefix(t, test.prefix)))
		})
	}

	t.Run("AllowsAnythingWhenUnset", func(t *testing.T) {
		t.Parallel()

		require.Nil(t, (&regionv1.Region{}).BlockedNetworkPrefix(mustParsePrefix(t, "10.0.0.0/8")))
	})
}

func TestLoadBalancerSizes(t *testing.T) {
	t.Parallel()

	sized := &regionv1.Region{
		Spec: regionv1.RegionSpec{
			Openstack: &regionv1.RegionOpenstackSpec{
				LoadBalancer: &regionv1.RegionOpenstackLoadBalancerSpec{
					DefaultSize: regionv1.LoadBalancerSizeMedium,
					Flavors: regionv1.LoadBalancerFlavors{
						Small:  "small-flavor",
						Medium: "medium-flavor",
						Large:  "large-flavor",
					},
				},
			},
		},
	}

	t.Run("MapsEverySize", func(t *testing.T) {
		t.Parallel()

		for size, expected := range map[regionv1.LoadBalancerSize]string{
			regionv1.LoadBalancerSizeSmall:  "small-flavor",
			regionv1.LoadBalancerSizeMedium: "medium-flavor",
			regionv1.LoadBalancerSizeLarge:  "large-flavor",
		} {
			flavorID, ok := sized.LoadBalancerFlavorID(size)
			require.True(t, ok, size)
			require.Equal(t, expected, flavorID, size)
		}

		require.Equal(t, regionv1.LoadBalancerSizeMedium, sized.DefaultLoadBalancerSize())
	})

	t.Run("MapsNoEmptySize", func(t *testing.T) {
		t.Parallel()

		_, ok := sized.LoadBalancerFlavorID("")
		require.False(t, ok)
	})

	t.Run("OffersNoSizesWithoutConfiguration", func(t *testing.T) {
		t.Parallel()

		for _, region := range []*regionv1.Region{
			nil,
			{},
			{Spec: regionv1.RegionSpec{Openstack: &regionv1.RegionOpenstackSpec{}}},
		} {
			_, ok := region.LoadBalancerFlavorID(regionv1.LoadBalancerSizeSmall)
			require.False(t, ok)
			require.Empty(t, region.DefaultLoadBalancerSize())
		}
	})
}
