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

package network_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	coreclient "github.com/unikorn-cloud/core/pkg/client"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	network "github.com/unikorn-cloud/region/pkg/provisioners/managers/network"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const poolNamespace = "unikorn-region"

var errListUnavailable = errors.New("list unavailable")

func poolRegion(name string, segments ...regionv1.VLANSegment) *regionv1.Region {
	physicalNetwork := "physnet1"

	return &regionv1.Region{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: poolNamespace, Name: name,
			Labels: map[string]string{coreconstants.NameLabel: "Display " + name},
		},
		Spec: regionv1.RegionSpec{
			Provider: regionv1.ProviderOpenstack,
			Openstack: &regionv1.RegionOpenstackSpec{
				Network: &regionv1.RegionOpenstackNetworkSpec{
					ProviderNetworks: &regionv1.ProviderNetworks{
						Network: &physicalNetwork,
						VLAN:    &regionv1.VLANSpec{Segments: segments},
					},
				},
			},
		},
	}
}

func poolAllocation(name string, ids ...int) *regionv1.VLANAllocation {
	allocation := &regionv1.VLANAllocation{
		ObjectMeta: metav1.ObjectMeta{Namespace: poolNamespace, Name: "openstack." + name},
	}
	for _, id := range ids {
		allocation.Spec.Allocations = append(allocation.Spec.Allocations, regionv1.VLANAllocationEntry{
			ID: id, NetworkID: "test-network",
		})
	}

	return allocation
}

func segment(start, end int) regionv1.VLANSegment {
	return regionv1.VLANSegment{StartID: start, EndID: end}
}

func collectPools(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()

	var data metricdata.ResourceMetrics

	require.NoError(t, reader.Collect(t.Context(), &data))

	points := map[string]int64{}

	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			gauge, ok := m.Data.(metricdata.Gauge[int64])
			if !ok {
				continue
			}

			for _, point := range gauge.DataPoints {
				id, _ := point.Attributes.Value(attribute.Key("region_id"))
				name, _ := point.Attributes.Value(attribute.Key("region_name"))
				ns, _ := point.Attributes.Value(attribute.Key("namespace"))
				points[m.Name+"/"+ns.AsString()+"/"+id.AsString()+"/"+name.AsString()] = point.Value
			}
		}
	}

	return points
}

func setupPoolGauge(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) (client.Client, *sdkmetric.ManualReader) {
	t.Helper()

	scheme, err := coreclient.NewScheme(regionv1.AddToScheme)

	require.NoError(t, err)

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithInterceptorFuncs(funcs).Build()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	require.NoError(t, network.RegisterVLANPoolGauges(provider.Meter("test"), c, poolNamespace))

	return c, reader
}

func TestVLANPoolGaugeCounts(t *testing.T) {
	t.Parallel()

	// Count each VLAN ID once when ranges overlap. Do not count duplicate
	// VLAN reservations or IDs outside the Region VLAN pool.
	a := poolRegion("a", segment(550, 552), segment(552, 554))
	b := poolRegion("b", segment(1, 2))
	empty := poolRegion("empty")
	fallback := poolRegion("fallback", segment(1, 2))
	fallback.Spec.Openstack.Network.ProviderNetworks.VLAN = nil
	noPhysicalNetwork := poolRegion("no-physical-network", segment(1, 2))
	noPhysicalNetwork.Spec.Openstack.Network.ProviderNetworks.Network = nil
	blankPhysicalNetwork := poolRegion("blank-physical-network", segment(1, 2))
	*blankPhysicalNetwork.Spec.Openstack.Network.ProviderNetworks.Network = ""
	kubernetes := poolRegion("kubernetes", segment(1, 2))
	// VLANSpec excludes non-OpenStack Regions, even if they have segments.
	kubernetes.Spec.Provider = regionv1.ProviderKubernetes
	reversed := poolRegion("reversed", segment(3000, 2000))
	elsewhere := poolRegion("elsewhere", segment(1, 2))
	elsewhere.Namespace = "other"
	deleting := poolRegion("deleting", segment(1, 2))
	deleting.Finalizers = []string{"test"}
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Unix(1, 0)}

	_, reader := setupPoolGauge(t, interceptor.Funcs{}, a, b, empty, fallback, noPhysicalNetwork,
		blankPhysicalNetwork, kubernetes, reversed, elsewhere, deleting, poolAllocation("a", 550, 550, 554, 555, 0, 4095))
	require.Equal(t, map[string]int64{
		"unikorn_region_vlan_pool_size/unikorn-region/a/Display a":       5,
		"unikorn_region_vlan_pool_reserved/unikorn-region/a/Display a":   2,
		"unikorn_region_vlan_pool_unreserved/unikorn-region/a/Display a": 3,
		"unikorn_region_vlan_pool_size/unikorn-region/b/Display b":       2,
		"unikorn_region_vlan_pool_reserved/unikorn-region/b/Display b":   0,
		"unikorn_region_vlan_pool_unreserved/unikorn-region/b/Display b": 2,
		// The allocator checks if the physical network field exists. It does
		// not check if the field has text.
		"unikorn_region_vlan_pool_size/unikorn-region/blank-physical-network/Display blank-physical-network":       2,
		"unikorn_region_vlan_pool_reserved/unikorn-region/blank-physical-network/Display blank-physical-network":   0,
		"unikorn_region_vlan_pool_unreserved/unikorn-region/blank-physical-network/Display blank-physical-network": 2,
		// The CRD accepts 3000–2000. The allocator uses IDs 1–4094 for it.
		// The gauge must report the same Region VLAN pool.
		"unikorn_region_vlan_pool_size/unikorn-region/reversed/Display reversed":       4094,
		"unikorn_region_vlan_pool_reserved/unikorn-region/reversed/Display reversed":   0,
		"unikorn_region_vlan_pool_unreserved/unikorn-region/reversed/Display reversed": 4094,
		"unikorn_region_vlan_pool_size/unikorn-region/deleting/Display deleting":       2,
		"unikorn_region_vlan_pool_reserved/unikorn-region/deleting/Display deleting":   0,
		"unikorn_region_vlan_pool_unreserved/unikorn-region/deleting/Display deleting": 2,
	}, collectPools(t, reader))
}

func TestVLANPoolGaugeRefreshesLiveRegionAndReservation(t *testing.T) {
	t.Parallel()

	region := poolRegion("a", segment(551, 552))
	c, reader := setupPoolGauge(t, interceptor.Funcs{}, region)

	points := collectPools(t, reader)
	require.EqualValues(t, 2, points["unikorn_region_vlan_pool_unreserved/unikorn-region/a/Display a"])

	region.Spec.Openstack.Network.ProviderNetworks.VLAN.Segments = []regionv1.VLANSegment{segment(551, 553)}
	require.NoError(t, c.Update(t.Context(), region))
	require.NoError(t, c.Create(t.Context(), poolAllocation("a", 551, 552, 553)))

	points = collectPools(t, reader)
	require.EqualValues(t, 3, points["unikorn_region_vlan_pool_size/unikorn-region/a/Display a"])
	require.EqualValues(t, 3, points["unikorn_region_vlan_pool_reserved/unikorn-region/a/Display a"])
	require.EqualValues(t, 0, points["unikorn_region_vlan_pool_unreserved/unikorn-region/a/Display a"])
}

func TestVLANPoolGaugeSuppressesFailedSnapshots(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		failRegion bool
	}{
		{name: "region list", failRegion: true},
		{name: "reservation list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			funcs := interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					_, regionList := list.(*regionv1.RegionList)
					if tc.failRegion == regionList {
						return errListUnavailable
					}

					return c.List(ctx, list, opts...)
				},
			}

			_, reader := setupPoolGauge(t, funcs, poolRegion("a", segment(1, 2)))

			require.Empty(t, collectPools(t, reader))
		})
	}
}

func TestVLANPoolGaugeDropsPreviousValuesAfterReadFailure(t *testing.T) {
	t.Parallel()

	var fail atomic.Bool

	funcs := interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if fail.Load() {
				return errListUnavailable
			}

			return c.List(ctx, list, opts...)
		},
	}

	_, reader := setupPoolGauge(t, funcs, poolRegion("a", segment(1, 2)))
	require.NotEmpty(t, collectPools(t, reader))

	fail.Store(true)
	require.Empty(t, collectPools(t, reader))
}
