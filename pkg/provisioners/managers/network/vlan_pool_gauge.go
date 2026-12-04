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

package network

import (
	"context"
	"errors"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/providers/allocation/vlan"

	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const vlanPoolGaugeTimeout = 5 * time.Second

type vlanPoolCounts struct {
	total      int64
	reserved   int64
	unreserved int64
}

type vlanPoolSample struct {
	namespace  string
	regionID   string
	regionName string
	vlanPoolCounts
}

type vlanPoolGauge struct {
	total      metric.Int64ObservableGauge
	reserved   metric.Int64ObservableGauge
	unreserved metric.Int64ObservableGauge
	reader     client.Reader
	namespace  string
}

// RegisterVLANPoolGauges reports each Region VLAN pool and its VLAN reservations
// when metrics are collected. reader must be the manager's cache, not a cloud
// client or a direct Kubernetes API client.
func RegisterVLANPoolGauges(meter metric.Meter, reader client.Reader, namespace string) error {
	total, err := meter.Int64ObservableGauge("unikorn_region_vlan_pool_size",
		metric.WithDescription("Number of VLAN IDs in an explicitly configured UNI Region pool."))
	if err != nil {
		return err
	}

	reserved, err := meter.Int64ObservableGauge("unikorn_region_vlan_pool_reserved",
		metric.WithDescription("Number of distinct in-pool VLAN IDs reserved by UNI in a Region."))
	if err != nil {
		return err
	}

	unreserved, err := meter.Int64ObservableGauge("unikorn_region_vlan_pool_unreserved",
		metric.WithDescription("Number of configured VLAN IDs without a UNI reservation in a Region."))
	if err != nil {
		return err
	}

	g := &vlanPoolGauge{
		total: total, reserved: reserved, unreserved: unreserved,
		reader: reader, namespace: namespace,
	}

	_, err = meter.RegisterCallback(g.observe, total, reserved, unreserved)

	return err
}

// If either cache read fails, report no Region VLAN pool metrics. Do not
// report a number from incomplete data. This callback never changes a
// VLAN reservation.
func (g *vlanPoolGauge) observe(ctx context.Context, observer metric.Observer) error {
	ctx, cancel := context.WithTimeout(ctx, vlanPoolGaugeTimeout)
	defer cancel()

	samples, err := g.snapshot(ctx)
	if err != nil {
		var notStarted *cache.ErrCacheNotStarted
		if !errors.As(err, &notStarted) {
			log.Log.Error(err, "failed to observe UNI Region VLAN pool capacity")
		}

		return nil
	}

	for _, sample := range samples {
		labels := metric.WithAttributes(
			attribute.String("namespace", sample.namespace),
			attribute.String("region_id", sample.regionID),
			attribute.String("region_name", sample.regionName),
		)
		observer.ObserveInt64(g.total, sample.total, labels)
		observer.ObserveInt64(g.reserved, sample.reserved, labels)
		observer.ObserveInt64(g.unreserved, sample.unreserved, labels)
	}

	return nil
}

func (g *vlanPoolGauge) snapshot(ctx context.Context) ([]vlanPoolSample, error) {
	// Both lists share data with the cache when deep copies are disabled.
	// Treat their objects as read-only and do not retain them beyond this snapshot.
	regions := &unikornv1.RegionList{}
	if err := g.reader.List(ctx, regions, client.InNamespace(g.namespace), client.UnsafeDisableDeepCopy); err != nil {
		return nil, err
	}

	allocations := &unikornv1.VLANAllocationList{}
	if err := g.reader.List(ctx, allocations, client.InNamespace(g.namespace), client.UnsafeDisableDeepCopy); err != nil {
		return nil, err
	}

	byName := make(map[string]*unikornv1.VLANAllocation, len(allocations.Items))
	for i := range allocations.Items {
		byName[allocations.Items[i].Name] = &allocations.Items[i]
	}

	samples := make([]vlanPoolSample, 0, len(regions.Items))

	for i := range regions.Items {
		region := &regions.Items[i]
		spec := explicitVLANPool(region)

		if spec == nil {
			continue
		}

		counts := countVLANPool(vlan.Pool(spec), byName[region.StaticName()])
		if counts.total == 0 {
			continue
		}

		samples = append(samples, vlanPoolSample{
			namespace: region.Namespace, regionID: region.Name,
			regionName:     region.Labels[coreconstants.NameLabel],
			vlanPoolCounts: counts,
		})
	}

	return samples, nil
}

// Report only Region VLAN pools with explicit VLAN segments. If a Region has
// no VLAN specification, the allocator can use all valid IDs. That fallback
// is not a configured Region VLAN pool.
func explicitVLANPool(region *unikornv1.Region) *unikornv1.VLANSpec {
	if region.Spec.Openstack == nil || !region.Spec.Openstack.Network.UseProviderNetworks() {
		return nil
	}

	spec := region.VLANSpec()
	if spec == nil || len(spec.Segments) == 0 {
		return nil
	}

	return spec
}

func countVLANPool(pool vlan.IDSet, allocation *unikornv1.VLANAllocation) vlanPoolCounts {
	var counts vlanPoolCounts

	for _, inPool := range pool {
		if inPool {
			counts.total++
		}
	}

	if allocation != nil {
		var seen vlan.IDSet
		for _, entry := range allocation.Spec.Allocations {
			if entry.ID > 0 && entry.ID < len(pool) && pool[entry.ID] && !seen[entry.ID] {
				seen[entry.ID] = true
				counts.reserved++
			}
		}
	}

	counts.unreserved = counts.total - counts.reserved

	return counts
}
