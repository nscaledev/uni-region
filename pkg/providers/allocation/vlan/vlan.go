/*
Copyright 2024-2025 the Unikorn Authors.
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

package vlan

import (
	"context"
	"errors"
	"fmt"
	"slices"

	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	ErrAllocation = errors.New("allocation failure")
)

type Allocator struct {
	client    client.Client
	namespace string
	name      string
	spec      *unikornv1.VLANSpec
}

func New(client client.Client, region *unikornv1.Region) *Allocator {
	return &Allocator{
		client:    client,
		namespace: region.Namespace,
		name:      region.StaticName(),
		spec:      region.VLANSpec(),
	}
}

const (
	vlanNum = 1 << 12 // 4096

	vlanIDMin = 1
	vlanIDMax = vlanNum - 2
)

// IDSet marks the VLAN IDs present in a pool.
type IDSet [vlanNum]bool

// vlanIDValid checks a VLAN ID is valid.  Any user input should have already
// been sanitized well before this, it's just an additional guard rail in case
// of fail.
func vlanIDValid(id int) bool {
	return id >= vlanIDMin && id <= vlanIDMax
}

// Pool returns the VLAN IDs that the allocator can assign. If spec is nil,
// Pool returns all valid IDs (1–4094). Capacity gauges must check for explicit
// VLAN segments before they call Pool. They must not report the fallback as
// a configured Region VLAN pool.
func Pool(spec *unikornv1.VLANSpec) IDSet {
	var table IDSet

	if spec == nil {
		for i := vlanIDMin; i <= vlanIDMax; i++ {
			table[i] = true
		}

		return table
	}

	for _, segment := range spec.Segments {
		start := vlanIDMin
		end := vlanIDMax

		// Out of an abundance of caution, prevent array out of bounds exceptions.
		if segment.StartID <= segment.EndID {
			if vlanIDValid(segment.StartID) {
				start = segment.StartID
			}

			if vlanIDValid(segment.EndID) {
				end = segment.EndID
			}
		}

		for i := start; i <= end; i++ {
			table[i] = true
		}
	}

	return table
}

func (a *Allocator) getVLANAllocation(ctx context.Context) (*unikornv1.VLANAllocation, error) {
	allocation := &unikornv1.VLANAllocation{}

	if err := a.client.Get(ctx, client.ObjectKey{Namespace: a.namespace, Name: a.name}, allocation); err != nil {
		return nil, err
	}

	return allocation, nil
}

func (a *Allocator) getOrCreateVLANAllocation(ctx context.Context) (*unikornv1.VLANAllocation, bool, error) {
	create := false

	allocation, err := a.getVLANAllocation(ctx)
	if err != nil {
		if !kerrors.IsNotFound(err) {
			return nil, false, err
		}

		allocation = &unikornv1.VLANAllocation{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: a.namespace,
				Name:      a.name,
			},
		}

		create = true
	}

	return allocation, create, nil
}

func (a *Allocator) Allocate(ctx context.Context, networkID string) (int, error) {
	allocation, create, err := a.getOrCreateVLANAllocation(ctx)
	if err != nil {
		return -1, err
	}

	if id, ok, err := vlanIDByNetworkID(allocation, networkID); err != nil {
		return -1, err
	} else if ok {
		return id, nil
	}

	allocatable := Pool(a.spec)

	// Do an exhaustive search through all allocatable VLAN IDs...
	// TODO: this is a O(n^2) problem, admittedly bounded.
	for id := vlanIDMin; id <= vlanIDMax; id++ {
		if !allocatable[id] {
			continue
		}

		// If there is already an allocation for that ID keep going....
		callback := func(allocation unikornv1.VLANAllocationEntry) bool {
			return allocation.ID == id
		}

		if index := slices.IndexFunc(allocation.Spec.Allocations, callback); index >= 0 {
			continue
		}

		// Perform an atomic update of the allocation table.
		allocation.Spec.Allocations = append(allocation.Spec.Allocations, unikornv1.VLANAllocationEntry{
			ID:        id,
			NetworkID: networkID,
		})

		if create {
			if err := a.client.Create(ctx, allocation); err != nil {
				return -1, err
			}

			return id, nil
		}

		if err := a.client.Update(ctx, allocation); err != nil {
			return -1, err
		}

		return id, nil
	}

	return -1, fmt.Errorf("%w: vlan ids exhausted", ErrAllocation)
}

func vlanIDByNetworkID(allocation *unikornv1.VLANAllocation, networkID string) (int, bool, error) {
	var (
		count int
		id    int
	)

	for _, entry := range allocation.Spec.Allocations {
		if entry.NetworkID != networkID {
			continue
		}

		count++
		id = entry.ID
	}

	if count == 0 {
		return -1, false, nil
	}

	if count > 1 {
		return -1, false, fmt.Errorf("%w: network id %s allocated more than once", ErrAllocation, networkID)
	}

	return id, true, nil
}

func (a *Allocator) Free(ctx context.Context, id int) error {
	if !vlanIDValid(id) {
		return fmt.Errorf("%w: vlan id %d is invalid", ErrAllocation, id)
	}

	allocation, err := a.getVLANAllocation(ctx)
	if err != nil {
		return err
	}

	allocationsLength := len(allocation.Spec.Allocations)

	callback := func(allocation unikornv1.VLANAllocationEntry) bool {
		return allocation.ID == id
	}

	allocation.Spec.Allocations = slices.DeleteFunc(allocation.Spec.Allocations, callback)

	delta := allocationsLength - len(allocation.Spec.Allocations)

	// Deallocation is idempotent.
	if delta == 0 {
		return nil
	}

	// If we have more than one allocation, a bug has crept in or someone has
	// manually corrupted the allocations table.
	if delta > 1 {
		return fmt.Errorf("%w: vlan id %d not allocated exactly once", ErrAllocation, id)
	}

	if err := a.client.Update(ctx, allocation); err != nil {
		return err
	}

	return nil
}

func (a *Allocator) FreeByNetworkID(ctx context.Context, networkID string) error {
	allocation, err := a.getVLANAllocation(ctx)
	if err != nil {
		if kerrors.IsNotFound(err) {
			return nil
		}

		return err
	}

	allocationsLength := len(allocation.Spec.Allocations)

	callback := func(allocation unikornv1.VLANAllocationEntry) bool {
		return allocation.NetworkID == networkID
	}

	allocation.Spec.Allocations = slices.DeleteFunc(allocation.Spec.Allocations, callback)

	delta := allocationsLength - len(allocation.Spec.Allocations)
	if delta == 0 {
		return nil
	}

	if err := a.client.Update(ctx, allocation); err != nil {
		return err
	}

	return nil
}
