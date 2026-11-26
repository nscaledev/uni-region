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

package volume

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	coreclient "github.com/unikorn-cloud/core/pkg/client"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"

	kerrors "k8s.io/apimachinery/pkg/api/errors"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// askerSet is the Servers in the Volume's namespace found by the Server index.
type askerSet struct {
	// asking want the Volume and are not being deleted, oldest first.
	asking []unikornv1.Server
	// stale have a status row for the Volume but no longer want it.
	stale []unikornv1.Server
}

// listAskers reads the cached Server index. A Server being deleted is neither
// asking nor stale: its teardown owns its row.
func (p *Provisioner) listAskers(ctx context.Context) (*askerSet, error) {
	cli, err := coreclient.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	servers := &unikornv1.ServerList{}

	if err := cli.List(ctx, servers, client.InNamespace(p.volume.Namespace), client.MatchingFields{ServerVolumeIndex: p.volume.Name}); err != nil {
		return nil, err
	}

	result := &askerSet{}

	for i := range servers.Items {
		server := &servers.Items[i]

		switch {
		case server.DeletionTimestamp != nil:
		case serverRequestsVolume(server, p.volume.Name):
			result.asking = append(result.asking, *server)
		default:
			result.stale = append(result.stale, *server)
		}
	}

	slices.SortFunc(result.asking, compareAge)

	return result, nil
}

// compareAge orders Servers oldest first, by creation time then name.
func compareAge(a, b unikornv1.Server) int {
	if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
		return c
	}

	return cmp.Compare(a.Name, b.Name)
}

// olderAsker reports whether the holder is not the oldest asker. The holder is
// always among the sorted askers, so a different oldest one is older.
func (a *askerSet) olderAsker(holder *unikornv1.Server) bool {
	return len(a.asking) > 0 && a.asking[0].Name != holder.Name
}

// grantClaim gives an unclaimed Volume to the oldest asker. A Volume being
// deleted is never claimed. It reads only the Volume and the askers' age, never
// a Server's condition: a failed Server must still be granted, or it could not
// recover. The write is locked on the resource version, so two writers cannot
// both win. Returns the new holder's ID, or "" when there is nothing to grant.
func (p *Provisioner) grantClaim(ctx context.Context, a *askerSet) (string, error) {
	if p.volume.DeletionTimestamp != nil || len(a.asking) == 0 {
		return "", nil
	}

	cli, err := coreclient.FromContext(ctx)
	if err != nil {
		return "", err
	}

	winner := &a.asking[0]

	before := p.volume.DeepCopy()
	p.volume.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: winner.Name}

	if err := cli.Patch(ctx, p.volume, client.MergeFromWithOptions(before, &client.MergeFromWithOptimisticLock{})); err != nil {
		p.volume.Spec.ClaimRef = before.Spec.ClaimRef

		if kerrors.IsConflict(err) {
			return "", provisioners.ErrYield
		}

		return "", err
	}

	return winner.Name, nil
}

// projectWaiting writes this Volume's row on every asker but the holder, and
// removes it from Servers that stopped asking. The holder's row is the attach
// status, written elsewhere. This Volume's pass is the row's only writer.
func (p *Provisioner) projectWaiting(ctx context.Context, a *askerSet, holderID string) error {
	message := fmt.Sprintf("waiting for volume %s to be claimed", p.volume.Name)
	if holderID != "" {
		message = fmt.Sprintf("volume %s is held by another server", p.volume.Name)
	}

	waiting := &unikornv1.ServerVolumeStatus{
		ID:                 p.volume.Name,
		ProvisioningStatus: unikornv1.AttachmentProvisioning,
		Message:            message,
	}

	for i := range a.asking {
		if a.asking[i].Name == holderID {
			continue
		}

		if err := p.updateAttachmentStatus(ctx, &a.asking[i], waiting, true); err != nil && !kerrors.IsNotFound(err) {
			return err
		}
	}

	for i := range a.stale {
		if a.stale[i].Name == holderID {
			continue
		}

		if err := p.updateAttachmentStatus(ctx, &a.stale[i], nil, false); err != nil && !kerrors.IsNotFound(err) {
			return err
		}
	}

	return nil
}
