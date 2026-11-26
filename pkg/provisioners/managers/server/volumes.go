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

package server

import (
	"context"
	"fmt"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"

	kerrors "k8s.io/apimachinery/pkg/api/errors"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// blockUntilVolumesClaimed waits until every Volume the server asks for is
// claimed by this server. Only the Volume controller writes claims, and never
// reads this server's condition, so waiting here cannot deadlock it. A holder
// elsewhere is a Recheck, since only another service can clear it, not a 10s
// Yield; an unclaimed Volume is a Yield, since the Volume controller claims it
// within seconds. A Volume that is gone or being deleted never comes back: terminal.
// See the README's Volume precondition section.
func (p *Provisioner) blockUntilVolumesClaimed(ctx context.Context, cli client.Client) error {
	for i := range p.server.Spec.Volumes {
		id := p.server.Spec.Volumes[i].ID

		volume := &unikornv1.Volume{}

		if err := cli.Get(ctx, client.ObjectKey{Namespace: p.server.Namespace, Name: id}, volume); err != nil {
			if kerrors.IsNotFound(err) {
				volume.SetName(id)

				return provisioners.DependencyNotFound(cli.Scheme(), volume)
			}

			return err
		}

		if volume.DeletionTimestamp != nil {
			return provisioners.DependencyNotFound(cli.Scheme(), volume)
		}

		claim := volume.Spec.ClaimRef

		switch {
		case claim == nil:
			// The volume controller claims within seconds, so this is a yield.
			return provisioners.Yield(unikornv1core.ConditionReasonDependencyNotReady, fmt.Sprintf("waiting for volume %s to be claimed", id))
		case claim.ID != p.server.Name:
			return provisioners.Recheck(unikornv1core.ConditionReasonDependencyNotReady, fmt.Sprintf("volume %s is held by another server", id))
		}
	}

	return nil
}
