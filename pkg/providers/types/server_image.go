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

package types

import (
	"context"
	"errors"
	"fmt"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	regionids "github.com/unikorn-cloud/region/pkg/ids"
)

// CheckServerImage is the controller-side image gate, run before a boot and
// before a rebuild. It reads the image from the image service (the API accepts
// an image that is still uploading) and returns nil only when the image is Ready
// and fits the flavor. See the server provisioner README's image gate section.
//
//   - Pending or Creating: Recheck, a wait only the image service can clear.
//   - Failed: UserActionRequired, the user must pick another image.
//   - Gone: Terminal DependencyNotFound. An image the client filters out (it fails
//     the schema or signature checks, or is not the organization's) is reported
//     not found too, so the message says "not available", not that the image
//     does not exist.
//   - Ready but not fitting the flavor: UserActionRequired. The API check passes
//     an uploading image because its size is 0 until data arrives.
//
// A flavor the region no longer offers skips the fit check, as the update API does.
func CheckServerImage(ctx context.Context, provider Provider, server *unikornv1.Server) error {
	if server.Spec.Image == nil {
		return nil
	}

	organizationID, err := server.OrganizationID()
	if err != nil {
		return err
	}

	imageID := server.Spec.Image.ID

	image, err := provider.GetImageUncached(ctx, organizationID, imageID)
	if err != nil {
		if errors.Is(err, coreerrors.ErrResourceNotFound) {
			return provisioners.Terminal(unikornv1core.ConditionReasonDependencyNotFound,
				fmt.Sprintf("image %s is not available; select a different image", imageID))
		}

		return err
	}

	if err := imageStatusError(image, imageID); err != nil {
		return err
	}

	return checkServerImageFit(ctx, provider, server, image)
}

// imageStatusError is nil for a Ready image, otherwise the wait or user action.
func imageStatusError(image *Image, imageID regionids.ImageID) error {
	switch image.Status {
	case ImageStatusReady:
		return nil
	case ImageStatusFailed:
		return provisioners.UserActionRequired(unikornv1core.ConditionReasonErrored,
			fmt.Sprintf("image %s has failed; select a different image", imageID))
	case ImageStatusPending, ImageStatusCreating:
		return provisioners.Recheck(unikornv1core.ConditionReasonDependencyNotReady,
			fmt.Sprintf("waiting for image %s to be ready", imageID))
	default:
		return provisioners.Recheck(unikornv1core.ConditionReasonDependencyNotReady,
			fmt.Sprintf("image %s has an unknown status", imageID))
	}
}

// checkServerImageFit runs the flavor fit check on a Ready image.
func checkServerImageFit(ctx context.Context, provider Provider, server *unikornv1.Server, image *Image) error {
	flavors, err := provider.Flavors(ctx)
	if err != nil {
		return err
	}

	flavor, err := flavors.ByID(server.Spec.FlavorID.String())
	if err != nil {
		if errors.Is(err, coreerrors.ErrResourceNotFound) {
			return nil
		}

		return err
	}

	err = ValidateImageFlavorCompatibility(image, flavor)

	var mismatch *ImageFlavorMismatchError
	if errors.As(err, &mismatch) {
		return provisioners.UserActionRequired(unikornv1core.ConditionReasonErrored, mismatch.Reason)
	}

	return err
}
