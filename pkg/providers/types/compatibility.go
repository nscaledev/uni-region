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

package types

import (
	"fmt"
	"slices"

	coreerrors "github.com/unikorn-cloud/core/pkg/errors"

	"k8s.io/apimachinery/pkg/api/resource"
)

// ImageFlavorMismatchError reports that an image cannot run on a flavor. Reason
// is safe to show to a user; callers map it onto their own error type (HTTP 422
// in the handler, a user-action condition in the provisioner).
type ImageFlavorMismatchError struct {
	Reason string
}

func (e *ImageFlavorMismatchError) Error() string {
	return e.Reason
}

// ByID returns the flavor with the given ID, or a wrapped
// coreerrors.ErrResourceNotFound when the list does not contain it.
func (l FlavorList) ByID(id string) (*Flavor, error) {
	index := slices.IndexFunc(l, func(flavor Flavor) bool {
		return flavor.ID == id
	})
	if index < 0 {
		return nil, fmt.Errorf("%w: flavor %s is not offered by the region", coreerrors.ErrResourceNotFound, id)
	}

	return &l[index], nil
}

// validateVirtualization rejects an image whose virtualization type cannot run
// on the flavor. Unrecognized values fail closed: a value this build does not
// know about is positive evidence of version skew or bad provider metadata,
// and this gate fronts a path that ends in root-disk destruction, so it must
// not pass as universally compatible. An empty value fails open like a missing
// architecture: the provider surfaces images without the virtualization
// property (out-of-band Glance uploads, images predating the label) as "", and
// absence of evidence is not evidence of incompatibility.
func validateVirtualization(imageVirtualization ImageVirtualization, flavorBaremetal bool) error {
	switch imageVirtualization {
	case "":
	case Baremetal:
		if !flavorBaremetal {
			return &ImageFlavorMismatchError{Reason: "image virtualization is not compatible with the flavor"}
		}
	case Virtualized:
		if flavorBaremetal {
			return &ImageFlavorMismatchError{Reason: "image virtualization is not compatible with the flavor"}
		}
	case Any:
	default:
		return &ImageFlavorMismatchError{Reason: "image virtualization type is not recognized"}
	}

	return nil
}

func architectureCompatible(imageArchitecture, flavorArchitecture Architecture) bool {
	// Deliberately fail open on missing metadata: absence of an architecture is
	// absence of evidence (legitimate for existing images and flavors), unlike an
	// unrecognized virtualization value which is positive evidence of skew.
	if imageArchitecture == "" || flavorArchitecture == "" {
		return true
	}

	return imageArchitecture == flavorArchitecture
}

// ValidateImageFlavorCompatibility enforces the flavor-dependent image checks:
// CPU architecture, root-disk capacity, and virtualization type. It returns an
// *ImageFlavorMismatchError on a mismatch.
func ValidateImageFlavorCompatibility(image *Image, flavor *Flavor) error {
	if !architectureCompatible(image.Architecture, flavor.Architecture) {
		return &ImageFlavorMismatchError{Reason: "image architecture is not compatible with the flavor"}
	}

	if flavor.Disk != nil && flavor.Disk.ScaledValue(resource.Giga) < int64(image.SizeGiB) {
		return &ImageFlavorMismatchError{Reason: "flavor disk is too small for the image"}
	}

	return validateVirtualization(image.Virtualization, flavor.Baremetal)
}
