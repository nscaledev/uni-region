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
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/stretchr/testify/require"

	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/region/pkg/ids/idstest"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack"
)

var errGlanceDown = errors.New("test error")

type fakeImageGetter struct {
	image *images.Image
	err   error
}

func (f fakeImageGetter) GetImage(context.Context, string) (*images.Image, error) {
	return f.image, f.err
}

// TestGetImageUncachedMapsGoneToNotFound pins that both Glance's raw 404 and the
// image client's own ErrResourceNotFound mean the image is gone, and that other
// failures are not mistaken for it.
func TestGetImageUncachedMapsGoneToNotFound(t *testing.T) {
	t.Parallel()

	organizationID := identityids.MustParseOrganizationID("d47ac10b-58cc-4372-a567-0e02b2c3d479")
	imageID := idstest.MustParseImageID("11111111-1111-4111-a111-111111111111")
	boom := fmt.Errorf("%w: glance is down", errGlanceDown)

	testCases := map[string]struct {
		err          error
		wantNotFound bool
	}{
		"glance 404":          {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusNotFound}, wantNotFound: true},
		"client not found":    {err: fmt.Errorf("%w: image not valid", coreerrors.ErrResourceNotFound), wantNotFound: true},
		"other error passes":  {err: boom},
		"glance 500 not gone": {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusInternalServerError}},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := openstack.GetImageUncachedForTest(t.Context(), fakeImageGetter{err: tc.err}, organizationID, imageID)
			require.Error(t, err)
			require.Equal(t, tc.wantNotFound, errors.Is(err, coreerrors.ErrResourceNotFound))
		})
	}
}

// TestGetImageUncachedHidesOtherOrganizationsImage pins that the direct read
// keeps the cached read's visibility rule: another organization's image is not found.
func TestGetImageUncachedHidesOtherOrganizationsImage(t *testing.T) {
	t.Parallel()

	organizationID := identityids.MustParseOrganizationID("d47ac10b-58cc-4372-a567-0e02b2c3d479")
	imageID := idstest.MustParseImageID("11111111-1111-4111-a111-111111111111")

	other := fakeImageGetter{image: &images.Image{
		ID:         imageID.String(),
		Properties: map[string]any{"unikorn:organization:id": "a47ac10b-58cc-4372-a567-0e02b2c3d479"},
	}}

	_, err := openstack.GetImageUncachedForTest(t.Context(), other, organizationID, imageID)
	require.ErrorIs(t, err, coreerrors.ErrResourceNotFound)
}
