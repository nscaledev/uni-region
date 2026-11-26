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

package types_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/ids/idstest"
	"github.com/unikorn-cloud/region/pkg/providers/types"
	"github.com/unikorn-cloud/region/pkg/providers/types/mock"

	"k8s.io/apimachinery/pkg/api/resource"
)

// TestCheckServerImageFlavorNoLongerOffered pins that a flavor the region no
// longer offers skips the fit check, as the update API does, while an offered
// flavor the image does not fit is user action required.
func TestCheckServerImageFlavorNoLongerOffered(t *testing.T) {
	t.Parallel()

	const flavorID = "33333333-3333-4333-a333-333333333333"

	// 80GiB image: it fits no 40GB flavor.
	image := &types.Image{Status: types.ImageStatusReady, SizeGiB: 80}

	testCases := map[string]struct {
		flavors types.FlavorList
		wantErr bool
	}{
		"flavor no longer offered skips the fit check": {flavors: types.FlavorList{}},
		"offered flavor that is too small is refused": {
			flavors: types.FlavorList{{ID: flavorID, Disk: resource.NewScaledQuantity(40, resource.Giga)}},
			wantErr: true,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider := mock.NewMockProvider(gomock.NewController(t))
			provider.EXPECT().GetImageUncached(gomock.Any(), gomock.Any(), gomock.Any()).Return(image, nil)
			provider.EXPECT().Flavors(gomock.Any()).Return(tc.flavors, nil)

			server := &unikornv1.Server{}
			server.Labels = map[string]string{coreconstants.OrganizationLabel: "d47ac10b-58cc-4372-a567-0e02b2c3d479"}
			server.Spec.Image = &unikornv1.ServerImage{ID: idstest.MustParseImageID("22222222-2222-4222-a222-222222222222")}
			server.Spec.FlavorID = idstest.MustParseFlavorID(flavorID)

			err := types.CheckServerImage(t.Context(), provider, server)

			if tc.wantErr {
				require.ErrorIs(t, err, provisioners.ErrUserActionRequired)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestCheckServerImageGone pins that an image the image service no longer
// answers for, or that the client filters out as unusable (both reported not
// found), is terminal, and that the message does not claim it does not exist.
func TestCheckServerImageGone(t *testing.T) {
	t.Parallel()

	const imageID = "22222222-2222-4222-a222-222222222222"

	provider := mock.NewMockProvider(gomock.NewController(t))
	provider.EXPECT().GetImageUncached(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, fmt.Errorf("%w: image not valid", coreerrors.ErrResourceNotFound))

	server := &unikornv1.Server{}
	server.Labels = map[string]string{coreconstants.OrganizationLabel: "d47ac10b-58cc-4372-a567-0e02b2c3d479"}
	server.Spec.Image = &unikornv1.ServerImage{ID: idstest.MustParseImageID(imageID)}

	err := types.CheckServerImage(t.Context(), provider, server)

	var perr *provisioners.Error

	require.ErrorAs(t, err, &perr)
	require.ErrorIs(t, err, provisioners.ErrTerminal)
	require.Equal(t, unikornv1core.ConditionReasonDependencyNotFound, perr.Reason())
	require.Contains(t, perr.Message(), "image "+imageID+" is not available")
	require.NotContains(t, perr.Message(), "does not exist")
}

// TestCheckServerImageFailed pins that a Failed image needs the user, not a wait.
func TestCheckServerImageFailed(t *testing.T) {
	t.Parallel()

	provider := mock.NewMockProvider(gomock.NewController(t))
	provider.EXPECT().GetImageUncached(gomock.Any(), gomock.Any(), gomock.Any()).Return(&types.Image{Status: types.ImageStatusFailed}, nil)

	server := &unikornv1.Server{}
	server.Labels = map[string]string{coreconstants.OrganizationLabel: "d47ac10b-58cc-4372-a567-0e02b2c3d479"}
	server.Spec.Image = &unikornv1.ServerImage{ID: idstest.MustParseImageID("22222222-2222-4222-a222-222222222222")}

	require.ErrorIs(t, types.CheckServerImage(t.Context(), provider, server), provisioners.ErrUserActionRequired)
}
