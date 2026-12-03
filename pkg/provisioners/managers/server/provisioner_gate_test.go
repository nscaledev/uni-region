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

package server_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/ids/idstest"
	"github.com/unikorn-cloud/region/pkg/providers/types"
	providermock "github.com/unikorn-cloud/region/pkg/providers/types/mock"
	serverprovisioner "github.com/unikorn-cloud/region/pkg/provisioners/managers/server"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// networkWithAvailable returns a named Network carrying the given Available
// condition, or no condition at all when reason is empty.
func networkWithAvailable(reason unikornv1core.ProvisioningConditionReason, status corev1.ConditionStatus) *regionv1.Network {
	network := &regionv1.Network{}
	network.Name = "dep-1"

	if reason != "" {
		network.SetProvisioningCondition(status, reason, "")
	}

	return network
}

// TestClassifyDependency pins how the dependency gate maps a dependency's
// Available condition onto a provisioning disposition: provisioned is ready,
// errored yields DependencyFailed, everything else (including an absent
// condition) yields DependencyNotReady. All non-ready cases yield rather than
// park — the dependency may still recover.
func TestClassifyDependency(t *testing.T) {
	t.Parallel()

	cli := retryClient(t)

	testCases := map[string]struct {
		network    *regionv1.Network
		wantErr    bool
		wantReason unikornv1core.ProvisioningConditionReason
	}{
		"provisioned is ready": {
			network: networkWithAvailable(unikornv1core.ConditionReasonProvisioned, corev1.ConditionTrue),
			wantErr: false,
		},
		"errored yields DependencyFailed": {
			network:    networkWithAvailable(unikornv1core.ConditionReasonErrored, corev1.ConditionFalse),
			wantErr:    true,
			wantReason: unikornv1core.ConditionReasonDependencyFailed,
		},
		"provisioning yields DependencyNotReady": {
			network:    networkWithAvailable(unikornv1core.ConditionReasonProvisioning, corev1.ConditionFalse),
			wantErr:    true,
			wantReason: unikornv1core.ConditionReasonDependencyNotReady,
		},
		"absent condition yields DependencyNotReady": {
			network:    networkWithAvailable("", corev1.ConditionFalse),
			wantErr:    true,
			wantReason: unikornv1core.ConditionReasonDependencyNotReady,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := serverprovisioner.ClassifyDependencyForTest(cli, tc.network)

			if !tc.wantErr {
				require.NoError(t, err)

				return
			}

			var perr *provisioners.Error

			require.ErrorAs(t, err, &perr)
			require.Equal(t, tc.wantReason, perr.Reason())
			require.False(t, provisioners.IsTerminal(err), "a dependency wait yields, it must not park")
		})
	}
}

// TestBlockUntilResourceReadyNotFound pins that a referenced dependency that does
// not exist is TERMINAL (DependencyNotFound): a finalized-but-gone reference is a
// consistency violation, not a transient wait, so it parks rather than yields.
func TestBlockUntilResourceReadyNotFound(t *testing.T) {
	t.Parallel()

	cli := retryClient(t)

	server := &regionv1.Server{}
	server.Namespace = "default"

	err := serverprovisioner.BlockUntilResourceReadyForTest(t.Context(), server, cli, "ghost-network", &regionv1.Network{})

	var perr *provisioners.Error

	require.ErrorAs(t, err, &perr)
	require.Equal(t, unikornv1core.ConditionReasonDependencyNotFound, perr.Reason())
	require.True(t, provisioners.IsTerminal(err), "a missing referenced dependency is terminal")
}

// TestCheckCreatePreconditionsGateYieldIsTyped pins the provider-create-gate
// wait as a typed yield carrying the gate names.
//
// WHY: the gate is satisfied by a separate service, so a server can legitimately
// wait here for a long time, and a bare sentinel would make that wait
// indistinguishable from every other one in this function. The message is asserted
// as well as the reason, because the outstanding gate name is the diagnostic
// value.
func TestCheckCreatePreconditionsGateYieldIsTyped(t *testing.T) {
	t.Parallel()

	cli := retryClient(t)

	identity := &regionv1.Identity{}
	identity.Name = "identity-1"
	identity.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "")

	newServer := func(gateStatus corev1.ConditionStatus, write bool) *regionv1.Server {
		server := &regionv1.Server{}
		server.Name = "server-1"
		server.Spec.ProviderCreateGates = []regionv1.ServerProviderCreateGate{
			{ConditionType: "fabric.unikorn-cloud.org/partition-ready"},
		}

		if write {
			server.ProviderCreateGateStatusWrite("fabric.unikorn-cloud.org/partition-ready",
				gateStatus, "actor", "Reason", "message", nil)
		}

		return server
	}

	t.Run("UnwrittenGateYieldsTypedAndNamesTheGate", func(t *testing.T) {
		t.Parallel()

		err := serverprovisioner.CheckCreatePreconditionsForTest(t.Context(), newServer("", false), cli, providermock.NewMockProvider(gomock.NewController(t)), identity)
		require.Error(t, err)

		var perr *provisioners.Error

		require.ErrorAs(t, err, &perr, "the gate wait must be a typed provisioners.Error, not a bare wrapped ErrYield")
		require.Equal(t, unikornv1core.ConditionReasonDependencyNotReady, perr.Reason())
		require.Contains(t, perr.Message(), "fabric.unikorn-cloud.org/partition-ready",
			"the message must name the outstanding gate")
		require.False(t, provisioners.IsTerminal(err), "an unsatisfied gate yields, it must not park")
	})

	t.Run("FalseGateYieldsTypedAndNamesTheGate", func(t *testing.T) {
		t.Parallel()

		err := serverprovisioner.CheckCreatePreconditionsForTest(t.Context(), newServer(corev1.ConditionFalse, true), cli, providermock.NewMockProvider(gomock.NewController(t)), identity)
		require.Error(t, err)

		var perr *provisioners.Error

		require.ErrorAs(t, err, &perr)
		require.Equal(t, unikornv1core.ConditionReasonDependencyNotReady, perr.Reason())
		require.Contains(t, perr.Message(), "fabric.unikorn-cloud.org/partition-ready")
	})

	t.Run("SatisfiedGatePasses", func(t *testing.T) {
		t.Parallel()

		err := serverprovisioner.CheckCreatePreconditionsForTest(t.Context(), newServer(corev1.ConditionTrue, true), cli, providermock.NewMockProvider(gomock.NewController(t)), identity)
		require.NoError(t, err, "a satisfied gate must not block the create path")
	})
}

const (
	gateOrganizationID = "d47ac10b-58cc-4372-a567-0e02b2c3d479"
	gateImageID        = "11111111-1111-4111-a111-111111111111"
	gateFlavorID       = "22222222-2222-4222-a222-222222222222"
)

// TestCheckCreatePreconditionsImageGate pins how the pre-boot gate reads the
// server's image: Pending and Creating are a Recheck (the poll slot, not a 10s
// Yield), Failed and a fit mismatch need the user to change the spec, a gone
// image is terminal, and a Ready image that fits passes.
func TestCheckCreatePreconditionsImageGate(t *testing.T) {
	t.Parallel()

	cli := retryClient(t)

	identity := &regionv1.Identity{}
	identity.Name = "identity-1"
	identity.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "")

	flavors := types.FlavorList{{
		ID:           gateFlavorID,
		Architecture: types.X86_64,
		Disk:         resource.NewScaledQuantity(40, resource.Giga),
	}}

	testCases := map[string]struct {
		image      *types.Image
		getErr     error
		wantReason unikornv1core.ProvisioningConditionReason
		wantMsg    string
		wantKind   error
	}{
		"ready and fitting passes": {
			image: &types.Image{ID: gateImageID, Status: types.ImageStatusReady, SizeGiB: 10, Architecture: types.X86_64},
		},
		"pending is a recheck": {
			image:      &types.Image{ID: gateImageID, Status: types.ImageStatusPending},
			wantReason: unikornv1core.ConditionReasonDependencyNotReady,
			wantMsg:    gateImageID,
			wantKind:   provisioners.ErrRecheck,
		},
		"creating is a recheck": {
			image:      &types.Image{ID: gateImageID, Status: types.ImageStatusCreating},
			wantReason: unikornv1core.ConditionReasonDependencyNotReady,
			wantMsg:    gateImageID,
			wantKind:   provisioners.ErrRecheck,
		},
		"failed needs user action": {
			image:      &types.Image{ID: gateImageID, Status: types.ImageStatusFailed},
			wantReason: unikornv1core.ConditionReasonErrored,
			wantMsg:    "has failed; select a different image",
			wantKind:   provisioners.ErrUserActionRequired,
		},
		"ready but too big for the flavor needs user action": {
			image:      &types.Image{ID: gateImageID, Status: types.ImageStatusReady, SizeGiB: 80},
			wantReason: unikornv1core.ConditionReasonErrored,
			wantMsg:    "flavor disk is too small for the image",
			wantKind:   provisioners.ErrUserActionRequired,
		},
		"gone is terminal": {
			getErr:     fmt.Errorf("%w: image", coreerrors.ErrResourceNotFound),
			wantReason: unikornv1core.ConditionReasonDependencyNotFound,
			wantMsg:    "is not available",
			wantKind:   provisioners.ErrTerminal,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider := providermock.NewMockProvider(gomock.NewController(t))
			provider.EXPECT().GetImageUncached(gomock.Any(), identityids.MustParseOrganizationID(gateOrganizationID), idstest.MustParseImageID(gateImageID)).
				Return(tc.image, tc.getErr)
			provider.EXPECT().Flavors(gomock.Any()).Return(flavors, nil).AnyTimes()

			server := &regionv1.Server{}
			server.Name = "server-1"
			server.Labels = map[string]string{coreconstants.OrganizationLabel: gateOrganizationID}
			server.Spec.FlavorID = idstest.MustParseFlavorID(gateFlavorID)
			server.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(gateImageID)}

			err := serverprovisioner.CheckCreatePreconditionsForTest(t.Context(), server, cli, provider, identity)

			if tc.wantKind == nil {
				require.NoError(t, err)

				return
			}

			var perr *provisioners.Error

			require.ErrorAs(t, err, &perr)
			require.ErrorIs(t, err, tc.wantKind)
			require.Equal(t, tc.wantReason, perr.Reason())
			require.Contains(t, perr.Message(), tc.wantMsg)
		})
	}
}

// TestCheckCreatePreconditionsVolumeGate pins the volume precondition: a
// Volume claimed by this server passes; one held by another server, or not yet
// claimed is a Yield (the Volume controller claims within seconds); one held by
// another server is a Recheck at the poll slot; one that is gone or being
// deleted never comes back, so it is terminal.
func TestCheckCreatePreconditionsVolumeGate(t *testing.T) {
	t.Parallel()

	const volumeID = "33333333-3333-4333-a333-333333333333"

	identity := &regionv1.Identity{}
	identity.Name = "identity-1"
	identity.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "")

	newVolume := func(claimID string) *regionv1.Volume {
		volume := &regionv1.Volume{}
		volume.Name = volumeID

		if claimID != "" {
			volume.Spec.ClaimRef = &regionv1.VolumeClaimRef{Kind: regionv1.VolumeClaimKindServer, ID: claimID}
		}

		return volume
	}

	deleting := newVolume("server-1")
	now := metav1.Now()
	deleting.DeletionTimestamp = &now
	deleting.Finalizers = []string{"example.unikorn-cloud.org/keep"}

	testCases := map[string]struct {
		volume     *regionv1.Volume
		wantReason unikornv1core.ProvisioningConditionReason
		wantMsg    string
		wantKind   error
		notKind    error
	}{
		"claimed by this server passes": {volume: newVolume("server-1")},
		"claimed by another server is a recheck": {
			volume:     newVolume("server-2"),
			wantReason: unikornv1core.ConditionReasonDependencyNotReady,
			wantMsg:    "volume " + volumeID + " is held by another server",
			wantKind:   provisioners.ErrRecheck,
		},
		"unclaimed is a yield": {
			volume:     newVolume(""),
			wantReason: unikornv1core.ConditionReasonDependencyNotReady,
			wantMsg:    "waiting for volume " + volumeID + " to be claimed",
			wantKind:   provisioners.ErrYield,
			notKind:    provisioners.ErrRecheck,
		},
		"gone is terminal": {
			wantReason: unikornv1core.ConditionReasonDependencyNotFound,
			wantKind:   provisioners.ErrTerminal,
		},
		"being deleted is terminal": {
			volume:     deleting,
			wantReason: unikornv1core.ConditionReasonDependencyNotFound,
			wantKind:   provisioners.ErrTerminal,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			objects := []client.Object{}

			if tc.volume != nil {
				tc.volume.Namespace = "default"
				objects = append(objects, tc.volume)
			}

			server := &regionv1.Server{}
			server.Name = "server-1"
			server.Namespace = "default"
			server.Spec.Volumes = []regionv1.ServerVolumeSpec{{ID: volumeID}}

			err := serverprovisioner.CheckCreatePreconditionsForTest(t.Context(), server, retryClient(t, objects...), providermock.NewMockProvider(gomock.NewController(t)), identity)

			if tc.wantKind == nil {
				require.NoError(t, err)

				return
			}

			var perr *provisioners.Error

			require.ErrorAs(t, err, &perr)
			require.ErrorIs(t, err, tc.wantKind)
			require.Equal(t, tc.wantReason, perr.Reason())
			require.Contains(t, perr.Message(), tc.wantMsg)

			if tc.notKind != nil {
				require.NotErrorIs(t, err, tc.notKind)
			}
		})
	}
}
