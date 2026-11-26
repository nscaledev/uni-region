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

package volume_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreclient "github.com/unikorn-cloud/core/pkg/client"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	volume "github.com/unikorn-cloud/region/pkg/provisioners/managers/volume"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	claimServerA = "11111111-1111-4111-8111-1111111111a1"
	claimServerB = "11111111-1111-4111-8111-1111111111b2"
)

func claimEpoch() time.Time {
	return time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)
}

// askingServer returns a Server created at claimEpoch+age that asks for the Volumes.
func askingServer(name string, age time.Duration, volumeIDs ...string) *unikornv1.Server {
	server := testServer(false)
	server.Name = name
	server.CreationTimestamp = metav1.NewTime(claimEpoch().Add(age))

	for _, id := range volumeIDs {
		server.Spec.Volumes = append(server.Spec.Volumes, unikornv1.ServerVolumeSpec{ID: id})
	}

	return server
}

func claimedBy(resource *unikornv1.Volume, serverID string) *unikornv1.Volume {
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: serverID}

	return resource
}

func TestProvisionGrantsClaimToOldestAsker(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		servers []*unikornv1.Server
		want    string
	}{
		"oldest wins over a younger one": {
			servers: []*unikornv1.Server{
				askingServer(claimServerA, time.Hour, testVolumeID),
				askingServer(claimServerB, 0, testVolumeID),
			},
			want: claimServerB,
		},
		"tie is broken by name": {
			servers: []*unikornv1.Server{
				askingServer(claimServerB, 0, testVolumeID),
				askingServer(claimServerA, 0, testVolumeID),
			},
			want: claimServerA,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider, providerSet := volumeMocks(t)
			resource := testVolume(false)
			objects := []client.Object{resource, testIdentity(true)}

			for _, server := range test.servers {
				objects = append(objects, server)
			}

			providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

			ctx := controllerContext(t, objects...)
			require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), provisioners.ErrYield)

			stored := storedVolume(ctx, t)
			require.NotNil(t, stored.Spec.ClaimRef)
			require.Equal(t, test.want, stored.Spec.ClaimRef.ID)
		})
	}
}

func storedVolume(ctx context.Context, t *testing.T) *unikornv1.Volume {
	t.Helper()

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	stored := &unikornv1.Volume{}
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testVolumeID}, stored))

	return stored
}

// A holder the fresh lookup finds in Nova keeps the claim against an older
// asker, whether or not the volume is attached yet.
func TestProvisionHolderNovaHasKeepsClaimAgainstOlderAsker(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := claimedBy(testVolume(false), claimServerB)
	older := askingServer(claimServerA, 0, testVolumeID)
	holder := askingServer(claimServerB, time.Hour, testVolumeID)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().ServerExists(gomock.Any(), identityNamed(), serverNamedID(claimServerB)).Return(true, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	ctx := controllerContext(t, resource, testIdentity(true), older, holder)
	require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), provisioners.ErrYield)
	require.Equal(t, claimServerB, storedVolume(ctx, t).Spec.ClaimRef.ID)
}

// A holder the fresh lookup says Nova does not have loses the claim to an older
// asker, but only after the detach is confirmed, even if its volume reads
// attached.
func TestProvisionHolderNovaLacksYieldsClaimToOlderAsker(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := claimedBy(testVolume(false), claimServerB)
	resource.Status.AttachedAt = &metav1.Time{Time: claimEpoch()}
	older := askingServer(claimServerA, 0, testVolumeID)
	holder := askingServer(claimServerB, time.Hour, testVolumeID)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(2)
	provider.EXPECT().ServerExists(gomock.Any(), identityNamed(), serverNamedID(claimServerB)).Return(false, nil).Times(2)
	gomock.InOrder(
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamedID(claimServerB), resource).Return(provisioners.ErrYield),
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamedID(claimServerB), resource).Return(nil),
	)

	ctx := controllerContext(t, resource, testIdentity(true), older, holder)
	provisioner := volume.NewForTest(resource, providerSet, nil)

	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Equal(t, claimServerB, storedVolume(ctx, t).Spec.ClaimRef.ID, "the claim stays until the detach is confirmed")

	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, storedVolume(ctx, t).Spec.ClaimRef)

	// The next pass grants it.
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), gomock.Any()).Return(nil).AnyTimes()
	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	require.ErrorIs(t, volume.NewForTest(storedVolume(ctx, t), providerSet, nil).Provision(ctx), provisioners.ErrYield)
	require.Equal(t, claimServerA, storedVolume(ctx, t).Spec.ClaimRef.ID)
}

// A lookup that fails settles nothing: the error is returned and the claim is
// untouched, with no detach.
var errLookup = errors.New("nova is down")

func TestProvisionHolderLookupErrorKeepsClaim(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := claimedBy(testVolume(false), claimServerB)
	older := askingServer(claimServerA, 0, testVolumeID)
	holder := askingServer(claimServerB, time.Hour, testVolumeID)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().ServerExists(gomock.Any(), identityNamed(), serverNamedID(claimServerB)).Return(false, errLookup)

	ctx := controllerContext(t, resource, testIdentity(true), older, holder)
	require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), errLookup)
	require.Equal(t, claimServerB, storedVolume(ctx, t).Spec.ClaimRef.ID)
}

// A server being deleted is never an asker: it neither takes the claim from the
// holder nor gets a waiting row, so the holder is not looked up at all.
func TestProvisionDeletingServerIsNeverAnAsker(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := claimedBy(testVolume(false), claimServerB)
	deleting := askingServer(claimServerA, 0, testVolumeID)
	deleting.DeletionTimestamp = &metav1.Time{Time: claimEpoch()}
	deleting.Finalizers = []string{"example.unikorn-cloud.org/keep"}
	holder := askingServer(claimServerB, time.Hour, testVolumeID)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	ctx := controllerContext(t, resource, testIdentity(true), deleting, holder)
	require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), provisioners.ErrYield)
	require.Equal(t, claimServerB, storedVolume(ctx, t).Spec.ClaimRef.ID)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	stored := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: claimServerA}, stored))
	require.Empty(t, stored.Status.Volumes)
}

// A holder that has stopped asking keeps its row while it detaches: the row is
// the only report of the detach, and its removal is the detach's to confirm, not
// the waiting rows' sweep.
func TestProvisionStoppedAskingHolderKeepsItsRowWhileDetaching(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := claimedBy(testVolume(false), claimServerA)
	holder := askingServer(claimServerA, 0)
	holder.Status.Volumes = []unikornv1.ServerVolumeStatus{{
		ID:                 testVolumeID,
		ProvisioningStatus: unikornv1.AttachmentProvisioned,
		Message:            "attached",
	}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamedID(claimServerA), resource).Return(provisioners.ErrYield)

	ctx := controllerContext(t, resource, testIdentity(true), holder)
	require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), provisioners.ErrYield)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	stored := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: claimServerA}, stored))
	require.Equal(t, []unikornv1.ServerVolumeStatus{{
		ID:                 testVolumeID,
		ProvisioningStatus: unikornv1.AttachmentDeprovisioning,
		Message:            "detaching volume attachment",
	}}, stored.Status.Volumes)
}

// Two servers wanting the same two volumes in opposite orders must not each end
// up holding one: the older ends up with both.
func TestProvisionOppositeOrderServersEndWithOneHolder(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	first := testVolume(false)
	second := testVolume(false)
	second.Name = testVolumeID2

	older := askingServer(claimServerA, 0, testVolumeID, testVolumeID2)
	younger := askingServer(claimServerB, time.Hour, testVolumeID2, testVolumeID)

	// Each server holds the volume it asked for first.
	claimedBy(first, claimServerB)
	claimedBy(second, claimServerA)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).AnyTimes()
	provider.EXPECT().ServerExists(gomock.Any(), identityNamed(), gomock.Any()).Return(false, nil).AnyTimes()
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), gomock.Any()).Return(nil).AnyTimes()
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	ctx := controllerContext(t, first, second, testIdentity(true), older, younger)
	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	for range 6 {
		for _, id := range []string{testVolumeID, testVolumeID2} {
			current := &unikornv1.Volume{}
			require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: id}, current))

			err := volume.NewForTest(current, providerSet, nil).Provision(ctx)
			require.True(t, err == nil || errors.Is(err, provisioners.ErrYield) || errors.Is(err, provisioners.ErrRecheck), "unexpected error: %v", err)
		}
	}

	for _, id := range []string{testVolumeID, testVolumeID2} {
		current := &unikornv1.Volume{}
		require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: id}, current))
		require.NotNil(t, current.Spec.ClaimRef)
		require.Equal(t, claimServerA, current.Spec.ClaimRef.ID, "volume %s", id)
	}
}

func TestProvisionNeverClaimsDeletingVolume(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	now := metav1.Now()
	resource.DeletionTimestamp = &now
	resource.Finalizers = []string{"example.unikorn-cloud.org/keep"}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), gomock.Any()).Return(nil).AnyTimes()

	ctx := controllerContext(t, resource, testIdentity(true), askingServer(claimServerA, 0, testVolumeID))
	_ = volume.NewForTest(resource, providerSet, nil).Provision(ctx)

	require.Nil(t, storedVolume(ctx, t).Spec.ClaimRef)
}

// Granting must not read the asker's condition: a Server that is Errored (or
// waiting on this very Volume) still gets the grant, or it could never recover.
func TestProvisionGrantsClaimToErroredAsker(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	server := askingServer(claimServerA, 0, testVolumeID)
	server.SetProvisioningCondition(corev1.ConditionFalse, unikornv1core.ConditionReasonDependencyNotFound, "gone")

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	ctx := controllerContext(t, resource, testIdentity(true), server)
	require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), provisioners.ErrYield)
	require.Equal(t, claimServerA, storedVolume(ctx, t).Spec.ClaimRef.ID)
}

func TestProvisionWritesWaitingRowForNonHolderAsker(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := claimedBy(testVolume(false), claimServerA)
	holder := askingServer(claimServerA, 0, testVolumeID)
	waiter := askingServer(claimServerB, time.Hour, testVolumeID)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(2)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), gomock.Any()).Return(nil).Times(2)

	ctx := controllerContext(t, resource, testIdentity(true), holder, waiter)
	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	require.ErrorIs(t, volume.NewForTest(resource, providerSet, nil).Provision(ctx), provisioners.ErrYield)

	stored := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: claimServerB}, stored))
	require.Equal(t, []unikornv1.ServerVolumeStatus{{
		ID:                 testVolumeID,
		ProvisioningStatus: unikornv1.AttachmentProvisioning,
		Message:            "volume " + testVolumeID + " is held by another server",
	}}, stored.Status.Volumes)

	// The waiter stops asking: its row goes.
	stored.Spec.Volumes = nil
	require.NoError(t, cli.Update(ctx, stored))

	require.ErrorIs(t, volume.NewForTest(storedVolume(ctx, t), providerSet, nil).Provision(ctx), provisioners.ErrYield)

	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: claimServerB}, stored))
	require.Empty(t, stored.Status.Volumes)
}
