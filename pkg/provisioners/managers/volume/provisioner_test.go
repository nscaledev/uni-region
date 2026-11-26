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
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreclient "github.com/unikorn-cloud/core/pkg/client"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	identityapi "github.com/unikorn-cloud/identity/pkg/openapi"
	identitymock "github.com/unikorn-cloud/identity/pkg/openapi/mock"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	"github.com/unikorn-cloud/region/pkg/providers"
	mockproviders "github.com/unikorn-cloud/region/pkg/providers/mock"
	providertypes "github.com/unikorn-cloud/region/pkg/providers/types"
	mocktypes "github.com/unikorn-cloud/region/pkg/providers/types/mock"
	volume "github.com/unikorn-cloud/region/pkg/provisioners/managers/volume"

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	testNamespace    = "test-ns"
	testRegionID     = "region-1"
	testIdentityID   = "identity-1"
	testVolumeID     = "11111111-1111-4111-8111-111111111111"
	testOrganization = "00000000-0000-4000-8000-000000000001"
	testProject      = "00000000-0000-4000-8000-000000000002"
	testAllocationID = "00000000-0000-4000-8000-000000000003"
	testServerID     = "11111111-1111-4111-8111-111111111112"
	testOldServerID  = "11111111-1111-4111-8111-111111111113"
	testVolumeID2    = "11111111-1111-4111-8111-111111111114"
)

var (
	errProviderCreate   = errors.New("provider create failed")
	errProviderAttach   = errors.New("provider attach failed")
	errProviderDelete   = errors.New("provider delete failed")
	errProviderLookup   = errors.New("provider lookup failed")
	errAllocationDelete = errors.New("allocation delete failed")
	errStatusConflict   = errors.New("concurrent status update")
)

type conflictOnceClient struct {
	client.Client

	onConflict func(context.Context) error
	conflicted bool
}

type conflictOnceStatusWriter struct {
	client.SubResourceWriter

	client *conflictOnceClient
}

type conflictOnceVolumeUpdateClient struct {
	client.Client

	onConflict func(context.Context) error
	conflicted bool
}

func (c *conflictOnceClient) Status() client.SubResourceWriter {
	return &conflictOnceStatusWriter{
		SubResourceWriter: c.Client.Status(),
		client:            c,
	}
}

func (w *conflictOnceStatusWriter) Update(ctx context.Context, object client.Object, options ...client.SubResourceUpdateOption) error {
	if w.client.conflicted {
		return w.SubResourceWriter.Update(ctx, object, options...)
	}

	w.client.conflicted = true
	if err := w.client.onConflict(ctx); err != nil {
		return err
	}

	return kerrors.NewConflict(unikornv1.Resource("servers"), object.GetName(), errStatusConflict)
}

func (c *conflictOnceVolumeUpdateClient) Update(ctx context.Context, object client.Object, options ...client.UpdateOption) error {
	if _, ok := object.(*unikornv1.Volume); !ok || c.conflicted {
		return c.Client.Update(ctx, object, options...)
	}

	c.conflicted = true
	if err := c.onConflict(ctx); err != nil {
		return err
	}

	return kerrors.NewConflict(unikornv1.Resource("volumes"), object.GetName(), errStatusConflict)
}

func testVolume(withAllocation bool) *unikornv1.Volume {
	resource := &unikornv1.Volume{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testVolumeID,
			Namespace: testNamespace,
			Labels: map[string]string{
				constants.RegionLabel:           testRegionID,
				constants.IdentityLabel:         testIdentityID,
				coreconstants.OrganizationLabel: testOrganization,
				coreconstants.ProjectLabel:      testProject,
			},
		},
	}

	if withAllocation {
		resource.Annotations = map[string]string{
			coreconstants.AllocationAnnotation: testAllocationID,
		}
	}

	return resource
}

func testIdentity(ready bool) *unikornv1.Identity {
	identity := &unikornv1.Identity{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testIdentityID,
			Namespace: testNamespace,
		},
	}

	if ready {
		identity.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "")
	}

	return identity
}

func testServer(ready bool) *unikornv1.Server {
	server := &unikornv1.Server{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testServerID,
			Namespace: testNamespace,
		},
	}

	if ready {
		server.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "")
	}

	return server
}

func controllerContext(t *testing.T, objects ...client.Object) context.Context {
	t.Helper()

	cli := volumeTestClientBuilder(t, objects...).WithStatusSubresource(&unikornv1.Server{}, &unikornv1.Volume{}).Build()

	return coreclient.NewContext(t.Context(), cli)
}

func volumeTestClientBuilder(t *testing.T, objects ...client.Object) *fake.ClientBuilder {
	t.Helper()

	scheme, err := coreclient.NewScheme(unikornv1.AddToScheme)
	require.NoError(t, err)

	restMapper := apimeta.NewDefaultRESTMapper([]schema.GroupVersion{unikornv1.SchemeGroupVersion})
	restMapper.Add(unikornv1.SchemeGroupVersion.WithKind("Server"), apimeta.RESTScopeNamespace)
	restMapper.Add(unikornv1.SchemeGroupVersion.WithKind("Volume"), apimeta.RESTScopeNamespace)

	return fake.NewClientBuilder().WithScheme(scheme).WithRESTMapper(restMapper).WithObjects(objects...).
		WithIndex(&unikornv1.Server{}, volume.ServerVolumeIndex, volume.ServerVolumeIndexFunc)
}

func volumeMocks(t *testing.T) (*mocktypes.MockProvider, *mockproviders.MockProviders) {
	t.Helper()

	ctrl := gomock.NewController(t)
	provider := mocktypes.NewMockProvider(ctrl)
	providerSet := mockproviders.NewMockProviders(ctrl)

	return provider, providerSet
}

func identityNamed() gomock.Matcher {
	return gomock.Cond(func(identity *unikornv1.Identity) bool {
		return identity != nil && identity.Name == testIdentityID
	})
}

func serverNamed() gomock.Matcher {
	return serverNamedID(testServerID)
}

func serverNamedID(id string) gomock.Matcher {
	return gomock.Cond(func(server *unikornv1.Server) bool { return server != nil && server.Name == id })
}

func expectAllocationDelete(mockIdentity *identitymock.MockClientWithResponsesInterface, status int) *gomock.Call {
	return mockIdentity.EXPECT().
		DeleteApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsAllocationIDWithResponse(
			gomock.Any(),
			identityids.MustParseOrganizationID(testOrganization),
			identityids.MustParseProjectID(testProject),
			identityids.MustParseAllocationID(testAllocationID),
		).
		Return(&identityapi.DeleteApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsAllocationIDResponse{
			HTTPResponse: &http.Response{StatusCode: status},
		}, nil)
}

func TestProvisionCreatesVolume(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	require.NoError(t, provisioner.Provision(controllerContext(t, resource, identity)))
}

func TestProvisionClearsStaleAttachmentTimeWithoutClaim(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity)
	require.NoError(t, provisioner.Provision(ctx))
	require.Nil(t, resource.Status.AttachedAt)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)
	require.NoError(t, cli.Status().Update(ctx, resource))

	stored := &unikornv1.Volume{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(resource), stored))
	require.Nil(t, stored.Status.AttachedAt)
}

func TestProvisionAttachesClaimedVolumeToReadyServer(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}
	device := "/dev/vdb"

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).DoAndReturn(
			func(_ context.Context, _ *unikornv1.Identity, server *unikornv1.Server, _ *unikornv1.Volume) (*providertypes.ServerVolumeAttachment, error) {
				require.Contains(t, server.Finalizers, "volumes.region.unikorn-cloud.org/"+testVolumeID)

				return &providertypes.ServerVolumeAttachment{Device: &device}, nil
			},
		),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.NoError(t, provisioner.Provision(ctx))
	cli, err := coreclient.FromContext(ctx)

	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}

	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testServerID}, updatedServer))
	require.Equal(t, []unikornv1.ServerVolumeStatus{{
		ID:                 testVolumeID,
		ProvisioningStatus: unikornv1.AttachmentProvisioned,
		Device:             &device,
	}}, updatedServer.Status.Volumes)
	require.Contains(t, updatedServer.Finalizers, "volumes.region.unikorn-cloud.org/"+testVolumeID)
	require.NotNil(t, resource.Status.AttachedAt)
}

func TestProvisionRetainsClaimUntilAttachmentConverges(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(2)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, provisioners.ErrYield),
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, provisioners.ErrYield),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.NotNil(t, resource.Spec.ClaimRef)
	require.Nil(t, resource.Status.AttachedAt)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.Equal(t, unikornv1.AttachmentProvisioning, updatedServer.Status.Volumes[0].ProvisioningStatus)
	require.Equal(t, "waiting for volume attachment to converge", updatedServer.Status.Volumes[0].Message)
	require.NotEqual(t, "an unexpected error occurred", updatedServer.Status.Volumes[0].Message)
}

// TestProvisionRecheckedAttachmentReportsItsFault pins how a recheck from the
// attachment is projected: as a fault, not progress. A recheck is a yield, but
// showing it as "waiting to converge" would hide a failed Cinder operation
// behind a spinner. The provider reaches this only if Cinder moves between the
// volume's own read and the attachment's, so this drives the provisioner alone.
func TestProvisionRecheckedAttachmentReportsItsFault(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).
			Return(nil, provisioners.Recheck(unikornv1core.ConditionReasonErrored, "an operation on the provider volume failed")),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrRecheck)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.Equal(t, unikornv1.AttachmentErrored, updatedServer.Status.Volumes[0].ProvisioningStatus)
	require.Equal(t, "an operation on the provider volume failed", updatedServer.Status.Volumes[0].Message)
}

// TestProvisionUnreachableAttachmentKeepsItsRow pins that a pass which could
// not reach the cloud leaves the attachment row as it was, by the same test
// core applies to the condition, so the two agree.  It has nothing new to say,
// and writing Errored would flip every attachment in the fleet on a blip.  A 4xx
// is an answer, and is reported.
func TestProvisionUnreachableAttachmentKeepsItsRow(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err  error
		kept bool
	}{
		"unreachable": {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusServiceUnavailable}, kept: true},
		"answer":      {err: gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusBadRequest}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider, providerSet := volumeMocks(t)
			resource := testVolume(false)
			resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
			identity := testIdentity(true)
			server := testServer(true)
			server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}
			server.Status.Volumes = []unikornv1.ServerVolumeStatus{{ID: testVolumeID, ProvisioningStatus: unikornv1.AttachmentProvisioned}}

			providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
			gomock.InOrder(
				provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
				provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, tc.err),
			)

			provisioner := volume.NewForTest(resource, providerSet, nil)
			ctx := controllerContext(t, resource, identity, server)
			require.Error(t, provisioner.Provision(ctx))

			cli, err := coreclient.FromContext(ctx)
			require.NoError(t, err)

			updatedServer := &unikornv1.Server{}
			require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))

			if tc.kept {
				require.Equal(t, server.Status.Volumes, updatedServer.Status.Volumes)
			} else {
				require.Equal(t, unikornv1.AttachmentErrored, updatedServer.Status.Volumes[0].ProvisioningStatus)
			}
		})
	}
}

// TestServerVolumeStatusUpdate pins the in-place update. Order is part of the
// object, so moving an entry is a real write, and the volume controller polls:
// a remove-then-append swapped a two-volume server's list on every pass.
func TestServerVolumeStatusUpdate(t *testing.T) {
	t.Parallel()

	ours := unikornv1.ServerVolumeStatus{ID: "ours", ProvisioningStatus: unikornv1.AttachmentProvisioned}
	theirs := unikornv1.ServerVolumeStatus{ID: "theirs", ProvisioningStatus: unikornv1.AttachmentProvisioned}
	errored := unikornv1.ServerVolumeStatus{ID: "ours", ProvisioningStatus: unikornv1.AttachmentErrored, Message: "m"}

	testCases := map[string]struct {
		volumes []unikornv1.ServerVolumeStatus
		status  *unikornv1.ServerVolumeStatus
		create  bool
		want    []unikornv1.ServerVolumeStatus
		changed bool
	}{
		"unchanged writes nothing": {
			volumes: []unikornv1.ServerVolumeStatus{ours, theirs},
			status:  &ours,
			create:  true,
			want:    []unikornv1.ServerVolumeStatus{ours, theirs},
		},
		"changed stays where it stands": {
			volumes: []unikornv1.ServerVolumeStatus{ours, theirs},
			status:  &errored,
			create:  true,
			want:    []unikornv1.ServerVolumeStatus{errored, theirs},
			changed: true,
		},
		"absent is added when creating": {
			volumes: []unikornv1.ServerVolumeStatus{theirs},
			status:  &ours,
			create:  true,
			want:    []unikornv1.ServerVolumeStatus{theirs, ours},
			changed: true,
		},
		"absent is not added otherwise": {
			volumes: []unikornv1.ServerVolumeStatus{theirs},
			status:  &ours,
			want:    []unikornv1.ServerVolumeStatus{theirs},
		},
		"nil removes": {
			volumes: []unikornv1.ServerVolumeStatus{ours, theirs},
			want:    []unikornv1.ServerVolumeStatus{theirs},
			changed: true,
		},
		"nil on absent writes nothing": {
			volumes: []unikornv1.ServerVolumeStatus{theirs},
			want:    []unikornv1.ServerVolumeStatus{theirs},
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before := slices.Clone(tc.volumes)

			got, changed := volume.ServerVolumeStatusUpdate(tc.volumes, "ours", tc.status, tc.create)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.changed, changed)
			require.Equal(t, before, tc.volumes, "the object as read must not be modified")
		})
	}
}

func TestProvisionStampsAttachmentTimeAfterConvergence(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(3)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, provisioners.ErrYield),
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(&providertypes.ServerVolumeAttachment{}, nil),
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(&providertypes.ServerVolumeAttachment{}, nil),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Status.AttachedAt)
	require.NoError(t, provisioner.Provision(ctx))
	require.NotNil(t, resource.Status.AttachedAt)
	attachedAt := *resource.Status.AttachedAt

	require.NoError(t, provisioner.Provision(ctx))
	require.Equal(t, attachedAt, *resource.Status.AttachedAt)
}

func TestProvisionPreservesConflictingAttachment(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, coreerrors.ErrConflict),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), coreerrors.ErrConflict)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.Equal(t, unikornv1.AttachmentErrored, updatedServer.Status.Volumes[0].ProvisioningStatus)
	require.Equal(t, "volume attachment conflicts with provider state", updatedServer.Status.Volumes[0].Message)
	require.Equal(t, &attachedAt, resource.Status.AttachedAt)
}

func TestProvisionReportsUnexpectedAttachmentError(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, errProviderAttach),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), errProviderAttach)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.Equal(t, unikornv1.AttachmentErrored, updatedServer.Status.Volumes[0].ProvisioningStatus)
	require.Equal(t, "an unexpected error occurred", updatedServer.Status.Volumes[0].Message)
}

func TestProvisionDoesNotProjectAttachmentStatusBeforeVolumeConverges(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(provisioners.ErrYield)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.Empty(t, updatedServer.Status.Volumes)
}

func TestProvisionRetriesServerStatusConflictAndPreservesOtherVolume(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}, {ID: testOldServerID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(&providertypes.ServerVolumeAttachment{}, nil),
	)

	baseClient := volumeTestClientBuilder(t, resource, identity, server).WithStatusSubresource(&unikornv1.Server{}).Build()
	conflictClient := &conflictOnceClient{Client: baseClient}
	conflictClient.onConflict = func(ctx context.Context) error {
		latest := &unikornv1.Server{}
		if err := baseClient.Get(ctx, client.ObjectKeyFromObject(server), latest); err != nil {
			return err
		}

		latest.Status.Volumes = append(latest.Status.Volumes, unikornv1.ServerVolumeStatus{ID: testOldServerID, ProvisioningStatus: unikornv1.AttachmentProvisioned})

		return baseClient.Status().Update(ctx, latest)
	}

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := coreclient.NewContext(t.Context(), conflictClient)
	require.NoError(t, provisioner.Provision(ctx))

	updatedServer := &unikornv1.Server{}
	require.NoError(t, baseClient.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.ElementsMatch(t, []unikornv1.ServerVolumeStatus{
		{ID: testOldServerID, ProvisioningStatus: unikornv1.AttachmentProvisioned},
		{ID: testVolumeID, ProvisioningStatus: unikornv1.AttachmentProvisioned},
	}, updatedServer.Status.Volumes)
}

func TestProvisionDetachesVolumeWhenServerIntentIsRemoved(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)
	server := testServer(true)
	server.Status.Volumes = []unikornv1.ServerVolumeStatus{{ID: testVolumeID, ProvisioningStatus: unikornv1.AttachmentProvisioned}}
	unrelatedServer := testServer(true)
	unrelatedServer.Name = testOldServerID
	unrelatedServer.Status.Volumes = []unikornv1.ServerVolumeStatus{{ID: "other-volume", ProvisioningStatus: unikornv1.AttachmentProvisioned}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(2)
	gomock.InOrder(
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).DoAndReturn(
			func(_ context.Context, _ *unikornv1.Identity, _ *unikornv1.Server, volume *unikornv1.Volume) error {
				require.Equal(t, testServerID, volume.Spec.ClaimRef.ID)

				return provisioners.ErrYield
			},
		),
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).DoAndReturn(
			func(_ context.Context, _ *unikornv1.Identity, _ *unikornv1.Server, volume *unikornv1.Volume) error {
				require.Equal(t, testServerID, volume.Spec.ClaimRef.ID)

				return nil
			},
		),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server, unrelatedServer)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.NotNil(t, resource.Spec.ClaimRef)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Spec.ClaimRef)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	storedUnrelatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(unrelatedServer), storedUnrelatedServer))
	require.Equal(t, unrelatedServer.Status.Volumes, storedUnrelatedServer.Status.Volumes)
}

func TestProvisionDetachesMultipleVolumesWhenServerIntentIsRemoved(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	first := testVolume(false)
	first.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	second := testVolume(false)
	second.Name = testVolumeID2
	second.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	first.Status.AttachedAt = &attachedAt
	second.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)
	server := testServer(true)
	server.Status.Volumes = []unikornv1.ServerVolumeStatus{
		{ID: first.Name, ProvisioningStatus: unikornv1.AttachmentProvisioned},
		{ID: second.Name, ProvisioningStatus: unikornv1.AttachmentProvisioned},
	}
	firstFinalizer := "volumes.region.unikorn-cloud.org/" + first.Name
	secondFinalizer := "volumes.region.unikorn-cloud.org/" + second.Name
	server.Finalizers = []string{"example.unikorn-cloud.org/keep", firstFinalizer, secondFinalizer}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(4)
	gomock.InOrder(
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), first).DoAndReturn(
			func(_ context.Context, _ *unikornv1.Identity, _ *unikornv1.Server, volume *unikornv1.Volume) error {
				require.NotNil(t, volume.Spec.ClaimRef)

				return provisioners.ErrYield
			},
		),
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), second).DoAndReturn(
			func(_ context.Context, _ *unikornv1.Identity, _ *unikornv1.Server, volume *unikornv1.Volume) error {
				require.NotNil(t, volume.Spec.ClaimRef)

				return provisioners.ErrYield
			},
		),
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), first).Return(nil),
		provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), second).Return(nil),
	)

	firstProvisioner := volume.NewForTest(first, providerSet, nil)
	secondProvisioner := volume.NewForTest(second, providerSet, nil)
	ctx := controllerContext(t, first, second, identity, server)

	require.ErrorIs(t, firstProvisioner.Provision(ctx), provisioners.ErrYield)
	require.ErrorIs(t, secondProvisioner.Provision(ctx), provisioners.ErrYield)
	require.NotNil(t, first.Spec.ClaimRef)
	require.NotNil(t, second.Spec.ClaimRef)

	require.ErrorIs(t, firstProvisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, first.Spec.ClaimRef)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.NotContains(t, updatedServer.Finalizers, firstFinalizer)
	require.Contains(t, updatedServer.Finalizers, secondFinalizer)
	require.Contains(t, updatedServer.Finalizers, "example.unikorn-cloud.org/keep")

	require.ErrorIs(t, secondProvisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, second.Spec.ClaimRef)

	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.Empty(t, updatedServer.Status.Volumes)
	require.Equal(t, []string{"example.unikorn-cloud.org/keep"}, updatedServer.Finalizers)
}

func TestProvisionReleasesClaimAndFinalizerWhenServerIsDeletingWithUnreadyIdentity(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(false)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}
	deleting := metav1.Now()
	server.DeletionTimestamp = &deleting
	volumeFinalizer := "volumes.region.unikorn-cloud.org/" + resource.Name
	server.Finalizers = []string{"example.unikorn-cloud.org/keep", volumeFinalizer}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Spec.ClaimRef)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.NotContains(t, updatedServer.Finalizers, volumeFinalizer)
	require.Contains(t, updatedServer.Finalizers, "example.unikorn-cloud.org/keep")
}

func TestProvisionWaitsForClaimedServer(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(false)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	err := provisioner.Provision(ctx)
	require.ErrorIs(t, err, provisioners.ErrYield)
	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testServerID}, updatedServer))
	require.Equal(t, unikornv1.AttachmentProvisioning, updatedServer.Status.Volumes[0].ProvisioningStatus)
}

func TestProvisionReleasesUnattachedClaimWhenServerDoesNotExist(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), nil, resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Spec.ClaimRef)
}

func TestProvisionReleasesAttachedClaimWhenServerNoLongerExists(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Generation = 2
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), nil, resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Spec.ClaimRef)
	require.Nil(t, resource.Status.AttachedAt)
}

func TestProvisionReleasesUnattachedClaimWhenServerDoesNotAsk(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Spec.ClaimRef)
}

func TestProvisionDetachesReferencedClaimBeforeAttachmentWasConfirmed(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	volumeReference := "volumes.region.unikorn-cloud.org/" + testVolumeID
	server.Finalizers = []string{volumeReference}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, resource.Spec.ClaimRef)

	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.NotContains(t, updatedServer.Finalizers, volumeReference)
}

func TestProvisionRetriesClaimReleaseAfterServerReferenceIsRemoved(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)
	server := testServer(true)
	volumeReference := "volumes.region.unikorn-cloud.org/" + testVolumeID
	server.Finalizers = []string{volumeReference}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(2)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil)

	baseClient := volumeTestClientBuilder(t, resource, identity, server).Build()
	conflictClient := &conflictOnceVolumeUpdateClient{Client: baseClient}
	conflictClient.onConflict = func(ctx context.Context) error {
		latest := &unikornv1.Volume{}
		if err := baseClient.Get(ctx, client.ObjectKeyFromObject(resource), latest); err != nil {
			return err
		}

		latest.Generation++

		return baseClient.Update(ctx, latest)
	}

	ctx := coreclient.NewContext(t.Context(), conflictClient)
	provisioner := volume.NewForTest(resource, providerSet, nil)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, baseClient.Get(ctx, client.ObjectKeyFromObject(server), updatedServer))
	require.NotContains(t, updatedServer.Finalizers, volumeReference)

	retryVolume := &unikornv1.Volume{}
	require.NoError(t, baseClient.Get(ctx, client.ObjectKeyFromObject(resource), retryVolume))
	require.NotNil(t, retryVolume.Spec.ClaimRef)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), retryVolume).Return(nil)

	retryProvisioner := volume.NewForTest(retryVolume, providerSet, nil)
	require.ErrorIs(t, retryProvisioner.Provision(ctx), provisioners.ErrYield)
	require.Nil(t, retryVolume.Spec.ClaimRef)
}

func TestProvisionRetainsNewClaimWhenReleasingUnrequestedServerClaimConflicts(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)
	server := testServer(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil)

	baseClient := volumeTestClientBuilder(t, resource, identity, server).Build()
	conflictClient := &conflictOnceVolumeUpdateClient{Client: baseClient}
	conflictClient.onConflict = func(ctx context.Context) error {
		latest := &unikornv1.Volume{}
		if err := baseClient.Get(ctx, client.ObjectKeyFromObject(resource), latest); err != nil {
			return err
		}

		latest.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testOldServerID}

		return baseClient.Update(ctx, latest)
	}

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := coreclient.NewContext(t.Context(), conflictClient)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.NotNil(t, resource.Status.AttachedAt)

	stored := &unikornv1.Volume{}
	require.NoError(t, baseClient.Get(ctx, client.ObjectKeyFromObject(resource), stored))
	require.Equal(t, &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testOldServerID}, stored.Spec.ClaimRef)
}

func TestProvisionDoesNotAdoptConcurrentVolumeUpdateWhenClaimReleaseConflicts(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Generation = 1
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(true)
	server := testServer(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DetachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil)

	baseClient := volumeTestClientBuilder(t, resource, identity, server).Build()
	conflictClient := &conflictOnceVolumeUpdateClient{Client: baseClient}
	conflictClient.onConflict = func(ctx context.Context) error {
		latest := &unikornv1.Volume{}
		if err := baseClient.Get(ctx, client.ObjectKeyFromObject(resource), latest); err != nil {
			return err
		}

		latest.Generation++
		latest.Spec.Pause = true

		return baseClient.Update(ctx, latest)
	}

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := coreclient.NewContext(t.Context(), conflictClient)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	require.EqualValues(t, 1, resource.Generation)
	require.False(t, resource.Spec.Pause)

	stored := &unikornv1.Volume{}
	require.NoError(t, baseClient.Get(ctx, client.ObjectKeyFromObject(resource), stored))
	require.EqualValues(t, 2, stored.Generation)
	require.True(t, stored.Spec.Pause)
	require.NotNil(t, stored.Spec.ClaimRef)
}

// TestProvisionVolumeOnFailedServerIsDependencyFailed pins that a volume whose
// server has failed says so, and waits for the next poll: the server may
// recover, but it is not moving, so retrying every ten seconds only repeats the
// wait.  Attached or not makes no difference.
func TestProvisionVolumeOnFailedServerIsDependencyFailed(t *testing.T) {
	t.Parallel()

	for _, reason := range []unikornv1core.ProvisioningConditionReason{
		unikornv1core.ConditionReasonErrored,
		unikornv1core.ConditionReasonDependencyFailed,
		unikornv1core.ConditionReasonDependencyNotFound,
	} {
		for _, attached := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/attached=%t", reason, attached), func(t *testing.T) {
				t.Parallel()

				provider, providerSet := volumeMocks(t)
				resource := testVolume(false)
				resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}

				if attached {
					resource.Status.AttachedAt = &metav1.Time{}
				}

				identity := testIdentity(true)
				server := testServer(false)
				server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}
				server.SetProvisioningCondition(corev1.ConditionFalse, reason, "server provisioning failed")

				providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
				provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

				provisioner := volume.NewForTest(resource, providerSet, nil)
				ctx := controllerContext(t, resource, identity, server)
				err := provisioner.Provision(ctx)
				require.ErrorIs(t, err, provisioners.ErrRecheck)

				var outcome *provisioners.Error

				require.ErrorAs(t, err, &outcome)
				require.Equal(t, unikornv1core.ConditionReasonDependencyFailed, outcome.Reason())

				cli, err := coreclient.FromContext(ctx)
				require.NoError(t, err)

				updatedServer := &unikornv1.Server{}
				require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testServerID}, updatedServer))
				require.Equal(t, unikornv1.AttachmentErrored, updatedServer.Status.Volumes[0].ProvisioningStatus)
			})
		}
	}
}

// TestProvisionAttachesToBootedServerWhateverItsPass pins that once a server
// has booted, its own pass no longer gates the attachment.  The server is
// polled, so it can show Errored or Provisioning with no spec edit (an image
// gone from Glance, a rebuild in flight) while the attachment is fine; waiting
// on that would rewrite every attached volume's row as failed.  Attaching again
// is safe: an existing attachment is read, not made twice.
func TestProvisionAttachesToBootedServerWhateverItsPass(t *testing.T) {
	t.Parallel()

	for _, reason := range []unikornv1core.ProvisioningConditionReason{
		unikornv1core.ConditionReasonErrored,
		unikornv1core.ConditionReasonProvisioning,
	} {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()

			provider, providerSet := volumeMocks(t)
			resource := testVolume(false)
			resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
			identity := testIdentity(true)
			server := testServer(false)
			server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}
			provisionedAt := metav1.Now()
			server.Status.ProvisionedAt = &provisionedAt
			server.SetProvisioningCondition(corev1.ConditionFalse, reason, "the provider reports the server in an error state")

			providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
			gomock.InOrder(
				provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
				provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(&providertypes.ServerVolumeAttachment{}, nil),
			)

			provisioner := volume.NewForTest(resource, providerSet, nil)
			ctx := controllerContext(t, resource, identity, server)
			require.NoError(t, provisioner.Provision(ctx))

			cli, err := coreclient.FromContext(ctx)
			require.NoError(t, err)

			updatedServer := &unikornv1.Server{}
			require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testServerID}, updatedServer))
			require.Equal(t, unikornv1.AttachmentProvisioned, updatedServer.Status.Volumes[0].ProvisioningStatus)
		})
	}
}

// TestProvisionVolumeOnProvisioningServerYields pins that a server still coming
// up is progress, so the volume retries on the yield timeout, while one waiting
// on its own dependencies is rechecked at the poll slot.
func TestProvisionVolumeOnProvisioningServerYields(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		reason  unikornv1core.ProvisioningConditionReason
		recheck bool
	}{
		{reason: unikornv1core.ConditionReasonProvisioning},
		// Waiting on its own dependencies may be indefinite: the poll slot.
		{reason: unikornv1core.ConditionReasonDependencyNotReady, recheck: true},
	} {
		t.Run(string(tc.reason), func(t *testing.T) {
			t.Parallel()

			provider, providerSet := volumeMocks(t)
			resource := testVolume(false)
			resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
			resource.Status.AttachedAt = &metav1.Time{}
			identity := testIdentity(true)
			server := testServer(false)
			server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}
			server.SetProvisioningCondition(corev1.ConditionFalse, tc.reason, "provisioning")

			providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
			provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

			provisioner := volume.NewForTest(resource, providerSet, nil)
			err := provisioner.Provision(controllerContext(t, resource, identity, server))
			require.ErrorIs(t, err, provisioners.ErrYield)

			if tc.recheck {
				require.ErrorIs(t, err, provisioners.ErrRecheck)
			} else {
				require.NotErrorIs(t, err, provisioners.ErrRecheck)
			}
		})
	}
}

func TestProvisionRetriesAttachment(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.Spec.ClaimRef = &unikornv1.VolumeClaimRef{Kind: unikornv1.VolumeClaimKindServer, ID: testServerID}
	identity := testIdentity(true)
	server := testServer(true)
	server.Spec.Volumes = []unikornv1.ServerVolumeSpec{{ID: testVolumeID}}

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil).Times(2)
	gomock.InOrder(
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(nil, provisioners.ErrYield),
		provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		provider.EXPECT().AttachVolume(gomock.Any(), identityNamed(), serverNamed(), resource).Return(&providertypes.ServerVolumeAttachment{}, nil),
	)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	ctx := controllerContext(t, resource, identity, server)
	require.ErrorIs(t, provisioner.Provision(ctx), provisioners.ErrYield)
	cli, err := coreclient.FromContext(ctx)
	require.NoError(t, err)

	updatedServer := &unikornv1.Server{}
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testServerID}, updatedServer))
	require.Equal(t, unikornv1.AttachmentProvisioning, updatedServer.Status.Volumes[0].ProvisioningStatus)
	require.NoError(t, provisioner.Provision(ctx))
	require.NoError(t, cli.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testServerID}, updatedServer))
	require.Equal(t, unikornv1.AttachmentProvisioned, updatedServer.Status.Volumes[0].ProvisioningStatus)
}

func TestProvisionReconcilesProvisionedVolume(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	resource.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "provisioned")

	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	require.NoError(t, provisioner.Provision(controllerContext(t, resource, identity)))
}

func TestProvisionWaitsForIdentity(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	attachedAt := metav1.Now()
	resource.Status.AttachedAt = &attachedAt
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Provision(controllerContext(t, resource, identity))
	require.ErrorIs(t, err, provisioners.ErrYield)
	require.Nil(t, resource.Status.AttachedAt)
}

func TestProvisionReturnsProviderYield(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(provisioners.ErrYield)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Provision(controllerContext(t, resource, identity))
	require.ErrorIs(t, err, provisioners.ErrYield)
}

func TestProvisionReturnsProviderError(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	identity := testIdentity(true)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().CreateVolume(gomock.Any(), identityNamed(), resource).Return(errProviderCreate)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Provision(controllerContext(t, resource, identity))
	require.ErrorIs(t, err, errProviderCreate)
}

func TestDeprovisionDeletesProviderForUnreadyIdentity(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	require.NoError(t, provisioner.Deprovision(controllerContext(t, resource, identity)))
}

func TestDeprovisionProviderFailurePreservesAllocation(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(true)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(errProviderDelete)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Deprovision(controllerContext(t, resource, identity))
	require.ErrorIs(t, err, errProviderDelete)
	require.Equal(t, testAllocationID, resource.Annotations[coreconstants.AllocationAnnotation])
}

func TestDeprovisionProviderAlreadyAbsentReleasesAllocation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	provider := mocktypes.NewMockProvider(ctrl)
	providerSet := mockproviders.NewMockProviders(ctrl)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	resource := testVolume(true)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		expectAllocationDelete(mockIdentity, http.StatusAccepted),
	)

	provisioner := volume.NewForTest(resource, providerSet, mockIdentity)
	require.NoError(t, provisioner.Deprovision(controllerContext(t, resource, identity)))
}

func TestDeprovisionUnsupportedProviderPreservesAllocation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	providerSet := mockproviders.NewMockProviders(ctrl)
	resource := testVolume(true)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(nil, providers.ErrRegionWrongKind)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Deprovision(controllerContext(t, resource, identity))
	require.ErrorIs(t, err, providers.ErrRegionWrongKind)
	require.Equal(t, testAllocationID, resource.Annotations[coreconstants.AllocationAnnotation])
}

func TestDeprovisionProviderLookupFailurePreservesAllocation(t *testing.T) {
	t.Parallel()

	_, providerSet := volumeMocks(t)
	resource := testVolume(true)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(nil, errProviderLookup)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Deprovision(controllerContext(t, resource, identity))
	require.ErrorIs(t, err, errProviderLookup)
	require.Equal(t, testAllocationID, resource.Annotations[coreconstants.AllocationAnnotation])
}

func TestDeprovisionAllocationAlreadyGone(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	provider := mocktypes.NewMockProvider(ctrl)
	providerSet := mockproviders.NewMockProviders(ctrl)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	resource := testVolume(true)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	gomock.InOrder(
		provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		expectAllocationDelete(mockIdentity, http.StatusNotFound),
	)

	provisioner := volume.NewForTest(resource, providerSet, mockIdentity)
	require.NoError(t, provisioner.Deprovision(controllerContext(t, resource, identity)))
}

func TestDeprovisionMissingAllocationMetadata(t *testing.T) {
	t.Parallel()

	provider, providerSet := volumeMocks(t)
	resource := testVolume(false)
	identity := testIdentity(false)

	providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil)
	provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(nil)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	require.NoError(t, provisioner.Deprovision(controllerContext(t, resource, identity)))
}

func TestDeprovisionMissingIdentityPreservesAllocation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	providerSet := mockproviders.NewMockProviders(ctrl)
	resource := testVolume(true)

	provisioner := volume.NewForTest(resource, providerSet, nil)
	err := provisioner.Deprovision(controllerContext(t, resource))
	require.True(t, kerrors.IsNotFound(err))
	require.Equal(t, testAllocationID, resource.Annotations[coreconstants.AllocationAnnotation])
}

func TestDeprovisionRetriesAllocationCleanupAfterProviderCleanup(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	provider := mocktypes.NewMockProvider(ctrl)
	providerSet := mockproviders.NewMockProviders(ctrl)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	resource := testVolume(true)
	identity := testIdentity(false)

	firstAllocationDelete := mockIdentity.EXPECT().
		DeleteApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsAllocationIDWithResponse(
			gomock.Any(),
			identityids.MustParseOrganizationID(testOrganization),
			identityids.MustParseProjectID(testProject),
			identityids.MustParseAllocationID(testAllocationID),
		).
		Return(nil, errAllocationDelete)

	gomock.InOrder(
		providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil),
		provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		firstAllocationDelete,
		providerSet.EXPECT().LookupCloud(testRegionID).Return(provider, nil),
		provider.EXPECT().DeleteVolume(gomock.Any(), identityNamed(), resource).Return(nil),
		expectAllocationDelete(mockIdentity, http.StatusAccepted),
	)

	provisioner := volume.NewForTest(resource, providerSet, mockIdentity)
	ctx := controllerContext(t, resource, identity)

	err := provisioner.Deprovision(ctx)
	require.ErrorIs(t, err, errAllocationDelete)
	require.Equal(t, testAllocationID, resource.Annotations[coreconstants.AllocationAnnotation])

	require.NoError(t, provisioner.Deprovision(ctx))
}
