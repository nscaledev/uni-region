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
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreclient "github.com/unikorn-cloud/core/pkg/client"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	"github.com/unikorn-cloud/region/pkg/ids/idstest"
	mockproviders "github.com/unikorn-cloud/region/pkg/providers/mock"
	"github.com/unikorn-cloud/region/pkg/providers/types"
	mocktypes "github.com/unikorn-cloud/region/pkg/providers/types/mock"
	serverprovisioner "github.com/unikorn-cloud/region/pkg/provisioners/managers/server"

	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	testRegionID        = "region-1"
	testIdentityID      = "identity-1"
	testProviderGate    = "example.unikorn-cloud.org/pre-create-ready"
	testProviderActor   = "precreate-service"
	testProviderReason  = "Prepared"
	testProviderMessage = "external state is ready"
)

func testProvisionIdentity() *regionv1.Identity {
	identity := &regionv1.Identity{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testIdentityID,
			Namespace: "default",
		},
	}

	identity.SetProvisioningCondition(corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned, "")

	return identity
}

func testProvisionServer(opts ...func(*regionv1.Server)) *regionv1.Server {
	server := testServer(func(server *regionv1.Server) {
		server.Labels = map[string]string{
			constants.RegionLabel:   testRegionID,
			constants.IdentityLabel: testIdentityID,
		}
	})

	for _, opt := range opts {
		opt(server)
	}

	return server
}

func withProviderCreateGate(status corev1.ConditionStatus) func(*regionv1.Server) {
	return func(server *regionv1.Server) {
		server.Spec.ProviderCreateGates = []regionv1.ServerProviderCreateGate{
			{ConditionType: testProviderGate},
		}

		if status != "" {
			server.ProviderCreateGateStatusWrite(testProviderGate, status, testProviderActor, testProviderReason, testProviderMessage, nil)
		}
	}
}

func testProvisionClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()

	return testProvisionClientWithInterceptor(t, interceptor.Funcs{}, objects...)
}

// testProvisionClientWithInterceptor lets a test make client calls fail.
func testProvisionClientWithInterceptor(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) client.Client {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, regionv1.AddToScheme(scheme))

	restMapper := apimeta.NewDefaultRESTMapper([]schema.GroupVersion{regionv1.SchemeGroupVersion})
	restMapper.Add(regionv1.SchemeGroupVersion.WithKind("Server"), apimeta.RESTScopeNamespace)

	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithRESTMapper(restMapper).
		WithObjects(objects...).
		WithInterceptorFuncs(funcs).
		Build()
}

func TestProvisionProviderCreateGateSatisfied(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	server := testProvisionServer(withProviderCreateGate(corev1.ConditionTrue))

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).Return(types.ServerCreateResult{PortConverged: true}, nil)

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	cli := testProvisionClient(t, server, testProvisionIdentity())

	prov := serverprovisioner.NewForTest(server, providers, nil)
	require.NoError(t, prov.Provision(coreclient.NewContext(t.Context(), cli)))
}

// TestProvisionSkipsTheGateOnceBooted pins that the dependency gate only guards
// a create. Run on every poll of a booted server, a dependency briefly not ready
// would mark the server waiting and skip its observation; here an unsatisfied
// gate that blocks a create must not stop a booted server's pass.
func TestProvisionSkipsTheGateOnceBooted(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	server := testProvisionServer(withProviderCreateGate(""))
	server.Status.ProvisionedAt = &metav1.Time{Time: time.Now()}

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).Return(types.ServerCreateResult{PortConverged: true}, nil)

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	cli := testProvisionClient(t, server, testProvisionIdentity())

	prov := serverprovisioner.NewForTest(server, providers, nil)
	require.NoError(t, prov.Provision(coreclient.NewContext(t.Context(), cli)))
}

// provisionWithKnown runs a pass on a server with an unmet gate, with the
// provider's kept list answering known.
func provisionWithKnown(t *testing.T, server *regionv1.Server, known bool, lookupErr error, expect func(*mocktypes.MockProvider)) error {
	t.Helper()

	ctrl := gomock.NewController(t)

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().ServerKnown(gomock.Any(), gomock.Any(), server).Return(known, lookupErr)

	if expect != nil {
		expect(provider)
	}

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	cli := testProvisionClient(t, server, testProvisionIdentity())

	prov := serverprovisioner.NewForTest(server, providers, nil)

	return prov.Provision(coreclient.NewContext(t.Context(), cli))
}

// TestProvisionCarriesOnWhenNovaHasTheServer pins that a failed precondition is
// ignored for a server the provider's kept list has: a create is not repeated,
// so the build, and a failed create awaiting its retry, must reach the provider.
func TestProvisionCarriesOnWhenNovaHasTheServer(t *testing.T) {
	t.Parallel()

	server := testProvisionServer(withProviderCreateGate(""))

	err := provisionWithKnown(t, server, true, nil, func(provider *mocktypes.MockProvider) {
		provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).Return(types.ServerCreateResult{PortConverged: true}, nil)
	})
	require.NoError(t, err)
}

// TestProvisionWaitsWhenNovaHasNoServer pins that the unmet gate holds a server
// the list does not have, and that a stored ScheduledAt is not taken for Nova
// having it: only the provider's list says so.
func TestProvisionWaitsWhenNovaHasNoServer(t *testing.T) {
	t.Parallel()

	server := testProvisionServer(withProviderCreateGate(""))
	server.Status.ScheduledAt = &metav1.Time{Time: time.Now()}

	err := provisionWithKnown(t, server, false, nil, nil)
	require.ErrorIs(t, err, provisioners.ErrYield)
}

// TestProvisionReturnsALookupError pins that a list that cannot be read is
// neither a wait nor a pass.
var errLookup = errors.New("nova is down")

func TestProvisionReturnsALookupError(t *testing.T) {
	t.Parallel()

	server := testProvisionServer(withProviderCreateGate(""))

	err := provisionWithKnown(t, server, true, errLookup, nil)
	require.ErrorIs(t, err, errLookup)
}

// TestProvisionPassesThePreconditionsToTheProvider pins that the provider is
// given the same check to run before it creates, and that what it returns is
// the check's own error: a yield stays a yield.
func TestProvisionPassesThePreconditionsToTheProvider(t *testing.T) {
	t.Parallel()

	server := testProvisionServer(withProviderCreateGate(""))

	err := provisionWithKnown(t, server, true, nil, func(provider *mocktypes.MockProvider) {
		provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).DoAndReturn(
			func(ctx context.Context, _ *regionv1.Identity, _ *regionv1.Server, options *types.ServerCreateOptions) (types.ServerCreateResult, error) {
				require.NotNil(t, options.CreatePreconditions)

				return types.ServerCreateResult{}, options.CreatePreconditions(ctx)
			})
	})
	require.ErrorIs(t, err, provisioners.ErrYield)
}

// withFailedImage gives the server an image the image service reports Failed.
func withFailedImage(server *regionv1.Server) {
	server.Labels[coreconstants.OrganizationLabel] = gateOrganizationID
	server.Spec.FlavorID = idstest.MustParseFlavorID(gateFlavorID)
	server.Spec.Image = &regionv1.ServerImage{ID: idstest.MustParseImageID(gateImageID)}
}

func expectFailedImage(provider *mocktypes.MockProvider) {
	provider.EXPECT().GetImageUncached(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&types.Image{ID: gateImageID, Status: types.ImageStatusFailed}, nil)
}

// TestProvisionReportsAFailedImageWhenNovaHasNoServer pins that the cache pass
// returns the precondition verdict as it is: a Failed image is user action
// required. Core polls the resource after it, so a verdict from a stale kept
// list clears on the next poll.
func TestProvisionReportsAFailedImageWhenNovaHasNoServer(t *testing.T) {
	t.Parallel()

	server := testProvisionServer(withFailedImage)

	err := provisionWithKnown(t, server, false, nil, expectFailedImage)

	var perr *provisioners.Error

	require.ErrorAs(t, err, &perr)
	require.ErrorIs(t, err, provisioners.ErrUserActionRequired)
	require.NotErrorIs(t, err, provisioners.ErrRecheck)
	require.Equal(t, unikornv1core.ConditionReasonErrored, perr.Reason())
	require.Contains(t, perr.Message(), "has failed; select a different image")
}

// TestProvisionReportsAGoneVolumeWhenNovaHasNoServer pins that a volume that no
// longer exists stays terminal when the provider's list has no server.
func TestProvisionReportsAGoneVolumeWhenNovaHasNoServer(t *testing.T) {
	t.Parallel()

	server := testProvisionServer()
	server.Spec.Volumes = []regionv1.ServerVolumeSpec{{ID: "gone-volume"}}

	err := provisionWithKnown(t, server, false, nil, nil)

	require.ErrorIs(t, err, provisioners.ErrTerminal)
}

// TestProvisionPreconditionsReportAFailedImageToTheProvider pins that the check
// handed to the provider returns the image verdict as it is.
func TestProvisionPreconditionsReportAFailedImageToTheProvider(t *testing.T) {
	t.Parallel()

	server := testProvisionServer(withFailedImage)

	err := provisionWithKnown(t, server, true, nil, func(provider *mocktypes.MockProvider) {
		provider.EXPECT().GetImageUncached(gomock.Any(), gomock.Any(), gomock.Any()).
			Return(&types.Image{ID: gateImageID, Status: types.ImageStatusFailed}, nil).Times(2)
		provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).DoAndReturn(
			func(ctx context.Context, _ *regionv1.Identity, _ *regionv1.Server, options *types.ServerCreateOptions) (types.ServerCreateResult, error) {
				return types.ServerCreateResult{}, options.CreatePreconditions(ctx)
			})
	})
	require.ErrorIs(t, err, provisioners.ErrUserActionRequired)
}

// TestProvisionCarriesOnPastAHeldVolumeWhenNovaHasTheServer pins that a volume
// another server holds is no reason to stop a server Nova already has.
func TestProvisionCarriesOnPastAHeldVolumeWhenNovaHasTheServer(t *testing.T) {
	t.Parallel()

	server := testProvisionServer()
	server.Spec.Volumes = []regionv1.ServerVolumeSpec{{ID: "volume-1"}}

	held := &regionv1.Volume{}
	held.Name = "volume-1"
	held.Namespace = server.Namespace
	held.Spec.ClaimRef = &regionv1.VolumeClaimRef{Kind: regionv1.VolumeClaimKindServer, ID: "another-server"}

	ctrl := gomock.NewController(t)

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().ServerKnown(gomock.Any(), gomock.Any(), server).Return(true, nil)
	provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).Return(types.ServerCreateResult{PortConverged: true}, nil)

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	cli := testProvisionClient(t, server, held, testProvisionIdentity())

	prov := serverprovisioner.NewForTest(server, providers, nil)
	require.NoError(t, prov.Provision(coreclient.NewContext(t.Context(), cli)))
}

// TestProvisionEmitsWhatThePassObserved pins that the pass diffs the status it
// read against the status it wrote. The snapshot has to be a copy: aliasing the
// server puts the provider's writes on both sides of the diff, and every
// transition is silently swallowed.
func TestProvisionEmitsWhatThePassObserved(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	server := testProvisionServer(withProviderCreateGate(corev1.ConditionTrue))

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ *regionv1.Identity, s *regionv1.Server, _ *types.ServerCreateOptions) (types.ServerCreateResult, error) {
			s.SetActiveCondition(regionv1.ActiveConditionReasonRunning)

			return types.ServerCreateResult{PortConverged: true}, nil
		})

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	cli := testProvisionClient(t, server, testProvisionIdentity())

	prov := serverprovisioner.NewForTest(server, providers, nil)

	sink := newCaptureSink()
	ctx := log.IntoContext(coreclient.NewContext(t.Context(), cli), logr.New(sink))

	require.NoError(t, prov.Provision(ctx))
	require.Len(t, sink.entriesWithMsg("lifecycle"), 1, "the transition the provider wrote must be emitted")
}

// TestProvisionEmitsOnAYieldingPass pins the defer. A pass that does not
// complete is where the transition matters most -- the server is mid-flight,
// which is precisely what the lifecycle stream is for -- so emitting only on
// the success path reports nothing until the server settles.
func TestProvisionEmitsOnAYieldingPass(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	server := testProvisionServer(withProviderCreateGate(corev1.ConditionTrue))

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), server, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ *regionv1.Identity, s *regionv1.Server, _ *types.ServerCreateOptions) (types.ServerCreateResult, error) {
			s.SetActiveCondition(regionv1.ActiveConditionReasonBuilding)

			return types.ServerCreateResult{PortConverged: true}, provisioners.ErrYield
		})

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	cli := testProvisionClient(t, server, testProvisionIdentity())

	prov := serverprovisioner.NewForTest(server, providers, nil)

	sink := newCaptureSink()
	ctx := log.IntoContext(coreclient.NewContext(t.Context(), cli), logr.New(sink))

	require.ErrorIs(t, prov.Provision(ctx), provisioners.ErrYield)
	require.Len(t, sink.entriesWithMsg("lifecycle"), 1, "a yielding pass must still report what it observed")
}

// provisionAfterGet runs one pass over the server as the reconciler reads it.
func provisionAfterGet(t *testing.T, provider *mocktypes.MockProvider, ctrl *gomock.Controller) (client.Client, *regionv1.Server, metav1.ObjectMeta, error) {
	t.Helper()

	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

	scheme := runtime.NewScheme()
	require.NoError(t, regionv1.AddToScheme(scheme))

	restMapper := apimeta.NewDefaultRESTMapper([]schema.GroupVersion{regionv1.SchemeGroupVersion})
	restMapper.Add(regionv1.SchemeGroupVersion.WithKind("Server"), apimeta.RESTScopeNamespace)

	initial := testProvisionServer()

	cli := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRESTMapper(restMapper).
		WithObjects(initial, testProvisionIdentity()).
		WithStatusSubresource(&regionv1.Server{}).
		Build()

	server := &regionv1.Server{}
	require.NoError(t, cli.Get(t.Context(), client.ObjectKeyFromObject(initial), server))
	metadata := *server.ObjectMeta.DeepCopy()

	err := serverprovisioner.NewForTest(server, providers, nil).Provision(coreclient.NewContext(t.Context(), cli))

	return cli, server, metadata, err
}

// TestProvisionLeavesMetadataWithoutRecord pins that a pass that does not
// establish the record writes no metadata.
func TestProvisionLeavesMetadataWithoutRecord(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	provider := mocktypes.NewMockProvider(ctrl)
	provider.EXPECT().CreateServer(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(types.ServerCreateResult{PortConverged: true}, nil)

	cli, server, metadata, err := provisionAfterGet(t, provider, ctrl)
	require.NoError(t, err)

	stored := &regionv1.Server{}
	require.NoError(t, cli.Get(t.Context(), client.ObjectKeyFromObject(server), stored))
	require.Equal(t, metadata, stored.ObjectMeta)
	require.False(t, stored.UserDataRecorded())
}
