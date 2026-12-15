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

package loadbalancer_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreapi "github.com/unikorn-cloud/core/pkg/openapi"
	coreerrors "github.com/unikorn-cloud/core/pkg/server/errors"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	identityapi "github.com/unikorn-cloud/identity/pkg/openapi"
	identitymock "github.com/unikorn-cloud/identity/pkg/openapi/mock"
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	"github.com/unikorn-cloud/region/pkg/handler/common"
	"github.com/unikorn-cloud/region/pkg/handler/loadbalancer"
	idstest "github.com/unikorn-cloud/region/pkg/ids/idstest"
	"github.com/unikorn-cloud/region/pkg/openapi"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	lbOrganizationID = "11111111-1111-4111-a111-111111111111"
	lbProjectID      = "22222222-2222-4222-a222-222222222222"
	lbMissingProject = "33333333-3333-4333-a333-333333333333"
	lbRegionID       = "region-1"
	lbIdentityID     = "identity-1"
	lbNamespace      = "test-namespace"
	lbNetworkID      = "44444444-4444-4444-a444-444444444444"
	lbLoadBalancerID = "55555555-5555-4555-a555-555555555555"
	lbAllocationID   = "44444444-4444-4444-a444-444444444444"
)

func newLBFakeClientBuilder(t *testing.T, objects ...runtime.Object) *fake.ClientBuilder {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, regionv1.AddToScheme(scheme))

	// These tests exercise identity allocation creation/update, which calls
	// manager.GenerateResourceReference and needs RESTMapping for custom
	// resources. The fake client defaults to an empty REST mapper.
	// A REST mapper with entries for referenced types is assumed by
	// manager.GenerateResourceReference.
	restMapper := apimeta.NewDefaultRESTMapper([]schema.GroupVersion{regionv1.SchemeGroupVersion})
	restMapper.Add(regionv1.SchemeGroupVersion.WithKind("Network"), apimeta.RESTScopeNamespace)
	restMapper.Add(regionv1.SchemeGroupVersion.WithKind("LoadBalancer"), apimeta.RESTScopeNamespace)

	builder := fake.NewClientBuilder().WithScheme(scheme).WithRESTMapper(restMapper)

	// Create and update read the network's region, so one without load
	// balancer sizes stands in unless a test brings its own.
	if !slices.ContainsFunc(objects, func(object runtime.Object) bool {
		_, ok := object.(*regionv1.Region)
		return ok
	}) {
		objects = append(objects, testRegion(nil))
	}

	for _, object := range objects {
		builder = builder.WithRuntimeObjects(object)
	}

	return builder
}

func testRegion(loadBalancer *regionv1.RegionOpenstackLoadBalancerSpec) *regionv1.Region {
	return &regionv1.Region{
		ObjectMeta: metav1.ObjectMeta{
			Name:      lbRegionID,
			Namespace: lbNamespace,
		},
		Spec: regionv1.RegionSpec{
			Provider: regionv1.ProviderOpenstack,
			Openstack: &regionv1.RegionOpenstackSpec{
				LoadBalancer: loadBalancer,
			},
		},
	}
}

// testSizedRegion maps every load balancer size, defaulting to medium so a
// default is told apart from the CRD's own.
func testSizedRegion() *regionv1.Region {
	return testRegion(&regionv1.RegionOpenstackLoadBalancerSpec{
		DefaultSize: regionv1.LoadBalancerSizeMedium,
		Flavors: regionv1.LoadBalancerFlavors{
			Small:  "small-flavor",
			Medium: "medium-flavor",
			Large:  "large-flavor",
		},
	})
}

func getLoadBalancer(t *testing.T, cli client.Client, loadBalancerID string) *regionv1.LoadBalancer {
	t.Helper()

	resource := &regionv1.LoadBalancer{}

	require.NoError(t, cli.Get(t.Context(), client.ObjectKey{Namespace: lbNamespace, Name: loadBalancerID}, resource))

	return resource
}

func ipAddress(t *testing.T, value string) unikornv1core.IPv4Address {
	t.Helper()

	ip := net.ParseIP(value)
	require.NotNil(t, ip)

	return unikornv1core.IPv4Address{IP: ip.To4()}
}

func ipPrefix(t *testing.T, value string) unikornv1core.IPv4Prefix {
	t.Helper()

	_, prefix, err := net.ParseCIDR(value)
	require.NoError(t, err)

	return unikornv1core.IPv4Prefix{IPNet: *prefix}
}

func testLBNetworkWithProject(projectID string) *regionv1.Network {
	_, prefix, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		panic(err)
	}

	return &regionv1.Network{
		ObjectMeta: metav1.ObjectMeta{
			Name:            lbNetworkID,
			Namespace:       lbNamespace,
			ResourceVersion: "1",
			Labels: map[string]string{
				coreconstants.OrganizationLabel:   lbOrganizationID,
				coreconstants.ProjectLabel:        projectID,
				constants.RegionLabel:             lbRegionID,
				constants.IdentityLabel:           lbIdentityID,
				constants.ResourceAPIVersionLabel: constants.MarshalAPIVersion(2),
			},
		},
		Spec: regionv1.NetworkSpec{
			Prefix: &unikornv1core.IPv4Prefix{IPNet: *prefix},
		},
	}
}

func testLoadBalancerResource(t *testing.T, publicIP bool) *regionv1.LoadBalancer {
	t.Helper()

	idleTimeout := 30

	return &regionv1.LoadBalancer{
		ObjectMeta: metav1.ObjectMeta{
			Name:            lbLoadBalancerID,
			Namespace:       lbNamespace,
			ResourceVersion: "1",
			Labels: map[string]string{
				coreconstants.OrganizationLabel:          lbOrganizationID,
				coreconstants.ProjectLabel:               lbProjectID,
				coreconstants.OrganizationPrincipalLabel: lbOrganizationID,
				coreconstants.ProjectPrincipalLabel:      lbProjectID,
				constants.RegionLabel:                    lbRegionID,
				constants.IdentityLabel:                  lbIdentityID,
				constants.NetworkLabel:                   lbNetworkID,
				constants.ResourceAPIVersionLabel:        constants.MarshalAPIVersion(2),
			},
			Annotations: map[string]string{
				coreconstants.AllocationAnnotation:       lbAllocationID,
				coreconstants.CreatorAnnotation:          "token-actor",
				coreconstants.CreatorPrincipalAnnotation: "test@example.com",
			},
		},
		Spec: regionv1.LoadBalancerSpec{
			RequestedVIPAddress: ptr.To(ipAddress(t, "10.0.0.50")),
			PublicIP:            publicIP,
			Listeners: []regionv1.LoadBalancerListener{
				{
					Name:               "http",
					Protocol:           regionv1.LoadBalancerListenerProtocolTCP,
					Port:               80,
					AllowedCIDRs:       []unikornv1core.IPv4Prefix{ipPrefix(t, "0.0.0.0/0")},
					IdleTimeoutSeconds: &idleTimeout,
					Pool: regionv1.LoadBalancerPool{
						ProxyProtocolV2: false,
						Members: []regionv1.LoadBalancerMember{
							{
								Address: ipAddress(t, "10.0.0.10"),
								Port:    8080,
							},
						},
						HealthCheck: &regionv1.LoadBalancerHealthCheck{
							IntervalSeconds:    10,
							TimeoutSeconds:     5,
							HealthyThreshold:   2,
							UnhealthyThreshold: 2,
						},
					},
				},
			},
		},
	}
}

func withPrincipal(ctx context.Context) context.Context {
	ctx = authorization.NewContext(ctx, &authorization.Info{
		Userinfo: &identityapi.Userinfo{
			Sub: "token-actor",
		},
	})

	return principal.NewContext(ctx, &principal.Principal{
		Actor: "test@example.com",
	})
}

func projectACL(loadBalancerOps ...identityapi.AclOperation) *identityapi.Acl {
	endpoints := identityapi.AclEndpoints{
		{
			Name:       "region:networks:v2",
			Operations: identityapi.AclOperations{identityapi.Read},
		},
	}

	if len(loadBalancerOps) != 0 {
		endpoints = append(endpoints, identityapi.AclEndpoint{
			Name:       "region:loadbalancers:v2",
			Operations: loadBalancerOps,
		})
	}

	return &identityapi.Acl{
		Organizations: &identityapi.AclOrganizationList{
			{
				Id: lbOrganizationID,
				Projects: &identityapi.AclProjectList{
					{
						Id:        lbProjectID,
						Endpoints: endpoints,
					},
				},
			},
		},
	}
}

func orgScopeCreateACL() *identityapi.Acl {
	return &identityapi.Acl{
		Organizations: &identityapi.AclOrganizationList{
			{
				Id: lbOrganizationID,
				Endpoints: &identityapi.AclEndpoints{
					{
						Name:       "region:networks:v2",
						Operations: identityapi.AclOperations{identityapi.Read},
					},
					{
						Name:       "region:loadbalancers:v2",
						Operations: identityapi.AclOperations{identityapi.Create},
					},
				},
			},
		},
	}
}

func minimalCreateRequest() *openapi.LoadBalancerV2Create {
	publicIP := true
	vipAddress := openapi.Ipv4Address("10.0.0.50")
	proxyProtocolV2 := false
	idleTimeoutSeconds := 30
	intervalSeconds := 10
	timeoutSeconds := 5
	healthyThreshold := 2
	unhealthyThreshold := 2

	return &openapi.LoadBalancerV2Create{
		Metadata: coreapi.ResourceWriteMetadata{
			Name: "web-lb",
		},
		Spec: openapi.LoadBalancerV2CreateSpec{
			NetworkId:  idstest.MustParseNetworkID(lbNetworkID),
			PublicIP:   &publicIP,
			VipAddress: &vipAddress,
			Listeners: []openapi.LoadBalancerListenerV2{
				{
					Name:               "http",
					Protocol:           openapi.LoadBalancerListenerProtocolV2Tcp,
					Port:               80,
					AllowedCidrs:       &[]string{"0.0.0.0/0"},
					IdleTimeoutSeconds: &idleTimeoutSeconds,
					Pool: openapi.LoadBalancerPoolV2{
						ProxyProtocolV2: &proxyProtocolV2,
						Members: []openapi.LoadBalancerMemberV2{
							{
								Address: "10.0.0.10",
								Port:    8080,
							},
						},
						HealthCheck: &openapi.LoadBalancerHealthCheckV2{
							IntervalSeconds:    &intervalSeconds,
							TimeoutSeconds:     &timeoutSeconds,
							HealthyThreshold:   &healthyThreshold,
							UnhealthyThreshold: &unhealthyThreshold,
						},
					},
				},
			},
		},
	}
}

func minimalUpdateRequest() *openapi.LoadBalancerV2Update {
	request := minimalCreateRequest()

	return &openapi.LoadBalancerV2Update{
		Metadata: request.Metadata,
		Spec: openapi.LoadBalancerV2Spec{
			PublicIP:  request.Spec.PublicIP,
			Listeners: request.Spec.Listeners,
		},
	}
}

func expectAllocationCreate(t *testing.T, mockIdentity *identitymock.MockClientWithResponsesInterface, expected identityapi.ResourceAllocationList) {
	t.Helper()

	mockIdentity.EXPECT().
		PostApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsWithResponse(gomock.Any(), identityids.MustParseOrganizationID(lbOrganizationID), identityids.MustParseProjectID(lbProjectID), gomock.Any()).
		DoAndReturn(func(_ context.Context, _ identityids.OrganizationID, _ identityids.ProjectID, body identityapi.AllocationWrite, _ ...identityapi.RequestEditorFn) (*identityapi.PostApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsResponse, error) {
			require.Equal(t, expected, body.Spec.Allocations)

			return &identityapi.PostApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsResponse{
				HTTPResponse: &http.Response{StatusCode: http.StatusCreated},
				JSON201: &identityapi.AllocationRead{
					Metadata: coreapi.ProjectScopedResourceReadMetadata{
						Id:             lbAllocationID,
						Name:           "allocation",
						OrganizationId: lbOrganizationID,
						ProjectId:      lbProjectID,
					},
				},
			}, nil
		})
}

func expectAllocationUpdate(t *testing.T, mockIdentity *identitymock.MockClientWithResponsesInterface, expected identityapi.ResourceAllocationList) {
	t.Helper()

	mockIdentity.EXPECT().
		PutApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsAllocationIDWithResponse(gomock.Any(), identityids.MustParseOrganizationID(lbOrganizationID), identityids.MustParseProjectID(lbProjectID), identityids.MustParseAllocationID(lbAllocationID), gomock.Any()).
		DoAndReturn(func(_ context.Context, _ identityids.OrganizationID, _ identityids.ProjectID, _ identityids.AllocationID, body identityapi.AllocationWrite, _ ...identityapi.RequestEditorFn) (*identityapi.PutApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsAllocationIDResponse, error) {
			require.Equal(t, expected, body.Spec.Allocations)

			return &identityapi.PutApiV1OrganizationsOrganizationIDProjectsProjectIDAllocationsAllocationIDResponse{
				HTTPResponse: &http.Response{StatusCode: http.StatusOK},
			}, nil
		})
}

func TestCreateV2(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationCreate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	ctx := withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create)))

	result, err := client.CreateV2(ctx, minimalCreateRequest())
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, lbOrganizationID, result.Metadata.OrganizationId)
	require.Equal(t, lbProjectID, result.Metadata.ProjectId)
	require.NotNil(t, result.Spec.PublicIP)
	require.True(t, *result.Spec.PublicIP)
	require.Equal(t, lbRegionID, result.Status.RegionId)
	require.Equal(t, lbNetworkID, result.Status.NetworkId)

	resource := getLoadBalancer(t, cli, result.Metadata.Id)
	require.Equal(t, lbAllocationID, resource.Annotations[coreconstants.AllocationAnnotation])
	require.Equal(t, lbOrganizationID, resource.Labels[coreconstants.OrganizationLabel])
	require.Equal(t, lbProjectID, resource.Labels[coreconstants.ProjectLabel])
	require.Equal(t, lbRegionID, resource.Labels[constants.RegionLabel])
	require.Equal(t, lbNetworkID, resource.Labels[constants.NetworkLabel])
	require.True(t, resource.Spec.PublicIP)
	require.NotNil(t, resource.Spec.RequestedVIPAddress)
}

func TestCreateV2AllowsEmptyPoolMembers(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationCreate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].Pool.Members = []openapi.LoadBalancerMemberV2{}

	result, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.Spec.Listeners[0].Pool.Members)
	require.Empty(t, result.Spec.Listeners[0].Pool.Members)

	resource := getLoadBalancer(t, cli, result.Metadata.Id)
	require.NotNil(t, resource.Spec.Listeners[0].Pool.Members)
	require.Empty(t, resource.Spec.Listeners[0].Pool.Members)
}

func TestCreateV2RejectsVIPAddressOutsideNetworkCIDR(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	lbClient := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalCreateRequest()
	vipAddress := openapi.Ipv4Address("10.0.1.50")
	request.Spec.VipAddress = &vipAddress

	_, err := lbClient.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)

	loadBalancers := &regionv1.LoadBalancerList{}
	require.NoError(t, cli.List(t.Context(), loadBalancers, client.InNamespace(lbNamespace)))
	require.Empty(t, loadBalancers.Items)
}

func TestCreateV2AllowsOmittedVIPAddress(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationCreate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	lbClient := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalCreateRequest()
	request.Spec.VipAddress = nil

	result, err := lbClient.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.NoError(t, err)
	require.NotNil(t, result)

	resource := getLoadBalancer(t, cli, result.Metadata.Id)
	require.Nil(t, resource.Spec.RequestedVIPAddress)
}

func TestListV2(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	cli := newLBFakeClientBuilder(t, resource).Build()

	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	result, err := client.ListV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read)), openapi.GetApiV2LoadbalancersParams{})
	require.NoError(t, err)
	require.Len(t, result, 1)
	require.Equal(t, lbLoadBalancerID, result[0].Metadata.Id)
	require.Equal(t, lbNetworkID, result[0].Status.NetworkId)
	require.NotNil(t, result[0].Spec.PublicIP)
	require.True(t, *result[0].Spec.PublicIP)
}

func TestGetV2(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	cli := newLBFakeClientBuilder(t, resource).Build()

	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	result, err := client.GetV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read)), idstest.MustParseLoadBalancerID(lbLoadBalancerID))
	require.NoError(t, err)
	require.Equal(t, lbLoadBalancerID, result.Metadata.Id)
	require.Equal(t, lbRegionID, result.Status.RegionId)
}

func TestGetV2ReturnsEmptyPoolMembers(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	resource.Spec.Listeners[0].Pool.Members = []regionv1.LoadBalancerMember{}

	cli := newLBFakeClientBuilder(t, resource).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	result, err := client.GetV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read)), idstest.MustParseLoadBalancerID(lbLoadBalancerID))
	require.NoError(t, err)
	require.NotNil(t, result.Spec.Listeners[0].Pool.Members)
	require.Empty(t, result.Spec.Listeners[0].Pool.Members)

	data, err := json.Marshal(result)
	require.NoError(t, err)
	require.Contains(t, string(data), "\"members\":[]")
}

func getV2(t *testing.T, resource *regionv1.LoadBalancer) *openapi.LoadBalancerV2Read {
	t.Helper()

	client := loadbalancer.New(common.ClientArgs{
		Client:    newLBFakeClientBuilder(t, resource).Build(),
		Namespace: lbNamespace,
	})

	result, err := client.GetV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read)), idstest.MustParseLoadBalancerID(lbLoadBalancerID))
	require.NoError(t, err)

	return result
}

func TestGetV2ReportsMemberHealth(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	resource.Status.Listeners = []regionv1.LoadBalancerListenerStatus{
		{
			Name: "http",
			Members: []regionv1.LoadBalancerMemberStatus{
				{Address: ipAddress(t, "10.0.0.11"), Port: 8080, OperatingStatus: regionv1.LoadBalancerMemberOperatingStatusOnline},
				{Address: ipAddress(t, "10.0.0.10"), Port: 8080, OperatingStatus: regionv1.LoadBalancerMemberOperatingStatusError},
			},
		},
		{
			Name: "https",
			Members: []regionv1.LoadBalancerMemberStatus{
				{Address: ipAddress(t, "10.0.0.12"), Port: 8443, OperatingStatus: regionv1.LoadBalancerMemberOperatingStatusNoMonitor},
			},
		},
	}

	expected := []openapi.LoadBalancerListenerStatusV2{
		{
			Name: "http",
			Members: []openapi.LoadBalancerMemberStatusV2{
				{Address: "10.0.0.11", Port: 8080, OperatingStatus: openapi.LoadBalancerMemberOperatingStatusV2Online},
				{Address: "10.0.0.10", Port: 8080, OperatingStatus: openapi.LoadBalancerMemberOperatingStatusV2Error},
			},
		},
		{
			Name: "https",
			Members: []openapi.LoadBalancerMemberStatusV2{
				{Address: "10.0.0.12", Port: 8443, OperatingStatus: openapi.LoadBalancerMemberOperatingStatusV2NoMonitor},
			},
		},
	}

	result := getV2(t, resource)
	require.NotNil(t, result.Status.Listeners)
	require.Equal(t, expected, *result.Status.Listeners)
}

func TestGetV2OmitsMemberHealthBeforeObservation(t *testing.T) {
	t.Parallel()

	result := getV2(t, testLoadBalancerResource(t, true))
	require.Nil(t, result.Status.Listeners)
}

func TestGetV2ReturnsEmptyMemberHealth(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	resource.Status.Listeners = []regionv1.LoadBalancerListenerStatus{
		{Name: "http", Members: []regionv1.LoadBalancerMemberStatus{}},
	}

	result := getV2(t, resource)
	require.NotNil(t, result.Status.Listeners)
	require.NotNil(t, (*result.Status.Listeners)[0].Members)
	require.Empty(t, (*result.Status.Listeners)[0].Members)
}

// TestMemberOperatingStatusVocabulary pins the CRD and API operating status
// vocabularies together: the handler converts one to the other by value.
func TestMemberOperatingStatusVocabulary(t *testing.T) {
	t.Parallel()

	vocabulary := []struct {
		crd regionv1.LoadBalancerMemberOperatingStatus
		api openapi.LoadBalancerMemberOperatingStatusV2
	}{
		{regionv1.LoadBalancerMemberOperatingStatusOnline, openapi.LoadBalancerMemberOperatingStatusV2Online},
		{regionv1.LoadBalancerMemberOperatingStatusOffline, openapi.LoadBalancerMemberOperatingStatusV2Offline},
		{regionv1.LoadBalancerMemberOperatingStatusError, openapi.LoadBalancerMemberOperatingStatusV2Error},
		{regionv1.LoadBalancerMemberOperatingStatusNoMonitor, openapi.LoadBalancerMemberOperatingStatusV2NoMonitor},
		{regionv1.LoadBalancerMemberOperatingStatusDraining, openapi.LoadBalancerMemberOperatingStatusV2Draining},
	}

	swagger, err := openapi.GetSwagger()
	require.NoError(t, err)

	schema := swagger.Components.Schemas["loadBalancerMemberOperatingStatusV2"]
	require.NotNil(t, schema)
	require.Len(t, schema.Value.Enum, len(vocabulary))

	members := make([]regionv1.LoadBalancerMemberStatus, len(vocabulary))

	for i, v := range vocabulary {
		members[i] = regionv1.LoadBalancerMemberStatus{Address: ipAddress(t, "10.0.0.10"), Port: 8080 + i, OperatingStatus: v.crd}
	}

	resource := testLoadBalancerResource(t, true)
	resource.Status.Listeners = []regionv1.LoadBalancerListenerStatus{{Name: "http", Members: members}}

	result := getV2(t, resource)
	require.NotNil(t, result.Status.Listeners)

	got := (*result.Status.Listeners)[0].Members
	require.Len(t, got, len(vocabulary))

	for i, v := range vocabulary {
		require.Equal(t, v.api, got[i].OperatingStatus)
	}
}

func testLoadBalancerWithProvisioningResult(t *testing.T, specGeneration, conditionGeneration int64, status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason) *regionv1.LoadBalancer {
	t.Helper()

	resource := testLoadBalancerResource(t, true)
	resource.Generation = conditionGeneration
	resource.SetProvisioningCondition(status, reason, "message")
	resource.Generation = specGeneration

	return resource
}

// TestGetV2ProvisioningStatusFreshness pins that a read does not present a
// result recorded for a previous spec generation as convergence, while a
// current result keeps its own outcome, and deletion and pending are unaffected.
func TestGetV2ProvisioningStatusFreshness(t *testing.T) {
	t.Parallel()

	unstamped := testLoadBalancerResource(t, true)
	unstamped.Generation = 1
	unikornv1core.UpdateCondition(&unstamped.Status.Conditions, unikornv1core.ConditionAvailable, corev1.ConditionTrue, string(unikornv1core.ConditionReasonProvisioned), "provisioned")

	noCondition := testLoadBalancerResource(t, true)
	noCondition.Generation = 1

	deleting := testLoadBalancerWithProvisioningResult(t, 2, 1, corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned)
	deleting.DeletionTimestamp = ptr.To(metav1.Now())
	deleting.Finalizers = []string{"test"}

	for _, tc := range []struct {
		name       string
		resource   *regionv1.LoadBalancer
		wantStatus coreapi.ResourceProvisioningStatus
		wantReason *coreapi.ProvisioningStatusReason
	}{
		{"stale provisioned", testLoadBalancerWithProvisioningResult(t, 2, 1, corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned), coreapi.ResourceProvisioningStatusProvisioning, ptr.To(coreapi.ProvisioningStatusReasonProvisioning)},
		{"current provisioned", testLoadBalancerWithProvisioningResult(t, 2, 2, corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned), coreapi.ResourceProvisioningStatusProvisioned, ptr.To(coreapi.ProvisioningStatusReasonProvisioned)},
		{"current provisioning", testLoadBalancerWithProvisioningResult(t, 3, 3, corev1.ConditionFalse, unikornv1core.ConditionReasonProvisioning), coreapi.ResourceProvisioningStatusProvisioning, ptr.To(coreapi.ProvisioningStatusReasonProvisioning)},
		{"current errored", testLoadBalancerWithProvisioningResult(t, 3, 3, corev1.ConditionFalse, unikornv1core.ConditionReasonErrored), coreapi.ResourceProvisioningStatusError, ptr.To(coreapi.ProvisioningStatusReasonErrored)},
		{"stale errored", testLoadBalancerWithProvisioningResult(t, 2, 1, corev1.ConditionFalse, unikornv1core.ConditionReasonErrored), coreapi.ResourceProvisioningStatusProvisioning, ptr.To(coreapi.ProvisioningStatusReasonProvisioning)},
		{"unstamped provisioned", unstamped, coreapi.ResourceProvisioningStatusProvisioning, ptr.To(coreapi.ProvisioningStatusReasonProvisioning)},
		{"no condition", noCondition, coreapi.ResourceProvisioningStatusPending, nil},
		{"deleting", deleting, coreapi.ResourceProvisioningStatusDeprovisioning, ptr.To(coreapi.ProvisioningStatusReasonProvisioned)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := loadbalancer.New(common.ClientArgs{
				Client:    newLBFakeClientBuilder(t, tc.resource).Build(),
				Namespace: lbNamespace,
			})

			result, err := client.GetV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read)), idstest.MustParseLoadBalancerID(lbLoadBalancerID))
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, result.Metadata.ProvisioningStatus)

			if tc.wantReason == nil {
				require.Nil(t, result.Metadata.ProvisioningStatusDetail)

				return
			}

			require.NotNil(t, result.Metadata.ProvisioningStatusDetail)
			require.Equal(t, *tc.wantReason, result.Metadata.ProvisioningStatusDetail.Reason)
		})
	}
}

// TestListV2ReportsStaleProvisioningAsProvisioning pins that list reads share
// the freshness projection with get.
func TestListV2ReportsStaleProvisioningAsProvisioning(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerWithProvisioningResult(t, 2, 1, corev1.ConditionTrue, unikornv1core.ConditionReasonProvisioned)

	client := loadbalancer.New(common.ClientArgs{
		Client:    newLBFakeClientBuilder(t, resource).Build(),
		Namespace: lbNamespace,
	})

	result, err := client.ListV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read)), openapi.GetApiV2LoadbalancersParams{})
	require.NoError(t, err)
	require.Len(t, result, 1)
	require.Equal(t, coreapi.ResourceProvisioningStatusProvisioning, result[0].Metadata.ProvisioningStatus)
}

func TestUpdateV2(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationUpdate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	resource := testLoadBalancerResource(t, false)
	cli := newLBFakeClientBuilder(t, network, resource).Build()

	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalUpdateRequest()
	publicIP := true
	request.Spec.PublicIP = &publicIP

	ctx := withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update)))

	result, err := client.UpdateV2(ctx, idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)
	require.NoError(t, err)
	require.NotNil(t, result.Spec.PublicIP)
	require.True(t, *result.Spec.PublicIP)

	updated := getLoadBalancer(t, cli, lbLoadBalancerID)
	require.True(t, updated.Spec.PublicIP)
}

func TestUpdateV2AllowsEmptyPoolMembers(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationUpdate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	resource := testLoadBalancerResource(t, false)
	cli := newLBFakeClientBuilder(t, network, resource).Build()

	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalUpdateRequest()
	publicIP := false
	request.Spec.PublicIP = &publicIP
	request.Spec.Listeners[0].Pool.Members = []openapi.LoadBalancerMemberV2{}

	result, err := client.UpdateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update))), idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)
	require.NoError(t, err)
	require.NotNil(t, result.Spec.Listeners[0].Pool.Members)
	require.Empty(t, result.Spec.Listeners[0].Pool.Members)

	updated := getLoadBalancer(t, cli, lbLoadBalancerID)
	require.NotNil(t, updated.Spec.Listeners[0].Pool.Members)
	require.Empty(t, updated.Spec.Listeners[0].Pool.Members)
}

func TestDeleteV2(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	cli := newLBFakeClientBuilder(t, resource).Build()

	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	ctx := rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Delete))

	require.NoError(t, client.DeleteV2(ctx, idstest.MustParseLoadBalancerID(lbLoadBalancerID)))

	_, err := client.GetV2Raw(ctx, lbLoadBalancerID)
	require.Error(t, err)
	require.True(t, coreerrors.IsHTTPNotFound(err), "expected 404 not found, got: %v", err)
}

func TestCreateV2RBACOrgScopedProjectNotFound(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	mockIdentity.EXPECT().
		GetApiV1OrganizationsOrganizationIDProjectsProjectIDWithResponse(gomock.Any(), identityids.MustParseOrganizationID(lbOrganizationID), identityids.MustParseProjectID(lbMissingProject)).
		Return(&identityapi.GetApiV1OrganizationsOrganizationIDProjectsProjectIDResponse{
			HTTPResponse: &http.Response{StatusCode: http.StatusNotFound},
		}, nil)

	network := testLBNetworkWithProject(lbMissingProject)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	_, err := client.CreateV2(rbac.NewContext(t.Context(), orgScopeCreateACL()), minimalCreateRequest())
	require.Error(t, err)
	require.True(t, coreerrors.IsHTTPNotFound(err), "expected 404 not found, got: %v", err)
}

func TestCreateV2NoCreatePermission(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	_, err := client.CreateV2(rbac.NewContext(t.Context(), projectACL()), minimalCreateRequest())
	require.Error(t, err)
	require.True(t, coreerrors.IsForbidden(err), "expected forbidden, got: %v", err)
}

func TestCreateV2MalformedVIPAddress(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	vipAddress := openapi.Ipv4Address("definitely-not-an-ip")
	request.Spec.VipAddress = &vipAddress

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsBadRequest(err), "expected 400 bad request, got: %v", err)
}

func TestCreateV2RejectsUDPProxyProtocolV2(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].Protocol = openapi.LoadBalancerListenerProtocolV2Udp
	proxyProtocolV2 := true
	request.Spec.Listeners[0].Pool.ProxyProtocolV2 = &proxyProtocolV2
	request.Spec.Listeners[0].IdleTimeoutSeconds = nil

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestCreateV2RejectsUDPIdleTimeout(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].Protocol = openapi.LoadBalancerListenerProtocolV2Udp

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestCreateV2DefaultsTCPIdleTimeoutWhenOmitted(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationCreate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	lbClient := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].IdleTimeoutSeconds = nil

	result, err := lbClient.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.NoError(t, err)
	require.NotNil(t, result.Spec.Listeners[0].IdleTimeoutSeconds)
	require.Equal(t, 60, *result.Spec.Listeners[0].IdleTimeoutSeconds)

	resource := getLoadBalancer(t, cli, result.Metadata.Id)
	require.NotNil(t, resource.Spec.Listeners[0].IdleTimeoutSeconds)
	require.Equal(t, 60, *resource.Spec.Listeners[0].IdleTimeoutSeconds)
}

func TestCreateV2AcceptsUDPListenerWithoutIdleTimeout(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationCreate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	lbClient := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].Protocol = openapi.LoadBalancerListenerProtocolV2Udp
	request.Spec.Listeners[0].Port = 53
	request.Spec.Listeners[0].IdleTimeoutSeconds = nil

	result, err := lbClient.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.NoError(t, err)
	require.Nil(t, result.Spec.Listeners[0].IdleTimeoutSeconds)

	resource := getLoadBalancer(t, cli, result.Metadata.Id)
	require.Nil(t, resource.Spec.Listeners[0].IdleTimeoutSeconds)
	require.Equal(t, regionv1.LoadBalancerListenerProtocolUDP, resource.Spec.Listeners[0].Protocol)
}

func TestCreateV2RejectsInvalidHealthCheckWindow(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	timeoutSeconds := 10
	request.Spec.Listeners[0].Pool.HealthCheck.TimeoutSeconds = &timeoutSeconds

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestCreateV2RejectsDuplicateListenerNames(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners = append(request.Spec.Listeners, request.Spec.Listeners[0])
	request.Spec.Listeners[1].Port = 81

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestCreateV2RejectsListenerNameStartingWithDigit(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].Name = "1http"

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestCreateV2RejectsDuplicateListenerProtocolPorts(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners = append(request.Spec.Listeners, request.Spec.Listeners[0])
	request.Spec.Listeners[1].Name = "http-copy"

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestCreateV2RejectsDuplicatePoolMembers(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	cli := newLBFakeClientBuilder(t, network).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalCreateRequest()
	request.Spec.Listeners[0].Pool.Members = append(request.Spec.Listeners[0].Pool.Members, request.Spec.Listeners[0].Pool.Members[0])

	_, err := client.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestUpdateV2RejectsListenerProtocolMutation(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	resource := testLoadBalancerResource(t, false)
	cli := newLBFakeClientBuilder(t, network, resource).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalUpdateRequest()
	request.Spec.PublicIP = ptr.To(false)
	request.Spec.Listeners[0].Protocol = openapi.LoadBalancerListenerProtocolV2Udp
	request.Spec.Listeners[0].IdleTimeoutSeconds = nil

	_, err := client.UpdateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update))), idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestUpdateV2RejectsListenerPortMutation(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	resource := testLoadBalancerResource(t, false)
	cli := newLBFakeClientBuilder(t, network, resource).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalUpdateRequest()
	request.Spec.PublicIP = ptr.To(false)
	request.Spec.Listeners[0].Port = 81

	_, err := client.UpdateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update))), idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestUpdateV2RejectsListenerPoolProxyProtocolV2Mutation(t *testing.T) {
	t.Parallel()

	network := testLBNetworkWithProject(lbProjectID)
	resource := testLoadBalancerResource(t, false)
	cli := newLBFakeClientBuilder(t, network, resource).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	request := minimalUpdateRequest()
	request.Spec.PublicIP = ptr.To(false)
	request.Spec.Listeners[0].Pool.ProxyProtocolV2 = ptr.To(true)

	_, err := client.UpdateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update))), idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
}

func TestDeleteV2AlreadyDeleting(t *testing.T) {
	t.Parallel()

	resource := testLoadBalancerResource(t, true)
	now := metav1.NewTime(time.Now())
	resource.DeletionTimestamp = &now
	resource.Finalizers = []string{"loadbalancers.region.unikorn-cloud.org/test"}

	cli := newLBFakeClientBuilder(t, resource).Build()
	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
	})

	err := client.DeleteV2(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Delete)), idstest.MustParseLoadBalancerID(lbLoadBalancerID))
	require.NoError(t, err)
}

func TestUpdateV2ConflictRollsBackAllocation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
	expectAllocationUpdate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
		{Kind: "publicips", Committed: 1, Reserved: 0},
	})
	expectAllocationUpdate(t, mockIdentity, identityapi.ResourceAllocationList{
		{Kind: "loadbalancers", Committed: 1, Reserved: 0},
	})

	network := testLBNetworkWithProject(lbProjectID)
	resource := testLoadBalancerResource(t, false)
	cli := newLBFakeClientBuilder(t, network, resource).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(_ context.Context, _ client.WithWatch, _ client.Object, _ client.Patch, _ ...client.PatchOption) error {
				return apierrors.NewConflict(schema.GroupResource{Group: regionv1.GroupName, Resource: "loadbalancers"}, lbLoadBalancerID, nil)
			},
		}).
		Build()

	client := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  mockIdentity,
	})

	request := minimalUpdateRequest()
	publicIP := true
	request.Spec.PublicIP = &publicIP

	_, err := client.UpdateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update))), idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)
	require.Error(t, err)
	require.True(t, coreerrors.IsConflict(err), "expected 409 conflict, got: %v", err)
}

func TestCreateV2Size(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		region    *regionv1.Region
		requested *openapi.LoadBalancerSizeV2
		expected  regionv1.LoadBalancerSize
	}{
		{
			name:     "OmittedUsesTheRegionDefault",
			region:   testSizedRegion(),
			expected: regionv1.LoadBalancerSizeMedium,
		},
		{
			name:      "Requested",
			region:    testSizedRegion(),
			requested: ptr.To(openapi.LoadBalancerSizeV2Large),
			expected:  regionv1.LoadBalancerSizeLarge,
		},
		{
			name:   "OmittedInARegionWithoutSizes",
			region: testRegion(nil),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)
			expectAllocationCreate(t, mockIdentity, identityapi.ResourceAllocationList{
				{Kind: "loadbalancers", Committed: 1, Reserved: 0},
				{Kind: "publicips", Committed: 1, Reserved: 0},
			})

			cli := newLBFakeClientBuilder(t, testLBNetworkWithProject(lbProjectID), test.region).Build()
			lbClient := loadbalancer.New(common.ClientArgs{
				Client:    cli,
				Namespace: lbNamespace,
				Identity:  mockIdentity,
			})

			request := minimalCreateRequest()
			request.Spec.Size = test.requested

			result, err := lbClient.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
			require.NoError(t, err)

			if test.expected == "" {
				require.Nil(t, result.Spec.Size)
			} else {
				require.Equal(t, ptr.To(openapi.LoadBalancerSizeV2(test.expected)), result.Spec.Size)
			}

			require.Equal(t, test.expected, getLoadBalancer(t, cli, result.Metadata.Id).Spec.Size)
		})
	}
}

func TestCreateV2RejectsSizeInARegionWithoutSizes(t *testing.T) {
	t.Parallel()

	cli := newLBFakeClientBuilder(t, testLBNetworkWithProject(lbProjectID)).Build()
	lbClient := loadbalancer.New(common.ClientArgs{
		Client:    cli,
		Namespace: lbNamespace,
		Identity:  identitymock.NewMockClientWithResponsesInterface(gomock.NewController(t)),
	})

	request := minimalCreateRequest()
	request.Spec.Size = ptr.To(openapi.LoadBalancerSizeV2Small)

	_, err := lbClient.CreateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Create))), request)
	require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)

	loadBalancers := &regionv1.LoadBalancerList{}
	require.NoError(t, cli.List(t.Context(), loadBalancers, client.InNamespace(lbNamespace)))
	require.Empty(t, loadBalancers.Items)
}

func TestUpdateV2Size(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		region       *regionv1.Region
		current      regionv1.LoadBalancerSize
		requestedVIP bool
		requested    *openapi.LoadBalancerSizeV2
		expected     regionv1.LoadBalancerSize
		rejected     bool
	}{
		{
			name:     "OmittedKeepsTheCurrentSize",
			region:   testSizedRegion(),
			current:  regionv1.LoadBalancerSizeLarge,
			expected: regionv1.LoadBalancerSizeLarge,
		},
		{
			name:      "TheCurrentSizeInARegionNoLongerWithSizes",
			region:    testRegion(nil),
			current:   regionv1.LoadBalancerSizeSmall,
			requested: ptr.To(openapi.LoadBalancerSizeV2Small),
			expected:  regionv1.LoadBalancerSizeSmall,
		},
		{
			name:      "ChangedSize",
			region:    testSizedRegion(),
			current:   regionv1.LoadBalancerSizeSmall,
			requested: ptr.To(openapi.LoadBalancerSizeV2Large),
			expected:  regionv1.LoadBalancerSizeLarge,
		},
		// Setting a size replaces the load balancer even if the size's
		// flavor is the provider default.
		{
			name:      "SizeOnAnUnsizedLoadBalancer",
			region:    testSizedRegion(),
			requested: ptr.To(openapi.LoadBalancerSizeV2Small),
			expected:  regionv1.LoadBalancerSizeSmall,
		},
		{
			name:     "OmittedOnAnUnsizedLoadBalancer",
			region:   testSizedRegion(),
			expected: "",
		},
		{
			name:      "ChangedSizeInARegionWithoutSizes",
			region:    testRegion(nil),
			current:   regionv1.LoadBalancerSizeSmall,
			requested: ptr.To(openapi.LoadBalancerSizeV2Large),
			rejected:  true,
		},
		{
			name:         "ChangedSizeWithARequestedVIP",
			region:       testSizedRegion(),
			current:      regionv1.LoadBalancerSizeSmall,
			requestedVIP: true,
			requested:    ptr.To(openapi.LoadBalancerSizeV2Large),
			rejected:     true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockIdentity := identitymock.NewMockClientWithResponsesInterface(ctrl)

			if !test.rejected {
				expectAllocationUpdate(t, mockIdentity, identityapi.ResourceAllocationList{
					{Kind: "loadbalancers", Committed: 1, Reserved: 0},
				})
			}

			resource := testLoadBalancerResource(t, false)
			resource.Spec.Size = test.current

			if !test.requestedVIP {
				resource.Spec.RequestedVIPAddress = nil
			}

			cli := newLBFakeClientBuilder(t, testLBNetworkWithProject(lbProjectID), resource, test.region).Build()
			lbClient := loadbalancer.New(common.ClientArgs{
				Client:    cli,
				Namespace: lbNamespace,
				Identity:  mockIdentity,
			})

			request := minimalUpdateRequest()
			request.Spec.PublicIP = ptr.To(false)
			request.Spec.Size = test.requested

			result, err := lbClient.UpdateV2(withPrincipal(rbac.NewContext(t.Context(), projectACL(identityapi.Read, identityapi.Update))), idstest.MustParseLoadBalancerID(lbLoadBalancerID), request)

			if test.rejected {
				require.True(t, coreerrors.IsUnprocessableContent(err), "expected 422 unprocessable content, got: %v", err)
				require.Equal(t, test.current, getLoadBalancer(t, cli, lbLoadBalancerID).Spec.Size)

				return
			}

			require.NoError(t, err)
			require.Equal(t, test.expected, getLoadBalancer(t, cli, lbLoadBalancerID).Spec.Size)

			if test.expected == "" {
				require.Nil(t, result.Spec.Size)
			} else {
				require.Equal(t, ptr.To(openapi.LoadBalancerSizeV2(test.expected)), result.Spec.Size)
			}
		})
	}
}

func TestGetV2Size(t *testing.T) {
	t.Parallel()

	unsized := testLoadBalancerResource(t, false)
	require.Nil(t, getV2(t, unsized).Spec.Size)

	sized := testLoadBalancerResource(t, false)
	sized.Spec.Size = regionv1.LoadBalancerSizeMedium
	require.Equal(t, ptr.To(openapi.LoadBalancerSizeV2Medium), getV2(t, sized).Spec.Size)
}
