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

package openstack

import (
	"context"
	"net/http"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/blockstorage/v3/volumetypes"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/listeners"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/loadbalancers"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/monitors"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/pools"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"

	"github.com/unikorn-cloud/core/pkg/util/cache"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	regionids "github.com/unikorn-cloud/region/pkg/ids"
	"github.com/unikorn-cloud/region/pkg/providers/allocation/vlan"
	"github.com/unikorn-cloud/region/pkg/providers/types"

	corev1 "k8s.io/api/core/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// NewImageQuery makes the internal implementation of ImageQuery available for testing
// on its own.
func NewImageQuery(listFunc func() (*cache.ListSnapshot[types.Image], error)) types.ImageQuery {
	return &imageQuery{listFunc: listFunc}
}

func ConvertImage(image *images.Image) (*types.Image, error) {
	return convertImage(image, types.X86_64)
}

func ConvertImageForRegion(image *images.Image, region *unikornv1.Region) (*types.Image, error) {
	return convertImage(image, openstackDefaultArchitecture(region))
}

func ConvertFlavors(resources []flavors.Flavor, region *unikornv1.Region) types.FlavorList {
	return convertFlavors(resources, region)
}

//nolint:gochecknoglobals
var ConvertVolumeClasses = convertVolumeClasses

//nolint:gochecknoglobals
var GatewayIP = gatewayIP

//nolint:gochecknoglobals
var DHCPRange = dhcpRange

//nolint:gochecknoglobals
var StorageRange = storageRange

//nolint:gochecknoglobals
var NetworkName = networkName

//nolint:gochecknoglobals
var SecurityGroupName = securityGroupName

//nolint:gochecknoglobals
var ServerName = serverName

//nolint:gochecknoglobals
var LoadBalancerName = loadBalancerName

//nolint:gochecknoglobals
var LoadBalancerListenerName = loadBalancerListenerName

//nolint:gochecknoglobals
var LoadBalancerPoolName = loadBalancerPoolName

//nolint:gochecknoglobals
var LoadBalancerMonitorName = loadBalancerMonitorName

//nolint:gochecknoglobals
var FindExactLoadBalancer = findExactLoadBalancer

//nolint:gochecknoglobals
var FindExactListener = findExactListener

//nolint:gochecknoglobals
var FindExactPool = findExactPool

//nolint:gochecknoglobals
var FindExactMonitor = findExactMonitor

//nolint:gochecknoglobals
var ImageTags = imageTags

//nolint:gochecknoglobals
var CreateImageMetadata = createImageMetadata

//nolint:gochecknoglobals
var ServerForCreate = serverForCreate

// ReconcileServerImage runs the image rows with an image check that always passes.
func ReconcileServerImage(ctx context.Context, client ServerInterface, server *unikornv1.Server, openstackServer *servers.Server) error {
	return reconcileServerImage(ctx, client, server, openstackServer, types.UserDataHash(server.Spec.UserData), true, func(context.Context) error { return nil })
}

func ReconcileServerImageWithoutUserDataRebuild(ctx context.Context, client ServerInterface, server *unikornv1.Server, openstackServer *servers.Server) error {
	return reconcileServerImage(ctx, client, server, openstackServer, types.UserDataHash(server.Spec.UserData), false, func(context.Context) error { return nil })
}

// ReconcileServerImageWithCheck runs the image rows with the given image check.
func ReconcileServerImageWithCheck(ctx context.Context, client ServerInterface, server *unikornv1.Server, openstackServer *servers.Server, checkImage func(context.Context) error) error {
	return reconcileServerImage(ctx, client, server, openstackServer, types.UserDataHash(server.Spec.UserData), true, checkImage)
}

// GetImageForTest exposes getImage.
func GetImageForTest(ctx context.Context, client imageGetter, organizationID identityids.OrganizationID, imageID regionids.ImageID) (*types.Image, error) {
	return getImage(ctx, client, types.X86_64, organizationID, imageID)
}

//nolint:gochecknoglobals
var PlacementAPIMicroversion = placementAPIMicroversion

//nolint:gochecknoglobals
var PlacementPreflightRequiredTraits = placementPreflightRequiredTraits

//nolint:gochecknoglobals
var PlacementRequiredTraitsQuery = placementRequiredTraitsQuery

//nolint:gochecknoglobals
var PlacementResourceQuery = placementResourceQuery

//nolint:gochecknoglobals
var FlavorPlacementResourceClass = flavorPlacementResourceClass

//nolint:gochecknoglobals
var FlavorPlacementTraits = flavorPlacementTraits

func NewTestServerCreatePlacementPreflight(config *unikornv1.PlacementPreflightSpec, flavorClient FlavorInterface, placementClient PlacementInterface) func(context.Context, *unikornv1.Server) error {
	preflight := serverCreatePlacementPreflight{
		config: func() *unikornv1.PlacementPreflightSpec {
			return config
		},
		flavorClient: flavorClient,
		placementClientFactory: func(context.Context, *unikornv1.Server) (PlacementInterface, error) {
			return placementClient, nil
		},
	}

	return preflight.check
}

func NewTestComputeClient(endpoint string) *ComputeClient {
	return NewTestComputeClientWithOptions(endpoint, nil)
}

func NewTestComputeClientWithOptions(endpoint string, options *unikornv1.RegionOpenstackComputeSpec) *ComputeClient {
	return &ComputeClient{
		client: &gophercloud.ServiceClient{
			ProviderClient: &gophercloud.ProviderClient{},
			Endpoint:       endpoint,
		},
		options:     options,
		flavorCache: cache.New[[]flavors.Flavor](time.Hour),
	}
}

func NewTestBlockStorageClient(endpoint string, options *unikornv1.RegionOpenstackBlockStorageSpec) *BlockStorageClient {
	return &BlockStorageClient{
		client: &gophercloud.ServiceClient{
			ProviderClient: &gophercloud.ProviderClient{},
			Endpoint:       endpoint,
		},
		options:         options,
		volumeTypeCache: cache.New[[]volumetypes.VolumeType](time.Hour),
	}
}

func NewTestImageClient(endpoint string, options *unikornv1.RegionOpenstackImageSpec) *ImageClient {
	return &ImageClient{
		client: &gophercloud.ServiceClient{
			ProviderClient: &gophercloud.ProviderClient{},
			Endpoint:       endpoint,
		},
		options: options,
	}
}

func NewTestNetworkClient(endpoint string) *NetworkClient {
	return &NetworkClient{
		client: &gophercloud.ServiceClient{
			ProviderClient: &gophercloud.ProviderClient{},
			Endpoint:       endpoint,
		},
	}
}

func NewTestPlacementClient(endpoint string, httpClient *http.Client) *PlacementClient {
	providerClient := &gophercloud.ProviderClient{
		HTTPClient: *httpClient,
	}
	providerClient.UseTokenLock()
	providerClient.SetToken("token")

	return &PlacementClient{
		client: &gophercloud.ServiceClient{
			ProviderClient: providerClient,
			Endpoint:       gophercloud.NormalizeURL(endpoint),
			Type:           "placement",
			Microversion:   placementAPIMicroversion,
		},
	}
}

func PlacementClientMicroversion(client *PlacementClient) string {
	return client.client.Microversion
}

func NewTestProvider(client client.Client, region *unikornv1.Region) *Provider {
	return &Provider{
		client: client,
		openstack: &openStackClients{
			client:  client,
			_region: region,
		},
		vlanAllocator: vlan.New(client, region),
	}
}

// NewTestProviderWithImageClient builds a provider as the API server does,
// with a warm image cache, using the given image client. The client objects
// must hold the region and its service account secret.
func NewTestProviderWithImageClient(ctx context.Context, client client.Client, region *unikornv1.Region, secret *corev1.Secret, image *ImageClient) (*Provider, error) {
	p := NewTestProvider(client, region)
	p.openstack.install(&serviceClientState{region: region, secret: secret, image: image})

	// The refresh period is long so a test sees only what writes put in the cache.
	if err := p.runImageCache(ctx, time.Hour); err != nil {
		return nil, err
	}

	return p, nil
}

type TestProviderCredentials struct {
	UserID    string
	Password  string
	ProjectID string
}

func NewTestProviderWithCredentials(client client.Client, region *unikornv1.Region, credentials TestProviderCredentials) *Provider {
	return &Provider{
		client: client,
		openstack: &openStackClients{
			client:  client,
			_region: region,
			_credentials: &providerCredentials{
				userID:    credentials.UserID,
				password:  credentials.Password,
				projectID: credentials.ProjectID,
			},
		},
		vlanAllocator: vlan.New(client, region),
	}
}

type TestPasswordProviderDetails struct {
	Endpoint  string
	UserID    string
	Password  string
	ProjectID string
}

func ProviderForServerCreate(ctx context.Context, p *Provider, identity *unikornv1.Identity, server *unikornv1.Server) (CredentialProvider, error) {
	return p.providerForServerCreate(ctx, identity, server)
}

func PasswordProviderDetails(provider CredentialProvider) (TestPasswordProviderDetails, bool) {
	passwordProvider, ok := provider.(*PasswordProvider)
	if !ok {
		return TestPasswordProviderDetails{}, false
	}

	return TestPasswordProviderDetails{
		Endpoint:  passwordProvider.endpoint,
		UserID:    passwordProvider.userID,
		Password:  passwordProvider.password,
		ProjectID: passwordProvider.projectID,
	}, true
}

func ReconcileNetwork(ctx context.Context, p *Provider, client NetworkInterface, network *unikornv1.Network) (*NetworkExt, error) {
	return p.reconcileNetwork(ctx, client, network)
}

func ReconcileVolume(ctx context.Context, client VolumeInterface, identity *unikornv1.Identity, volume *unikornv1.Volume) error {
	return reconcileVolume(ctx, client, identity, volume)
}

func DeleteVolumeWithClient(ctx context.Context, client VolumeInterface, volume *unikornv1.Volume) error {
	return deleteVolume(ctx, client, volume)
}

func ReconcileSubnet(ctx context.Context, p *Provider, client SubnetInterface, network *unikornv1.Network, openstackNetwork *NetworkExt) (*subnets.Subnet, error) {
	return p.reconcileSubnet(ctx, client, network, openstackNetwork)
}

func ReconcileRouter(ctx context.Context, p *Provider, client RouterInterface, network *unikornv1.Network) (*routers.Router, error) {
	return p.reconcileRouter(ctx, client, network)
}

func ReconcileRouterInterface(ctx context.Context, p *Provider, client NetworkingInterface, router *routers.Router, subnet *subnets.Subnet) error {
	return p.reconcileRouterInterface(ctx, client, router, subnet)
}

func DeleteNetworkWithClient(ctx context.Context, p *Provider, client NetworkingInterface, network *unikornv1.Network) error {
	return p.deleteNetwork(ctx, client, network)
}

func ReconcileSecurityGroup(ctx context.Context, p *Provider, client SecurityGroupInterface, securityGroup *unikornv1.SecurityGroup) (*groups.SecGroup, error) {
	return p.reconcileSecurityGroup(ctx, client, securityGroup)
}

func ReconcileSecurityGroupRules(ctx context.Context, p *Provider, client SecurityGroupInterface, securityGroup *unikornv1.SecurityGroup, openstackSecurityGroup *groups.SecGroup) error {
	return p.reconcileSecurityGroupRules(ctx, client, securityGroup, openstackSecurityGroup)
}

func ReconcileServerPort(ctx context.Context, p *Provider, client NetworkingInterface, server *unikornv1.Server) (*ports.Port, error) {
	return p.reconcileServerPort(ctx, client, server)
}

func ReconcileFloatingIP(ctx context.Context, p *Provider, client FloatingIPInterface, server *unikornv1.Server, port *ports.Port) error {
	return p.reconcileFloatingIP(ctx, client, server, port)
}

func ReconcileLoadBalancerFloatingIP(ctx context.Context, p *Provider, client FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer, vipPortID string) error {
	return p.reconcileLoadBalancerFloatingIP(ctx, client, loadBalancer, vipPortID)
}

func ReconcileServer(ctx context.Context, p *Provider, client ServerInterface, server *unikornv1.Server, port *ports.Port, keyName string) error {
	return p.reconcileServer(ctx, client, server, port, keyName, types.UserDataHash(server.Spec.UserData), nil)
}

// ObserveServer exercises the read and projection a pass makes first.
func ObserveServer(ctx context.Context, p *Provider, client ServerObservationInterface, identity *unikornv1.Identity, server *unikornv1.Server) (*servers.Server, error) {
	return p.observeServer(ctx, identity, server, client, p.baremetalForPhase)
}

func ReconcileServerWithPreflight(ctx context.Context, p *Provider, client ServerInterface, server *unikornv1.Server, port *ports.Port, keyName string, preflight func(context.Context, *unikornv1.Server) error) error {
	return p.reconcileServer(ctx, client, server, port, keyName, types.UserDataHash(server.Spec.UserData), serverCreatePreflight(preflight))
}

// ReconcileServerForCreate exercises the CreateServer copy-back semantics:
// the augmented copy is snapshotted, reconciled, and its status copied back
// onto the caller's server whenever the two differ.
func ReconcileServerForCreate(ctx context.Context, p *Provider, client ServerInterface, server *unikornv1.Server, options *types.ServerCreateOptions, port *ports.Port, keyName string) error {
	return p.reconcileServerForCreate(ctx, client, server, options, port, keyName, nil)
}

// CreateServerWithClients exercises the client-independent core of
// CreateServer — the read and projection, port and floating IP reconciliation,
// then the image rows for a found server or the augmented-copy create for a
// missing one — pinning the production order of those steps.
func CreateServerWithClients(ctx context.Context, p *Provider, networking NetworkingInterface, compute ServerObservationInterface, identity *unikornv1.Identity, server *unikornv1.Server, options *types.ServerCreateOptions, keyName string) (types.ServerCreateResult, error) {
	return p.createServer(ctx, networking, compute, identity, server, options, keyName, nil, func(context.Context, *unikornv1.Server) error { return nil })
}

func ServerDeleteHeld(openstackServer *servers.Server) bool {
	return serverDeleteHeld(openstackServer)
}

func HoldServerDelete(ctx context.Context, server *unikornv1.Server, openstackServer *servers.Server) error {
	return holdServerDelete(ctx, server, openstackServer)
}

func ReleaseServerDelete(server *unikornv1.Server) {
	releaseServerDelete(server)
}

func AttachVolumeWithClients(ctx context.Context, compute ComputeInterface, blockStorage VolumeInterface, server *unikornv1.Server, volume *unikornv1.Volume) (*types.ServerVolumeAttachment, error) {
	return attachVolume(ctx, compute, blockStorage, server, volume)
}

func DetachVolumeWithClients(ctx context.Context, compute ComputeInterface, blockStorage VolumeInterface, server *unikornv1.Server, volume *unikornv1.Volume) error {
	return detachVolume(ctx, compute, blockStorage, server, volume)
}

func ResolveServerKeyName(server *unikornv1.Server, identity *unikornv1.OpenstackIdentity) string {
	return resolveServerKeyName(server, identity)
}

func LoadBalancerNetwork(ctx context.Context, p *Provider, loadBalancer *unikornv1.LoadBalancer) (*unikornv1.Network, error) {
	return p.loadBalancerNetwork(ctx, loadBalancer)
}

func ReconcileLoadBalancer(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, subnetID string) (*loadbalancers.LoadBalancer, error) {
	return p.reconcileLoadBalancer(ctx, lbClient, loadBalancer, subnetID)
}

func ReconcileListener(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, loadBalancerID, defaultPoolID string) (*listeners.Listener, error) {
	return p.reconcileListener(ctx, lbClient, loadBalancer, listener, loadBalancerID, defaultPoolID)
}

func ReconcilePool(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, loadBalancerID string) (*pools.Pool, error) {
	return p.reconcilePool(ctx, lbClient, loadBalancer, listener, loadBalancerID)
}

func ReconcileMembers(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, poolID string) ([]pools.Member, bool, error) {
	return p.reconcileMembers(ctx, lbClient, loadBalancer, listener, poolID)
}

func OctaviaMemberOperatingStatus(status string) (unikornv1.LoadBalancerMemberOperatingStatus, bool) {
	return octaviaMemberOperatingStatus(status)
}

func ReconcileMonitor(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, poolID string) (*monitors.Monitor, error) {
	return p.reconcileMonitor(ctx, lbClient, loadBalancer, listener, poolID)
}

func PruneOrphanedListenersOnce(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, loadBalancerID string) (bool, error) {
	return p.pruneOrphanedListenersOnce(ctx, lbClient, loadBalancer, loadBalancerID)
}

func PruneOrphanedPoolsAndMonitorsOnce(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, loadBalancerID string) (bool, error) {
	return p.pruneOrphanedPoolsAndMonitorsOnce(ctx, lbClient, loadBalancer, loadBalancerID)
}

func CreateLoadBalancerWithClient(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, fipClient FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer, subnetID string) error {
	return p.createLoadBalancer(ctx, lbClient, fipClient, loadBalancer, subnetID)
}

func DeleteLoadBalancerWithClient(ctx context.Context, p *Provider, lbClient LoadBalancingInterface, fipClient FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer) error {
	return p.deleteLoadBalancer(ctx, lbClient, fipClient, loadBalancer)
}

//nolint:gochecknoglobals
var ClassifyOctaviaStatus = classifyOctaviaStatus

//nolint:gochecknoglobals
var OctaviaPoolProtocol = octaviaPoolProtocol

//nolint:gochecknoglobals
var OctaviaListenerProtocol = octaviaListenerProtocol

//nolint:gochecknoglobals
var OctaviaMonitorType = octaviaMonitorType

//nolint:gochecknoglobals
var IdleTimeoutMillis = idleTimeoutMillis

//nolint:gochecknoglobals
var BuildLoadBalancerCreateOpts = buildLoadBalancerCreateOpts

//nolint:gochecknoglobals
var BuildListenerCreateOpts = buildListenerCreateOpts

//nolint:gochecknoglobals
var BuildPoolCreateOpts = buildPoolCreateOpts

//nolint:gochecknoglobals
var BuildMonitorCreateOpts = buildMonitorCreateOpts

//nolint:gochecknoglobals
var BuildMemberOpts = buildMemberOpts

func DeleteSecurityGroupWithClient(ctx context.Context, client NetworkingInterface, securityGroup *unikornv1.SecurityGroup) error {
	return deleteSecurityGroup(ctx, client, securityGroup)
}
