/*
Copyright 2024-2025 the Unikorn Authors.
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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/baremetal/v1/nodes"
	"github.com/gophercloud/gophercloud/v2/openstack/blockstorage/v3/volumetypes"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/roles"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/listeners"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/loadbalancers"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/monitors"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/pools"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
	"github.com/gophercloud/utils/openstack/clientconfig"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	"github.com/unikorn-cloud/core/pkg/util/cache"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	regionids "github.com/unikorn-cloud/region/pkg/ids"
	"github.com/unikorn-cloud/region/pkg/providers/allocation/vlan"
	"github.com/unikorn-cloud/region/pkg/providers/types"
	"github.com/unikorn-cloud/region/pkg/providers/util"

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/yaml"
)

const (
	osKernelLabel   = "unikorn:os:kernel"
	osFamilyLabel   = "unikorn:os:family"
	osDistroLabel   = "unikorn:os:distro"
	osVersionLabel  = "unikorn:os:version"
	osVariantLabel  = "unikorn:os:variant"
	osCodenameLabel = "unikorn:os:codename"

	virtualizationLabel   = "unikorn:virtualization"
	gpuModelsLabel        = "unikorn:gpu_models"
	gpuVendorLabel        = "unikorn:gpu_vendor"
	gpuDriverVersionLabel = "unikorn:gpu_driver_version"

	packageLabelPrefix = "unikorn:package:"

	kubernetesVersionLabel = "unikorn:kubernetes_version"

	organizationIDLabel = "unikorn:organization:id"
	tagLabelPrefix      = "unikorn:tag:"
	identityIDLabel     = "unikorn:identity_id"

	containerFormatBare = "bare" // there's no const in gophercloud for this, so we have our own.

	// These ones are well defined openstack image properties.
	imageArchitectureProperty = "architecture"
)

type providerCredentials struct {
	endpoint  string
	domainID  string
	projectID string
	userID    string
	password  string
}

type Provider struct {
	// client is Kubernetes client.
	client client.Client

	openstack *openStackClients

	// vlan allocation table.
	// NOTE: this can only be used by a single client unless it's moved
	// into a Kubernetes resource of some variety to gain speculative locking
	// powers.
	vlanAllocator *vlan.Allocator

	// imageCache is used to downsample the OpenStack image API, because responses can
	// take seconds. This reduces the effect of that latency on all callers.
	imageCache *cache.RefreshAheadCache[types.Image, *types.Image]

	// serverDeletes spaces DELETEs re-sent to a server Nova is deleting.
	serverDeletes serverDeleteRecord
}

var _ types.Provider = &Provider{}

type Options struct {
	// WarmImageCache enables startup-time image cache initialization.
	WarmImageCache bool
}

// New constructs an OpenStack provider.
//
// Provider construction has two phases:
// 1. Bootstrap service-client state with initClient before any controller cache exists.
// 2. Return a provider that retains runtimeClient for all subsequent Kubernetes reads.
//
// This makes the bootstrap/runtime boundary explicit: direct reads are used only while
// building the initial OpenStack client state, and normal provider operation switches
// back to the runtime client immediately afterwards.
func New(ctx context.Context, initClient client.Client, runtimeClient client.Client, region *unikornv1.Region, opts Options) (*Provider, error) {
	bootstrapState, err := bootstrapServiceClientState(ctx, initClient, region)
	if err != nil {
		return nil, err
	}

	p := &Provider{
		client: runtimeClient,
		openstack: &openStackClients{
			client:  runtimeClient,
			_region: region,
		},
		vlanAllocator: vlan.New(runtimeClient, region),
	}

	// Install the bootstrapped OpenStack client state onto the long-lived runtime wrapper.
	// After this point, Kubernetes reads flow through runtimeClient and no bootstrap-only
	// client is retained by the provider.
	p.openstack.install(bootstrapState)

	if opts.WarmImageCache {
		imageCacheOptions := &cache.RefreshAheadCacheOptions{
			RefreshPeriod: time.Minute,
		}

		imageCache := cache.NewRefreshAheadCache[types.Image](p.imageRefresh, imageCacheOptions)
		if err := imageCache.Run(ctx); err != nil {
			return nil, err
		}

		p.imageCache = imageCache
	}

	return p, nil
}

// getProviderFromServicePrincipalData creates a generic provider client from ephemeral
// per-service principal credentials.
func (p *Provider) getProviderFromServicePrincipalData(identity *unikornv1.OpenstackIdentity) (CredentialProvider, error) {
	if identity.Spec.UserID == nil {
		return nil, fmt.Errorf("%w: service principal user ID not set", coreerrors.ErrConsistency)
	}

	if identity.Spec.Password == nil {
		return nil, fmt.Errorf("%w: service principal password not set", coreerrors.ErrConsistency)
	}

	if identity.Spec.ProjectID == nil {
		return nil, fmt.Errorf("%w: service principal project not set", coreerrors.ErrConsistency)
	}

	region, _ := p.openstack.regionSnapshot()

	return NewPasswordProvider(region.Spec.Openstack.Endpoint, *identity.Spec.UserID, *identity.Spec.Password, *identity.Spec.ProjectID), nil
}

// computeFromServicePrincipalData gets a compute client scoped to the service principal data.
func (p *Provider) computeFromServicePrincipalData(ctx context.Context, identity *unikornv1.OpenstackIdentity) (ComputeInterface, error) {
	provider, err := p.getProviderFromServicePrincipalData(identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewComputeClient(ctx, provider, region.Spec.Openstack.Compute)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// getProviderFromServicePrincipal takes a service principal and returns a generic
// provider client for it.
func (p *Provider) getProviderFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (CredentialProvider, error) {
	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		return nil, err
	}

	return p.getProviderFromServicePrincipalData(openstackIdentity)
}

// getPrivilegedProviderFromServicePrincipal binds itself to the service principal's project
// but uses the provider's top level admin credentials.
func (p *Provider) getPrivilegedProviderFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (CredentialProvider, error) {
	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		return nil, err
	}

	if openstackIdentity.Spec.ProjectID == nil {
		return nil, fmt.Errorf("%w: service principal project not set", coreerrors.ErrConsistency)
	}

	region, credentials := p.openstack.regionSnapshot()

	return NewPasswordProvider(region.Spec.Openstack.Endpoint, credentials.userID, credentials.password, *openstackIdentity.Spec.ProjectID), nil
}

// computeFromServicePrincipal gets a compute client scoped to the service principal.
func (p *Provider) computeFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (ComputeInterface, error) {
	provider, err := p.getProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewComputeClient(ctx, provider, region.Spec.Openstack.Compute)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// providerForServerCreate gets the credential provider to use for creating a server.
func (p *Provider) providerForServerCreate(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (CredentialProvider, error) {
	if server.Spec.InfrastructureRef != nil {
		return p.getPrivilegedProviderFromServicePrincipal(ctx, identity)
	}

	return p.getProviderFromServicePrincipal(ctx, identity)
}

// baremetalPhaseProvider returns the credential provider used for Ironic
// node lookups that feed Server Phase derivation. Node-to-instance mapping
// is provider infrastructure state, so use the top-level Region credentials
// scoped to the service principal's project rather than the tenant
// service-principal credentials.
func (p *Provider) baremetalPhaseProvider(ctx context.Context, identity *unikornv1.Identity) (CredentialProvider, error) {
	return p.getPrivilegedProviderFromServicePrincipal(ctx, identity)
}

func (p *Provider) baremetalForPhase(ctx context.Context, identity *unikornv1.Identity) (BaremetalInterface, error) {
	provider, err := p.baremetalPhaseProvider(ctx, identity)
	if err != nil {
		return nil, err
	}

	client, err := NewBaremetalClient(ctx, provider)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// computeForServerCreate gets a compute client for creating a server.
func (p *Provider) computeForServerCreate(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (ComputeInterface, error) {
	provider, err := p.providerForServerCreate(ctx, identity, server)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewComputeClient(ctx, provider, region.Spec.Openstack.Compute)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// imageFromServicePrincipal gets a compute client scoped to the service principal data.
func (p *Provider) imageFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (*ImageClient, error) {
	provider, err := p.getProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewImageClient(ctx, provider, region.Spec.Openstack.Image)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// privilegedImageFromServicePrincipal gets a compute client scoped to the service principal data
// but with "manager" credentials.
func (p *Provider) privilegedImageFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (*ImageClient, error) {
	provider, err := p.getPrivilegedProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewImageClient(ctx, provider, region.Spec.Openstack.Image)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// networkFromServicePrincipal gets a network client scoped to the service principal.
func (p *Provider) networkFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (NetworkingInterface, error) {
	provider, err := p.getProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewNetworkClient(ctx, provider, region.Spec.Openstack.Network)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// blockStorageFromServicePrincipal gets a block storage client scoped to the
// service principal's project.
func (p *Provider) blockStorageFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (VolumeInterface, error) {
	provider, err := p.getProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewBlockStorageClient(ctx, provider, region.Spec.Openstack.BlockStorage)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// privilegedNetworkFromServicePrincipal gets a network client scoped to the service principal's
// project but with "manager" credentials.
func (p *Provider) privilegedNetworkFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (NetworkingInterface, error) {
	provider, err := p.getPrivilegedProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	client, err := NewNetworkClient(ctx, provider, region.Spec.Openstack.Network)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// loadBalancerFromServicePrincipal gets a load balancer client scoped to the service principal.
func (p *Provider) loadBalancerFromServicePrincipal(ctx context.Context, identity *unikornv1.Identity) (LoadBalancingInterface, error) {
	provider, err := p.getProviderFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	client, err := NewLoadBalancerClient(ctx, provider)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// Region returns the provider's region.
func (p *Provider) Region(ctx context.Context) (*unikornv1.Region, error) {
	region, _, err := p.openstack.regionRefresh(ctx)

	return region, err
}

// Flavors list all available flavors.
func (p *Provider) Flavors(ctx context.Context) (types.FlavorList, error) {
	compute, err := p.openstack.compute(ctx)
	if err != nil {
		return nil, err
	}

	resources, err := compute.GetFlavors(ctx)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	return convertFlavors(resources, region), nil
}

// openstackDefaultArchitecture resolves the Region-configured fallback while
// retaining the legacy x86_64 behavior for objects that bypass CRD defaulting.
func openstackDefaultArchitecture(region *unikornv1.Region) types.Architecture {
	if region == nil || region.Spec.Openstack == nil || region.Spec.Openstack.DefaultArchitecture == nil {
		return types.X86_64
	}

	return types.Architecture(*region.Spec.Openstack.DefaultArchitecture)
}

func convertFlavors(resources []flavors.Flavor, region *unikornv1.Region) types.FlavorList {
	result := make(types.FlavorList, len(resources))
	defaultArchitecture := openstackDefaultArchitecture(region)

	for i := range resources {
		flavor := &resources[i]

		// API memory is in MiB and disk is in GB. Per-flavor metadata below
		// takes precedence over the Region-level architecture fallback.
		f := types.Flavor{
			ID:           flavor.ID,
			Name:         flavor.Name,
			Architecture: defaultArchitecture,
			CPUs:         flavor.VCPUs,
			Memory:       resource.NewQuantity(int64(flavor.RAM)<<20, resource.BinarySI),
			Disk:         resource.NewScaledQuantity(int64(flavor.Disk), resource.Giga),
		}

		// Apply any per-flavor metadata overrides.
		applyFlavorMetadata(&f, region, flavor.ID)

		result[i] = f
	}

	return result
}

// applyFlavorMetadata overlays any Region-level per-flavor metadata (CPU, GPU,
// InfiniBand, bare-metal/pinning) onto the converted flavor.
func applyFlavorMetadata(f *types.Flavor, region *unikornv1.Region, flavorID string) {
	if region == nil || region.Spec.Openstack == nil || region.Spec.Openstack.Compute == nil || region.Spec.Openstack.Compute.Flavors == nil {
		return
	}

	i := slices.IndexFunc(region.Spec.Openstack.Compute.Flavors.Metadata, func(metadata unikornv1.FlavorMetadata) bool {
		return flavorID == metadata.ID
	})
	if i < 0 {
		return
	}

	metadata := &region.Spec.Openstack.Compute.Flavors.Metadata[i]

	f.Baremetal = metadata.Baremetal
	f.PinnedOnly = metadata.PinnedOnly

	if metadata.CPU != nil {
		if metadata.CPU.Architecture != nil {
			f.Architecture = types.Architecture(*metadata.CPU.Architecture)
		}

		f.CPUFamily = metadata.CPU.Family
	}

	if metadata.GPU != nil {
		f.GPU = &types.GPU{
			// TODO: while these align, you should really put a
			// proper conversion in here.
			Vendor:        types.GPUVendor(metadata.GPU.Vendor),
			Model:         metadata.GPU.Model,
			Memory:        metadata.GPU.Memory,
			PhysicalCount: metadata.GPU.PhysicalCount,
			LogicalCount:  metadata.GPU.LogicalCount,
		}
	}

	if metadata.InfiniBand != nil {
		f.InfiniBand = &types.InfiniBand{
			PortCount: metadata.InfiniBand.PortCount,
		}
	}
}

func (p *Provider) VolumeClasses(ctx context.Context) (types.VolumeClassList, error) {
	blockStorage, err := p.openstack.blockStorage(ctx)
	if err != nil {
		return nil, err
	}

	resources, err := blockStorage.GetVolumeTypes(ctx)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	return convertVolumeClasses(region, resources), nil
}

func convertVolumeClasses(region *unikornv1.Region, resources []volumetypes.VolumeType) types.VolumeClassList {
	var config *unikornv1.OpenstackVolumeClassesSpec
	if region != nil && region.Spec.Openstack != nil {
		config = openstackVolumeClassesConfig(region.Spec.Openstack.BlockStorage)
	}

	result := make(types.VolumeClassList, 0, len(resources))

	for i := range resources {
		resource := &resources[i]

		class := types.VolumeClass{
			ID:          resource.ID,
			Name:        resource.Name,
			Description: resource.Description,
		}

		if metadata := volumeClassMetadata(config, resource.ID); metadata != nil {
			if metadata.SupportedFlavors != nil {
				class.SupportedFlavorIDs = slices.Clone(metadata.SupportedFlavors.IDs)
			}

			if metadata.MinimumSizeGiB != nil {
				class.MinimumSizeGiB = ptr.To(*metadata.MinimumSizeGiB)
			}

			if metadata.MaximumSizeGiB != nil {
				class.MaximumSizeGiB = ptr.To(*metadata.MaximumSizeGiB)
			}

			class.Media = types.VolumeClassMedia(metadata.Media)
			class.Encrypted = metadata.Encrypted

			class.Performance = convertVolumeClassPerformance(metadata.Performance)
		}

		result = append(result, class)
	}

	return result
}

func volumeClassMetadata(config *unikornv1.OpenstackVolumeClassesSpec, id string) *unikornv1.VolumeClassMetadata {
	if config == nil {
		return nil
	}

	i := slices.IndexFunc(config.Metadata, func(metadata unikornv1.VolumeClassMetadata) bool {
		return id == metadata.ID
	})
	if i < 0 {
		return nil
	}

	return &config.Metadata[i]
}

func convertVolumeClassPerformance(in *unikornv1.VolumeClassPerformanceSpec) *types.VolumeClassPerformance {
	if in == nil {
		return nil
	}

	out := &types.VolumeClassPerformance{}

	if in.MaxIOPS != nil {
		out.MaxIOPS = ptr.To(*in.MaxIOPS)
	}

	if in.MaxThroughput != nil {
		out.MaxThroughput = ptr.To(*in.MaxThroughput)
	}

	return out
}

// imageOS extracts the image OS from the image properties.
func imageOS(image *images.Image) types.ImageOS {
	kernel, _ := image.Properties[osKernelLabel].(string)
	family, _ := image.Properties[osFamilyLabel].(string)
	distro, _ := image.Properties[osDistroLabel].(string)
	version, _ := image.Properties[osVersionLabel].(string)

	result := types.ImageOS{
		Kernel:  types.OsKernel(kernel),
		Family:  family,
		Distro:  distro,
		Version: version,
	}

	if variant, exists := image.Properties[osVariantLabel].(string); exists {
		result.Variant = &variant
	}

	if codename, exists := image.Properties[osCodenameLabel].(string); exists {
		result.Codename = &codename
	}

	return result
}

// imagePackages extracts the image packages from the image properties.
func imagePackages(image *images.Image) *types.ImagePackages {
	result := make(types.ImagePackages)

	for key, value := range image.Properties {
		// Check if the key starts with "unikorn:package:"
		if strings.HasPrefix(key, packageLabelPrefix) {
			packageName := key[len(packageLabelPrefix):]

			if strValue, ok := value.(string); ok {
				result[packageName] = strValue
			}
		}
	}

	// https://github.com/unikorn-cloud/specifications/blob/main/specifications/providers/openstack/flavors_and_images.md
	// kubernetes_version was removed in v2.0.0 of the specification, but we still support it for backwards compatibility.
	if _, exists := result["kubernetes"]; !exists {
		if version, ok := image.Properties[kubernetesVersionLabel].(string); ok {
			result["kubernetes"] = version
		}
	}

	return &result
}

func isPublicOrOrganizationOwnedImage(image *types.Image, organizationIDs []string) bool {
	return image.OrganizationID == nil || slices.Contains(organizationIDs, *image.OrganizationID)
}

func isOrganizationOwnedImage(image *types.Image, organizationIDs []string) bool {
	return image.OrganizationID != nil && slices.Contains(organizationIDs, *image.OrganizationID)
}

func imageStatus(image *images.Image) types.ImageStatus {
	var status types.ImageStatus

	switch image.Status {
	case images.ImageStatusQueued:
		status = types.ImageStatusPending
	case images.ImageStatusSaving, images.ImageStatusImporting, images.ImageStatusUploading:
		status = types.ImageStatusCreating
	case images.ImageStatusActive:
		status = types.ImageStatusReady
	case images.ImageStatusKilled:
		status = types.ImageStatusFailed
	case images.ImageStatusDeleted, images.ImageStatusPendingDelete, images.ImageStatusDeactivated:
		// These statuses are not directly mappable, mark them as failed.
		status = types.ImageStatusFailed
	}

	return status
}

func imageArchitecture(image *images.Image, defaultArchitecture types.Architecture) types.Architecture {
	if v, ok := image.Properties[imageArchitectureProperty].(string); ok && v != "" {
		return types.Architecture(v)
	}

	return defaultArchitecture
}

func imageTags(image *images.Image) map[string]string {
	tags := make(map[string]string)

	for k, v := range image.Properties {
		if strings.HasPrefix(k, tagLabelPrefix) {
			value, ok := v.(string) // empty string if this type assertion fails
			if ok {
				tags[k[len(tagLabelPrefix):]] = value
			}
		}
	}

	if len(tags) == 0 {
		return nil
	}

	return tags
}

func convertImage(image *images.Image, defaultArchitecture types.Architecture) (*types.Image, error) {
	var organizationID *string
	if temp, _ := image.Properties[organizationIDLabel].(string); temp != "" {
		organizationID = &temp
	}

	size := image.MinDiskGigabytes

	if size == 0 {
		// Round up to the nearest GiB.
		size = int((image.VirtualSize + (1 << 30) - 1) >> 30)
	}

	virtualization, _ := image.Properties[virtualizationLabel].(string)

	identityID, _ := image.Properties[identityIDLabel].(string)

	tags := imageTags(image)

	providerImage := types.Image{
		ID:             image.ID,
		Name:           image.Name,
		Tags:           tags,
		OrganizationID: organizationID,
		Created:        image.CreatedAt,
		Modified:       image.UpdatedAt,
		Architecture:   imageArchitecture(image, defaultArchitecture),
		SizeGiB:        size,
		Virtualization: types.ImageVirtualization(virtualization),
		OS:             imageOS(image),
		Packages:       imagePackages(image),
		Status:         imageStatus(image),
		IdentityID:     identityID,
	}

	if gpuVendor, ok := image.Properties[gpuVendorLabel].(string); ok {
		gpuDriver, ok := image.Properties[gpuDriverVersionLabel].(string)
		if !ok {
			// TODO: it's perhaps better to just skip this one, rather than kill the entire service??
			return nil, fmt.Errorf("%w: GPU driver is not defined for image %s", coreerrors.ErrKey, image.ID)
		}

		gpu := &types.ImageGPU{
			Vendor: types.GPUVendor(gpuVendor),
			Driver: gpuDriver,
		}

		if models, ok := image.Properties[gpuModelsLabel].(string); ok {
			gpu.Models = strings.Split(models, ",")
		}

		providerImage.GPU = gpu
	}

	return &providerImage, nil
}

type imageFilter func(*types.Image) bool

// TODO: this operates on generic types now, so shouldn't live here.
// However it relies on some RBAC functions defined internally that
// are still needed by part of this package.
type imageQuery struct {
	listFunc func() (*cache.ListSnapshot[types.Image], error)
	filters  []imageFilter
}

func (q *imageQuery) AvailableToOrganization(organizationIDs ...identityids.OrganizationID) types.ImageQuery {
	ids := types.OrganizationIDStrings(organizationIDs)

	q.filters = append(q.filters, func(im *types.Image) bool {
		return !isPublicOrOrganizationOwnedImage(im, ids)
	})

	return q
}

func (q *imageQuery) OwnedByOrganization(organizationIDs ...identityids.OrganizationID) types.ImageQuery {
	ids := types.OrganizationIDStrings(organizationIDs)

	q.filters = append(q.filters, func(im *types.Image) bool {
		return !isOrganizationOwnedImage(im, ids)
	})

	return q
}

func (q *imageQuery) StatusIn(statuses ...types.ImageStatus) types.ImageQuery {
	q.filters = append(q.filters, func(im *types.Image) bool {
		return !slices.Contains(statuses, im.Status)
	})

	return q
}

func (q *imageQuery) filter(im *types.Image) bool {
	for _, f := range q.filters {
		if f(im) {
			return true
		}
	}

	return false
}

func (q *imageQuery) List(_ context.Context) (types.ImageList, error) {
	images, err := q.listFunc()
	if err != nil {
		return nil, err
	}

	images.Items = slices.DeleteFunc(images.Items, func(i *types.Image) bool {
		return q.filter(i)
	})

	return images, nil
}

// imageRefresh happens in the background periodically and on invalidation.
// Do as much work here as is possible to hide the cost from API calls.
func (p *Provider) imageRefresh(ctx context.Context) ([]*types.Image, error) {
	imageService, err := p.openstack.image(ctx)
	if err != nil {
		return nil, err
	}

	resources, err := imageService.ListImages(ctx)
	if err != nil {
		return nil, err
	}

	items := make([]*types.Image, len(resources))
	region, _ := p.openstack.regionSnapshot()
	defaultArchitecture := openstackDefaultArchitecture(region)

	for i := range resources {
		item, err := convertImage(&resources[i], defaultArchitecture)
		if err != nil {
			return nil, err
		}

		items[i] = item
	}

	return items, nil
}

// imageGetter is the part of ImageClient that GetImageUncached needs.
type imageGetter interface {
	GetImage(ctx context.Context, id string) (*images.Image, error)
}

// GetImageUncached reads the image from Glance, bypassing the cache.
func (p *Provider) GetImageUncached(ctx context.Context, organizationID identityids.OrganizationID, imageID regionids.ImageID) (*types.Image, error) {
	imageService, err := p.openstack.image(ctx)
	if err != nil {
		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	return getImageUncached(ctx, imageService, openstackDefaultArchitecture(region), organizationID, imageID)
}

// getImageUncached maps Glance's raw 404 to not found; the client's own
// ErrResourceNotFound (an image it filters out as invalid) already is one.
func getImageUncached(ctx context.Context, client imageGetter, defaultArchitecture types.Architecture, organizationID identityids.OrganizationID, imageID regionids.ImageID) (*types.Image, error) {
	resource, err := client.GetImage(ctx, imageID.String())
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return nil, fmt.Errorf("%w: image %s", coreerrors.ErrResourceNotFound, imageID)
		}

		return nil, err
	}

	image, err := convertImage(resource, defaultArchitecture)
	if err != nil {
		return nil, err
	}

	if !isPublicOrOrganizationOwnedImage(image, []string{organizationID.String()}) {
		return nil, fmt.Errorf("%w: image %s is not accessible to organization %s", coreerrors.ErrResourceNotFound, imageID, organizationID)
	}

	return image, nil
}

func (p *Provider) QueryImages() (types.ImageQuery, error) {
	if p.imageCache == nil {
		return nil, fmt.Errorf("%w: image caching is disabled", coreerrors.ErrResourceNotFound)
	}

	return &imageQuery{listFunc: p.imageCache.List}, nil
}

// GetImage retrieves a specific image by its ID.
func (p *Provider) GetImage(ctx context.Context, organizationID identityids.OrganizationID, imageID regionids.ImageID) (*types.Image, error) {
	if p.imageCache == nil {
		return nil, fmt.Errorf("%w: image caching is disabled", coreerrors.ErrResourceNotFound)
	}

	image, err := p.imageCache.Get(imageID.String())
	if err != nil {
		if errors.Is(err, cache.ErrNotFound) {
			return nil, fmt.Errorf("%w: image %s", coreerrors.ErrResourceNotFound, imageID)
		}

		return nil, err
	}

	if !isPublicOrOrganizationOwnedImage(image.Item, []string{organizationID.String()}) {
		return nil, fmt.Errorf(
			"%w: image %s is not accessible to organization %s",
			coreerrors.ErrResourceNotFound,
			imageID,
			organizationID,
		)
	}

	return image.Item, nil
}

func setIfNotNil[T ~string](metadata map[string]string, key string, value *T) {
	if value != nil {
		metadata[key] = string(*value)
	}
}

func createImageMetadata(image *types.Image) (map[string]string, error) {
	metadata := make(map[string]string)

	metadata[osKernelLabel] = string(image.OS.Kernel)
	metadata[osFamilyLabel] = image.OS.Family
	metadata[osDistroLabel] = image.OS.Distro
	metadata[osVersionLabel] = image.OS.Version
	setIfNotNil(metadata, osVariantLabel, image.OS.Variant)
	setIfNotNil(metadata, osCodenameLabel, image.OS.Codename)

	for k, v := range image.Tags {
		metadata[tagLabelPrefix+k] = v
	}

	if image.Packages != nil {
		for name, version := range *image.Packages {
			key := fmt.Sprintf("%s%s", packageLabelPrefix, name)
			metadata[key] = version
		}
	}

	if image.GPU != nil {
		if image.GPU.Vendor == "" {
			return nil, fmt.Errorf("%w: GPU vendor must be defined when GPU information is provided", coreerrors.ErrKey)
		}

		if len(image.GPU.Models) == 0 {
			return nil, fmt.Errorf("%w: GPU models must be defined when GPU information is provided", coreerrors.ErrKey)
		}

		if image.GPU.Driver == "" {
			return nil, fmt.Errorf("%w: GPU driver must be defined when GPU information is provided", coreerrors.ErrKey)
		}

		gpuModels := strings.Join(image.GPU.Models, ",")

		metadata[gpuVendorLabel] = string(image.GPU.Vendor)
		metadata[gpuModelsLabel] = gpuModels
		metadata[gpuDriverVersionLabel] = image.GPU.Driver
	}

	metadata[imageArchitectureProperty] = string(image.Architecture)
	metadata[virtualizationLabel] = string(image.Virtualization)
	setIfNotNil(metadata, organizationIDLabel, image.OrganizationID)

	metadata["hw_disk_bus"] = "scsi"
	metadata["hw_firmware_type"] = "uefi"
	metadata["hw_scsi_model"] = "virtio-scsi"

	// See: https://docs.openstack.org/nova/latest/admin/hw-machine-type.html
	switch image.Architecture {
	case types.X86_64:
		metadata["hw_machine_type"] = "q35"
	case types.Aarch64:
		metadata["hw_machine_type"] = "virt"
	}

	return metadata, nil
}

// CreateImage creates a new image.
func (p *Provider) CreateImage(ctx context.Context, image *types.Image, uri string) (*types.Image, error) {
	if p.imageCache == nil {
		return nil, fmt.Errorf("%w: image caching is disabled", coreerrors.ErrResourceNotFound)
	}

	imageService, err := p.openstack.image(ctx)
	if err != nil {
		return nil, err
	}

	properties, err := createImageMetadata(image)
	if err != nil {
		return nil, err
	}

	opts := &images.CreateOpts{
		Name:            image.Name,
		Visibility:      ptr.To(images.ImageVisibilityPublic),
		ContainerFormat: containerFormatBare,
		DiskFormat:      "raw",
		Properties:      properties,
	}

	resource, err := imageService.CreateImage(ctx, opts)
	if err != nil {
		return nil, err
	}

	if err := imageService.Import(ctx, resource.ID, uri); err != nil {
		return nil, err
	}

	// Bridge successful writes into the cache immediately so the handler does not need
	// to force a synchronous Glance relist back onto the request path.
	//
	// This seeds the cache from the pre-import Glance response, so callers may observe
	// an intermediate queued/importing status until the next background refresh
	// converges on the fully updated image state.
	region, _ := p.openstack.regionSnapshot()

	syntheticImage, err := convertImage(resource, openstackDefaultArchitecture(region))
	if err != nil {
		return nil, err
	}

	if err := p.imageCache.InsertIfAbsent(syntheticImage); err != nil {
		return nil, err
	}

	return syntheticImage, nil
}

func (p *Provider) DeleteImage(ctx context.Context, imageID regionids.ImageID) error {
	if p.imageCache == nil {
		return fmt.Errorf("%w: image caching is disabled", coreerrors.ErrResourceNotFound)
	}

	imageIDString := imageID.String()

	image, err := p.imageCache.Get(imageIDString)
	if err != nil {
		return err
	}

	// If we've set the identity ID, then that means it's a snapshot and
	// currently lives in the service principal's project, so rescope to
	// that.
	if identityID := image.Item.IdentityID; identityID != "" {
		identity := &unikornv1.Identity{}

		region, _ := p.openstack.regionSnapshot()

		if err := p.client.Get(ctx, client.ObjectKey{Namespace: region.Namespace, Name: identityID}, identity); err != nil {
			return err
		}

		imageService, err := p.imageFromServicePrincipal(ctx, identity)
		if err != nil {
			return err
		}

		return p.deleteImage(ctx, imageService, image.Item, imageIDString)
	}

	// Otherwise it exists in our project...
	imageService, err := p.openstack.image(ctx)
	if err != nil {
		return err
	}

	return p.deleteImage(ctx, imageService, image.Item, imageIDString)
}

func (p *Provider) deleteImage(ctx context.Context, imageService *ImageClient, image *types.Image, imageID string) error {
	if p.imageCache == nil {
		return fmt.Errorf("%w: image caching is disabled", coreerrors.ErrResourceNotFound)
	}

	if err := imageService.DeleteImage(ctx, imageID); err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return fmt.Errorf("image %w", coreerrors.ErrResourceNotFound)
		}

		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return types.ErrImageStillInUse
		}

		return err
	}

	// Bridge delete visibility through the cache immediately without forcing a blocking
	// relist. The public provider model does not have a delete-tombstone image status,
	// so we mark the cached entry failed until a later refresh removes it.
	//
	// Cache reads are intentionally zero-copy for performance, so image may alias the
	// currently published cache object. Clone before mutating the status we upsert back
	// into the cache.
	//
	// The current cache API no longer supports a custom retire-on-absence policy for
	// Upsert overlays, so this tombstone remains visible only until the next
	// authoritative refresh that starts after this write.
	deleting := image.DeepCopy()
	deleting.Status = types.ImageStatusFailed

	// Image cache warmup is part of API readiness, so Upsert is expected to be available
	// for all normal request paths by the time delete can be called.
	if err := p.imageCache.Upsert(deleting); err != nil {
		return err
	}

	return nil
}

// ListExternalNetworks returns a list of external networks if the platform
// supports such a concept.
func (p *Provider) ListExternalNetworks(ctx context.Context) (types.ExternalNetworks, error) {
	networking, err := p.openstack.network(ctx)
	if err != nil {
		return nil, err
	}

	result, err := networking.ExternalNetworks(ctx)
	if err != nil {
		return nil, err
	}

	out := make(types.ExternalNetworks, len(result))

	for i, in := range result {
		out[i] = types.ExternalNetwork{
			ID:   in.ID,
			Name: in.Name,
		}
	}

	return out, nil
}

const (
	// Projects are randomly named to avoid clashes, so we need to add some tags
	// in order to be able to reason about who they really belong to.  It is also
	// useful to have these in place so we can spot orphaned resources and garbage
	// collect them.
	OrganizationTag = "organization"
	ProjectTag      = "project"
)

// projectTags defines how to tag projects.
func projectTags(identity *unikornv1.OpenstackIdentity) []string {
	tags := []string{
		OrganizationTag + "=" + identity.Labels[coreconstants.OrganizationLabel],
		ProjectTag + "=" + identity.Labels[coreconstants.ProjectLabel],
	}

	return tags
}

func identityResourceName(identity *unikornv1.OpenstackIdentity) string {
	return "unikorn-identity-" + identity.Name
}

// provisionUser creates a new user in the managed domain with a random password.
// There is a 1:1 mapping of user to project, and the project name is unique in the
// domain, so just reuse this, we can clean them up at the same time.
func (p *Provider) provisionUser(ctx context.Context, identityService *IdentityClient, identity *unikornv1.OpenstackIdentity) error {
	if identity.Spec.UserID != nil {
		return nil
	}

	name := identityResourceName(identity)
	password := string(uuid.NewUUID())
	_, credentials := p.openstack.regionSnapshot()

	user, err := identityService.CreateUser(ctx, credentials.domainID, name, password)
	if err != nil {
		return err
	}

	identity.Spec.UserID = &user.ID
	identity.Spec.Password = &password

	return nil
}

// provisionProject creates a project per-cluster.  Cluster API provider Openstack is
// somewhat broken in that networks can alias and cause all kinds of disasters, so it's
// safest to have one cluster in one project so it has its own namespace.
func (p *Provider) provisionProject(ctx context.Context, identityService *IdentityClient, identity *unikornv1.OpenstackIdentity) error {
	if identity.Spec.ProjectID != nil {
		return nil
	}

	name := identityResourceName(identity)
	_, credentials := p.openstack.regionSnapshot()

	project, err := identityService.CreateProject(ctx, credentials.domainID, name, projectTags(identity))
	if err != nil {
		return err
	}

	identity.Spec.ProjectID = &project.ID

	return nil
}

// roleNameToID maps from something human readable to something Openstack will operate with
// because who doesn't like extra, slow, API calls...
func roleNameToID(roles []roles.Role, name string) (string, error) {
	for _, role := range roles {
		if role.Name == name {
			return role.ID, nil
		}
	}

	return "", fmt.Errorf("%w: role %s", coreerrors.ErrResourceNotFound, name)
}

// getRequiredProjectManagerRoles returns the roles required for a manager to create, manage
// and delete things like provider networks to support baremetal.
func (p *Provider) getRequiredProjectManagerRoles() []string {
	defaultRoles := []string{
		"manager",
	}

	return defaultRoles
}

// getRequiredProjectUserRoles returns the roles required for a user to create, manage and delete
// a cluster.
func (p *Provider) getRequiredProjectUserRoles() []string {
	region, _ := p.openstack.regionSnapshot()

	if region.Spec.Openstack.Identity != nil && len(region.Spec.Openstack.Identity.ClusterRoles) > 0 {
		return region.Spec.Openstack.Identity.ClusterRoles
	}

	defaultRoles := []string{
		"member",
		"load-balancer_member",
	}

	return defaultRoles
}

// provisionProjectRoles creates a binding between our service account and the project
// with the required roles to provision an application credential that will allow cluster
// creation, deletion and life-cycle management.
func (p *Provider) provisionProjectRoles(ctx context.Context, identityService *IdentityClient, identity *unikornv1.OpenstackIdentity, userID string, rolesGetter func() []string) error {
	allRoles, err := identityService.ListRoles(ctx)
	if err != nil {
		return err
	}

	for _, name := range rolesGetter() {
		roleID, err := roleNameToID(allRoles, name)
		if err != nil {
			return err
		}

		if err := identityService.CreateRoleAssignment(ctx, userID, *identity.Spec.ProjectID, roleID); err != nil {
			return err
		}
	}

	return nil
}

func (p *Provider) provisionApplicationCredential(ctx context.Context, identity *unikornv1.OpenstackIdentity) error {
	if identity.Spec.ApplicationCredentialID != nil {
		return nil
	}

	region, _ := p.openstack.regionSnapshot()
	// Rescope to the user/project...
	providerClient := NewPasswordProvider(region.Spec.Openstack.Endpoint, *identity.Spec.UserID, *identity.Spec.Password, *identity.Spec.ProjectID)

	identityService, err := NewIdentityClient(ctx, providerClient)
	if err != nil {
		return err
	}

	name := identityResourceName(identity)

	appcred, err := identityService.CreateApplicationCredential(ctx, *identity.Spec.UserID, name, "IaaS lifecycle management", p.getRequiredProjectUserRoles())
	if err != nil {
		return err
	}

	identity.Spec.ApplicationCredentialID = &appcred.ID
	identity.Spec.ApplicationCredentialSecret = &appcred.Secret

	return nil
}

func (p *Provider) provisionQuotas(ctx context.Context, identity *unikornv1.OpenstackIdentity) error {
	region, credentials := p.openstack.regionSnapshot()

	providerClient := NewPasswordProvider(region.Spec.Openstack.Endpoint, credentials.userID, credentials.password, *identity.Spec.ProjectID)

	compute, err := NewComputeClient(ctx, providerClient, region.Spec.Openstack.Compute)
	if err != nil {
		return err
	}

	network, err := NewNetworkClient(ctx, providerClient, region.Spec.Openstack.Network)
	if err != nil {
		return err
	}

	blockstorage, err := NewBlockStorageClient(ctx, providerClient, region.Spec.Openstack.BlockStorage)
	if err != nil {
		return err
	}

	if err := compute.UpdateQuotas(ctx, *identity.Spec.ProjectID); err != nil {
		return err
	}

	if err := network.UpdateQuotas(ctx, *identity.Spec.ProjectID); err != nil {
		return err
	}

	if err := blockstorage.UpdateQuotas(ctx, *identity.Spec.ProjectID); err != nil {
		return err
	}

	return nil
}

func (p *Provider) createClientConfig(identity *unikornv1.OpenstackIdentity) error {
	if identity.Spec.Cloud != nil {
		return nil
	}

	cloud := "cloud"

	region, _ := p.openstack.regionSnapshot()

	clientConfig := &clientconfig.Clouds{
		Clouds: map[string]clientconfig.Cloud{
			cloud: {
				AuthType: clientconfig.AuthV3ApplicationCredential,
				AuthInfo: &clientconfig.AuthInfo{
					AuthURL:                     region.Spec.Openstack.Endpoint,
					ApplicationCredentialID:     *identity.Spec.ApplicationCredentialID,
					ApplicationCredentialSecret: *identity.Spec.ApplicationCredentialSecret,
				},
			},
		},
	}

	clientConfigYAML, err := yaml.Marshal(clientConfig)
	if err != nil {
		return err
	}

	identity.Spec.Cloud = &cloud
	identity.Spec.CloudConfig = clientConfigYAML

	return nil
}

// keyPairName is a fixed name for our per-identity keypair.
const keyPairName = "unikorn-openstack-provider"

func (p *Provider) createIdentityComputeResources(ctx context.Context, identity *unikornv1.OpenstackIdentity) error {
	if identity.Spec.ServerGroupID != nil {
		return nil
	}

	compute, err := p.computeFromServicePrincipalData(ctx, identity)
	if err != nil {
		return err
	}

	name := identityResourceName(identity)

	// Create a server group, that can be used by clients for soft anti-affinity.
	result, err := compute.CreateServerGroup(ctx, name)
	if err != nil {
		return err
	}

	identity.Spec.ServerGroupID = &result.ID

	// Create an SSH key pair that can be used to gain access to servers.
	// This is primarily a debugging aid, and you need to opt in at the client service
	// to actually inject it into anything.  Besides, you have the uesrname and password
	// available anyway, so you can do a server recovery and steal all the data that way.
	publicKey, privateKey, err := util.GenerateSSHKeyPair()
	if err != nil {
		return err
	}

	if err := compute.CreateKeypair(ctx, keyPairName, string(publicKey)); err != nil {
		return err
	}

	t := keyPairName
	identity.Spec.SSHKeyName = &t
	identity.Spec.SSHPrivateKey = privateKey

	return nil
}

func (p *Provider) GetOpenstackIdentity(ctx context.Context, identity *unikornv1.Identity) (*unikornv1.OpenstackIdentity, error) {
	var result unikornv1.OpenstackIdentity

	if err := p.client.Get(ctx, client.ObjectKey{Namespace: identity.Namespace, Name: identity.Name}, &result); err != nil {
		return nil, err
	}

	return &result, nil
}

func (p *Provider) GetOrCreateOpenstackIdentity(ctx context.Context, identity *unikornv1.Identity) (*unikornv1.OpenstackIdentity, bool, error) {
	create := false

	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		if !kerrors.IsNotFound(err) {
			return nil, false, err
		}

		openstackIdentity = &unikornv1.OpenstackIdentity{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: identity.Namespace,
				Name:      identity.Name,
				Labels: map[string]string{
					constants.IdentityLabel: identity.Name,
				},
				Annotations: identity.Annotations,
			},
		}

		for k, v := range identity.Labels {
			openstackIdentity.Labels[k] = v
		}

		create = true
	}

	return openstackIdentity, create, nil
}

// CreateIdentity creates a new identity for cloud infrastructure.
//
//nolint:cyclop
func (p *Provider) CreateIdentity(ctx context.Context, identity *unikornv1.Identity) error {
	identityService, err := p.openstack.identity(ctx)
	if err != nil {
		return err
	}

	openstackIdentity, create, err := p.GetOrCreateOpenstackIdentity(ctx, identity)
	if err != nil {
		return err
	}

	// Always attempt to record where we are up to for idempotency.
	record := func() {
		log := log.FromContext(ctx)

		if create {
			if err := p.client.Create(ctx, openstackIdentity); err != nil {
				log.Error(err, "failed to create openstack identity")
			}

			return
		}

		if err := p.client.Update(ctx, openstackIdentity); err != nil {
			log.Error(err, "failed to update openstack identity")
		}
	}

	defer record()

	// Every cluster has its own project to mitigate "nuances" in CAPO i.e. it's
	// totally broken when it comes to network aliasing.
	if err := p.provisionProject(ctx, identityService, openstackIdentity); err != nil {
		return err
	}

	_, credentials := p.openstack.regionSnapshot()

	// Grant the "manager" role on the project for unikorn's user.  Sadly when provisioning
	// resources, most services can only infer the project ID from the token, and not any
	// of the hierarchy, so we cannot define policy rules for a domain manager in the same
	// way as can be done for the identity service.
	if err := p.provisionProjectRoles(ctx, identityService, openstackIdentity, credentials.userID, p.getRequiredProjectManagerRoles); err != nil {
		return err
	}

	// Try set quotas...
	if err := p.provisionQuotas(ctx, openstackIdentity); err != nil {
		return err
	}

	// You MUST provision a new user, if we rotate a password, any application credentials
	// hanging off it will stop working, i.e. doing that to the unikorn management user
	// will be pretty catastrophic for all clusters in the region.
	if err := p.provisionUser(ctx, identityService, openstackIdentity); err != nil {
		return err
	}

	// Give the user only what permissions they need to provision a cluster and
	// manage it during its lifetime.
	if err := p.provisionProjectRoles(ctx, identityService, openstackIdentity, *openstackIdentity.Spec.UserID, p.getRequiredProjectUserRoles); err != nil {
		return err
	}

	// Always use application credentials, they are scoped to a single project and
	// cannot be used to break from that jail.
	if err := p.provisionApplicationCredential(ctx, openstackIdentity); err != nil {
		return err
	}

	if err := p.createClientConfig(openstackIdentity); err != nil {
		return err
	}

	// Add in any optional configuration.
	if err := p.createIdentityComputeResources(ctx, openstackIdentity); err != nil {
		return err
	}

	return nil
}

// DeleteIdentity cleans up an identity for cloud infrastructure.
//
//nolint:cyclop,gocognit
func (p *Provider) DeleteIdentity(ctx context.Context, identity *unikornv1.Identity) error {
	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		if !kerrors.IsNotFound(err) {
			return err
		}

		return nil
	}

	// User never even created, so nothing else will have been.
	if openstackIdentity.Spec.UserID == nil {
		return nil
	}

	// Rescope to the user/project...
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	if openstackIdentity.Spec.SSHKeyName != nil {
		if err := compute.DeleteKeypair(ctx, keyPairName); err != nil {
			if !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return err
			}
		}
	}

	if openstackIdentity.Spec.ServerGroupID != nil {
		if err := compute.DeleteServerGroup(ctx, *openstackIdentity.Spec.ServerGroupID); err != nil {
			if !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return err
			}
		}
	}

	identityService, err := p.openstack.identity(ctx)
	if err != nil {
		return err
	}

	if openstackIdentity.Spec.UserID != nil {
		if err := identityService.DeleteUser(ctx, *openstackIdentity.Spec.UserID); err != nil {
			if !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return err
			}
		}
	}

	if openstackIdentity.Spec.ProjectID != nil {
		if err := identityService.DeleteProject(ctx, *openstackIdentity.Spec.ProjectID); err != nil {
			if !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return err
			}
		}
	}

	if err := p.client.Delete(ctx, openstackIdentity); err != nil {
		return err
	}

	return nil
}

// gatewayIP selects .1 from our prefix.
func gatewayIP(prefix net.IPNet) string {
	ba := big.NewInt(0).SetBytes(prefix.IP)

	ip := net.IP(big.NewInt(0).Add(ba, big.NewInt(1)).Bytes())

	return ip.String()
}

// dhcpRange returns a range from the prefix starting after the reservation.
func dhcpRange(prefix net.IPNet, reservations *unikornv1.NetworkReservations) (string, string) {
	ba := big.NewInt(0).SetBytes(prefix.IP)

	// Start.
	startOffset := int64(1 << (32 - reservations.PrefixLength))

	bs := big.NewInt(0).Add(ba, big.NewInt(startOffset))

	// End.
	ones, bits := prefix.Mask.Size()
	size := 1 << (bits - ones)

	be := big.NewInt(0).Add(ba, big.NewInt(int64(size-2)))

	start := net.IP(bs.Bytes())
	end := net.IP(be.Bytes())

	return start.String(), end.String()
}

// storageRange returns a range from the prefix that comes from the requested
// reservation less any requested infrastructure-reserved space.
func storageRange(prefix net.IPNet, reservations *unikornv1.NetworkReservations) *unikornv1.AttachmentIPRange {
	dotStart := 2

	if reservations.ProviderReservedPrefixLength != nil {
		// Users can explicitly opt out of storage.
		if *reservations.ProviderReservedPrefixLength == reservations.PrefixLength {
			return nil
		}

		dotStart = 1 << (32 - *reservations.ProviderReservedPrefixLength)
	}

	ba := big.NewInt(0).SetBytes(prefix.IP)

	// Start.
	bs := big.NewInt(0).Add(ba, big.NewInt(int64(dotStart)))

	// End.
	dotEnd := 1 << (32 - reservations.PrefixLength)

	be := big.NewInt(0).Add(ba, big.NewInt(int64(dotEnd-1)))

	start := net.IP(bs.Bytes())
	end := net.IP(be.Bytes())

	return &unikornv1.AttachmentIPRange{
		Start: unikornv1core.IPv4Address{IP: start},
		End:   unikornv1core.IPv4Address{IP: end},
	}
}

func (p *Provider) reconcileNetwork(ctx context.Context, client NetworkInterface, network *unikornv1.Network) (*NetworkExt, error) {
	log := log.FromContext(ctx)

	result, err := client.GetNetwork(ctx, network)
	if err == nil {
		log.V(1).Info("L2 network already exists")

		network.Status.Openstack.NetworkID = ptr.To(result.ID)

		if result.NetworkType == "vlan" {
			vlanID, err := strconv.Atoi(result.SegmentationID)
			if err != nil {
				log.Error(err, "failed to parse SegmentationID string into VLAN ID", "id", result.SegmentationID)
			} else {
				network.Status.Openstack.VlanID = &vlanID
			}
		}

		return result, nil
	}

	if !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return nil, err
	}

	log.V(1).Info("creating L2 network")

	var vlanID *int

	region, _ := p.openstack.regionSnapshot()

	if region.Spec.Openstack.Network.UseProviderNetworks() {
		v, err := p.vlanAllocator.Allocate(ctx, network.Name)
		if err != nil {
			log.Error(err, "failed to allocate VLAN", "networkID", network.Name, "allocation", region.StaticName())

			return nil, err
		}

		log.V(1).Info("allocated VLAN", "id", v)

		vlanID = &v
	}

	result, err = client.CreateNetwork(ctx, network, vlanID)
	if err != nil {
		log.Error(err, "failed to create OpenStack network", "networkID", network.Name, "vlanID", vlanID)
		// Keep any allocated VLAN assigned to this Network until delete. Returning
		// it to the pool on create failure can hand the same problematic VLAN to
		// another Network and spread the failure.

		return nil, err
	}

	network.Status.Openstack.NetworkID = ptr.To(result.ID)
	network.Status.Openstack.VlanID = vlanID

	return result, nil
}

func (p *Provider) reconcileSubnet(ctx context.Context, client SubnetInterface, network *unikornv1.Network, openstackNetwork *NetworkExt) (*subnets.Subnet, error) {
	log := log.FromContext(ctx)
	effectiveReservations := network.EffectiveReservations()

	var dnsNameservers []string

	if len(network.Spec.DNSNameservers) > 0 {
		dnsNameservers = make([]string, len(network.Spec.DNSNameservers))

		for i, ip := range network.Spec.DNSNameservers {
			dnsNameservers[i] = ip.String()
		}
	}

	routes := make([]subnets.HostRoute, len(network.Spec.Routes))

	for i, route := range network.Spec.Routes {
		routes[i].DestinationCIDR = route.Prefix.String()
		routes[i].NextHop = route.NextHop.String()
	}

	start, end := dhcpRange(network.Spec.Prefix.IPNet, effectiveReservations)

	allocationPools := []subnets.AllocationPool{
		{
			Start: start,
			End:   end,
		},
	}

	result, err := client.GetSubnet(ctx, network)
	if err != nil {
		if !errors.Is(err, coreerrors.ErrResourceNotFound) {
			return nil, err
		}

		log.V(1).Info("creating L3 subnet")

		result, err = client.CreateSubnet(ctx, network, openstackNetwork.ID, network.Spec.Prefix.String(), gatewayIP(network.Spec.Prefix.IPNet), dnsNameservers, routes, allocationPools)
		if err != nil {
			return nil, err
		}

		network.Status.Openstack.SubnetID = ptr.To(result.ID)
		network.Status.Openstack.StorageRange = storageRange(network.Spec.Prefix.IPNet, effectiveReservations)

		return result, nil
	}

	log.V(1).Info("Updating subnet")

	if _, err = client.UpdateSubnet(ctx, result.ID, dnsNameservers, routes); err != nil {
		return nil, err
	}

	network.Status.Openstack.SubnetID = ptr.To(result.ID)
	network.Status.Openstack.StorageRange = storageRange(network.Spec.Prefix.IPNet, effectiveReservations)

	return result, nil
}

func (p *Provider) reconcileRouter(ctx context.Context, client RouterInterface, network *unikornv1.Network) (*routers.Router, error) {
	log := log.FromContext(ctx)

	result, err := client.GetRouter(ctx, network)
	if err == nil {
		log.V(1).Info("router already exists")

		return result, nil
	}

	if !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return nil, err
	}

	log.V(1).Info("creating router")

	result, err = client.CreateRouter(ctx, network)
	if err != nil {
		return nil, err
	}

	return result, nil
}

func subnetInPorts(ports []ports.Port, subnetID string) bool {
	for _, port := range ports {
		for _, ip := range port.FixedIPs {
			if ip.SubnetID == subnetID {
				return true
			}
		}
	}

	return false
}

func (p *Provider) reconcileRouterInterface(ctx context.Context, client NetworkingInterface, router *routers.Router, subnet *subnets.Subnet) error {
	log := log.FromContext(ctx)

	ports, err := client.ListRouterPorts(ctx, router.ID)
	if err != nil {
		return err
	}

	if subnetInPorts(ports, subnet.ID) {
		log.V(1).Info("router has existing port on subnet")

		return nil
	}

	log.V(1).Info("adding subnet to router")

	if err := client.AddRouterInterface(ctx, router.ID, subnet.ID); err != nil {
		return err
	}

	return nil
}

// CreateNetwork creates a physical network for an identity.
func (p *Provider) CreateNetwork(ctx context.Context, identity *unikornv1.Identity, network *unikornv1.Network) error {
	network.Status.Openstack = &unikornv1.NetworkStatusOpenstack{}

	// NOTE: this is a privileged network client as it needs permissions
	// from the manager policy in order to create provider networks.
	networking, err := p.privilegedNetworkFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	openstackNetwork, err := p.reconcileNetwork(ctx, networking, network)
	if err != nil {
		return err
	}

	subnet, err := p.reconcileSubnet(ctx, networking, network, openstackNetwork)
	if err != nil {
		return err
	}

	router, err := p.reconcileRouter(ctx, networking, network)
	if err != nil {
		return err
	}

	if err := p.reconcileRouterInterface(ctx, networking, router, subnet); err != nil {
		return err
	}

	return nil
}

// openstackIdentityProvisioned reports whether the service principal has been
// realized far enough to build a project-scoped client. Finalizer ordering
// keeps the identity alive until its consumers are gone, so on delete paths a
// not-yet-provisioned identity (absent, or no project allocated) means nothing
// provider-side was ever created and the delete is a no-op. Never use this to
// gate create paths: there the missing project must surface as an error so the
// manager requeues.
//
// The project is the deliberate watermark: it is allocated before any provider
// resource (a VLAN, Neutron or Octavia object) can be created, so its absence
// is sufficient to prove nothing exists to delete. Later identity fields (user,
// password) gate specific clients and still surface their own errors past this
// point, which is correct: those deletes are idempotent and the manager
// requeues.
func (p *Provider) openstackIdentityProvisioned(ctx context.Context, identity *unikornv1.Identity) (bool, error) {
	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		if kerrors.IsNotFound(err) {
			return false, nil
		}

		return false, err
	}

	return openstackIdentity.Spec.ProjectID != nil, nil
}

// DeleteNetwork deletes a physical network.
func (p *Provider) DeleteNetwork(ctx context.Context, identity *unikornv1.Identity, network *unikornv1.Network) error {
	provisioned, err := p.openstackIdentityProvisioned(ctx, identity)
	if err != nil {
		return err
	}

	if !provisioned {
		return nil
	}

	// NOTE: this is a privileged network client as it needs permissions
	// from the manager policy in order to see provider networks for VLAN
	// deallocation.
	networking, err := p.privilegedNetworkFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	return p.deleteNetwork(ctx, networking, network)
}

//nolint:cyclop
func (p *Provider) deleteNetwork(ctx context.Context, networking NetworkingInterface, network *unikornv1.Network) error {
	log := log.FromContext(ctx)

	openstackNetwork, err := networking.GetNetwork(ctx, network)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	subnet, err := networking.GetSubnet(ctx, network)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	router, err := networking.GetRouter(ctx, network)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	//nolint:nestif
	if router != nil {
		ports, err := networking.ListRouterPorts(ctx, router.ID)
		if err != nil {
			return err
		}

		// A missing subnet leaves no router interface to remove: Neutron
		// refuses to delete a subnet while a router interface is on it.
		if subnet != nil && subnetInPorts(ports, subnet.ID) {
			log.V(1).Info("removing subnet from router")

			if err := networking.RemoveRouterInterface(ctx, router.ID, subnet.ID); err != nil {
				return err
			}
		}

		log.V(1).Info("deleting router")

		if err := networking.DeleteRouter(ctx, router.ID); err != nil {
			return err
		}
	}

	if subnet != nil {
		log.V(1).Info("deleting subnet")

		if err := networking.DeleteSubnet(ctx, subnet.ID); err != nil {
			return err
		}
	}

	if openstackNetwork != nil {
		log.V(1).Info("deleting network")

		if err := networking.DeleteNetwork(ctx, openstackNetwork.ID); err != nil {
			return err
		}
	}

	region, _ := p.openstack.regionSnapshot()
	if region.Spec.Openstack != nil && region.Spec.Openstack.Network.UseProviderNetworks() {
		// NetworkID is the allocator source of truth; status and OpenStack
		// resources can both be missing during delete.
		// NOTE: VLAN is freed after the Neutron network is confirmed deleted so
		// that a failed DeleteNetwork cannot leave the allocator out of sync with
		// OpenStack (which would cause VlanIdInUse on the next allocation).
		log.V(1).Info("freeing vlan", "networkID", network.Name)

		if err := p.vlanAllocator.FreeByNetworkID(ctx, network.Name); err != nil {
			return fmt.Errorf("%w: failed to free vlan", err)
		}
	}

	return nil
}

func volumeMetadata(identity *unikornv1.Identity, volume *unikornv1.Volume) map[string]string {
	namespacedSystemMetadata := volumeSystemMetadata(identity, volume)

	metadata := make(map[string]string, len(volume.Spec.Tags)+len(namespacedSystemMetadata))

	for _, tag := range volume.Spec.Tags {
		if key, ok := unikornv1.MetadataKey(tag.Name); ok {
			metadata[key] = tag.Value
		}
	}

	maps.Copy(metadata, namespacedSystemMetadata)

	return metadata
}

func volumeSystemMetadata(identity *unikornv1.Identity, volume *unikornv1.Volume) map[string]string {
	return map[string]string{
		"region:volume_id":         volume.Name,
		"identity:organization_id": volume.Labels[coreconstants.OrganizationLabel],
		"identity:project_id":      volume.Labels[coreconstants.ProjectLabel],
		"region:region_id":         volume.Labels[constants.RegionLabel],
		"region:network_id":        volume.Spec.NetworkID,
		"region:identity_id":       identity.Name,
	}
}

const (
	volumeStatusAvailable = "available"
	volumeStatusInUse     = "in-use"
	// volumeStatusError is the bare Cinder error state, and as a prefix the
	// whole error family.
	volumeStatusError = "error"
)

// volumeErrorDisposition classifies Cinder's error family, or returns nil
// outside it. Every state in it is rechecked, a bare "error" included: a failed
// create cannot be told from a working volume gone to "error" once restarted,
// since ProvisionedAt stamps on first sight, and the second may hold data an
// operator can recover without a spec edit. So nothing here parks, and nothing
// tells a user to replace a volume. See the README.
func volumeErrorDisposition(status string) error {
	if strings.HasPrefix(status, volumeStatusError) {
		return provisioners.Recheck(unikornv1core.ConditionReasonErrored, "the provider reports the volume in an error state")
	}

	return nil
}

func reconcileVolume(ctx context.Context, blockStorage VolumeInterface, identity *unikornv1.Identity, volume *unikornv1.Volume) error {
	logger := log.FromContext(ctx)

	openstackVolume, err := blockStorage.GetVolume(ctx, volume)
	if err == nil {
		logger.V(1).Info("volume already exists")

		if err := projectVolumeState(volume, openstackVolume); err != nil {
			return err
		}

		if volume.Status.ProvisionedAt == nil {
			now := metav1.Now()
			volume.Status.ProvisionedAt = &now
		}

		if err := volumeErrorDisposition(openstackVolume.Status); err != nil {
			return err
		}

		if openstackVolume.Status != volumeStatusAvailable && openstackVolume.Status != volumeStatusInUse {
			return provisioners.ErrYield
		}

		return nil
	}

	if !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	if volume.Status.ProvisionedAt != nil {
		volume.Status.Size = nil
		volume.SetHealthCondition(corev1.ConditionFalse, unikornv1core.ConditionReasonDegraded, "the provider volume is missing")

		return provisioners.UserActionRequired(unikornv1core.ConditionReasonErrored, "the provider volume is missing; replace the Region Volume")
	}

	logger.V(1).Info("creating volume")

	// The next successful lookup stamps ProvisionedAt, so a failed create cannot
	// permanently park the Volume. A provider delete before that lookup can permit
	// replacement, but nothing can attach during that short creation window.
	if _, err = blockStorage.CreateVolume(ctx, volume, volumeMetadata(identity, volume)); err != nil {
		return err
	}

	return provisioners.ErrYield
}

func (p *Provider) CreateVolume(ctx context.Context, identity *unikornv1.Identity, volume *unikornv1.Volume) error {
	blockStorage, err := p.blockStorageFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	return reconcileVolume(ctx, blockStorage, identity, volume)
}

func deleteVolume(ctx context.Context, blockStorage VolumeInterface, volume *unikornv1.Volume) error {
	logger := log.FromContext(ctx)

	openstackVolume, err := blockStorage.GetVolume(ctx, volume)
	if err != nil {
		if errors.Is(err, coreerrors.ErrResourceNotFound) {
			return nil
		}

		return err
	}

	logger.V(1).Info("deleting volume")

	if err := blockStorage.DeleteVolume(ctx, openstackVolume.ID); err != nil {
		if !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return err
		}

		return nil
	}

	return provisioners.ErrYield
}

func (p *Provider) DeleteVolume(ctx context.Context, identity *unikornv1.Identity, volume *unikornv1.Volume) error {
	provisioned, err := p.openstackIdentityProvisioned(ctx, identity)
	if err != nil {
		return err
	}

	if !provisioned {
		return nil
	}

	blockStorage, err := p.blockStorageFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	return deleteVolume(ctx, blockStorage, volume)
}

// securityGroupRulePortRange expands a security group port into a start-end range as
// required by Neutron.
// TODO: surely we can do this checking in validating admission policies...
func securityGroupRulePortRange(port *unikornv1.SecurityGroupRulePort) (int, int, error) {
	if port == nil {
		return 0, 0, nil
	}

	if port.Number != nil {
		return *port.Number, *port.Number, nil
	}

	if port.Range != nil {
		return port.Range.Start, port.Range.End, nil
	}

	return 0, 0, fmt.Errorf("%w: security group rule contains no port number or range", coreerrors.ErrConsistency)
}

// generateDirection takes our API and converts it to OpenStack's.
func generateDirection(in unikornv1.SecurityGroupRuleDirection) rules.RuleDirection {
	return rules.RuleDirection(in)
}

// convertDirection takes OpenStack's API and converts it into ours.
// NOTE: the gophercloud results API isn't type safe for some reason.
func convertDirection(in string) unikornv1.SecurityGroupRuleDirection {
	return unikornv1.SecurityGroupRuleDirection(in)
}

// generateProtocol takes our API and converts it to OpenStack's.
func generateProtocol(in unikornv1.SecurityGroupRuleProtocol) rules.RuleProtocol {
	if in == unikornv1.Any {
		return rules.ProtocolAny
	}

	return rules.RuleProtocol(in)
}

// convertProtocol takes OpenStack's API and converts it into ours.
// NOTE: the gophercloud results API isn't type safe for some reason.
func convertProtocol(in string) unikornv1.SecurityGroupRuleProtocol {
	if in == string(rules.ProtocolAny) {
		return unikornv1.Any
	}

	return unikornv1.SecurityGroupRuleProtocol(in)
}

// securityGroupRuleID generates a deterministic, but unique, ID for a security group rule.
func securityGroupRuleID(direction unikornv1.SecurityGroupRuleDirection, protocol unikornv1.SecurityGroupRuleProtocol, startPort, endPort int, prefix string) string {
	// Prefix may be empty, but for debug purposes give it a name so it's not confusing
	// when debugging this.
	if prefix == "" {
		prefix = "0.0.0.0/0"
	}

	return fmt.Sprintf("%s,%s,%d-%d,%s", direction, protocol, startPort, endPort, prefix)
}

// securityGroupRuleIDFromSecurityGroupRule generates a deterministic, but unique, ID for a security group rule.
func securityGroupRuleIDFromSecurityGroupRule(rule *unikornv1.SecurityGroupRule) (string, error) {
	// The data is a tuple of direction, protocol, port and prefix.
	start, end, err := securityGroupRulePortRange(rule.Port)
	if err != nil {
		return "", err
	}

	var prefix string

	if rule.CIDR != nil {
		prefix = rule.CIDR.String()
	}

	return securityGroupRuleID(rule.Direction, rule.Protocol, start, end, prefix), nil
}

// securityGroupRuleIDFromOpenstackSecurityGroupRule generates a deterministic, but unique, ID for a security group rule.
func securityGroupRuleIDFromOpenstackSecurityGroupRule(rule *rules.SecGroupRule) string {
	direction := convertDirection(rule.Direction)
	protocol := convertProtocol(rule.Protocol)

	return securityGroupRuleID(direction, protocol, rule.PortRangeMin, rule.PortRangeMax, rule.RemoteIPPrefix)
}

func listOpenstackSecurityGroupRules(ctx context.Context, client SecurityGroupInterface, securityGroupID string) (map[string]*rules.SecGroupRule, error) {
	resources, err := client.ListSecurityGroupRules(ctx, securityGroupID)
	if err != nil {
		return nil, err
	}

	out := map[string]*rules.SecGroupRule{}

	for i := range resources {
		rule := &resources[i]

		out[securityGroupRuleIDFromOpenstackSecurityGroupRule(rule)] = rule
	}

	return out, nil
}

// generateSecurityGroupRules maps all rules to a unique ID.
func generateSecurityGroupRules(securityGroup *unikornv1.SecurityGroup) (map[string]*unikornv1.SecurityGroupRule, error) {
	out := map[string]*unikornv1.SecurityGroupRule{
		// Secret hidden rule that comes by default, don't delete it by accident!
		securityGroupRuleID(unikornv1.Egress, unikornv1.Any, 0, 0, ""): nil,
	}

	for i := range securityGroup.Spec.Rules {
		rule := &securityGroup.Spec.Rules[i]

		id, err := securityGroupRuleIDFromSecurityGroupRule(rule)
		if err != nil {
			return nil, err
		}

		out[id] = rule
	}

	return out, nil
}

// reconcileSecurityGroupRules generates two sets of IDs from existing and requested security group
// rules, does a boolean difference, and uses that to either create or delete rules from the security
// group.
//
//nolint:cyclop
func (p *Provider) reconcileSecurityGroupRules(ctx context.Context, client SecurityGroupInterface, securityGroup *unikornv1.SecurityGroup, openstackSecurityGroup *groups.SecGroup) error {
	log := log.FromContext(ctx)

	existing, err := listOpenstackSecurityGroupRules(ctx, client, openstackSecurityGroup.ID)
	if err != nil {
		return err
	}

	requested, err := generateSecurityGroupRules(securityGroup)
	if err != nil {
		return err
	}

	// Anything that exists but has not been requested needs deleting.
	for id := range existing {
		if _, ok := requested[id]; ok {
			log.V(1).Info("security group rule already exists", "rule", id, "securitygroupid", openstackSecurityGroup.ID, "securitygroupruleid", existing[id].ID)
			continue
		}

		log.V(1).Info("deleting security group rule", "rule", id, "securitygroupid", openstackSecurityGroup.ID, "securitygroupruleid", existing[id].ID)

		if err := client.DeleteSecurityGroupRule(ctx, openstackSecurityGroup.ID, existing[id].ID); err != nil {
			return err
		}
	}

	// Anything that doesn't exist but has been rquested needs creating.
	for id := range requested {
		if _, ok := existing[id]; ok {
			continue
		}

		log.V(1).Info("creating security group rule", "rule", id, "securitygroupid", openstackSecurityGroup.ID)

		rule := requested[id]

		direction := generateDirection(rule.Direction)
		protocol := generateProtocol(rule.Protocol)

		portStart, portEnd, err := securityGroupRulePortRange(rule.Port)
		if err != nil {
			return err
		}

		var prefix string

		if rule.CIDR != nil {
			prefix = rule.CIDR.String()
		}

		if _, err := client.CreateSecurityGroupRule(ctx, openstackSecurityGroup.ID, direction, protocol, portStart, portEnd, prefix); err != nil {
			return err
		}
	}

	return nil
}

func (p *Provider) reconcileSecurityGroup(ctx context.Context, client SecurityGroupInterface, securityGroup *unikornv1.SecurityGroup) (*groups.SecGroup, error) {
	log := log.FromContext(ctx)

	result, err := client.GetSecurityGroup(ctx, securityGroup)
	if err == nil {
		log.V(1).Info("security group already exists")

		return result, nil
	}

	if !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return nil, err
	}

	log.V(1).Info("creating security group")

	result, err = client.CreateSecurityGroup(ctx, securityGroup)
	if err != nil {
		return nil, err
	}

	return result, nil
}

// CreateSecurityGroup creates a new security group.
func (p *Provider) CreateSecurityGroup(ctx context.Context, identity *unikornv1.Identity, securityGroup *unikornv1.SecurityGroup) error {
	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		return err
	}

	region, credentials := p.openstack.regionSnapshot()

	providerClient := NewPasswordProvider(region.Spec.Openstack.Endpoint, credentials.userID, credentials.password, *openstackIdentity.Spec.ProjectID)

	networking, err := NewNetworkClient(ctx, providerClient, region.Spec.Openstack.Network)
	if err != nil {
		return err
	}

	openstackSecurityGroup, err := p.reconcileSecurityGroup(ctx, networking, securityGroup)
	if err != nil {
		return err
	}

	if err := p.reconcileSecurityGroupRules(ctx, networking, securityGroup, openstackSecurityGroup); err != nil {
		return err
	}

	return nil
}

// DeleteSecurityGroup deletes a security group.
func (p *Provider) DeleteSecurityGroup(ctx context.Context, identity *unikornv1.Identity, securityGroup *unikornv1.SecurityGroup) error {
	provisioned, err := p.openstackIdentityProvisioned(ctx, identity)
	if err != nil {
		return err
	}

	if !provisioned {
		return nil
	}

	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		return err
	}

	region, credentials := p.openstack.regionSnapshot()

	providerClient := NewPasswordProvider(region.Spec.Openstack.Endpoint, credentials.userID, credentials.password, *openstackIdentity.Spec.ProjectID)

	networking, err := NewNetworkClient(ctx, providerClient, region.Spec.Openstack.Network)
	if err != nil {
		return err
	}

	return deleteSecurityGroup(ctx, networking, securityGroup)
}

func deleteSecurityGroup(ctx context.Context, networking NetworkingInterface, securityGroup *unikornv1.SecurityGroup) error {
	log := log.FromContext(ctx)

	openstackSecurityGroup, err := networking.GetSecurityGroup(ctx, securityGroup)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	if openstackSecurityGroup != nil {
		log.V(1).Info("deleting security group")

		if err := networking.DeleteSecurityGroup(ctx, openstackSecurityGroup.ID); err != nil {
			// Neutron refuses with SecurityGroupInUse while a port still uses the
			// group. Retry quietly and say why instead of reporting an
			// unexpected error.
			if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
				return provisioners.Yield(unikornv1core.ConditionReasonDeprovisioning, "security group is still in use by a port")
			}

			return err
		}
	}

	return nil
}

// Nova server display statuses, as compared throughout server health conversion
// and image reconciliation.
// https://docs.openstack.org/api-guide/compute/server_concepts.html
const (
	novaStatusActive     = "ACTIVE"
	novaStatusBuild      = "BUILD"
	novaStatusError      = "ERROR"
	novaStatusHardReboot = "HARD_REBOOT"
	novaStatusPaused     = "PAUSED"
	novaStatusReboot     = "REBOOT"
	novaStatusRebuild    = "REBUILD"
	novaStatusShutoff    = "SHUTOFF"
	novaStatusSuspended  = "SUSPENDED"
	novaStatusUnknown    = "UNKNOWN"
)

// healthMessageIndeterminate is the Healthy-condition message used whenever a
// server's health cannot be determined, by markServerRebuildAccepted and by
// convertServerHealthStatus's REBUILD branch alike.
const healthMessageIndeterminate = "unable to determine server status"

// convertServerHealthStatus translates from an OpenStack server status into a Kubernetes one.
// See the following for all possible states (currently).
// https://docs.openstack.org/api-guide/compute/server_concepts.html
func convertServerHealthStatus(server *servers.Server) (corev1.ConditionStatus, unikornv1core.HealthConditionReason, string) {
	if server == nil {
		return corev1.ConditionUnknown, unikornv1core.ConditionReasonUnknown, "unable to determine server status"
	}

	switch server.Status {
	case novaStatusActive:
		return corev1.ConditionTrue, unikornv1core.ConditionReasonHealthy, "server is healthy"
	case novaStatusError:
		// An errored server is degraded on the health axis. The terminal failure
		// itself is carried on the Active condition (ActiveConditionReasonError),
		// which is the axis the provider-create-failure guard keys off; health is
		// only an informational verdict here.
		return corev1.ConditionFalse, unikornv1core.ConditionReasonDegraded, "server is in an error state"
	case novaStatusRebuild:
		// A rebuilding server's real state is a lifecycle one, carried on the
		// Active condition (ActiveConditionReasonRebuilding); it is not serving
		// during the reimage, so health is reported as indeterminate rather than
		// asserting a verdict. Message shared with markServerRebuildAccepted.
		return corev1.ConditionUnknown, unikornv1core.ConditionReasonUnknown, healthMessageIndeterminate
	case novaStatusHardReboot, novaStatusReboot:
		// A rebooting server is likewise carried on the Active condition
		// (ActiveConditionReasonRebooting). A user-requested reboot is not a fault,
		// so it must not read as Degraded; the server is briefly not serving, so
		// health is indeterminate until Nova settles.
		return corev1.ConditionUnknown, unikornv1core.ConditionReasonUnknown, healthMessageIndeterminate
	case novaStatusUnknown:
		return corev1.ConditionUnknown, unikornv1core.ConditionReasonUnknown, "unable to determine server status"
	default:
		return corev1.ConditionFalse, unikornv1core.ConditionReasonDegraded, "server is in state " + server.Status
	}
}

// SetServerHealthStatus attaches the healt status condition to a server.
// TODO: move this.  Healthy only makes sense for a cluster; a single server's
// state is the Active condition.
func setServerHealthStatus(server *unikornv1.Server, openstackserver *servers.Server) {
	status, reason, message := convertServerHealthStatus(openstackserver)

	server.SetHealthCondition(status, reason, message)
}

// novaServerAddress is a single entry in a Nova server's `addresses` map. It
// exists only because gophercloud's servers.Address type omits the port MAC
// that Nova reports under OS-EXT-IPS-MAC:mac_addr, so we decode the addresses
// into this to read the MAC with a real type rather than untyped assertions.
type novaServerAddress struct {
	//nolint:tagliatelle // Nova API field name, fixed by the OpenStack compute API.
	MACAddress string `json:"OS-EXT-IPS-MAC:mac_addr"`
}

// serverMACAddress extracts the primary interface MAC from a Nova server
// response. gophercloud decodes `addresses` into an untyped map keyed by
// OpenStack network name, so we round-trip it through JSON into typed entries
// and read the MAC from the server's primary network (Spec.Networks[0]) rather
// than an arbitrary map entry. "" means Nova has not (yet) reported a MAC for
// that network.
func serverMACAddress(server *unikornv1.Server, openstackserver *servers.Server) (string, error) {
	if len(server.Spec.Networks) == 0 {
		return "", nil
	}

	raw, err := json.Marshal(openstackserver.Addresses)
	if err != nil {
		return "", err
	}

	addresses := map[string][]novaServerAddress{}
	if err := json.Unmarshal(raw, &addresses); err != nil {
		return "", err
	}

	for _, entry := range addresses[networkNameForID(server.Spec.Networks[0].ID.String())] {
		if entry.MACAddress != "" {
			return entry.MACAddress, nil
		}
	}

	return "", nil
}

// setServerMACAddress records the server's MAC address from a Nova response.
// Gated on ACTIVE and never cleared; see the README's Server Observation
// section.
func setServerMACAddress(ctx context.Context, server *unikornv1.Server, openstackserver *servers.Server) {
	if openstackserver == nil || openstackserver.Status != novaStatusActive {
		return
	}

	mac, err := serverMACAddress(server, openstackserver)
	if err != nil {
		log.FromContext(ctx).Error(err, "failed to decode server addresses for MAC", "server", server.Name)

		return
	}

	if mac == "" {
		return
	}

	server.Status.MACAddress = &mac
}

// buildPhase picks the right Phase for a server Nova reports as BUILD. VMs
// and baremetal lookups that failed fall back to Building (the honest "we
// don't know more than Nova does" answer); a successful Ironic lookup
// further distinguishes Queued (pre-deploy) from Building (deploy underway).
func buildPhase(ironicNode *nodes.Node) unikornv1.ActiveConditionReason {
	if ironicNode == nil {
		return unikornv1.ActiveConditionReasonBuilding
	}

	return baremetalBuildPhase(ironicNode)
}

// https://docs.openstack.org/api-guide/compute/server_concepts.html
// ironicNode is the Ironic node lookup result for a baremetal server in Nova
// BUILD. It is nil for VMs, non-BUILD states, non-baremetal flavors, or when
// the Ironic lookup failed (graceful degradation).
//
// BUILD-window branch. Breaking it up further would scatter Phase derivation.
//
//nolint:cyclop // Fan-out matches OpenStack's PowerState enum surface plus the BUILD branch that consults Ironic via buildPhase; collapsing it would scatter lifecycle derivation across helpers.
func setServerActive(ctx context.Context, server *unikornv1.Server, openstackserver *servers.Server, ironicNode *nodes.Node) {
	// Default to Pending until the provider has been observed. This should only
	// happen for a server that has never been reconciled against the provider.
	if _, err := unikornv1.GetActiveCondition(server); err != nil {
		server.SetActiveCondition(unikornv1.ActiveConditionReasonPending)
	}

	if openstackserver == nil {
		return
	}

	// Both timestamps are set unconditionally (not gated on power state): Nova
	// populates created and launched_at on every server response once set, and
	// neither value changes after the server's first boot.
	if !openstackserver.Created.IsZero() {
		t := metav1.NewTime(openstackserver.Created)
		server.Status.ScheduledAt = &t
	}

	if !openstackserver.LaunchedAt.IsZero() {
		t := metav1.NewTime(openstackserver.LaunchedAt)
		server.Status.LaunchedAt = &t

		// ProvisionedAt is a write-once latch recording that the server has booted
		// at least once. It mirrors the same Nova launched_at signal as LaunchedAt
		// (set here, ahead of the BUILD early-return and independent of power
		// state, so it fires for VMs and baremetal alike) but, unlike LaunchedAt,
		// it is never cleared: not by the provider-create retry reset, nor by a
		// re-reconcile against a flaky provider. The bounded delete-and-retry guard
		// keys off it so a server that has booted is never rebuilt, which would
		// destroy data.
		if server.Status.ProvisionedAt == nil {
			server.Status.ProvisionedAt = &t
		}
	}

	// A reboot task (hard or soft) is a reboot in flight. PowerState does not
	// express it: it may still read RUNNING before the power cycle lands
	// (baremetal: Ironic power-cycles the node, which takes minutes), which would
	// otherwise hide that the user's reboot is running at all. It precedes the
	// ERROR check because a hard reboot is how an errored server is recovered,
	// and Nova keeps the ERROR display status until the reboot finishes. Nova
	// refuses to reboot a server that never launched, so this cannot mask the
	// Error the provider-create-failure guard keys off.
	if serverRebootInFlight(openstackserver) {
		server.SetActiveCondition(unikornv1.ActiveConditionReasonRebooting)

		return
	}

	// Nova ERROR is a terminal lifecycle state that PowerState cannot express
	// (it is NOSTATE for an errored server, which would otherwise leave the
	// state untouched). Surface it explicitly so the provider-create-failure
	// guard can key off the lifecycle axis rather than the health condition.
	if openstackserver.Status == "ERROR" {
		server.SetActiveCondition(unikornv1.ActiveConditionReasonError)

		return
	}

	// Nova BUILD is the window where the projection refines the lifecycle
	// view beyond what PowerState alone can express. PowerState is NOSTATE
	// throughout BUILD, so we look at server.Status + the optional Ironic
	// state to pick Queued vs Building.
	if openstackserver.Status == novaStatusBuild {
		server.SetActiveCondition(buildPhase(ironicNode))

		return
	}

	// Nova REBUILD is an in-place reimage of an already-provisioned server: it is
	// not usable until the reimage completes, so it is its own lifecycle state
	// rather than whatever PowerState reports mid-rebuild.
	if openstackserver.Status == novaStatusRebuild {
		server.SetActiveCondition(unikornv1.ActiveConditionReasonRebuilding)

		return
	}

	switch openstackserver.PowerState {
	case servers.NOSTATE:
		// No state information available. We will keep the state as it is, with
		// one exception: Rebooting is a transient we stamp, and Nova only clears
		// the reboot task once the driver reports the reboot done, so an ACTIVE
		// server with no task has finished rebooting. Without this a baremetal
		// node surfacing NOSTATE would be stuck reading Rebooting.
		if rebootSettled(server, openstackserver) {
			server.SetActiveCondition(unikornv1.ActiveConditionReasonRunning)
		}
	case servers.RUNNING:
		server.SetActiveCondition(unikornv1.ActiveConditionReasonRunning)
	case servers.SHUTDOWN:
		// TODO: Stopping is only ever written by the handler in response to a
		// user-initiated stop. If a poll lands while OpenStack is
		// already reporting SHUTOFF/SHUTDOWN (e.g. the user stopped via the
		// OpenStack dashboard rather than the platform API, or the platform
		// missed the transient Stopping window), this flips Stopping → Stopped
		// without ever observing the in-flight state. Pre-existing behaviour,
		// follow-up work in a later PR; leaving the mapping as-is here to keep
		// the INST-921 stack scoped.
		server.SetActiveCondition(unikornv1.ActiveConditionReasonStopped)
	case servers.CRASHED:
		// REVIEW_ME: What should we do when the server crashes?
	case servers.PAUSED, servers.SUSPENDED:
		log.FromContext(ctx).Info("caught unsupported server power state", "powerState", openstackserver.PowerState.String())
	}
}

// Nova's reboot task states are "rebooting", "reboot_pending", "reboot_started"
// and their "_hard" variants, matched by prefix like the rebuild family.
const novaTaskStateRebootPrefix = "reboot"

// serverRebootInFlight reports whether Nova holds the server in a reboot task.
// The task state, not the display status, is the signal: Nova only projects it
// to HARD_REBOOT/REBOOT for an ACTIVE server, while a hard reboot of a STOPPED,
// PAUSED or SUSPENDED server keeps that display status. Nova sets the task
// before the reboot API returns 202 and clears it when the reboot finishes,
// whether it succeeded or failed, so a cleared task means the reboot is over.
func serverRebootInFlight(openstackserver *servers.Server) bool {
	return strings.HasPrefix(openstackserver.TaskState, novaTaskStateRebootPrefix)
}

// rebootSettled reports whether a server last recorded as Rebooting is now
// reported by Nova as ACTIVE with no task in flight, i.e. the reboot completed.
func rebootSettled(server *unikornv1.Server, openstackserver *servers.Server) bool {
	active, err := unikornv1.GetActiveCondition(server)
	if err != nil || active.Reason != unikornv1.ActiveConditionReasonRebooting {
		return false
	}

	return openstackserver.Status == novaStatusActive && openstackserver.TaskState == ""
}

func (p *Provider) lookupNetwork(ctx context.Context, networks NetworkInterface, namespace, id string) (*NetworkExt, error) {
	network := &unikornv1.Network{}

	if err := p.client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: id}, network); err != nil {
		return nil, err
	}

	openstackNetwork, err := networks.GetNetwork(ctx, network)
	if err != nil {
		return nil, err
	}

	return openstackNetwork, nil
}

func (p *Provider) lookupSecurityGroup(ctx context.Context, securityGroups SecurityGroupInterface, namespace, id string) (*groups.SecGroup, error) {
	securityGroup := &unikornv1.SecurityGroup{}

	if err := p.client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: id}, securityGroup); err != nil {
		return nil, err
	}

	openstackSecurityGroup, err := securityGroups.GetSecurityGroup(ctx, securityGroup)
	if err != nil {
		return nil, err
	}

	return openstackSecurityGroup, nil
}

func (p *Provider) reconcileServerPort(ctx context.Context, client NetworkingInterface, server *unikornv1.Server) (*ports.Port, error) {
	log := log.FromContext(ctx)

	network, err := p.lookupNetwork(ctx, client, server.Namespace, server.Spec.Networks[0].ID.String())
	if err != nil {
		return nil, err
	}

	securityGroupIDs := make([]string, len(server.Spec.SecurityGroups))

	for i, s := range server.Spec.SecurityGroups {
		securityGroup, err := p.lookupSecurityGroup(ctx, client, server.Namespace, s.ID.String())
		if err != nil {
			return nil, err
		}

		securityGroupIDs[i] = securityGroup.ID
	}

	addressPairs := make([]ports.AddressPair, len(server.Spec.Networks[0].AllowedAddressPairs))

	for i, pair := range server.Spec.Networks[0].AllowedAddressPairs {
		addressPairs[i] = ports.AddressPair{
			IPAddress:  pair.CIDR.String(),
			MACAddress: pair.MACAddress,
		}
	}

	serverPorts, err := client.FindServerPorts(ctx, server)
	if err != nil {
		return nil, err
	}

	if len(serverPorts) == 0 {
		log.V(1).Info("creating port")

		port, err := client.CreateServerPort(ctx, server, network.ID, securityGroupIDs, addressPairs)
		if err != nil {
			return nil, err
		}

		server.Status.PrivateIP = ptr.To(port.FixedIPs[0].IPAddress)

		return port, nil
	}

	// Several ports can match when a create committed after the client timed
	// out. Reconcile uses the first, as before; Server delete removes them all.
	port := &serverPorts[0]

	if serverPortRequiresUpdate(port, securityGroupIDs, addressPairs) {
		log.V(1).Info("updating port")

		port, err = client.UpdatePort(ctx, port.ID, securityGroupIDs, addressPairs)
		if err != nil {
			return nil, err
		}
	}

	server.Status.PrivateIP = ptr.To(port.FixedIPs[0].IPAddress)

	return port, nil
}

// deleteServerPort deletes a server port's floating IP and then the port,
// treating anything already gone as deleted.
func deleteServerPort(ctx context.Context, networking NetworkingInterface, port *ports.Port) error {
	log := log.FromContext(ctx)

	floatingip, err := networking.GetFloatingIP(ctx, port.ID)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	if floatingip != nil {
		log.V(1).Info("deleting floating ip", "floatingIPID", floatingip.ID)

		if err := networking.DeleteFloatingIP(ctx, floatingip.ID); err != nil && !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return err
		}
	}

	log.V(1).Info("deleting port", "portID", port.ID)

	if err := networking.DeletePort(ctx, port.ID); err != nil && !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
		return err
	}

	return nil
}

func sliceSetsEqual[T comparable](a, b []T) bool {
	aSet := make(map[T]struct{}, len(a))
	for _, value := range a {
		aSet[value] = struct{}{}
	}

	bSet := make(map[T]struct{}, len(b))
	for _, value := range b {
		bSet[value] = struct{}{}
	}

	return maps.Equal(aSet, bSet)
}

func allowedAddressPairSetsEqual(portMAC string, a, b []ports.AddressPair) bool {
	normalize := func(pairs []ports.AddressPair) map[ports.AddressPair]struct{} {
		result := make(map[ports.AddressPair]struct{}, len(pairs))

		for _, pair := range pairs {
			// Neutron fills an omitted allowed-address-pair MAC with the
			// port's MAC in its response, so compare the effective value.
			if pair.MACAddress == "" {
				pair.MACAddress = portMAC
			}

			// Neutron returns MAC addresses in canonical lowercase form even
			// when the request used another valid representation. Normalize both
			// observed and desired values with net.ParseMAC(...).String() before
			// comparing so equivalent representations do not trigger updates.
			if macAddress, err := net.ParseMAC(pair.MACAddress); err == nil {
				pair.MACAddress = macAddress.String()
			}

			result[pair] = struct{}{}
		}

		return result
	}

	return maps.Equal(normalize(a), normalize(b))
}

func serverPortRequiresUpdate(port *ports.Port, securityGroupIDs []string, addressPairs []ports.AddressPair) bool {
	return !sliceSetsEqual(port.SecurityGroups, securityGroupIDs) ||
		!allowedAddressPairSetsEqual(port.MACAddress, port.AllowedAddressPairs, addressPairs)
}

func (p *Provider) reconcileFloatingIP(ctx context.Context, client FloatingIPInterface, server *unikornv1.Server, port *ports.Port) error {
	log := log.FromContext(ctx)

	enabled := server.Spec.PublicIPAllocation != nil && server.Spec.PublicIPAllocation.Enabled

	// PublicIP is cleared only once the address is known to be gone: a failed
	// read leaves it as it was, or a provider blip would blank it fleet-wide.
	floatingip, err := client.GetFloatingIP(ctx, port.ID)
	if err == nil {
		if enabled {
			log.V(1).Info("floating ip already exists")

			server.Status.PublicIP = ptr.To(floatingip.FloatingIP)

			return nil
		}

		log.V(1).Info("deleting floating ip")

		if err := client.DeleteFloatingIP(ctx, floatingip.ID); err != nil {
			return err
		}

		server.Status.PublicIP = nil

		return nil
	}

	if !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	server.Status.PublicIP = nil

	if !enabled {
		return nil
	}

	log.V(1).Info("creating floating ip")

	floatingip, err = client.CreateFloatingIP(ctx, port.ID, "")
	if err != nil {
		return err
	}

	server.Status.PublicIP = ptr.To(floatingip.FloatingIP)

	return nil
}

// loadBalancerFloatingIPs finds the load balancer's floating IPs by their
// description, else on the given VIP ports: a floating IP created before it
// was described has only its port to find it by.
func loadBalancerFloatingIPs(ctx context.Context, client FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer, vipPortIDs []string) ([]floatingips.FloatingIP, error) {
	result, err := client.ListFloatingIPsByDescription(ctx, loadBalancerName(loadBalancer))
	if err != nil || len(result) != 0 {
		return result, err
	}

	for _, portID := range vipPortIDs {
		floatingip, err := client.GetFloatingIP(ctx, portID)
		if err != nil {
			if errors.Is(err, coreerrors.ErrResourceNotFound) {
				continue
			}

			return nil, err
		}

		result = append(result, *floatingip)
	}

	return result, nil
}

// reconcileLoadBalancerFloatingIP converges the load balancer's floating IP
// onto the VIP port to match loadBalancer.Spec.PublicIP, moving it there from
// any other port. The VIP port is owned by Octavia, so the floating IP carries
// the load balancer's name as its description to be found without it; one
// created before that is searched for on legacyPortIDs. A failed lookup keeps
// the last observed public IP, since it says nothing about the address.
func (p *Provider) reconcileLoadBalancerFloatingIP(ctx context.Context, client FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer, vipPortID string, legacyPortIDs []string) error {
	log := log.FromContext(ctx)

	found, err := loadBalancerFloatingIPs(ctx, client, loadBalancer, legacyPortIDs)
	if err != nil {
		return err
	}

	if len(found) > 1 {
		return fmt.Errorf("%w: found more than one floating IP for load balancer %s", coreerrors.ErrConsistency, loadBalancer.Name)
	}

	loadBalancer.Status.PublicIP = nil

	description := loadBalancerName(loadBalancer)

	if len(found) == 0 {
		if !loadBalancer.Spec.PublicIP {
			return nil
		}

		log.V(1).Info("creating floating ip")

		floatingip, err := client.CreateFloatingIP(ctx, vipPortID, description)
		if err != nil {
			return err
		}

		return setLoadBalancerPublicIP(loadBalancer, floatingip)
	}

	floatingip := &found[0]

	if !loadBalancer.Spec.PublicIP {
		log.V(1).Info("deleting floating ip")

		return client.DeleteFloatingIP(ctx, floatingip.ID)
	}

	if floatingip.PortID != vipPortID || floatingip.Description != description {
		log.Info("updating floating ip", "floatingIPID", floatingip.ID, "fromPortID", floatingip.PortID, "toPortID", vipPortID)

		floatingip, err = client.UpdateFloatingIP(ctx, floatingip.ID, vipPortID, description)
		if err != nil {
			return err
		}
	}

	return setLoadBalancerPublicIP(loadBalancer, floatingip)
}

func setLoadBalancerPublicIP(loadBalancer *unikornv1.LoadBalancer, floatingip *floatingips.FloatingIP) error {
	addr, err := parseIPv4Address(floatingip.FloatingIP)
	if err != nil {
		return fmt.Errorf("load balancer %s public IP: %w", loadBalancer.Name, err)
	}

	loadBalancer.Status.PublicIP = addr

	return nil
}

// deleteLoadBalancerFloatingIPs deletes every floating IP of the load balancer,
// treating anything already gone as deleted.
func deleteLoadBalancerFloatingIPs(ctx context.Context, client FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer, vipPortIDs []string) error {
	log := log.FromContext(ctx)

	found, err := loadBalancerFloatingIPs(ctx, client, loadBalancer, vipPortIDs)
	if err != nil {
		return err
	}

	for i := range found {
		log.V(1).Info("deleting floating ip", "floatingIPID", found[i].ID)

		if err := client.DeleteFloatingIP(ctx, found[i].ID); err != nil && !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return err
		}
	}

	return nil
}

// Nova's rebuild_states tuple is "rebuilding", "rebuild_block_device_mapping"
// and "rebuild_spawning". A rebuild keeps vm_state ACTIVE and rides task_state,
// so this family identifies one, not the vm_state. It is matched by prefix, not
// enumeration: a rebuild substate a newer Nova adds must read as in flight, not
// as settled over a root disk that is still being rewritten.
const novaTaskStateRebuildPrefix = "rebuild"

// serverRebuildInFlight reports whether a rebuild specifically is in flight. Not
// serverTaskActive: an unrelated task on a converged server, such as a user's
// reboot, must not be reported as a rebuild. The projected REBUILD status is
// matched as well as the task family — Nova derives that status from the same
// family, so each match covers rebuild states the other has never heard of.
func serverRebuildInFlight(openstackServer *servers.Server) bool {
	if strings.HasPrefix(openstackServer.TaskState, novaTaskStateRebuildPrefix) {
		return true
	}

	return openstackServer.Status == novaStatusRebuild
}

// serverTaskActive reports whether any operation holds the server. Nova refuses a
// rebuild unless task_state is NULL.
func serverTaskActive(openstackServer *servers.Server) bool {
	return openstackServer.TaskState != "" || openstackServer.Status == novaStatusRebuild
}

func openstackServerImageID(server *servers.Server) (regionids.ImageID, bool) {
	value, ok := server.Image["id"].(string)
	if !ok || value == "" {
		return regionids.ImageID{}, false
	}

	imageID, err := regionids.ParseImageID(value)
	if err != nil {
		return regionids.ImageID{}, false
	}

	return imageID, true
}

// logServerFault writes the provider's fault detail to the observation log on
// the transition into error. The list read that noticed the error can carry an
// empty fault (Nova up to 2025.2 can omit it from a list response), so the
// detail comes from a dedicated per-ID read here, on the edge, rather than
// enriching every read of every errored server exactly when Nova is degraded.
// The fetch is best-effort: the marker is already decided from the listed
// status, so no failure here may block the status update.
func logServerFault(ctx context.Context, client ServerObservationInterface, server *unikornv1.Server, openstackServer *servers.Server) {
	logger := log.FromContext(ctx)

	fault, err := client.GetServerFault(ctx, openstackServer.ID)
	if err != nil {
		// A server deleted between the list and this read is a non-event.
		if errors.Is(err, coreerrors.ErrResourceNotFound) {
			logger.Info("errored server disappeared before its provider fault could be read",
				"server", server.Name, "novaServerID", openstackServer.ID)

			return
		}

		logger.Error(err, "cannot read the errored server for its provider fault",
			"server", server.Name, "novaServerID", openstackServer.ID)

		return
	}

	// GetServerFault returns a value-struct pointer, so an errored server
	// without fault detail yields a zero struct: code 0 and an empty message.
	// Logging that verbatim is misleading, so report the absence instead.
	if fault.Code == 0 && fault.Message == "" {
		logger.Info("the provider reported no fault detail for the errored server",
			"server", server.Name, "novaServerID", openstackServer.ID)

		return
	}

	logger.Info("provider reports server in an error state",
		"server", server.Name,
		"novaServerID", openstackServer.ID,
		"faultCode", fault.Code,
		"faultMessage", fault.Message,
		"faultCreated", fault.Created)
}

// markServerRebuildAccepted stamps the post-acceptance in-flight view: Active
// Rebuilding and health Unknown, matching what the projection derives for
// a Nova REBUILD (setServerActive + convertServerHealthStatus). Never call
// before Nova has accepted: pre-acceptance waits are silent yields.
func markServerRebuildAccepted(server *unikornv1.Server) {
	server.SetActiveCondition(unikornv1.ActiveConditionReasonRebuilding)
	server.SetHealthCondition(corev1.ConditionUnknown, unikornv1core.ConditionReasonUnknown, healthMessageIndeterminate)
}

// serverUserDataHashMetadataKey records the customer user-data digest Nova last
// accepted. The second colon keeps it outside keys tags can produce, following
// the unikorn:os:* image properties in v2.image.schema.json.
const serverUserDataHashMetadataKey = "region:system:user_data_hash"

// serverUserDataGenerationMetadataKey holds the Server generation written with
// serverUserDataHashMetadataKey on create and every rebuild. Generations only
// increase, so unlike the digest it never returns to an earlier value.
const serverUserDataGenerationMetadataKey = "region:system:user_data_generation"

// serverUserDataBaselineMetadataKey holds a record written outside a rebuild,
// as "<digest>/<generation>": the digest, then the value of
// serverUserDataGenerationMetadataKey it supersedes, empty where there is
// none. Nova's metadata write is unconditional, so a write that commits after
// a rebuild names an earlier generation and is ignored.
const serverUserDataBaselineMetadataKey = "region:system:user_data_baseline_hash"

// setServerUserDataRecord adds the record Nova accepts with a create or a
// rebuild.
func setServerUserDataRecord(metadata map[string]string, server *unikornv1.Server, digest string) {
	metadata[serverUserDataHashMetadataKey] = digest
	metadata[serverUserDataGenerationMetadataKey] = strconv.FormatInt(server.Generation, 10)
}

// serverUserDataBaseline is the baseline value recording digest over the
// server's current record.
func serverUserDataBaseline(metadata map[string]string, digest string) string {
	return digest + "/" + metadata[serverUserDataGenerationMetadataKey]
}

// serverUserDataRecord returns the customer user-data digest Nova last
// accepted and whether there is one.
func serverUserDataRecord(metadata map[string]string) (string, bool) {
	if baseline, ok := metadata[serverUserDataBaselineMetadataKey]; ok {
		if digest, over, ok := strings.Cut(baseline, "/"); ok && over == metadata[serverUserDataGenerationMetadataKey] {
			return digest, true
		}
	}

	record, recorded := metadata[serverUserDataHashMetadataKey]

	return record, recorded
}

// serverMetadataWritable reports whether to write the record now. The vm
// states are those Nova's update_instance_metadata accepts.
func serverMetadataWritable(openstackServer *servers.Server) bool {
	if openstackServer.Locked != nil && *openstackServer.Locked {
		return false
	}

	switch openstackServer.Status {
	case novaStatusActive, novaStatusPaused, novaStatusSuspended, novaStatusShutoff:
		return true
	}

	return false
}

// recordLegacyUserData writes a baseline record without reimaging the server,
// for a server created before the record existed, or whose user data changed
// while user-data rebuilds are off. It reports whether Nova now holds the
// record. A refused write yields for retry.
func recordLegacyUserData(ctx context.Context, client ServerInterface, openstackServer *servers.Server, desiredUserDataHash string) (bool, error) {
	if !serverMetadataWritable(openstackServer) {
		return false, nil
	}

	if err := client.UpdateServerMetadata(ctx, openstackServer.ID, map[string]string{
		serverUserDataBaselineMetadataKey: serverUserDataBaseline(openstackServer.Metadata, desiredUserDataHash),
	}); err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return false, provisioners.Yield(unikornv1core.ConditionReasonProvisioning,
				"waiting for the provider to accept the user-data record")
		}

		return false, err
	}

	return true, nil
}

// serverRebuildMetadata records the customer user-data intent. Sending
// metadata makes Nova replace the whole set, so the existing metadata is
// resent with it, less the baseline the new record supersedes.
func serverRebuildMetadata(server *unikornv1.Server, openstackServer *servers.Server, desiredUserDataHash string) map[string]string {
	metadata := maps.Clone(openstackServer.Metadata)
	if metadata == nil {
		metadata = map[string]string{}
	}

	delete(metadata, serverUserDataBaselineMetadataKey)
	setServerUserDataRecord(metadata, server, desiredUserDataHash)

	return metadata
}

func serverRequiresRebuild(currentImageID, desiredImageID regionids.ImageID, recordedUserDataHash, desiredUserDataHash string) bool {
	return currentImageID != desiredImageID || recordedUserDataHash != desiredUserDataHash
}

// novaRebuildImageNotFoundMessage is the fixed explanation Nova's rebuild
// action returns when the target image no longer exists (nova
// api/openstack/compute/servers.py, the ImageNotFound catch). The literal has
// been frozen upstream for over a decade; if it ever drifts, the match below
// fails toward an ordinary error, never toward a wrong wait.
const novaRebuildImageNotFoundMessage = "Cannot find image for rebuild"

// isRebuildImageNotFound reports whether err is Nova's synchronous rebuild
// rejection for a deleted target image: the one 400 class that is a wait for
// the image rather than a fault.  Matching is deliberately a narrow substring of
// the response body: anything unrecognized — another 400 class, a reworded
// message, a proxy that strips bodies — surfaces as an ordinary error.
func isRebuildImageNotFound(err error) bool {
	var responseErr gophercloud.ErrUnexpectedResponseCode

	if !errors.As(err, &responseErr) || responseErr.Actual != http.StatusBadRequest {
		return false
	}

	return bytes.Contains(responseErr.Body, []byte(novaRebuildImageNotFoundMessage))
}

// errImageUnavailable is a wait for the desired image: the spec still asks for
// it, so it is applied if it comes back, and a spec edit can name another.  The
// message is ours, never Nova's (CWE-209).
func errImageUnavailable() error {
	return provisioners.Recheck(unikornv1core.ConditionReasonErrored,
		"the requested image is not available at the provider; it will be applied when it is, or select a different image")
}

// submitServerRebuild issues the Nova rebuild, logged at Info because it wipes
// the disk and may start with no spec edit.  Rejections are synchronous and
// leave the server untouched: a 409 and Nova's image-not-found are rechecks,
// and anything else surfaces.  The accepted stamp is fixed, never derived from
// the response body: a 202 can still describe the pre-destruction server as
// ACTIVE.  See the README's Server Observation section.
func submitServerRebuild(ctx context.Context, client ServerInterface, server *unikornv1.Server, openstackServer *servers.Server, options ServerRebuildOptions) error {
	log.FromContext(ctx).Info("submitting server rebuild",
		"server", server.Name, "novaServerID", openstackServer.ID, "imageID", options.ImageID)

	_, err := client.RebuildServer(ctx, openstackServer.ID, options)
	if err != nil {
		// A locked server also answers 409, and is not moving.  If an operation
		// really is running, the next poll sees it and yields as R4′ does, so
		// same wording.
		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			log.FromContext(ctx).Info("server rebuild refused pending another operation, waiting for a rebuildable state",
				"server", server.Name, "novaServerID", openstackServer.ID)

			return provisioners.Recheck(unikornv1core.ConditionReasonProvisioning,
				"another operation is in progress on the server; the requested changes will be applied once it completes")
		}

		log.FromContext(ctx).Info("the provider rejected the server rebuild",
			"server", server.Name, "novaServerID", openstackServer.ID, "error", err.Error())

		if isRebuildImageNotFound(err) {
			return errImageUnavailable()
		}

		return err
	}

	server.SetUserDataRecorded(true)
	markServerRebuildAccepted(server)

	// An accepted rebuild is in flight, so completing here would report the server
	// provisioned while its root disk is being rewritten.
	return provisioners.ErrYield
}

// deferServerRebuild yields while Nova cannot take a rebuild: before first launch,
// or while another operation holds the server. Nil means it can.
func deferServerRebuild(ctx context.Context, server *unikornv1.Server, openstackServer *servers.Server, imageChanged bool) error {
	if openstackServer.LaunchedAt.IsZero() {
		if imageChanged {
			log.FromContext(ctx).Info("image change deferred until first launch",
				"server", server.Name, "novaServerID", openstackServer.ID)
		}

		return provisioners.Yield(unikornv1core.ConditionReasonProvisioning,
			"the requested server changes will be applied once the server has booted")
	}

	if serverTaskActive(openstackServer) {
		return provisioners.Yield(unikornv1core.ConditionReasonProvisioning,
			"another operation is in progress on the server; the requested changes will be applied once it completes")
	}

	return nil
}

// reconcileServerImage decides from the provider read used for this pass.
// With rebuilds disabled, changed user data is recorded without applying it.
//
//nolint:cyclop // One branch per decision row in the package README.
func reconcileServerImage(ctx context.Context, client ServerInterface, server *unikornv1.Server, openstackServer *servers.Server, desiredUserDataHash string, rebuildOnUserData bool, checkImage func(context.Context) error) error {
	// R1: the spec names no image. Image is in the CRD's required list, so this
	// is dead code in practice, but completing would report a server provisioned
	// onto no image. The only remedy is a spec edit, which is the park contract.
	if server.Spec.Image == nil {
		return provisioners.UserActionRequired(unikornv1core.ConditionReasonErrored,
			"the server specifies no image to converge onto; set an image in the specification")
	}

	desiredImageID := server.Spec.Image.ID

	currentImageID, refReadable := openstackServerImageID(openstackServer)

	// R2: every server this provider creates is image-booted, so an unreadable ref
	// is abnormal and must not be reported as success. Polling checks it again.
	if !refReadable {
		log.FromContext(ctx).Info("cannot read the server image from the provider, image convergence cannot be checked",
			"server", server.Name, "novaServerID", openstackServer.ID)

		return provisioners.Recheck(unikornv1core.ConditionReasonErrored,
			"the provider cannot report the server's image, so the desired image cannot be verified")
	}

	recordedUserDataHash, recorded := serverUserDataRecord(openstackServer.Metadata)
	if recorded {
		server.SetUserDataRecorded(recordedUserDataHash == desiredUserDataHash)
	}

	// R3: accepted but unfinished.
	if currentImageID == desiredImageID && serverRebuildInFlight(openstackServer) {
		markServerRebuildAccepted(server)

		return provisioners.Yield(unikornv1core.ConditionReasonProvisioning,
			"the provider is applying the requested changes")
	}

	// A server created before the record is treated as converged on user data.
	// On a drifted image the rebuild writes the record instead.
	rebaseline := !recorded || (!rebuildOnUserData && recordedUserDataHash != desiredUserDataHash)

	if rebaseline && currentImageID == desiredImageID {
		written, err := recordLegacyUserData(ctx, client, openstackServer, desiredUserDataHash)
		if err != nil {
			return err
		}

		if written {
			server.SetUserDataRecorded(true)
		}
	}

	if rebaseline {
		recordedUserDataHash = desiredUserDataHash
	}

	if serverRequiresRebuild(currentImageID, desiredImageID, recordedUserDataHash, desiredUserDataHash) {
		if err := deferServerRebuild(ctx, server, openstackServer, currentImageID != desiredImageID); err != nil {
			return err
		}

		// R4″: the one destructive call. The create preconditions do not run on a booted
		// server, and a rebuild reads the image even for a user-data change, so
		// the image must be Ready and fit here. See the README's image gate section.
		if err := checkImage(ctx); err != nil {
			return err
		}

		return submitServerRebuild(ctx, client, server, openstackServer, ServerRebuildOptions{
			ImageID:     desiredImageID,
			UserData:    server.Spec.UserData,
			UseUserData: rebuildOnUserData && recordedUserDataHash != desiredUserDataHash,
			Metadata:    serverRebuildMetadata(server, openstackServer, desiredUserDataHash),
		})
	}

	// R3′: a launched server in ERROR is checked again at the poll slot.
	if openstackServer.Status == novaStatusError && !openstackServer.LaunchedAt.IsZero() {
		message := "the provider reports the server in an error state; change the image or replace the server"
		// Without a record, a user-data change is baselined rather than applied.
		if rebuildOnUserData && server.UserDataRecorded() {
			message = "the provider reports the server in an error state; change the image or user data, or replace the server"
		}

		return provisioners.Recheck(unikornv1core.ConditionReasonErrored,
			message)
	}

	// R3″: converged. Other tasks and non-writable states are observed on subsequent polls.
	return nil
}

// writeProviderCreateGateOutputs adds satisfied provider-create gates' outputs
// to metadata, logging any that map to no metadata key rather than dropping
// them silently.
func writeProviderCreateGateOutputs(ctx context.Context, metadata map[string]string, server *unikornv1.Server) {
	outputs, unmapped := server.ProviderCreateGateOutputMetadata()
	if len(unmapped) > 0 {
		log.FromContext(ctx).Info("provider-create gate outputs map to no metadata key, not published", "outputs", unmapped)
	}

	maps.Copy(metadata, outputs)
}

// reconcileServer creates the Nova server. The caller has already read Nova and
// found nothing: only a positive not-found may create.
func (p *Provider) reconcileServer(ctx context.Context, client ServerInterface, server *unikornv1.Server, port *ports.Port, keyName, desiredUserDataHash string, preflight serverCreatePreflight) error {
	log := log.FromContext(ctx)

	networks := []servers.Network{
		{
			Port: port.ID,
			UUID: port.NetworkID,
		},
	}

	// Legacy camelCase keys — frozen for backwards compat.
	systemMetadata := map[string]string{
		"serverID":       server.Name,
		"organizationID": server.Labels[coreconstants.OrganizationLabel],
		"projectID":      server.Labels[coreconstants.ProjectLabel],
		"regionID":       server.Labels[constants.RegionLabel],
	}
	// New namespaced duplicates — upgrade path for new consumers.
	namespacedSystemMetadata := map[string]string{
		"region:server_id":         server.Name,
		"identity:organization_id": server.Labels[coreconstants.OrganizationLabel],
		"identity:project_id":      server.Labels[coreconstants.ProjectLabel],
		"region:region_id":         server.Labels[constants.RegionLabel],
	}

	setServerUserDataRecord(namespacedSystemMetadata, server, desiredUserDataHash)

	metadata := make(map[string]string, len(server.Spec.Tags)+len(systemMetadata)+len(namespacedSystemMetadata))

	for _, tag := range server.Spec.Tags {
		if k, ok := unikornv1.MetadataKey(tag.Name); ok {
			metadata[k] = tag.Value
		}
	}

	// Satisfied provider-create gates' outputs, after user tags so a tenant
	// cannot override what the gate's owner published, and before system keys
	// so they cannot override those.
	writeProviderCreateGateOutputs(ctx, metadata, server)

	// System keys written last — unconditionally overwrite any colliding user
	// tag or gate output.
	for k, v := range namespacedSystemMetadata {
		metadata[k] = v
	}

	for k, v := range systemMetadata {
		metadata[k] = v
	}

	if preflight != nil {
		if err := preflight(ctx, server); err != nil {
			return err
		}
	}

	log.V(1).Info("creating server")

	openstackServer, err := client.CreateServer(ctx, server, keyName, networks, nil, metadata)
	if err != nil {
		return err
	}

	server.SetUserDataRecorded(true)

	setServerHealthStatus(server, openstackServer)
	// No Ironic lookup at create time — the next pass's projection
	// refines the lifecycle state from observed Ironic state on each poll.
	setServerActive(ctx, server, openstackServer, nil)

	return nil
}

// CreateServer creates or updates a server.
func serverForCreate(server *unikornv1.Server, options *types.ServerCreateOptions) *unikornv1.Server {
	if options == nil || options.UserData == nil {
		return server
	}

	serverForCreate := server.DeepCopy()
	serverForCreate.Spec.UserData = options.UserData

	return serverForCreate
}

// reconcileServerForCreate routes the create through the (possibly
// user-data/SSH-CA augmented) copy from serverForCreate, then copies the full
// resulting status back onto the caller's server. The copy must be taken
// here, after port and floating IP reconciliation have written
// PrivateIP/PublicIP onto the caller's server, so the full copy-back cannot
// revert those fields or drop the reconcile's own Phase/Healthy writes.
func (p *Provider) reconcileServerForCreate(ctx context.Context, client ServerInterface, server *unikornv1.Server, options *types.ServerCreateOptions, port *ports.Port, keyName string, preflight serverCreatePreflight) error {
	desiredUserDataHash := types.UserDataHash(server.Spec.UserData)
	serverForCreate := serverForCreate(server, options)

	err := p.reconcileServer(ctx, client, serverForCreate, port, keyName, desiredUserDataHash, preflight)

	if serverForCreate != server {
		server.Status = *serverForCreate.Status.DeepCopy()
	}

	return err
}

// checkCreatePreconditions runs the server provisioner's check, if it gave one,
// for a server Nova does not have: a server it has is converged, not created.
func checkCreatePreconditions(ctx context.Context, found *servers.Server, options *types.ServerCreateOptions) error {
	if found != nil || options == nil || options.CreatePreconditions == nil {
		return nil
	}

	return options.CreatePreconditions(ctx)
}

// createServer reads and projects the server, reconciles its port and floating
// IP (both write status onto the caller's server), then runs the image rows on a
// found server or creates a missing one via the augmented copy. The result
// reports whether the port converged. See reconcileServerForCreate and the
// README's Server Observation section.
func (p *Provider) createServer(ctx context.Context, networking NetworkingInterface, compute ServerObservationInterface, identity *unikornv1.Identity, server *unikornv1.Server, options *types.ServerCreateOptions, keyName string, preflight serverCreatePreflight, checkImage func(context.Context, *unikornv1.Server) error) (types.ServerCreateResult, error) {
	var result types.ServerCreateResult

	// Observe first, so a Neutron fault cannot stop the projection, the
	// latches or the transitions. See the README's Server Observation section.
	//
	// Fail closed on an ambiguous read: only a positive not-found may create.
	// GetServer resolves by name via a list, so a transient list failure or a
	// mis-scoped credential must not fall through to a create, or a duplicate
	// server would result.
	openstackServer, err := p.observeServer(ctx, identity, server, compute, p.baremetalForPhase)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return result, err
	}

	// The authority on whether a create may start: before the port, the floating
	// IP or the placement preflight, so a failing precondition leaves no trace in
	// the cloud.  Only for a server Nova has not got; one it has is converged.
	if err := checkCreatePreconditions(ctx, openstackServer, options); err != nil {
		return result, err
	}

	port, err := p.reconcileServerPort(ctx, networking, server)
	if err != nil {
		return result, err
	}

	result.PortConverged = true

	if err := p.reconcileFloatingIP(ctx, networking, server, port); err != nil {
		return result, err
	}

	if openstackServer != nil {
		desiredUserDataHash := types.UserDataHash(server.Spec.UserData)
		serverForRebuild := serverForCreate(server, options)
		err := reconcileServerImage(ctx, compute, serverForRebuild, openstackServer, desiredUserDataHash, options != nil && options.RebuildOnUserData, func(ctx context.Context) error {
			return checkImage(ctx, serverForRebuild)
		})

		if serverForRebuild != server {
			server.Status = *serverForRebuild.Status.DeepCopy()
		}

		return result, err
	}

	return result, p.reconcileServerForCreate(ctx, compute, server, options, port, keyName, preflight)
}

func (p *Provider) CreateServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, options *types.ServerCreateOptions) (types.ServerCreateResult, error) {
	openstackIdentity, err := p.GetOpenstackIdentity(ctx, identity)
	if err != nil {
		return types.ServerCreateResult{}, err
	}

	networking, err := p.networkFromServicePrincipal(ctx, identity)
	if err != nil {
		return types.ServerCreateResult{}, err
	}

	compute, err := p.computeForServerCreate(ctx, identity, server)
	if err != nil {
		return types.ServerCreateResult{}, err
	}

	return p.createServer(ctx, networking, compute, identity, server, options, resolveServerKeyName(server, openstackIdentity), p.serverCreatePlacementPreflight(identity, compute), func(ctx context.Context, server *unikornv1.Server) error {
		return types.CheckServerImage(ctx, p, server)
	})
}

func resolveServerKeyName(server *unikornv1.Server, identity *unikornv1.OpenstackIdentity) string {
	if !server.UsesIdentitySSHKey() {
		// gophercloud omits the empty key_name field, which disables legacy Nova key injection
		// for servers that do not use the identity keypair.
		return ""
	}

	if identity.Spec.SSHKeyName == nil {
		return ""
	}

	return *identity.Spec.SSHKeyName
}

// Transient reports whether err is a failure to reach an OpenStack service
// rather than an answer from it: a transport error or timeout, a body cut off
// mid-read, a 429, or any 5xx: a service that failed to answer says nothing
// about the resource.  See the README's Server Observation section.
func Transient(err error) bool {
	// gophercloud wraps a request that needed a token refresh in types with no
	// Unwrap, so look inside: a failed refresh is transient if Keystone was
	// unreachable, a failure after one if the retried request was.
	var reauth *gophercloud.ErrUnableToReauthenticate
	if errors.As(err, &reauth) {
		return Transient(reauth.ErrReauth)
	}

	var afterReauth *gophercloud.ErrErrorAfterReauthentication
	if errors.As(err, &afterReauth) {
		return Transient(afterReauth.ErrOriginal)
	}

	// net.Error covers the *url.Error every failed request returns, and a
	// timeout while the body is read, which is not one.
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	var response gophercloud.ErrUnexpectedResponseCode
	if errors.As(err, &response) {
		return response.Actual >= http.StatusInternalServerError || response.Actual == http.StatusTooManyRequests
	}

	return false
}

//nolint:cyclop
func (p *Provider) DeleteServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error {
	log := log.FromContext(ctx)

	provisioned, err := p.openstackIdentityProvisioned(ctx, identity)
	if err != nil {
		return err
	}

	if !provisioned {
		return nil
	}

	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil && !errors.Is(err, coreerrors.ErrResourceNotFound) {
		return err
	}

	if openstackServer != nil {
		if serverDeleteHeld(openstackServer) {
			return holdServerDelete(ctx, server, openstackServer)
		}

		log.V(1).Info("deleting server")

		releaseServerDelete(server)

		// Nova can retain deleting after failed synchronous cleanup; let it
		// distinguish a retry from an already-running asynchronous deletion.
		// Between re-sends a pass only polls: see serverDeleteResendInterval.
		if p.serverDeletes.due(openstackServer.ID) {
			if err := compute.DeleteServer(ctx, openstackServer.ID); err != nil && !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return err
			}

			p.serverDeletes.record(openstackServer.ID)
		}

		log.Info("waiting for provider server deletion", "novaServerID", openstackServer.ID)

		// DELETE acceptance, including a concurrent delete's 404, does not prove
		// Nova has finished using the tenant credentials for network teardown.
		return provisioners.Yield(unikornv1core.ConditionReasonDeprovisioning, "waiting for the provider to finish deleting the server")
	}

	releaseServerDelete(server)

	networking, err := p.networkFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	serverPorts, err := networking.FindServerPorts(ctx, server)
	if err != nil {
		return err
	}

	for i := range serverPorts {
		if err := deleteServerPort(ctx, networking, &serverPorts[i]); err != nil {
			return err
		}
	}

	// A create can become visible while networking is removed. Keep ownership
	// until a lookup after port removal confirms no matching server remains,
	// and until a pass finds no ports, so a port create that commits late is
	// still deleted.
	if _, err := compute.GetServer(ctx, server); err != nil {
		if !errors.Is(err, coreerrors.ErrResourceNotFound) {
			return err
		}

		if len(serverPorts) > 0 {
			return provisioners.Yield(unikornv1core.ConditionReasonDeprovisioning, "waiting for a fresh lookup to find no server ports")
		}

		return nil
	}

	return provisioners.Yield(unikornv1core.ConditionReasonDeprovisioning, "waiting for a provider server discovered during network cleanup")
}

const (
	novaTaskStateSpawning        = "spawning"
	novaTaskStateRebuildSpawning = "rebuild_spawning"
)

// holdServerDelete records the hold on the Server's DeletionHeld condition and
// logs every held pass so a live controller is distinguishable from a wedged one.
func holdServerDelete(ctx context.Context, server *unikornv1.Server, openstackServer *servers.Server) error {
	log := log.FromContext(ctx)

	log.Info("server deletion held by provider state",
		"novaServerID", openstackServer.ID, "novaStatus", openstackServer.Status, "novaTaskState", openstackServer.TaskState)

	server.SetDeletionHeldCondition(true, unikornv1.DeletionHeldConditionReasonProviderBuilding,
		fmt.Sprintf("provider server is %s with task %s", openstackServer.Status, openstackServer.TaskState))

	return provisioners.Yield(unikornv1core.ConditionReasonDeprovisioning,
		"waiting for the provider to finish building the server before deleting it")
}

// releaseServerDelete records that the build-state hold ended, independently of
// teardown completion. A server that was never held gets no condition.
func releaseServerDelete(server *unikornv1.Server) {
	if _, err := unikornv1.GetDeletionHeldCondition(server); err != nil {
		return
	}

	server.SetDeletionHeldCondition(false, unikornv1.DeletionHeldConditionReasonReleased, "provider build state no longer holds deletion")
}

// serverDeleteHeld reports whether Nova is deploying the server's Ironic node.
// Nova only touches Ironic once the task state is spawning, and cannot tear a
// node down mid-deploy, so the delete waits. A build still queued in
// nova-compute is Nova's to abort cleanly.
func serverDeleteHeld(openstackServer *servers.Server) bool {
	switch openstackServer.Status {
	case novaStatusBuild:
		return openstackServer.TaskState == novaTaskStateSpawning
	case novaStatusRebuild:
		return openstackServer.TaskState == novaTaskStateRebuildSpawning
	default:
		return false
	}
}

func (p *Provider) RebootServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, hard bool) error {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil {
		return err
	}

	if err := compute.RebootServer(ctx, openstackServer.ID, hard); err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return fmt.Errorf("%w: no server found with ID %s", coreerrors.ErrResourceNotFound, openstackServer.ID)
		}

		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return fmt.Errorf("%w: server %s cannot be rebooted in its current state", coreerrors.ErrConflict, openstackServer.ID)
		}

		return err
	}

	return nil
}

func (p *Provider) StartServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil {
		return err
	}

	if err := compute.StartServer(ctx, openstackServer.ID); err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return fmt.Errorf("%w: no server found with ID %s", coreerrors.ErrResourceNotFound, openstackServer.ID)
		}

		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return fmt.Errorf("%w: server %s cannot be started in its current state", coreerrors.ErrConflict, openstackServer.ID)
		}

		return err
	}

	return nil
}

func (p *Provider) StopServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil {
		return err
	}

	if err := compute.StopServer(ctx, openstackServer.ID); err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return fmt.Errorf("%w: no server found with ID %s", coreerrors.ErrResourceNotFound, openstackServer.ID)
		}

		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return fmt.Errorf("%w: server %s cannot be stopped in its current state", coreerrors.ErrConflict, openstackServer.ID)
		}

		return err
	}

	return nil
}

// ServerKnown implements types.Provider: whether the project's kept server list
// has the server, read through the same list as GetServer.
func (p *Provider) ServerKnown(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (bool, error) {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return false, err
	}

	return compute.ServerKnown(ctx, server)
}

// ServerExists implements types.Provider: GetServer's read, whose not-found only
// a list opened after the call can give, and which retires nothing.  Other errors
// are returned, never read as absence.
func (p *Provider) ServerExists(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (bool, error) {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return false, err
	}

	if _, err := compute.GetServer(ctx, server); err != nil {
		if errors.Is(err, coreerrors.ErrResourceNotFound) {
			return false, nil
		}

		return false, err
	}

	return true, nil
}

// UpdateServerState checks a server's state and modifies the resource in place.
func (p *Provider) UpdateServerState(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	// Only the create-retry gate calls this, and it deletes on what it sees, so
	// never from a kept list: a server fixed in the cloud must not be deleted.
	compute.RetireServerLists()

	// The create-retry gate's "confirmed gone" depends on a not-found surfacing.
	_, err = p.observeServer(ctx, identity, server, compute, p.baremetalForPhase)

	return err
}

// lookupIronicNodeForPhase fetches the bound Ironic node for a baremetal
// server in Nova BUILD so setServerActive can distinguish Queued (pre-deploy)
// from Building (active deploy). All failure modes log and return nil;
// setServerActive then falls back to Building, matching the VM default: the
// pass must never error on a missing or unreachable Ironic.
func (p *Provider) lookupIronicNodeForPhase(
	ctx context.Context,
	identity *unikornv1.Identity,
	server *unikornv1.Server,
	openstackServer *servers.Server,
	baremetalForPhase func(context.Context, *unikornv1.Identity) (BaremetalInterface, error),
) *nodes.Node {
	baremetalClient, err := baremetalForPhase(ctx, identity)
	if err != nil {
		log.FromContext(ctx).Error(err, "failed to create ironic client for server phase derivation", "server", server.Name, "flavor", server.Spec.FlavorID.String(), "instance_uuid", openstackServer.ID)

		return nil
	}

	node, err := baremetalClient.GetNodeByInstanceUUID(ctx, openstackServer.ID)
	if err != nil {
		log.FromContext(ctx).Error(err, "failed to get ironic node for server", "instance_uuid", openstackServer.ID)

		return nil
	}

	return node
}

func (p *Provider) CreateConsoleSession(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (string, error) {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return "", err
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil {
		return "", err
	}

	result, err := compute.CreateRemoteConsole(ctx, openstackServer.ID)
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return "", fmt.Errorf("%w: no server found with ID %s", coreerrors.ErrResourceNotFound, openstackServer.ID)
		}

		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return "", fmt.Errorf("%w: server %s cannot be accessed in its current state", coreerrors.ErrConflict, openstackServer.ID)
		}

		return "", err
	}

	return result.URL, nil
}

func (p *Provider) GetConsoleOutput(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, length *int) (string, error) {
	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return "", err
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil {
		return "", err
	}

	result, err := compute.ShowConsoleOutput(ctx, openstackServer.ID, length)
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return "", fmt.Errorf("%w: no server found with ID %s", coreerrors.ErrResourceNotFound, openstackServer.ID)
		}

		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return "", fmt.Errorf("%w: console output of server %s cannot be retrieved in its current state", coreerrors.ErrConflict, openstackServer.ID)
		}

		return "", err
	}

	return result, nil
}

// CreateSnapshot creates a new image from an existing server.
//
//nolint:cyclop
func (p *Provider) CreateSnapshot(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, image *types.Image) (*types.Image, error) {
	if p.imageCache == nil {
		return nil, fmt.Errorf("%w: image caching is disabled", coreerrors.ErrResourceNotFound)
	}

	log := log.FromContext(ctx)

	compute, err := p.computeFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	// make sure that the input image is scoped to an organization, because we're going to
	// make this image public in a minute.
	if image.OrganizationID == nil {
		return nil, fmt.Errorf("%w: image not scoped to an organization", coreerrors.ErrConsistency)
	}

	openstackServer, err := compute.GetServer(ctx, server)
	if err != nil {
		return nil, err
	}

	metadata, err := createImageMetadata(image)
	if err != nil {
		return nil, err
	}

	// Save the identity this snapshot belongs to, and implicitly the project,
	// which will be required for deletion.
	metadata[identityIDLabel] = identity.Name

	opts := &servers.CreateImageOpts{
		Name:     image.Name,
		Metadata: metadata,
	}

	imageID, err := compute.CreateImageFromServer(ctx, openstackServer.ID, opts)
	if err != nil {
		return nil, interpretGophercloudError(err)
	}

	// The snapshot is created in the project, and with the OpenStack identity, of the server.
	// To make it public, I need a client using that identity.
	imageService, err := p.privilegedImageFromServicePrincipal(ctx, identity)
	if err != nil {
		return nil, err
	}

	publishOpts := images.UpdateOpts{
		images.UpdateVisibility{
			Visibility: images.ImageVisibilityPublic,
		},
	}

	updatedImage, err := imageService.UpdateImage(ctx, imageID, publishOpts)
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return nil, fmt.Errorf("image %w", coreerrors.ErrResourceNotFound)
		}

		// Make a best effort to delete the image to free up resources.
		if err := imageService.DeleteImage(ctx, imageID); err != nil {
			log.Error(err, "failed to delete failed image, please manually remove me", "imageID", imageID)
		}

		return nil, err
	}

	region, _ := p.openstack.regionSnapshot()

	imageSnapshot, err := convertImage(updatedImage, openstackDefaultArchitecture(region))
	if err != nil {
		return nil, err
	}

	// Snapshot creation follows the same cache-overlay path as direct image creation,
	// but the seeded entry should come from the authoritative OpenStack response rather
	// than the request-shaped provider image.
	if err := p.imageCache.InsertIfAbsent(imageSnapshot); err != nil {
		return nil, err
	}

	return imageSnapshot, nil
}

func interpretGophercloudError(err error) error {
	if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
		return fmt.Errorf("server %w", coreerrors.ErrResourceNotFound)
	}

	if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
		return fmt.Errorf("server %w", coreerrors.ErrConflict) // FIXME: or unprocessable?
	}

	return err
}

// loadBalancerNetwork resolves the Network CRD referenced by the load balancer's
// constants.NetworkLabel.
func (p *Provider) loadBalancerNetwork(ctx context.Context, loadBalancer *unikornv1.LoadBalancer) (*unikornv1.Network, error) {
	networkID, ok := loadBalancer.Labels[constants.NetworkLabel]
	if !ok || networkID == "" {
		return nil, fmt.Errorf("%w: load balancer %s missing network label", coreerrors.ErrConsistency, loadBalancer.Name)
	}

	network := &unikornv1.Network{}
	if err := p.client.Get(ctx, client.ObjectKey{Namespace: loadBalancer.Namespace, Name: networkID}, network); err != nil {
		return nil, fmt.Errorf("%w: get network %s for load balancer %s: %w", coreerrors.ErrConsistency, networkID, loadBalancer.Name, err)
	}

	return network, nil
}

// classifyOctaviaStatus maps an Octavia ProvisioningStatus to a reconcile
// outcome:
//   - "ACTIVE": nil (proceed)
//   - "PENDING_*": provisioners.ErrYield (transient; requeue)
//   - anything else (incl. ""): wrapped coreerrors.ErrConsistency (terminal)
func classifyOctaviaStatus(kind, name, status string) error {
	switch {
	case status == "ACTIVE":
		return nil
	case octaviaPending(status):
		return provisioners.ErrYield
	default:
		return fmt.Errorf("%w: octavia %s %q in unexpected state %q", coreerrors.ErrConsistency, kind, name, status)
	}
}

// octaviaPending reports whether Octavia is still acting on a resource, which
// it refuses to change until it settles.
func octaviaPending(status string) bool {
	switch status {
	case "PENDING_CREATE", "PENDING_UPDATE", "PENDING_DELETE":
		return true
	}

	return false
}

// parseIPv4Address parses a non-empty OpenStack-returned address string into
// an IPv4Address. Empty, malformed, and IPv6 inputs return ErrConsistency —
// callers wrap with their own context. Callers that want to tolerate an
// empty input (e.g. pre-ACTIVE Octavia states) must guard with `if s != ""`
// before calling.
func parseIPv4Address(s string) (*unikornv1core.IPv4Address, error) {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return nil, fmt.Errorf("%w: %q is not a valid IPv4 address", coreerrors.ErrConsistency, s)
	}

	return &unikornv1core.IPv4Address{IP: ip}, nil
}

// octaviaListenerProtocol maps a CRD listener protocol to Octavia's listener
// protocol enum.
func octaviaListenerProtocol(protocol unikornv1.LoadBalancerListenerProtocol) listeners.Protocol {
	if protocol == unikornv1.LoadBalancerListenerProtocolUDP {
		return listeners.ProtocolUDP
	}

	return listeners.ProtocolTCP
}

// octaviaPoolProtocol maps a CRD listener protocol (and ProxyProtocolV2 flag)
// to Octavia's pool protocol enum.
func octaviaPoolProtocol(protocol unikornv1.LoadBalancerListenerProtocol, proxyProtocolV2 bool) pools.Protocol {
	if protocol == unikornv1.LoadBalancerListenerProtocolUDP {
		return pools.ProtocolUDP
	}

	if proxyProtocolV2 {
		return pools.ProtocolPROXYV2
	}

	return pools.ProtocolTCP
}

// octaviaMonitorType maps a CRD listener protocol to Octavia's health monitor
// type.
func octaviaMonitorType(protocol unikornv1.LoadBalancerListenerProtocol) string {
	if protocol == unikornv1.LoadBalancerListenerProtocolUDP {
		return monitors.TypeUDPConnect
	}

	return monitors.TypeTCP
}

// desiredListenerCIDRs returns the listener's AllowedCIDRs as a slice of
// stringified CIDRs, or nil when none are set.
func desiredListenerCIDRs(listener *unikornv1.LoadBalancerListener) []string {
	if len(listener.AllowedCIDRs) == 0 {
		return nil
	}

	out := make([]string, len(listener.AllowedCIDRs))
	for i := range listener.AllowedCIDRs {
		out[i] = listener.AllowedCIDRs[i].String()
	}

	return out
}

// idleTimeoutMillis converts a CRD IdleTimeoutSeconds (nil-able) into the
// milliseconds form used by Octavia, or nil when the spec field is unset.
func idleTimeoutMillis(seconds *int) *int {
	if seconds == nil {
		return nil
	}

	return ptr.To(*seconds * 1000)
}

// buildMemberOpts builds the BatchUpdateMembers payload for a listener's pool.
func buildMemberOpts(listener *unikornv1.LoadBalancerListener) []pools.BatchUpdateMemberOpts {
	out := make([]pools.BatchUpdateMemberOpts, len(listener.Pool.Members))

	for i := range listener.Pool.Members {
		out[i] = pools.BatchUpdateMemberOpts{
			Address:      listener.Pool.Members[i].Address.String(),
			ProtocolPort: listener.Pool.Members[i].Port,
		}
	}

	return out
}

// buildMonitorCreateOpts builds the monitor CreateOpts for a listener's pool.
func buildMonitorCreateOpts(loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, poolID string) monitors.CreateOpts {
	hc := listener.Pool.HealthCheck

	return monitors.CreateOpts{
		PoolID:         poolID,
		Name:           loadBalancerMonitorName(loadBalancer, listener),
		Type:           octaviaMonitorType(listener.Protocol),
		Delay:          hc.IntervalSeconds,
		Timeout:        hc.TimeoutSeconds,
		MaxRetries:     hc.HealthyThreshold,
		MaxRetriesDown: hc.UnhealthyThreshold,
	}
}

// buildPoolCreateOpts builds a standalone pool CreateOpts (used for both the
// nested single-call create payload and the post-create per-resource path).
// The returned opts do not include LoadbalancerID/ListenerID — the caller sets
// those depending on the path.
func buildPoolCreateOpts(loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener) pools.CreateOpts {
	return pools.CreateOpts{
		Name:     loadBalancerPoolName(loadBalancer, listener),
		LBMethod: pools.LBMethodRoundRobin,
		Protocol: octaviaPoolProtocol(listener.Protocol, listener.Pool.ProxyProtocolV2),
	}
}

// buildListenerCreateOpts builds the listener CreateOpts for the per-resource
// create path. The pool is created first and attached via DefaultPoolID.
func buildListenerCreateOpts(loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, loadBalancerID, defaultPoolID string) listeners.CreateOpts {
	return listeners.CreateOpts{
		LoadbalancerID:    loadBalancerID,
		Name:              loadBalancerListenerName(loadBalancer, listener),
		Protocol:          octaviaListenerProtocol(listener.Protocol),
		ProtocolPort:      listener.Port,
		DefaultPoolID:     defaultPoolID,
		AllowedCIDRs:      desiredListenerCIDRs(listener),
		TimeoutClientData: idleTimeoutMillis(listener.IdleTimeoutSeconds),
		TimeoutMemberData: idleTimeoutMillis(listener.IdleTimeoutSeconds),
	}
}

// loadBalancerSizeTagPrefix prefixes the tag recording the size an Octavia
// load balancer was built with, since Octavia reports only the flavor and a
// size can be remapped to another flavor.
const loadBalancerSizeTagPrefix = "size="

func loadBalancerSizeTag(size unikornv1.LoadBalancerSize) string {
	return loadBalancerSizeTagPrefix + string(size)
}

// octaviaLoadBalancerSize returns the size an Octavia load balancer was built
// with, empty for one built without a size.
func octaviaLoadBalancerSize(osLB *loadbalancers.LoadBalancer) unikornv1.LoadBalancerSize {
	for _, tag := range osLB.Tags {
		if size, ok := strings.CutPrefix(tag, loadBalancerSizeTagPrefix); ok {
			return unikornv1.LoadBalancerSize(size)
		}
	}

	return ""
}

// buildLoadBalancerCreateOpts builds the fully-populated nested CreateOpts tree
// used when the load balancer does not yet exist. A sized load balancer gets
// its size's flavor and a tag recording the size; an unsized one gets neither
// and Octavia's default flavor.
func buildLoadBalancerCreateOpts(region *unikornv1.Region, loadBalancer *unikornv1.LoadBalancer, subnetID string) (loadbalancers.CreateOpts, error) {
	opts := loadbalancers.CreateOpts{
		Name:        loadBalancerName(loadBalancer),
		VipSubnetID: subnetID,
	}

	if loadBalancer.Spec.RequestedVIPAddress != nil {
		opts.VipAddress = loadBalancer.Spec.RequestedVIPAddress.String()
	}

	if size := loadBalancer.Spec.Size; size != "" {
		flavorID, ok := region.LoadBalancerFlavorID(size)
		if !ok {
			return loadbalancers.CreateOpts{}, fmt.Errorf("%w: the region does not configure load balancer flavors", coreerrors.ErrConsistency)
		}

		opts.FlavorID = flavorID
		opts.Tags = []string{loadBalancerSizeTag(size)}
	}

	opts.Listeners = make([]listeners.CreateOpts, len(loadBalancer.Spec.Listeners))

	for i := range loadBalancer.Spec.Listeners {
		listener := &loadBalancer.Spec.Listeners[i]

		poolOpts := buildPoolCreateOpts(loadBalancer, listener)

		members := make([]pools.CreateMemberOpts, len(listener.Pool.Members))
		for j := range listener.Pool.Members {
			members[j] = pools.CreateMemberOpts{
				Address:      listener.Pool.Members[j].Address.String(),
				ProtocolPort: listener.Pool.Members[j].Port,
			}
		}

		poolOpts.Members = members

		if listener.Pool.HealthCheck != nil {
			monitorOpts := buildMonitorCreateOpts(loadBalancer, listener, "")
			poolOpts.Monitor = monitorOpts
		}

		opts.Listeners[i] = listeners.CreateOpts{
			Name:              loadBalancerListenerName(loadBalancer, listener),
			Protocol:          octaviaListenerProtocol(listener.Protocol),
			ProtocolPort:      listener.Port,
			AllowedCIDRs:      desiredListenerCIDRs(listener),
			TimeoutClientData: idleTimeoutMillis(listener.IdleTimeoutSeconds),
			TimeoutMemberData: idleTimeoutMillis(listener.IdleTimeoutSeconds),
			DefaultPool:       &poolOpts,
		}
	}

	return opts, nil
}

// partitionLoadBalancers splits the Octavia load balancers named for the
// resource into the current one, built at the spec's size, and those a resize
// replaced. Octavia cannot change a flavor in place, so a resize builds a
// replacement alongside the load balancer still serving.
func partitionLoadBalancers(loadBalancer *unikornv1.LoadBalancer, live []loadbalancers.LoadBalancer) (*loadbalancers.LoadBalancer, []loadbalancers.LoadBalancer, error) {
	var (
		current  *loadbalancers.LoadBalancer
		replaced []loadbalancers.LoadBalancer
	)

	for i := range live {
		if octaviaLoadBalancerSize(&live[i]) != loadBalancer.Spec.Size {
			replaced = append(replaced, live[i])

			continue
		}

		if current != nil {
			return nil, nil, fmt.Errorf("%w: found more than one load balancer %s of size %q", coreerrors.ErrConsistency, loadBalancerName(loadBalancer), loadBalancer.Spec.Size)
		}

		current = &live[i]
	}

	return current, replaced, nil
}

func loadBalancerSizes(osLBs []loadbalancers.LoadBalancer) []unikornv1.LoadBalancerSize {
	sizes := make([]unikornv1.LoadBalancerSize, len(osLBs))

	for i := range osLBs {
		sizes[i] = octaviaLoadBalancerSize(&osLBs[i])
	}

	return sizes
}

func loadBalancerVIPPortIDs(osLBs []loadbalancers.LoadBalancer) []string {
	ids := make([]string, 0, len(osLBs))

	for i := range osLBs {
		if osLBs[i].VipPortID != "" {
			ids = append(ids, osLBs[i].VipPortID)
		}
	}

	return ids
}

func setLoadBalancerVIPAddress(loadBalancer *unikornv1.LoadBalancer, osLB *loadbalancers.LoadBalancer) error {
	if osLB.VipAddress == "" {
		return nil
	}

	addr, err := parseIPv4Address(osLB.VipAddress)
	if err != nil {
		return fmt.Errorf("load balancer %s VIP: %w", loadBalancer.Name, err)
	}

	loadBalancer.Status.VIPAddress = addr

	return nil
}

// createOctaviaLoadBalancer creates the load balancer at the spec's size, as a
// replacement for any others. A replacement cannot take a requested VIP while
// the load balancer it replaces still holds it.
func createOctaviaLoadBalancer(ctx context.Context, lbClient LoadBalancingInterface, region *unikornv1.Region, loadBalancer *unikornv1.LoadBalancer, subnetID string, replaced []loadbalancers.LoadBalancer) (*loadbalancers.LoadBalancer, error) {
	log := log.FromContext(ctx)

	if len(replaced) == 0 {
		log.V(1).Info("creating load balancer")
	} else {
		if loadBalancer.Spec.RequestedVIPAddress != nil {
			return nil, provisioners.Terminal(unikornv1core.ConditionReasonErrored, "the load balancer cannot change size because it was created with a vipAddress")
		}

		log.Info("creating replacement load balancer", "fromSizes", loadBalancerSizes(replaced), "toSize", loadBalancer.Spec.Size)
	}

	opts, err := buildLoadBalancerCreateOpts(region, loadBalancer, subnetID)
	if err != nil {
		return nil, err
	}

	return lbClient.CreateLoadBalancer(ctx, opts)
}

// reconcileLoadBalancer ensures the Octavia load balancer at the spec's size
// (and on first create its full nested tree) exists among the live ones,
// returning it and any load balancers it replaces. While a replacement is
// built the VIP in status stays the one still serving. It never returns
// ErrYield — the orchestrator decides whether to yield based on
// ProvisioningStatus.
func (p *Provider) reconcileLoadBalancer(ctx context.Context, lbClient LoadBalancingInterface, region *unikornv1.Region, loadBalancer *unikornv1.LoadBalancer, subnetID string, live []loadbalancers.LoadBalancer) (*loadbalancers.LoadBalancer, []loadbalancers.LoadBalancer, error) {
	osLB, replaced, err := partitionLoadBalancers(loadBalancer, live)
	if err != nil {
		return nil, nil, err
	}

	if osLB == nil {
		osLB, err = createOctaviaLoadBalancer(ctx, lbClient, region, loadBalancer, subnetID, replaced)
		if err != nil {
			return nil, nil, err
		}
	}

	if len(replaced) == 0 {
		if err := setLoadBalancerVIPAddress(loadBalancer, osLB); err != nil {
			return nil, nil, err
		}
	}

	if loadBalancer.Spec.RequestedVIPAddress != nil && osLB.VipAddress != "" && osLB.VipAddress != loadBalancer.Spec.RequestedVIPAddress.String() {
		return nil, nil, fmt.Errorf("%w: load balancer %s VIP %s does not match requested %s", coreerrors.ErrConsistency, loadBalancer.Name, osLB.VipAddress, loadBalancer.Spec.RequestedVIPAddress.String())
	}

	return osLB, replaced, nil
}

// reconcilePool ensures the Octavia pool for a listener exists, and that its
// mutable fields (LBMethod) match the desired state. Protocol drift cannot be
// reconciled here — Octavia rejects protocol mutation; the handler-layer
// immutability check blocks user-driven drift before it reaches the provider.
func (p *Provider) reconcilePool(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, loadBalancerID string) (*pools.Pool, error) {
	log := log.FromContext(ctx)

	pool, err := lbClient.GetPool(ctx, loadBalancerID, loadBalancer, listener)
	if err != nil {
		if !errors.Is(err, coreerrors.ErrResourceNotFound) {
			return nil, err
		}

		log.V(1).Info("creating pool", "listener", listener.Name)

		opts := buildPoolCreateOpts(loadBalancer, listener)
		opts.LoadbalancerID = loadBalancerID

		return lbClient.CreatePool(ctx, opts)
	}

	desiredLBMethod := pools.LBMethodRoundRobin
	if pool.LBMethod != string(desiredLBMethod) {
		log.V(1).Info("updating pool lb method", "listener", listener.Name)

		return lbClient.UpdatePool(ctx, pool.ID, pools.UpdateOpts{LBMethod: desiredLBMethod})
	}

	return pool, nil
}

// reconcileListener ensures the Octavia listener for a spec listener exists
// and that its mutable fields (AllowedCIDRs, idle timeouts) match the desired
// state. Returns the live listener.
func (p *Provider) reconcileListener(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, loadBalancerID, defaultPoolID string) (*listeners.Listener, error) {
	log := log.FromContext(ctx)

	live, err := lbClient.GetListener(ctx, loadBalancerID, loadBalancer, listener)
	if err != nil {
		if !errors.Is(err, coreerrors.ErrResourceNotFound) {
			return nil, err
		}

		log.V(1).Info("creating listener", "listener", listener.Name)

		opts := buildListenerCreateOpts(loadBalancer, listener, loadBalancerID, defaultPoolID)

		return lbClient.CreateListener(ctx, opts)
	}

	updateOpts := listeners.UpdateOpts{}
	dirty := false

	desiredCIDRs := desiredListenerCIDRs(listener)
	if !cidrSetsEqual(live.AllowedCIDRs, desiredCIDRs) {
		cidrs := desiredCIDRs
		if cidrs == nil {
			cidrs = []string{}
		}

		updateOpts.AllowedCIDRs = &cidrs
		dirty = true
	}

	if live.DefaultPoolID != defaultPoolID {
		updateOpts.DefaultPoolID = ptr.To(defaultPoolID)
		dirty = true
	}

	if desiredTimeout := idleTimeoutMillis(listener.IdleTimeoutSeconds); desiredTimeout != nil {
		if live.TimeoutClientData != *desiredTimeout || live.TimeoutMemberData != *desiredTimeout {
			updateOpts.TimeoutClientData = desiredTimeout
			updateOpts.TimeoutMemberData = desiredTimeout
			dirty = true
		}
	}

	if !dirty {
		return live, nil
	}

	log.V(1).Info("updating listener", "listener", listener.Name)

	return lbClient.UpdateListener(ctx, live.ID, updateOpts)
}

// reconcileMembers ensures the Octavia pool membership matches the spec set.
// It compares (Address, Port) sets, only invoking BatchUpdateMembers when they
// differ. Returns a mutated flag so the caller can yield after the LB enters
// PENDING_UPDATE, and the live members only when they already matched, so a
// caller never reads health from a list the update has superseded.
func (p *Provider) reconcileMembers(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, poolID string) ([]pools.Member, bool, error) {
	log := log.FromContext(ctx)

	live, err := lbClient.ListMembers(ctx, poolID)
	if err != nil {
		return nil, false, err
	}

	desired := buildMemberOpts(listener)

	if memberSetsEqual(live, desired) {
		return live, false, nil
	}

	log.V(1).Info("updating pool members", "loadbalancer", loadBalancer.Name, "listener", listener.Name)

	if err := lbClient.BatchUpdateMembers(ctx, poolID, desired); err != nil {
		return nil, false, err
	}

	return nil, true, nil
}

// octaviaMemberOperatingStatus maps an Octavia member operating status to
// Region's provider-neutral one, reporting false for a value it does not know.
func octaviaMemberOperatingStatus(status string) (unikornv1.LoadBalancerMemberOperatingStatus, bool) {
	switch status {
	case "ONLINE":
		return unikornv1.LoadBalancerMemberOperatingStatusOnline, true
	case "OFFLINE":
		return unikornv1.LoadBalancerMemberOperatingStatusOffline, true
	case "ERROR":
		return unikornv1.LoadBalancerMemberOperatingStatusError, true
	case "NO_MONITOR":
		return unikornv1.LoadBalancerMemberOperatingStatusNoMonitor, true
	case "DRAINING":
		return unikornv1.LoadBalancerMemberOperatingStatusDraining, true
	}

	return "", false
}

// loadBalancerListenerStatus projects the live members' health onto the spec
// members, in spec order so an unchanged observation writes an identical
// status. A member whose status is unrecognised is omitted rather than
// guessed, so a client waiting for online treats it as not online.
func loadBalancerListenerStatus(ctx context.Context, listener *unikornv1.LoadBalancerListener, live []pools.Member) unikornv1.LoadBalancerListenerStatus {
	log := log.FromContext(ctx)

	status := unikornv1.LoadBalancerListenerStatus{
		Name:    listener.Name,
		Members: []unikornv1.LoadBalancerMemberStatus{},
	}

	for _, member := range listener.Pool.Members {
		address := member.Address.String()

		i := slices.IndexFunc(live, func(m pools.Member) bool {
			return m.Address == address && m.ProtocolPort == member.Port
		})
		if i < 0 {
			continue
		}

		operatingStatus, ok := octaviaMemberOperatingStatus(live[i].OperatingStatus)
		if !ok {
			log.V(1).Info("omitting member with unrecognised operating status", "listener", listener.Name, "address", address, "port", member.Port, "operatingStatus", live[i].OperatingStatus)

			continue
		}

		status.Members = append(status.Members, unikornv1.LoadBalancerMemberStatus{
			Address:         member.Address,
			Port:            member.Port,
			OperatingStatus: operatingStatus,
		})
	}

	return status
}

// reconcileMonitor ensures the Octavia health monitor for a listener's pool
// exists and that its mutable threshold fields match the desired state.
func (p *Provider) reconcileMonitor(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, listener *unikornv1.LoadBalancerListener, poolID string) (*monitors.Monitor, error) {
	log := log.FromContext(ctx)

	hc := listener.Pool.HealthCheck

	live, err := lbClient.GetMonitor(ctx, poolID, loadBalancer, listener)
	if err != nil {
		if !errors.Is(err, coreerrors.ErrResourceNotFound) {
			return nil, err
		}

		log.V(1).Info("creating health monitor", "listener", listener.Name)

		opts := buildMonitorCreateOpts(loadBalancer, listener, poolID)

		return lbClient.CreateMonitor(ctx, opts)
	}

	updateOpts := monitors.UpdateOpts{}
	dirty := false

	if live.Delay != hc.IntervalSeconds {
		updateOpts.Delay = hc.IntervalSeconds
		dirty = true
	}

	if live.Timeout != hc.TimeoutSeconds {
		updateOpts.Timeout = hc.TimeoutSeconds
		dirty = true
	}

	if live.MaxRetries != hc.HealthyThreshold {
		updateOpts.MaxRetries = hc.HealthyThreshold
		dirty = true
	}

	if live.MaxRetriesDown != hc.UnhealthyThreshold {
		updateOpts.MaxRetriesDown = hc.UnhealthyThreshold
		dirty = true
	}

	if !dirty {
		return live, nil
	}

	log.V(1).Info("updating health monitor", "listener", listener.Name)

	return lbClient.UpdateMonitor(ctx, live.ID, updateOpts)
}

// desiredNameSets bundles the listener/pool/monitor name sets a load balancer
// spec implies, so callers can pick out only the sets they need.
type desiredNameSets struct {
	listeners, pools, monitors map[string]struct{}
}

// desiredLoadBalancerNames returns the listener/pool/monitor names a load
// balancer spec implies.
func desiredLoadBalancerNames(loadBalancer *unikornv1.LoadBalancer) desiredNameSets {
	sets := desiredNameSets{
		listeners: make(map[string]struct{}, len(loadBalancer.Spec.Listeners)),
		pools:     make(map[string]struct{}, len(loadBalancer.Spec.Listeners)),
		monitors:  make(map[string]struct{}, len(loadBalancer.Spec.Listeners)),
	}

	for i := range loadBalancer.Spec.Listeners {
		listener := &loadBalancer.Spec.Listeners[i]
		sets.listeners[loadBalancerListenerName(loadBalancer, listener)] = struct{}{}
		sets.pools[loadBalancerPoolName(loadBalancer, listener)] = struct{}{}

		if listener.Pool.HealthCheck != nil {
			sets.monitors[loadBalancerMonitorName(loadBalancer, listener)] = struct{}{}
		}
	}

	return sets
}

// pruneOrphanedListener deletes the first listener whose name has the LB
// prefix and is not in the desired set, returning whether work was done.
func pruneOrphanedListener(ctx context.Context, lbClient LoadBalancingInterface, loadBalancerID, prefix string, desired map[string]struct{}) (bool, error) {
	log := log.FromContext(ctx)

	list, err := lbClient.ListListeners(ctx, loadBalancerID, "")
	if err != nil {
		return false, err
	}

	for i := range list {
		listener := &list[i]
		if !strings.HasPrefix(listener.Name, prefix) {
			continue
		}

		if _, ok := desired[listener.Name]; ok {
			continue
		}

		log.V(1).Info("deleting orphaned listener", "name", listener.Name)

		return true, lbClient.DeleteListener(ctx, listener.ID)
	}

	return false, nil
}

// pruneOrphanedPoolOrMonitor deletes either an orphaned pool or an orphaned
// monitor (in that order), returning whether work was done.
func pruneOrphanedPoolOrMonitor(ctx context.Context, lbClient LoadBalancingInterface, loadBalancerID, prefix string, desiredPools, desiredMonitors map[string]struct{}) (bool, error) {
	log := log.FromContext(ctx)

	poolList, err := lbClient.ListPools(ctx, loadBalancerID, "")
	if err != nil {
		return false, err
	}

	for i := range poolList {
		pool := &poolList[i]
		if !strings.HasPrefix(pool.Name, prefix) {
			continue
		}

		if _, ok := desiredPools[pool.Name]; ok {
			continue
		}

		log.V(1).Info("deleting orphaned pool", "name", pool.Name)

		return true, lbClient.DeletePool(ctx, pool.ID)
	}

	for i := range poolList {
		pool := &poolList[i]
		if !strings.HasPrefix(pool.Name, prefix) {
			continue
		}

		done, err := pruneOrphanedMonitor(ctx, lbClient, pool.ID, prefix, desiredMonitors)
		if err != nil || done {
			return done, err
		}
	}

	return false, nil
}

// pruneOrphanedMonitor deletes the first monitor on the given pool whose name
// has the LB prefix and is not in the desired set.
func pruneOrphanedMonitor(ctx context.Context, lbClient LoadBalancingInterface, poolID, prefix string, desired map[string]struct{}) (bool, error) {
	log := log.FromContext(ctx)

	list, err := lbClient.ListMonitors(ctx, poolID, "")
	if err != nil {
		return false, err
	}

	for i := range list {
		monitor := &list[i]
		if !strings.HasPrefix(monitor.Name, prefix) {
			continue
		}

		if _, ok := desired[monitor.Name]; ok {
			continue
		}

		log.V(1).Info("deleting orphaned health monitor", "name", monitor.Name)

		return true, lbClient.DeleteMonitor(ctx, monitor.ID)
	}

	return false, nil
}

// pruneOrphanedListenersOnce deletes a single orphaned listener (one whose
// name has the LB prefix but is not in the desired set), returning whether it
// mutated state. The caller must yield on a true result so the LB
// PENDING_UPDATE can settle before the next reconcile pass.
//
// Listener pruning runs *before* the desired listener loop so that a rename
// preserving (protocol, port) — e.g. http→api on TCP/80 — frees the port
// before the create attempt would otherwise be rejected as a duplicate.
func (p *Provider) pruneOrphanedListenersOnce(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, loadBalancerID string) (bool, error) {
	desired := desiredLoadBalancerNames(loadBalancer)
	prefix := loadBalancerName(loadBalancer) + "-"

	return pruneOrphanedListener(ctx, lbClient, loadBalancerID, prefix, desired.listeners)
}

// pruneOrphanedPoolsAndMonitorsOnce deletes a single orphaned pool or monitor,
// returning whether it mutated state. Runs after the desired listener loop so
// that pools no longer referenced by any listener can be safely removed.
func (p *Provider) pruneOrphanedPoolsAndMonitorsOnce(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, loadBalancerID string) (bool, error) {
	desired := desiredLoadBalancerNames(loadBalancer)
	prefix := loadBalancerName(loadBalancer) + "-"

	return pruneOrphanedPoolOrMonitor(ctx, lbClient, loadBalancerID, prefix, desired.pools, desired.monitors)
}

// cidrSetsEqual compares two CIDR string lists as sorted sets.
func cidrSetsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	aa := append([]string(nil), a...)
	slices.Sort(aa)

	bb := append([]string(nil), b...)
	slices.Sort(bb)

	return slices.Equal(aa, bb)
}

// memberSetsEqual reports whether the live members and desired BatchUpdate
// payload describe the same (Address, Port) set.
func memberSetsEqual(live []pools.Member, desired []pools.BatchUpdateMemberOpts) bool {
	if len(live) != len(desired) {
		return false
	}

	type key struct {
		address string
		port    int
	}

	set := make(map[key]struct{}, len(live))
	for i := range live {
		set[key{address: live[i].Address, port: live[i].ProtocolPort}] = struct{}{}
	}

	for i := range desired {
		if _, ok := set[key{address: desired[i].Address, port: desired[i].ProtocolPort}]; !ok {
			return false
		}
	}

	return true
}

// CreateLoadBalancer reconciles the full Octavia topology — load balancer,
// listeners, pools, members, and health monitors — for the given spec. It
// yields between PENDING transitions and surfaces VIP mismatches and other
// terminal Octavia states as ErrConsistency.
func (p *Provider) CreateLoadBalancer(ctx context.Context, identity *unikornv1.Identity, loadBalancer *unikornv1.LoadBalancer) error {
	network, err := p.loadBalancerNetwork(ctx, loadBalancer)
	if err != nil {
		return err
	}

	if network.Status.Openstack == nil || network.Status.Openstack.SubnetID == nil {
		return fmt.Errorf("%w: network %s missing subnet ID", coreerrors.ErrConsistency, network.Name)
	}

	subnetID := *network.Status.Openstack.SubnetID

	region, err := p.Region(ctx)
	if err != nil {
		return err
	}

	lbClient, err := p.loadBalancerFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	networking, err := p.networkFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	return p.createLoadBalancer(ctx, lbClient, networking, region, loadBalancer, subnetID)
}

// createLoadBalancer drives the reconcile-up flow against a resolved load
// balancing client. Split from CreateLoadBalancer so unit tests can inject a
// mock without standing up a service principal.
//
// A resize builds a replacement load balancer at the new size alongside the
// one serving. Once the replacement's topology has converged the floating IP
// moves to it and the replaced load balancers are deleted. Until they are
// gone every pass yields, so the resource reads provisioning until status
// carries the replacement's VIP: clients that cannot observe a VIP change,
// such as a Kubernetes cloud controller, read it once provisioned.
//
//nolint:cyclop
func (p *Provider) createLoadBalancer(ctx context.Context, lbClient LoadBalancingInterface, fipClient FloatingIPInterface, region *unikornv1.Region, loadBalancer *unikornv1.LoadBalancer, subnetID string) error {
	live, err := lbClient.GetLoadBalancers(ctx, loadBalancer)
	if err != nil {
		return err
	}

	// A load balancer still being created may have no VIP port yet, and an
	// empty port would match every floating IP in the project.
	legacyPortIDs := loadBalancerVIPPortIDs(live)

	// Taking the public IP away needs no VIP port and no load balancer, so a
	// replacement Octavia refuses, is building or failed to build cannot hold
	// it up.
	if !loadBalancer.Spec.PublicIP {
		if err := p.reconcileLoadBalancerFloatingIP(ctx, fipClient, loadBalancer, "", legacyPortIDs); err != nil {
			return err
		}
	}

	osLB, replaced, err := p.reconcileLoadBalancer(ctx, lbClient, region, loadBalancer, subnetID, live)
	if err != nil {
		return err
	}

	if err := classifyLoadBalancer(osLB, replaced); err != nil {
		return err
	}

	if osLB.VipAddress == "" {
		return fmt.Errorf("%w: load balancer %s is ACTIVE but has no VIP address",
			coreerrors.ErrConsistency, loadBalancer.Name)
	}

	if osLB.VipPortID == "" {
		return fmt.Errorf("%w: load balancer %s has VIP %s but no VIP port", coreerrors.ErrConsistency, loadBalancer.Name, osLB.VipAddress)
	}

	// Without a resize the public IP need not wait for the topology; a
	// replacement takes it only once it can serve.
	if loadBalancer.Spec.PublicIP && len(replaced) == 0 {
		if err := p.reconcileLoadBalancerFloatingIP(ctx, fipClient, loadBalancer, osLB.VipPortID, legacyPortIDs); err != nil {
			return err
		}
	}

	listenerStatuses, err := p.reconcileLoadBalancerTopology(ctx, lbClient, loadBalancer, osLB.ID)
	if err != nil {
		return err
	}

	if loadBalancer.Spec.PublicIP && len(replaced) != 0 {
		if err := p.reconcileLoadBalancerFloatingIP(ctx, fipClient, loadBalancer, osLB.VipPortID, legacyPortIDs); err != nil {
			return err
		}
	}

	// Only a converged pass replaces the observation; every early return keeps
	// the last one, which during a resize describes the load balancer serving.
	if err := setLoadBalancerVIPAddress(loadBalancer, osLB); err != nil {
		return err
	}

	loadBalancer.Status.Listeners = listenerStatuses

	remain, err := deleteOctaviaLoadBalancers(ctx, lbClient, replaced, "deleting replaced load balancer")
	if err != nil {
		return err
	}

	if remain {
		return provisioners.ErrYield
	}

	return nil
}

// classifyLoadBalancer maps the current load balancer's provisioning status
// to a reconcile outcome. A replacement Octavia failed to build leaves the
// replaced load balancer serving, and only a change of size can recover it.
func classifyLoadBalancer(osLB *loadbalancers.LoadBalancer, replaced []loadbalancers.LoadBalancer) error {
	if len(replaced) != 0 && osLB.ProvisioningStatus == "ERROR" {
		return provisioners.UserActionRequired(unikornv1core.ConditionReasonErrored, "resizing the load balancer failed; it is still serving at its previous size; change the size to recover")
	}

	return classifyOctaviaStatus("loadbalancer", osLB.Name, osLB.ProvisioningStatus)
}

// reconcileLoadBalancerTopology converges the listeners, pools, members and
// health monitors of an Octavia load balancer, returning the member health
// observed once everything has converged.
//
//nolint:cyclop
func (p *Provider) reconcileLoadBalancerTopology(ctx context.Context, lbClient LoadBalancingInterface, loadBalancer *unikornv1.LoadBalancer, loadBalancerID string) ([]unikornv1.LoadBalancerListenerStatus, error) {
	mutated, err := p.pruneOrphanedListenersOnce(ctx, lbClient, loadBalancer, loadBalancerID)
	if err != nil {
		return nil, err
	}

	if mutated {
		return nil, provisioners.ErrYield
	}

	listenerStatuses := make([]unikornv1.LoadBalancerListenerStatus, 0, len(loadBalancer.Spec.Listeners))

	for i := range loadBalancer.Spec.Listeners {
		listener := &loadBalancer.Spec.Listeners[i]

		pool, err := p.reconcilePool(ctx, lbClient, loadBalancer, listener, loadBalancerID)
		if err != nil {
			return nil, err
		}

		if err := classifyOctaviaStatus("pool", pool.Name, pool.ProvisioningStatus); err != nil {
			return nil, err
		}

		osListener, err := p.reconcileListener(ctx, lbClient, loadBalancer, listener, loadBalancerID, pool.ID)
		if err != nil {
			return nil, err
		}

		if err := classifyOctaviaStatus("listener", osListener.Name, osListener.ProvisioningStatus); err != nil {
			return nil, err
		}

		members, mutated, err := p.reconcileMembers(ctx, lbClient, loadBalancer, listener, pool.ID)
		if err != nil {
			return nil, err
		}

		if mutated {
			return nil, provisioners.ErrYield
		}

		listenerStatuses = append(listenerStatuses, loadBalancerListenerStatus(ctx, listener, members))

		if listener.Pool.HealthCheck != nil {
			osMonitor, err := p.reconcileMonitor(ctx, lbClient, loadBalancer, listener, pool.ID)
			if err != nil {
				return nil, err
			}

			if err := classifyOctaviaStatus("monitor", osMonitor.Name, osMonitor.ProvisioningStatus); err != nil {
				return nil, err
			}
		}
	}

	mutated, err = p.pruneOrphanedPoolsAndMonitorsOnce(ctx, lbClient, loadBalancer, loadBalancerID)
	if err != nil {
		return nil, err
	}

	if mutated {
		return nil, provisioners.ErrYield
	}

	return listenerStatuses, nil
}

// deleteOctaviaLoadBalancers cascade-deletes the load balancers, skipping any
// Octavia is still acting on, and reports whether any may remain. Already
// absent load balancers are deleted.
func deleteOctaviaLoadBalancers(ctx context.Context, lbClient LoadBalancingInterface, osLBs []loadbalancers.LoadBalancer, message string) (bool, error) {
	log := log.FromContext(ctx)

	remain := false

	for i := range osLBs {
		osLB := &osLBs[i]

		if octaviaPending(osLB.ProvisioningStatus) {
			remain = true

			continue
		}

		log.Info(message, "loadBalancerID", osLB.ID, "size", octaviaLoadBalancerSize(osLB))

		if err := lbClient.DeleteLoadBalancer(ctx, osLB.ID, true); err != nil {
			if !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return false, err
			}

			continue
		}

		remain = true
	}

	return remain, nil
}

// DeleteLoadBalancer removes the Octavia topology and any attached floating
// IP idempotently. It yields while Octavia is in any PENDING_* state and
// after issuing a cascade delete so the next reconcile can confirm completion.
func (p *Provider) DeleteLoadBalancer(ctx context.Context, identity *unikornv1.Identity, loadBalancer *unikornv1.LoadBalancer) error {
	provisioned, err := p.openstackIdentityProvisioned(ctx, identity)
	if err != nil {
		return err
	}

	if !provisioned {
		return nil
	}

	lbClient, err := p.loadBalancerFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	networking, err := p.networkFromServicePrincipal(ctx, identity)
	if err != nil {
		return err
	}

	return p.deleteLoadBalancer(ctx, lbClient, networking, loadBalancer)
}

// deleteLoadBalancer drives the delete flow against resolved clients. Split
// from DeleteLoadBalancer so unit tests can inject mocks without standing up a
// service principal. Cleanup order: floating IPs first, found by description
// whether or not a load balancer remains, then cascade-delete every load
// balancer named for the resource, which removes the VIP ports a legacy
// floating IP is found by. Already-absent resources are success.
func (p *Provider) deleteLoadBalancer(ctx context.Context, lbClient LoadBalancingInterface, fipClient FloatingIPInterface, loadBalancer *unikornv1.LoadBalancer) error {
	osLBs, err := lbClient.GetLoadBalancers(ctx, loadBalancer)
	if err != nil {
		return err
	}

	if err := deleteLoadBalancerFloatingIPs(ctx, fipClient, loadBalancer, loadBalancerVIPPortIDs(osLBs)); err != nil {
		return err
	}

	loadBalancer.Status.PublicIP = nil

	remain, err := deleteOctaviaLoadBalancers(ctx, lbClient, osLBs, "deleting load balancer")
	if err != nil {
		return err
	}

	// VIPAddress stays until every load balancer is confirmed gone.
	if remain {
		return provisioners.ErrYield
	}

	loadBalancer.Status.VIPAddress = nil

	return nil
}
