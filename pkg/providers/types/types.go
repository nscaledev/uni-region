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

package types

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/unikorn-cloud/core/pkg/util/cache"
	regionids "github.com/unikorn-cloud/region/pkg/ids"

	"k8s.io/apimachinery/pkg/api/resource"
)

// UserDataHash returns the stable digest used to compare customer intent.
func UserDataHash(userData []byte) string {
	digest := sha256.Sum256(userData)

	return hex.EncodeToString(digest[:])
}

type Architecture string

const (
	//nolint:revive
	X86_64  Architecture = "x86_64"
	Aarch64 Architecture = "aarch64"
)

// GPUVendor defines the GPU vendor.
type GPUVendor string

const (
	Nvidia GPUVendor = "NVIDIA"
	AMD    GPUVendor = "AMD"
)

// Flavor represents a machine type.
type Flavor struct {
	// ID must be an immutable ID, preferably a UUID.
	// If the provider doesn't have the concept of an ID, and the name
	// is immutable you can make one out of that.
	ID string
	// Name of the flavor.
	Name string
	// Architecture is the CPU architecture.
	Architecture Architecture
	// CPU count.
	CPUs int
	// CPUFamily tells you the CPU type.
	CPUFamily *string
	// Memory available.
	Memory *resource.Quantity
	// Disk available.
	Disk *resource.Quantity
	// GPU describes the GPU(s) if any are available to the flavor.
	GPU *GPU
	// InfiniBand describes the InfiniBand ports if any are available to the flavor.
	InfiniBand *InfiniBand
	// Baremetal is a bare-metal flavor.
	Baremetal bool
	// PinnedOnly requires an InfrastructureRef to be set when creating a server with this flavor.
	PinnedOnly bool
}

type GPU struct {
	// Vendor is who makes the GPU, used to determine the drivers etc.
	Vendor GPUVendor
	// Model is the type of GPU.
	Model string
	// Memory is the amount of memory each GPU has.
	Memory *resource.Quantity
	// PhysicalCount is the number of physical cards in the flavor.
	// This is primarily for end users, so it's not confusing.
	PhysicalCount int
	// LogicalCount is the number of logical GPUs e.g. an AMD MI250 is 2 MI200s.
	// This is primarily for scheduling e.g. autoscaling.
	LogicalCount int
}

type InfiniBand struct {
	// PortCount is the number of InfiniBand ports the flavor exposes.
	PortCount int
}

// FlavorList allows us to attach sort functions and the like.
type FlavorList []Flavor

// VolumeClassMedia describes the physical storage medium backing a volume class.
type VolumeClassMedia string

const (
	VolumeClassMediaHDD  VolumeClassMedia = "hdd"
	VolumeClassMediaSSD  VolumeClassMedia = "ssd"
	VolumeClassMediaNVMe VolumeClassMedia = "nvme"
)

// VolumeClass represents provider block-storage inventory exposed by a Region.
type VolumeClass struct {
	// ID is the immutable provider identifier.
	ID string
	// Name is the provider display name.
	Name string
	// Description is the provider display description.
	Description string
	// SupportedFlavorIDs lists the Region flavors that can attach Volumes of this
	// class to Servers. Nil or empty means Server attachment is not supported.
	SupportedFlavorIDs []regionids.FlavorID
	// MinimumSizeGiB is the operator-configured minimum volume capacity accepted
	// by the class, in whole GiB.
	MinimumSizeGiB *int64
	// MaximumSizeGiB is the operator-configured maximum volume capacity accepted
	// by the class, in whole GiB.
	MaximumSizeGiB *int64
	// Media describes the backing storage medium.
	Media VolumeClassMedia
	// Performance describes advertised performance caps.
	Performance *VolumeClassPerformance
	// Encrypted indicates whether volumes provisioned from this class are encrypted at rest by the provider.
	Encrypted bool
}

// VolumeClassPerformance describes advertised performance caps for a volume class.
type VolumeClassPerformance struct {
	// MaxIOPS is the advertised maximum input/output operations per second cap.
	MaxIOPS *int
	// MaxThroughput is the advertised maximum throughput cap in mebibytes per second.
	MaxThroughput *int
}

// VolumeClassList is a list of provider volume classes.
type VolumeClassList []VolumeClass

type ImageVirtualization string

const (
	Virtualized ImageVirtualization = "virtualized"
	Baremetal   ImageVirtualization = "baremetal"
	Any         ImageVirtualization = "any"
)

// Image represents an operating system image.
type Image struct {
	// ID must be an immutable ID, preferably a UUID.
	// If the provider doesn't have the concept of an ID, and the name
	// is immutable you can make one out of that.
	ID string
	// Name of the image.
	Name string
	// Tags are arbitrary labels given to the image; e.g., an identifier to tie it to some other system.
	Tags map[string]string
	// OrganizationID is the organization the image belongs to, or nil if the image is globally visible.
	OrganizationID *string
	// Created is when the image was created.
	Created time.Time
	// Modified is when the image was modified.
	Modified time.Time
	// Architecture is the CPU architecture.
	Architecture Architecture
	// SizeGiB is the minimum disk size for the image in GiB.
	SizeGiB int
	// ImageVirtualization defines how the image can be used.
	Virtualization ImageVirtualization
	// GPU is any GPU specific configuration for scheduling on a specific flavor type.
	GPU *ImageGPU
	// OS is the operating system specification.
	OS ImageOS
	// Packages is a list of pre-installed packages and its versions. Versions must be a semver (starts with a vN.N.N)
	Packages *ImagePackages
	// Status gives the readiness of the image -- is it active, or still pending upload, and so on.
	Status ImageStatus
	// IdentityID that owns the image.
	IdentityID string
}

func (i *Image) Index() string {
	return i.ID
}

func (i *Image) Equal(o *Image) bool {
	return reflect.DeepEqual(i, o)
}

func (i *Image) DeepCopy() *Image {
	if i == nil {
		return nil
	}

	clone := *i
	clone.Tags = maps.Clone(i.Tags)

	if i.OrganizationID != nil {
		organizationID := *i.OrganizationID
		clone.OrganizationID = &organizationID
	}

	if i.GPU != nil {
		gpu := *i.GPU
		gpu.Models = slices.Clone(i.GPU.Models)
		clone.GPU = &gpu
	}

	if i.OS.Variant != nil {
		variant := *i.OS.Variant
		clone.OS.Variant = &variant
	}

	if i.OS.Codename != nil {
		codename := *i.OS.Codename
		clone.OS.Codename = &codename
	}

	if i.Packages != nil {
		packages := maps.Clone(*i.Packages)
		clone.Packages = &packages
	}

	return &clone
}

// ImageGPU defines image specific GPU compatibility information.
type ImageGPU struct {
	// Vendor is the vendor a GPU is compatible with.
	Vendor GPUVendor
	// Driver is the driver version string.
	Driver string
	// Models is a list of GPU models a driver is certified with.
	Models []string
}

// OsKernel represents the kernel type.
type OsKernel string

const (
	Linux OsKernel = "linux"
)

// ImageOS defines the operating system of an image.
type ImageOS struct {
	// Kernel is the kernel type of the OS.
	Kernel OsKernel
	// Family is the family of the OS.
	Family string
	// Distro is the distribution of the OS.
	Distro string
	// Variant is the variant of the OS.
	Variant *string
	// Codename is the codename of the OS.
	Codename *string
	// Version is the version of the OS.
	Version string
}

type ImageStatus string

const (
	ImageStatusPending  ImageStatus = "pending"
	ImageStatusCreating ImageStatus = "creating"
	ImageStatusReady    ImageStatus = "ready"
	ImageStatusFailed   ImageStatus = "failed"
)

// ImagePackages is a map of pre-installed package names to versions. Versions must be a semver (starts with a vN.N.N).
type ImagePackages map[string]string

// ImageList allows us to attach sort functions and the like.
type ImageList *cache.ListSnapshot[Image]

// ExternalNetwork represents an external network.
type ExternalNetwork struct {
	// ID is the provider specific network ID.
	ID string
	// Name is the network name.
	Name string
}

// ExternalNetworks is a list of provider networks.
type ExternalNetworks []ExternalNetwork

// ServerCreateResult reports what a CreateServer pass did, so its caller decides
// from facts rather than from the shape of an error.
type ServerCreateResult struct {
	// PortConverged is true once the server's port carries the security groups
	// the specification asks for, and no others: a group the specification
	// dropped is off the port, so references to it may be released.
	PortConverged bool
}

// ServerCreateOptions contains launch-time options derived from a server resource.
type ServerCreateOptions struct {
	// UserData overrides the user data passed to the provider when specified.
	UserData []byte
	// RebuildOnUserData makes a user-data change rebuild the server. When
	// false, a changed user data is recorded without being applied.
	RebuildOnUserData bool
	// CreatePreconditions, when set, MUST be called by the provider once it has
	// read afresh that the server does not exist, and before it creates or
	// changes anything for it. A returned error MUST be returned as it is: it
	// carries the wait or user action. Not called for a server that exists.
	CreatePreconditions func(ctx context.Context) error
}

// ServerVolumeAttachment is the provider-neutral result of attaching a volume
// to a server.
type ServerVolumeAttachment struct {
	// Device is the guest OS device name reported by the provider, when known.
	Device *string
}
