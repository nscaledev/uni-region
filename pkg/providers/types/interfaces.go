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

//go:generate mockgen -source=interfaces.go -destination=mock/interfaces.go -package=mock
package types

import (
	"context"

	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	regionids "github.com/unikorn-cloud/region/pkg/ids"
)

type ImageQuery interface {
	// List runs the query and returns the result
	List(ctx context.Context) (ImageList, error)

	// AvailableToOrganization adds a predicate to the query, which will
	// include only those images that can be used by the identified organization.
	AvailableToOrganization(organizationID ...identityids.OrganizationID) ImageQuery
	// OwnedByOrganization adds a predicate to the query, to include only images that
	// are owned specifically by the organizations identified.
	OwnedByOrganization(organizationID ...identityids.OrganizationID) ImageQuery
	// StatusIn adds a predicate to the query such that only images with one of
	// the given statuses will be included.
	StatusIn(statuses ...ImageStatus) ImageQuery
}

type ImageRead interface {
	// QueryImages gives you a handle to a query builder, so you can ask for a list of images.
	// It might return an error if this provider doesn't support querying images.
	QueryImages() (ImageQuery, error)
	// GetImage reads one image from the image service itself, not from any
	// cache, so it sees writes made through every replica. It returns a wrapped
	// coreerrors.ErrResourceNotFound when the image is gone or not visible to the
	// organization.
	GetImage(ctx context.Context, organizationID identityids.OrganizationID, imageID regionids.ImageID) (*Image, error)
}

type ImageWrite interface {
	// CreateImageForUpload creates a new image resource for upload.
	CreateImage(ctx context.Context, image *Image, uri string) (*Image, error)
	// DeleteImage deletes an image the organization owns. It reads the image
	// from the image service once, for ownership and routing, and returns a
	// wrapped coreerrors.ErrResourceNotFound when the image is gone or not
	// owned by the organization.
	DeleteImage(ctx context.Context, organizationID identityids.OrganizationID, imageID regionids.ImageID) error
}

type Identity interface {
	// CreateIdentity creates a new identity for cloud infrastructure.
	CreateIdentity(ctx context.Context, identity *unikornv1.Identity) error
	// DeleteIdentity cleans up an identity for cloud infrastructure.
	DeleteIdentity(ctx context.Context, identity *unikornv1.Identity) error
}

type Network interface {
	// CreateNetwork creates a new physical network.
	CreateNetwork(ctx context.Context, identity *unikornv1.Identity, network *unikornv1.Network) error
	// DeleteNetwork deletes a physical network.
	DeleteNetwork(ctx context.Context, identity *unikornv1.Identity, network *unikornv1.Network) error
	// GetNetworkDetail exposes provider specific network information.
	// NOTE: do not use this ever.
	// TODO: used to propagate network and subnet details to CAPO, this needs fixing.

	// ListExternalNetworks returns a list of external networks if the platform
	// supports such a concept.
	ListExternalNetworks(ctx context.Context) (ExternalNetworks, error)
}

type SecurityGroup interface {
	// CreateSecurityGroup creates a new security group.
	CreateSecurityGroup(ctx context.Context, identity *unikornv1.Identity, securityGroup *unikornv1.SecurityGroup) error
	// DeleteSecurityGroup deletes a security group.
	DeleteSecurityGroup(ctx context.Context, identity *unikornv1.Identity, securityGroup *unikornv1.SecurityGroup) error
}

type LoadBalancer interface {
	// CreateLoadBalancer creates a new load balancer.
	CreateLoadBalancer(ctx context.Context, identity *unikornv1.Identity, loadBalancer *unikornv1.LoadBalancer) error
	// DeleteLoadBalancer deletes a load balancer.
	DeleteLoadBalancer(ctx context.Context, identity *unikornv1.Identity, loadBalancer *unikornv1.LoadBalancer) error
}

// Volume manages provider-backed block-storage volume lifecycle.
type Volume interface {
	// CreateVolume reconciles the provider volume described by the Region Volume.
	// It returns success only after the backing volume is usable; asynchronous
	// progress and terminal provider states use the shared provisioning errors.
	CreateVolume(ctx context.Context, identity *unikornv1.Identity, volume *unikornv1.Volume) error
	// DeleteVolume idempotently deletes the provider volume described by the Region Volume.
	DeleteVolume(ctx context.Context, identity *unikornv1.Identity, volume *unikornv1.Volume) error
	// DetachVolume detaches the Volume from its claimed Server. The Server is nil
	// when only provider Volume convergence remains.
	DetachVolume(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, volume *unikornv1.Volume) error
}

type Server interface {
	// CreateServer creates a new server, or converges an existing one onto its
	// specification. The result reports what the pass did whether or not it
	// returns an error.
	CreateServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, options *ServerCreateOptions) (ServerCreateResult, error)
	// AttachVolume attaches an existing Region volume to a server.
	AttachVolume(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, volume *unikornv1.Volume) (*ServerVolumeAttachment, error)
	// RebootServer soft reboots a server.
	RebootServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, hard bool) error
	// StartServer starts a server.
	StartServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error
	// StopServer stops a server.
	StopServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error
	// DeleteServer deletes a server.
	DeleteServer(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error
	// ServerKnown reports whether the provider's project already has the server,
	// from the provider's kept server list when one is recent enough: it MUST NOT
	// force a fresh read, and MUST report false when it cannot tell without
	// reading every call (no project). A found server MAY be gone by now; a
	// missing one MAY have been created since the list. The server provisioner
	// only uses it to decide a precondition failure is a wait.
	ServerKnown(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (bool, error)
	// ServerExists reports whether the provider's project has the server, read
	// afresh: only a read begun after the call may say it does not, so a false
	// is certain. It MUST NOT retire the provider's kept lists, as
	// UpdateServerState does, and an unclear or failed read MUST be an error,
	// never false. A found server MAY come from a list a minute old, which can
	// only make a gone server read as present. The volume controller moves a
	// claim off a holder only on false.
	ServerExists(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (bool, error)
	// UpdateServerState checks a server's state and modifies the resource in place.
	// Implementations MUST return ErrResourceNotFound when the provider server is
	// absent: the server provisioner's create-retry "confirmed gone" gate depends
	// on it, and that gate is this method's only caller.  It MUST also read
	// the cloud afresh, never from a cache: the gate deletes on what it sees.
	UpdateServerState(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) error
}

type ServerConsole interface {
	// CreateConsoleSession creates a new console session for a server.
	CreateConsoleSession(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server) (string, error)
	// GetConsoleOutput retrieves the console output for a server.
	GetConsoleOutput(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, length *int) (string, error)
}

type ServerSnapshot interface {
	// CreateSnapshot creates a new image from an existing server.
	CreateSnapshot(ctx context.Context, identity *unikornv1.Identity, server *unikornv1.Server, image *Image) (*Image, error)
}

// CommonProvider contains functions every provider supports.
type CommonProvider interface {
	// Region returns the provider's region.
	Region(ctx context.Context) (*unikornv1.Region, error)
	// Flavors list all available flavors.
	Flavors(ctx context.Context) (FlavorList, error)
	// VolumeClasses lists the block-storage volume classes exposed by the Region.
	VolumeClasses(ctx context.Context) (VolumeClassList, error)
}

// Providers are expected to provide a provider agnostic manner.
// They are also expected to provide any caching or memoization required
// to provide high performance and a decent UX.
type Provider interface { //nolint:interfacebloat // This is the full workload-lifecycle contract.
	CommonProvider
	ImageRead
	ImageWrite
	Identity
	Network
	SecurityGroup
	LoadBalancer
	Volume
	Server
	ServerConsole
	ServerSnapshot
}
