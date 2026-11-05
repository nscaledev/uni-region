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

package api

import (
	"fmt"
	"net/url"
)

// Endpoints contains API endpoint patterns.
// Add endpoint methods here as you write tests for them.
type Endpoints struct{}

// NewEndpoints creates a new Endpoints instance.
func NewEndpoints() *Endpoints {
	return &Endpoints{}
}

// ListRegions returns the endpoint for listing all regions in an organization.
func (e *Endpoints) ListRegions(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/regions",
		url.PathEscape(orgID))
}

// GetRegionDetail returns the endpoint for getting detailed region information.
func (e *Endpoints) GetRegionDetail(orgID, regionID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/regions/%s/detail",
		url.PathEscape(orgID), url.PathEscape(regionID))
}

// ListFlavors returns the endpoint for listing flavors in a region.
func (e *Endpoints) ListFlavors(orgID, regionID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/regions/%s/flavors",
		url.PathEscape(orgID), url.PathEscape(regionID))
}

// ListImages returns the endpoint for listing images in a region.
func (e *Endpoints) ListImages(orgID, regionID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/regions/%s/images",
		url.PathEscape(orgID), url.PathEscape(regionID))
}

// DeleteImage returns the endpoint for deleting a specific image.
func (e *Endpoints) DeleteImage(orgID, regionID, imageID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/regions/%s/images/%s",
		url.PathEscape(orgID), url.PathEscape(regionID), url.PathEscape(imageID))
}

// ListFileStorage returns the endpoint for listing file storage in a project.
func (e *Endpoints) ListFileStorage(orgID, projectID, regionID string) string {
	return fmt.Sprintf("/api/v2/filestorage?organizationID=%s&projectID=%s&regionID=%s",
		url.QueryEscape(orgID), url.QueryEscape(projectID), url.QueryEscape(regionID))
}

// CreateFileStorage returns the endpoint for creating file storage.
func (e *Endpoints) CreateFileStorage() string {
	return "/api/v2/filestorage"
}

// GetFileStorage returns the endpoint for getting a specific file storage resource.
func (e *Endpoints) GetFileStorage(filestorageID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s",
		url.PathEscape(filestorageID))
}

// ListFileStorageSnapshots returns the nested Manual Snapshot collection.
func (e *Endpoints) ListFileStorageSnapshots(filestorageID string, tags ...string) string {
	path := fmt.Sprintf("/api/v2/filestorage/%s/snapshots", url.PathEscape(filestorageID))
	if len(tags) == 0 {
		return path
	}

	query := url.Values{}
	for _, tag := range tags {
		query.Add("tag", tag)
	}

	return path + "?" + query.Encode()
}

// GetFileStorageSnapshot returns one Manual Snapshot under its parent.
func (e *Endpoints) GetFileStorageSnapshot(filestorageID, snapshotID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s/snapshots/%s", url.PathEscape(filestorageID), url.PathEscape(snapshotID))
}

// CreateFileStorageSnapshot returns the nested Manual Snapshot create endpoint.
func (e *Endpoints) CreateFileStorageSnapshot(filestorageID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s/snapshots",
		url.PathEscape(filestorageID))
}

// DeleteFileStorageSnapshot returns the nested Manual Snapshot delete endpoint.
func (e *Endpoints) DeleteFileStorageSnapshot(filestorageID, snapshotID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s/snapshots/%s",
		url.PathEscape(filestorageID), url.PathEscape(snapshotID))
}

// ListFileStorageDirectoryQuotas returns the nested Directory Quota collection.
func (e *Endpoints) ListFileStorageDirectoryQuotas(filestorageID string, tags ...string) string {
	path := fmt.Sprintf("/api/v2/filestorage/%s/directoryquotas", url.PathEscape(filestorageID))
	if len(tags) == 0 {
		return path
	}

	query := url.Values{}
	for _, tag := range tags {
		query.Add("tag", tag)
	}

	return path + "?" + query.Encode()
}

// CreateFileStorageDirectoryQuota returns the nested Directory Quota create endpoint.
func (e *Endpoints) CreateFileStorageDirectoryQuota(filestorageID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s/directoryquotas", url.PathEscape(filestorageID))
}

// FileStorageDirectoryQuota returns one Directory Quota under its parent, for get, update and delete.
func (e *Endpoints) FileStorageDirectoryQuota(filestorageID, quotaID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s/directoryquotas/%s", url.PathEscape(filestorageID), url.PathEscape(quotaID))
}

// RestoreFileStorageSnapshot returns the endpoint that creates a file storage from a Manual Snapshot.
func (e *Endpoints) RestoreFileStorageSnapshot(filestorageID, snapshotID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s/snapshots/%s/restore",
		url.PathEscape(filestorageID), url.PathEscape(snapshotID))
}

// UpdateFileStorage returns the endpoint for updating a specific file storage resource.
func (e *Endpoints) UpdateFileStorage(filestorageID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s",
		url.PathEscape(filestorageID))
}

// DeleteFileStorage returns the endpoint for deleting a specific file storage resource.
func (e *Endpoints) DeleteFileStorage(filestorageID string) string {
	return fmt.Sprintf("/api/v2/filestorage/%s",
		url.PathEscape(filestorageID))
}

// ListFileStorageClasses returns the endpoint for listing available file storage classes.
func (e *Endpoints) ListFileStorageClasses(regionID string) string {
	return fmt.Sprintf("/api/v2/filestorageclasses?regionID=%s",
		url.QueryEscape(regionID))
}

// ListVolumeClasses returns the endpoint for listing block storage volume classes.
func (e *Endpoints) ListVolumeClasses(regionID string) string {
	return fmt.Sprintf("/api/v2/volumeclasses?regionID=%s",
		url.QueryEscape(regionID))
}

// ListVolumes returns the endpoint for listing block storage volumes.
func (e *Endpoints) ListVolumes(orgID, projectID, regionID, networkID string) string {
	values := url.Values{}
	values.Set("organizationID", orgID)
	values.Set("projectID", projectID)
	values.Set("regionID", regionID)

	if networkID != "" {
		values.Set("networkID", networkID)
	}

	return fmt.Sprintf("/api/v2/volumes?%s", values.Encode())
}

// CreateVolume returns the endpoint for creating a block storage volume.
func (e *Endpoints) CreateVolume() string {
	return "/api/v2/volumes"
}

// GetVolume returns the endpoint for getting a specific block storage volume.
func (e *Endpoints) GetVolume(volumeID string) string {
	return fmt.Sprintf("/api/v2/volumes/%s", url.PathEscape(volumeID))
}

// DeleteVolume returns the endpoint for deleting a specific block storage volume.
func (e *Endpoints) DeleteVolume(volumeID string) string {
	return fmt.Sprintf("/api/v2/volumes/%s", url.PathEscape(volumeID))
}

// ListNetworks returns the endpoint for listing networks in a project.
func (e *Endpoints) ListNetworks(orgID, projectID, regionID string) string {
	return fmt.Sprintf("/api/v2/networks?organizationID=%s&projectID=%s&regionID=%s",
		url.QueryEscape(orgID), url.QueryEscape(projectID), url.QueryEscape(regionID))
}

// CreateNetwork returns the endpoint for creating a network.
func (e *Endpoints) CreateNetwork() string {
	return "/api/v2/networks"
}

// GetNetwork returns the endpoint for getting a specific network resource.
func (e *Endpoints) GetNetwork(networkID string) string {
	return fmt.Sprintf("/api/v2/networks/%s",
		url.PathEscape(networkID))
}

// UpdateNetwork returns the endpoint for updating a specific network resource.
func (e *Endpoints) UpdateNetwork(networkID string) string {
	return fmt.Sprintf("/api/v2/networks/%s",
		url.PathEscape(networkID))
}

// DeleteNetwork returns the endpoint for deleting a specific network resource.
func (e *Endpoints) DeleteNetwork(networkID string) string {
	return fmt.Sprintf("/api/v2/networks/%s",
		url.PathEscape(networkID))
}

// ListSecurityGroups returns the endpoint for listing security groups filtered by org, project and region.
func (e *Endpoints) ListSecurityGroups(orgID, projectID, regionID string) string {
	return fmt.Sprintf("/api/v2/securitygroups?organizationID=%s&projectID=%s&regionID=%s",
		url.QueryEscape(orgID), url.QueryEscape(projectID), url.QueryEscape(regionID))
}

// CreateSecurityGroup returns the endpoint for creating a security group.
func (e *Endpoints) CreateSecurityGroup() string {
	return "/api/v2/securitygroups"
}

// GetSecurityGroup returns the endpoint for getting a specific security group.
func (e *Endpoints) GetSecurityGroup(securityGroupID string) string {
	return fmt.Sprintf("/api/v2/securitygroups/%s", url.PathEscape(securityGroupID))
}

// UpdateSecurityGroup returns the endpoint for updating a specific security group.
func (e *Endpoints) UpdateSecurityGroup(securityGroupID string) string {
	return fmt.Sprintf("/api/v2/securitygroups/%s", url.PathEscape(securityGroupID))
}

// DeleteSecurityGroup returns the endpoint for deleting a specific security group.
func (e *Endpoints) DeleteSecurityGroup(securityGroupID string) string {
	return fmt.Sprintf("/api/v2/securitygroups/%s", url.PathEscape(securityGroupID))
}

// ListLoadBalancers returns the endpoint for listing load balancers in a project.
func (e *Endpoints) ListLoadBalancers(orgID, projectID, regionID string) string {
	return fmt.Sprintf("/api/v2/loadbalancers?organizationID=%s&projectID=%s&regionID=%s",
		url.QueryEscape(orgID), url.QueryEscape(projectID), url.QueryEscape(regionID))
}

// CreateLoadBalancer returns the endpoint for creating a load balancer.
func (e *Endpoints) CreateLoadBalancer() string {
	return "/api/v2/loadbalancers"
}

// GetLoadBalancer returns the endpoint for getting a specific load balancer.
func (e *Endpoints) GetLoadBalancer(loadBalancerID string) string {
	return fmt.Sprintf("/api/v2/loadbalancers/%s",
		url.PathEscape(loadBalancerID))
}

// UpdateLoadBalancer returns the endpoint for updating a specific load balancer.
func (e *Endpoints) UpdateLoadBalancer(loadBalancerID string) string {
	return fmt.Sprintf("/api/v2/loadbalancers/%s",
		url.PathEscape(loadBalancerID))
}

// DeleteLoadBalancer returns the endpoint for deleting a specific load balancer.
func (e *Endpoints) DeleteLoadBalancer(loadBalancerID string) string {
	return fmt.Sprintf("/api/v2/loadbalancers/%s",
		url.PathEscape(loadBalancerID))
}

// ListSSHCertificateAuthorities returns the endpoint for listing SSH certificate authorities.
func (e *Endpoints) ListSSHCertificateAuthorities(orgID, projectID string) string {
	return fmt.Sprintf("/api/v2/sshcertificateauthorities?organizationID=%s&projectID=%s",
		url.QueryEscape(orgID), url.QueryEscape(projectID))
}

// CreateSSHCertificateAuthority returns the endpoint for creating an SSH certificate authority.
func (e *Endpoints) CreateSSHCertificateAuthority() string {
	return "/api/v2/sshcertificateauthorities"
}

// GetSSHCertificateAuthority returns the endpoint for getting a specific SSH certificate authority.
func (e *Endpoints) GetSSHCertificateAuthority(sshCAID string) string {
	return fmt.Sprintf("/api/v2/sshcertificateauthorities/%s", url.PathEscape(sshCAID))
}

// DeleteSSHCertificateAuthority returns the endpoint for deleting a specific SSH certificate authority.
func (e *Endpoints) DeleteSSHCertificateAuthority(sshCAID string) string {
	return fmt.Sprintf("/api/v2/sshcertificateauthorities/%s", url.PathEscape(sshCAID))
}

// Version returns the endpoint for reading the deployed service version.
func (e *Endpoints) Version() string {
	return "/api/version"
}

// ListServers returns the endpoint for listing servers in a project.
func (e *Endpoints) ListServers(orgID, projectID, regionID, networkID string) string {
	values := url.Values{}
	values.Set("organizationID", orgID)
	values.Set("projectID", projectID)
	values.Set("regionID", regionID)

	if networkID != "" {
		values.Set("networkID", networkID)
	}

	return fmt.Sprintf("/api/v2/servers?%s", values.Encode())
}

// CreateServer returns the endpoint for creating a server.
func (e *Endpoints) CreateServer() string {
	return "/api/v2/servers"
}

// GetServer returns the endpoint for getting a specific server.
func (e *Endpoints) GetServer(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s",
		url.PathEscape(serverID))
}

// GetServerConsoleOutput returns the endpoint for retrieving a server's console log.
func (e *Endpoints) GetServerConsoleOutput(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s/consoleoutput", url.PathEscape(serverID))
}

// GetServerSSHKey returns the endpoint for retrieving a server's generated SSH private key.
func (e *Endpoints) GetServerSSHKey(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s/sshkey",
		url.PathEscape(serverID))
}

// SatisfyServerProviderCreateGate returns the endpoint for satisfying a server provider-create gate.
func (e *Endpoints) SatisfyServerProviderCreateGate(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s/provider-create-gates",
		url.PathEscape(serverID))
}

// UpdateServer returns the endpoint for updating a specific server.
func (e *Endpoints) UpdateServer(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s",
		url.PathEscape(serverID))
}

// StopServer returns the endpoint for powering off a specific server.
func (e *Endpoints) StopServer(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s/stop",
		url.PathEscape(serverID))
}

// StartServer returns the endpoint for powering on a specific server.
func (e *Endpoints) StartServer(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s/start",
		url.PathEscape(serverID))
}

// DeleteServer returns the endpoint for deleting a specific server.
func (e *Endpoints) DeleteServer(serverID string) string {
	return fmt.Sprintf("/api/v2/servers/%s",
		url.PathEscape(serverID))
}
