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

//nolint:revive // naming conventions acceptable in test code
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"

	coreapi "github.com/unikorn-cloud/core/pkg/openapi"
	coreclient "github.com/unikorn-cloud/core/pkg/testing/client"
	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
	regionopenapi "github.com/unikorn-cloud/region/pkg/openapi"
)

// GinkgoLogger implements the Logger interface for Ginkgo tests.
type GinkgoLogger struct{}

func (g *GinkgoLogger) Printf(format string, args ...interface{}) {
	ginkgo.GinkgoWriter.Printf(format, args...)
}

var (
	// ErrInternalAPIConfigMissing is returned when local-only internal credentials are absent.
	ErrInternalAPIConfigMissing = errors.New("internal API credentials are not configured")
	errParsingRegionCABundle    = errors.New("parsing region CA bundle")
)

// APIClient wraps the core API client with region-specific methods.
// Add methods here as you write tests for specific endpoints.
type APIClient struct {
	*coreclient.APIClient
	regionClient             *coreclient.APIClient // separate client for region-specific endpoints
	internalRegionHTTPClient *http.Client
	config                   *TestConfig
	endpoints                *Endpoints
}

// GetListRegionsPath returns the path for listing regions.
// This is useful for tests that need direct access to the endpoint path.
func (c *APIClient) GetListRegionsPath(orgID string) string {
	return c.endpoints.ListRegions(orgID)
}

// GetEndpoints returns the endpoints instance for direct path access in tests.
func (c *APIClient) GetEndpoints() *Endpoints {
	return c.endpoints
}

// DoRegionRequest performs a request using the region base URL client.
// Use this for direct API calls that need to hit the region API.
func (c *APIClient) DoRegionRequest(ctx context.Context, method, path string, body io.Reader, expectedStatus int) (*http.Response, []byte, error) {
	return c.regionClient.DoRequest(ctx, method, path, body, expectedStatus)
}

// GetVersion gets the deployed region service version.
func (c *APIClient) GetVersion(ctx context.Context) (*coreapi.ServiceVersionRead, error) {
	path := c.endpoints.Version()

	//nolint:bodyclose // DoRegionRequest handles response body closing internally
	_, respBody, err := c.DoRegionRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting service version: %w", err)
	}

	var version coreapi.ServiceVersionRead
	if err := json.Unmarshal(respBody, &version); err != nil {
		return nil, fmt.Errorf("unmarshaling service version: %w", err)
	}

	return &version, nil
}

// InternalAPIConfigured reports whether local internal API mTLS credentials are present.
func (c *APIClient) InternalAPIConfigured() bool {
	return c.config.RegionBaseURL != "" && c.config.HasInternalAPIConfig()
}

func (c *APIClient) internalRegionClient() (*http.Client, error) {
	if c.internalRegionHTTPClient != nil {
		return c.internalRegionHTTPClient, nil
	}

	if !c.InternalAPIConfigured() {
		return nil, ErrInternalAPIConfigMissing
	}

	cert, err := tls.LoadX509KeyPair(c.config.InternalAPICert, c.config.InternalAPIKey)
	if err != nil {
		return nil, fmt.Errorf("loading internal API client certificate: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	if c.config.RegionCACertPath != "" {
		caBytes, err := os.ReadFile(c.config.RegionCACertPath)
		if err != nil {
			return nil, fmt.Errorf("reading region CA bundle: %w", err)
		}

		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caBytes) {
			return nil, errParsingRegionCABundle
		}

		tlsConfig.RootCAs = caPool
	}

	c.internalRegionHTTPClient = &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
		Timeout: c.config.RequestTimeout,
	}

	return c.internalRegionHTTPClient, nil
}

func (c *APIClient) addInternalRequestHeaders(req *http.Request) error {
	req.Header.Set("Traceparent", coreclient.CreateTraceParent())
	req.Header.Set("Tracestate", "test-automation=true")

	organizationIDs := []string{}
	if c.config.OrgID != "" {
		organizationIDs = []string{c.config.OrgID}
	}

	actor := c.config.InternalAPIActor
	if actor == "" {
		actor = "api-tests"
	}

	principalInfo := &principal.Principal{
		OrganizationID:  c.config.OrgID,
		OrganizationIDs: organizationIDs,
		ProjectID:       c.config.ProjectID,
		Type:            identityopenapi.Service,
		Actor:           actor,
	}

	data, err := json.Marshal(principalInfo)
	if err != nil {
		return fmt.Errorf("marshaling internal API principal: %w", err)
	}

	req.Header.Set(principal.Header, base64.RawURLEncoding.EncodeToString(data))

	return nil
}

// DoInternalRegionRequest performs a local-only internal Region API request over mTLS.
func (c *APIClient) DoInternalRegionRequest(ctx context.Context, method, path string, body io.Reader, expectedStatus int) (*http.Response, []byte, error) {
	httpClient, err := c.internalRegionClient()
	if err != nil {
		return nil, nil, err
	}

	fullURL := strings.TrimSuffix(c.config.RegionBaseURL, "/") + path

	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, nil, fmt.Errorf("creating internal API request: %w", err)
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if err := c.addInternalRequestHeaders(req); err != nil {
		return nil, nil, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("executing internal API request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, nil, fmt.Errorf("reading internal API response: %w", err)
	}

	if expectedStatus != 0 && resp.StatusCode != expectedStatus {
		return resp, respBody, fmt.Errorf("internal API status %d, expected %d, body %q: %w", resp.StatusCode, expectedStatus, respBody, coreclient.ErrUnexpectedStatus)
	}

	return resp, respBody, nil
}

// DoRegionRequestWithAuthorization sends a GET to the Region API with the Authorization
// header set verbatim, so tests can send headers the typed client cannot build.
// It returns the decoded OpenAPI error for any non-2xx response, and nil otherwise.
func (c *APIClient) DoRegionRequestWithAuthorization(ctx context.Context, path, authorization string) (*http.Response, *coreapi.Error, error) {
	fullURL := strings.TrimSuffix(c.config.RegionBaseURL, "/") + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Traceparent", coreclient.CreateTraceParent())
	req.Header.Set("Tracestate", "test-automation=true")

	resp, err := (&http.Client{Timeout: c.config.RequestTimeout}).Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 300 {
		return resp, nil, nil
	}

	var apiErr coreapi.Error

	if err := json.NewDecoder(resp.Body).Decode(&apiErr); err != nil {
		return resp, nil, fmt.Errorf("decoding error response: %w", err)
	}

	return resp, &apiErr, nil
}

// NewAPIClient creates a new Region API client.
func NewAPIClient(baseURL string) (*APIClient, error) {
	config, err := LoadTestConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load test configuration: %w", err)
	}

	if baseURL == "" {
		baseURL = config.BaseURL
	}

	return newAPIClientWithConfig(config, baseURL), nil
}

// NewAPIClientWithConfig creates a new Region API client with the given config.
func NewAPIClientWithConfig(config *TestConfig) *APIClient {
	return newAPIClientWithConfig(config, config.BaseURL)
}

// common constructor logic.
func newAPIClientWithConfig(config *TestConfig, baseURL string) *APIClient {
	coreClient := coreclient.NewAPIClient(baseURL, config.AuthToken, config.RequestTimeout, &GinkgoLogger{})
	coreClient.SetLogRequests(config.LogRequests)
	coreClient.SetLogResponses(config.LogResponses)

	// Create a separate client for region endpoints
	var regionClient *coreclient.APIClient
	if config.RegionBaseURL != "" {
		regionClient = coreclient.NewAPIClient(config.RegionBaseURL, config.AuthToken, config.RequestTimeout, &GinkgoLogger{})
		regionClient.SetLogRequests(config.LogRequests)
		regionClient.SetLogResponses(config.LogResponses)
	}

	return &APIClient{
		APIClient:    coreClient,
		regionClient: regionClient,
		config:       config,
		endpoints:    NewEndpoints(),
	}
}

// ListRegions lists all regions for an organization.
func (c *APIClient) ListRegions(ctx context.Context, orgID string) (regionopenapi.Regions, error) {
	path := c.endpoints.ListRegions(orgID)

	return coreclient.ListResource[regionopenapi.RegionRead](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "regions",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// GetRegionDetail gets detailed information about a specific region.
func (c *APIClient) GetRegionDetail(ctx context.Context, orgID, regionID string) (*regionopenapi.RegionDetailRead, error) {
	path := c.endpoints.GetRegionDetail(orgID, regionID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting region detail: %w", err)
	}

	var regionDetail regionopenapi.RegionDetailRead
	if err := json.Unmarshal(respBody, &regionDetail); err != nil {
		return nil, fmt.Errorf("unmarshaling region detail: %w", err)
	}

	return &regionDetail, nil
}

// ListFlavors lists all flavors available in a region.
func (c *APIClient) ListFlavors(ctx context.Context, orgID, regionID string) (regionopenapi.Flavors, error) {
	path := c.endpoints.ListFlavors(orgID, regionID)

	return coreclient.ListResource[regionopenapi.Flavor](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "flavors",
			ResourceID:     regionID,
			ResourceIDType: "region",
		},
	)
}

// ListImages lists all images available in a region.
func (c *APIClient) ListImages(ctx context.Context, orgID, regionID string) (regionopenapi.Images, error) {
	path := c.endpoints.ListImages(orgID, regionID)

	return coreclient.ListResource[regionopenapi.Image](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "images",
			ResourceID:     regionID,
			ResourceIDType: "region",
		},
	)
}

// CreateImage creates a custom image in a region.
func (c *APIClient) CreateImage(ctx context.Context, orgID, regionID string, request regionopenapi.ImageCreate) (*regionopenapi.Image, error) {
	path := c.endpoints.ListImages(orgID, regionID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling image request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("creating image: %w", err)
	}

	var image regionopenapi.Image
	if err := json.Unmarshal(respBody, &image); err != nil {
		return nil, fmt.Errorf("unmarshaling image: %w", err)
	}

	return &image, nil
}

// DeleteImage deletes a specific image from a region.
// Returns ErrResourceNotFound if the image does not exist.
func (c *APIClient) DeleteImage(ctx context.Context, orgID, regionID, imageID string) error {
	path := c.endpoints.DeleteImage(orgID, regionID, imageID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting image: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("image '%s': %w", imageID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting image: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListSecurityGroups lists security groups filtered by org, project and region.
func (c *APIClient) ListSecurityGroups(ctx context.Context, orgID, projectID, regionID string) (regionopenapi.SecurityGroupsV2Read, error) {
	path := c.endpoints.ListSecurityGroups(orgID, projectID, regionID)

	return coreclient.ListResource[regionopenapi.SecurityGroupV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "securityGroups",
			ResourceID:     projectID,
			ResourceIDType: "project",
		},
	)
}

// CreateSecurityGroup creates a new security group.
func (c *APIClient) CreateSecurityGroup(ctx context.Context, request regionopenapi.SecurityGroupV2Create) (*regionopenapi.SecurityGroupV2Read, error) {
	path := c.endpoints.CreateSecurityGroup()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling security group request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating security group: %w", err)
	}

	var sg regionopenapi.SecurityGroupV2Read
	if err := json.Unmarshal(respBody, &sg); err != nil {
		return nil, fmt.Errorf("unmarshaling security group: %w", err)
	}

	return &sg, nil
}

// GetSecurityGroup gets a specific security group by ID.
// Returns ErrResourceNotFound if the security group does not exist.
func (c *APIClient) GetSecurityGroup(ctx context.Context, securityGroupID string) (*regionopenapi.SecurityGroupV2Read, error) {
	path := c.endpoints.GetSecurityGroup(securityGroupID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting security group: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var sg regionopenapi.SecurityGroupV2Read
		if err := json.Unmarshal(respBody, &sg); err != nil {
			return nil, fmt.Errorf("unmarshaling security group: %w", err)
		}

		return &sg, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("security group '%s': %w", securityGroupID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting security group: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// UpdateSecurityGroup updates a security group's rules.
func (c *APIClient) UpdateSecurityGroup(ctx context.Context, securityGroupID string, request regionopenapi.SecurityGroupV2Update) (*regionopenapi.SecurityGroupV2Read, error) {
	path := c.endpoints.UpdateSecurityGroup(securityGroupID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling security group update request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(reqBody), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("updating security group: %w", err)
	}

	var sg regionopenapi.SecurityGroupV2Read
	if err := json.Unmarshal(respBody, &sg); err != nil {
		return nil, fmt.Errorf("unmarshaling security group: %w", err)
	}

	return &sg, nil
}

// DeleteSecurityGroup deletes a security group.
func (c *APIClient) DeleteSecurityGroup(ctx context.Context, securityGroupID string) error {
	path := c.endpoints.DeleteSecurityGroup(securityGroupID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting security group: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("security group '%s': %w", securityGroupID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting security group: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListFileStorage lists all file storage resources for a project in a region.
func (c *APIClient) ListFileStorage(ctx context.Context, orgID, projectID, regionID string) (regionopenapi.StorageV2List, error) {
	path := c.endpoints.ListFileStorage(orgID, projectID, regionID)

	return coreclient.ListResource[regionopenapi.StorageV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "filestorage",
			ResourceID:     projectID,
			ResourceIDType: "project",
		},
	)
}

// CreateFileStorage creates a new file storage resource.
func (c *APIClient) CreateFileStorage(ctx context.Context, request regionopenapi.StorageV2CreateRequest) (*regionopenapi.StorageV2Read, error) {
	path := c.endpoints.CreateFileStorage()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling filestorage request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating filestorage: %w", err)
	}

	var storage regionopenapi.StorageV2Read
	if err := json.Unmarshal(respBody, &storage); err != nil {
		return nil, fmt.Errorf("unmarshaling filestorage: %w", err)
	}

	return &storage, nil
}

// GetFileStorage gets a specific file storage resource by ID.
// Returns ErrResourceNotFound if the file storage resource does not exist.
func (c *APIClient) GetFileStorage(ctx context.Context, filestorageID string) (*regionopenapi.StorageV2Read, error) {
	path := c.endpoints.GetFileStorage(filestorageID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting filestorage: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var storage regionopenapi.StorageV2Read
		if err := json.Unmarshal(respBody, &storage); err != nil {
			return nil, fmt.Errorf("unmarshaling filestorage: %w", err)
		}

		return &storage, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("filestorage '%s': %w", filestorageID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting filestorage: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListFileStorageSnapshots lists Manual Snapshots of a file storage resource.
func (c *APIClient) ListFileStorageSnapshots(ctx context.Context, parentID string, tags ...string) (regionopenapi.FileStorageSnapshotsV2Read, error) {
	return coreclient.ListResource[regionopenapi.FileStorageSnapshotV2Read](
		ctx,
		c.regionClient,
		c.endpoints.ListFileStorageSnapshots(parentID, tags...),
		coreclient.ResponseHandlerConfig{
			ResourceType:   "filestoragesnapshots",
			ResourceID:     parentID,
			ResourceIDType: "file storage",
		},
	)
}

// CreateFileStorageSnapshot creates durable Manual Snapshot intent and expects 202.
func (c *APIClient) CreateFileStorageSnapshot(ctx context.Context, parentID string, request regionopenapi.FileStorageSnapshotV2Create) (*regionopenapi.FileStorageSnapshotV2Read, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling snapshot request: %w", err)
	}

	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	_, response, err := c.DoRegionRequest(ctx, http.MethodPost, c.endpoints.CreateFileStorageSnapshot(parentID), bytes.NewReader(body), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("creating file storage snapshot: %w", err)
	}

	var snapshot regionopenapi.FileStorageSnapshotV2Read
	if err := json.Unmarshal(response, &snapshot); err != nil {
		return nil, fmt.Errorf("unmarshaling file storage snapshot: %w", err)
	}

	return &snapshot, nil
}

// DeleteFileStorageSnapshot records deletion intent. Missing or expired children
// return ErrResourceNotFound; non-expired terminating children remain accepted.
func (c *APIClient) DeleteFileStorageSnapshot(ctx context.Context, parentID, snapshotID string) error {
	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	resp, _, err := c.DoRegionRequest(ctx, http.MethodDelete, c.endpoints.DeleteFileStorageSnapshot(parentID, snapshotID), nil, 0)
	if err != nil {
		return fmt.Errorf("deleting file storage snapshot: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("file storage snapshot '%s': %w", snapshotID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting file storage snapshot: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListFileStorageDirectoryQuotas lists Directory Quotas of a file storage resource.
func (c *APIClient) ListFileStorageDirectoryQuotas(ctx context.Context, parentID string, tags ...string) (regionopenapi.FileStorageDirectoryQuotasV2Read, error) {
	return coreclient.ListResource[regionopenapi.FileStorageDirectoryQuotaV2Read](
		ctx,
		c.regionClient,
		c.endpoints.ListFileStorageDirectoryQuotas(parentID, tags...),
		coreclient.ResponseHandlerConfig{
			ResourceType:   "filestoragedirectoryquotas",
			ResourceID:     parentID,
			ResourceIDType: "file storage",
		},
	)
}

// CreateFileStorageDirectoryQuota creates a Directory Quota and expects 202.
func (c *APIClient) CreateFileStorageDirectoryQuota(ctx context.Context, parentID string, request regionopenapi.FileStorageDirectoryQuotaV2Create) (*regionopenapi.FileStorageDirectoryQuotaV2Read, error) {
	return c.writeFileStorageDirectoryQuota(ctx, http.MethodPost, c.endpoints.CreateFileStorageDirectoryQuota(parentID), request)
}

// UpdateFileStorageDirectoryQuota replaces a Directory Quota's limits and expects 202.
// A 409 from the optimistic lock is returned as an error for the caller to retry.
func (c *APIClient) UpdateFileStorageDirectoryQuota(ctx context.Context, parentID, quotaID string, request regionopenapi.FileStorageDirectoryQuotaV2Update) (*regionopenapi.FileStorageDirectoryQuotaV2Read, error) {
	return c.writeFileStorageDirectoryQuota(ctx, http.MethodPut, c.endpoints.FileStorageDirectoryQuota(parentID, quotaID), request)
}

func (c *APIClient) writeFileStorageDirectoryQuota(ctx context.Context, method, path string, request any) (*regionopenapi.FileStorageDirectoryQuotaV2Read, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling directory quota request: %w", err)
	}

	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	_, response, err := c.DoRegionRequest(ctx, method, path, bytes.NewReader(body), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("writing file storage directory quota: %w", err)
	}

	var quota regionopenapi.FileStorageDirectoryQuotaV2Read
	if err := json.Unmarshal(response, &quota); err != nil {
		return nil, fmt.Errorf("unmarshaling file storage directory quota: %w", err)
	}

	return &quota, nil
}

// GetFileStorageDirectoryQuota gets a Directory Quota by ID under its parent.
// Returns ErrResourceNotFound if the quota is not visible under that parent.
func (c *APIClient) GetFileStorageDirectoryQuota(ctx context.Context, parentID, quotaID string) (*regionopenapi.FileStorageDirectoryQuotaV2Read, error) {
	//nolint:bodyclose // DoRequest handles response body closing internally.
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, c.endpoints.FileStorageDirectoryQuota(parentID, quotaID), nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting file storage directory quota: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var quota regionopenapi.FileStorageDirectoryQuotaV2Read
		if err := json.Unmarshal(respBody, &quota); err != nil {
			return nil, fmt.Errorf("unmarshaling file storage directory quota: %w", err)
		}

		return &quota, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("file storage directory quota '%s': %w", quotaID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting file storage directory quota: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// DeleteFileStorageDirectoryQuota records deletion intent. A missing quota
// returns ErrResourceNotFound; a terminating one is still accepted.
func (c *APIClient) DeleteFileStorageDirectoryQuota(ctx context.Context, parentID, quotaID string) error {
	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	resp, _, err := c.DoRegionRequest(ctx, http.MethodDelete, c.endpoints.FileStorageDirectoryQuota(parentID, quotaID), nil, 0)
	if err != nil {
		return fmt.Errorf("deleting file storage directory quota: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("file storage directory quota '%s': %w", quotaID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting file storage directory quota: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// CreateFileStorageSnapshotExpectError returns the canonical error body for a typed create request.
func (c *APIClient) CreateFileStorageSnapshotExpectError(ctx context.Context, parentID string, request regionopenapi.FileStorageSnapshotV2Create, expectedStatus int) (*coreapi.Error, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling snapshot request: %w", err)
	}

	return c.CreateFileStorageSnapshotRawJSONExpectError(ctx, parentID, body, expectedStatus)
}

// CreateFileStorageSnapshotRawJSONExpectError sends deliberately malformed JSON
// payloads for schema tests and returns the typed canonical error body.
func (c *APIClient) CreateFileStorageSnapshotRawJSONExpectError(ctx context.Context, parentID string, request json.RawMessage, expectedStatus int) (*coreapi.Error, error) {
	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	_, response, err := c.DoRegionRequest(ctx, http.MethodPost, c.endpoints.CreateFileStorageSnapshot(parentID), bytes.NewReader(request), expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("creating file storage snapshot: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(response, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// RestoreFileStorageSnapshot restores a Manual Snapshot into a new target and expects 201.
func (c *APIClient) RestoreFileStorageSnapshot(ctx context.Context, parentID, snapshotID string, request regionopenapi.FileStorageSnapshotRestoreV2Create) (*regionopenapi.FileStorageSnapshotRestoreV2Read, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling restore request: %w", err)
	}

	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	_, response, err := c.DoRegionRequest(ctx, http.MethodPost, c.endpoints.RestoreFileStorageSnapshot(parentID, snapshotID), bytes.NewReader(body), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("restoring file storage snapshot: %w", err)
	}

	var restored regionopenapi.FileStorageSnapshotRestoreV2Read
	if err := json.Unmarshal(response, &restored); err != nil {
		return nil, fmt.Errorf("unmarshaling restore result: %w", err)
	}

	return &restored, nil
}

// RestoreFileStorageSnapshotExpectError returns the standard error body for an expected rejection.
func (c *APIClient) RestoreFileStorageSnapshotExpectError(ctx context.Context, parentID, snapshotID string, request regionopenapi.FileStorageSnapshotRestoreV2Create, expectedStatus int) (*coreapi.Error, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling restore request: %w", err)
	}

	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	_, response, err := c.DoRegionRequest(ctx, http.MethodPost, c.endpoints.RestoreFileStorageSnapshot(parentID, snapshotID), bytes.NewReader(body), expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("restoring file storage snapshot: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(response, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// DeleteFileStorageSnapshotExpectError returns the standard error body for an expected rejection.
func (c *APIClient) DeleteFileStorageSnapshotExpectError(ctx context.Context, parentID, snapshotID string, expectedStatus int) (*coreapi.Error, error) {
	//nolint:bodyclose // DoRegionRequest closes the response body internally.
	_, response, err := c.DoRegionRequest(ctx, http.MethodDelete, c.endpoints.DeleteFileStorageSnapshot(parentID, snapshotID), nil, expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("deleting file storage snapshot: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(response, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// GetFileStorageSnapshot gets a Manual Snapshot by ID under its parent.
// Returns ErrResourceNotFound if the snapshot is not visible under that parent.
func (c *APIClient) GetFileStorageSnapshot(ctx context.Context, parentID, snapshotID string) (*regionopenapi.FileStorageSnapshotV2Read, error) {
	path := c.endpoints.GetFileStorageSnapshot(parentID, snapshotID)

	//nolint:bodyclose // DoRequest handles response body closing internally.
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting file storage snapshot: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var snapshot regionopenapi.FileStorageSnapshotV2Read
		if err := json.Unmarshal(respBody, &snapshot); err != nil {
			return nil, fmt.Errorf("unmarshaling file storage snapshot: %w", err)
		}

		return &snapshot, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("file storage snapshot '%s': %w", snapshotID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting file storage snapshot: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListFileStorageSnapshotsExpectError returns the standard error body for an expected rejection.
func (c *APIClient) ListFileStorageSnapshotsExpectError(ctx context.Context, parentID string, expectedStatus int, tags ...string) (*coreapi.Error, error) {
	path := c.endpoints.ListFileStorageSnapshots(parentID, tags...)

	//nolint:bodyclose // DoRegionRequest handles response body closing internally.
	_, respBody, err := c.DoRegionRequest(ctx, http.MethodGet, path, nil, expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("listing file storage snapshots: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(respBody, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// GetFileStorageSnapshotExpectError returns the standard error body for an expected rejection.
func (c *APIClient) GetFileStorageSnapshotExpectError(ctx context.Context, parentID, snapshotID string, expectedStatus int) (*coreapi.Error, error) {
	path := c.endpoints.GetFileStorageSnapshot(parentID, snapshotID)

	//nolint:bodyclose // DoRegionRequest handles response body closing internally.
	_, respBody, err := c.DoRegionRequest(ctx, http.MethodGet, path, nil, expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("getting file storage snapshot: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(respBody, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// UpdateFileStorage updates a file storage resource.
func (c *APIClient) UpdateFileStorage(ctx context.Context, filestorageID string, request regionopenapi.StorageV2UpdateRequest) (*regionopenapi.StorageV2Read, error) {
	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling filestorage update request: %w", err)
	}

	// Update uses optimistic locking: a controller write landing between the
	// handler's read and its patch surfaces as 409 Conflict, which the API
	// contract documents as retryable (pkg/handler/storage/README.md). The PUT
	// re-reads server-side, so retry on conflict until the write wins; ceiling 2m.
	deadline := time.Now().Add(2 * time.Minute)

	for {
		storage, conflict, err := c.putFileStorage(ctx, filestorageID, reqBody)
		if err != nil || !conflict {
			return storage, err
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("updating filestorage: still conflicting after 2m: %w", coreclient.ErrUnexpectedStatus)
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("updating filestorage: %w", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

// putFileStorage sends one update PUT. It returns conflict=true when the server
// responds 409 (an optimistic-lock conflict), which the caller retries.
func (c *APIClient) putFileStorage(ctx context.Context, filestorageID string, reqBody []byte) (*regionopenapi.StorageV2Read, bool, error) {
	path := c.endpoints.UpdateFileStorage(filestorageID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(reqBody), 0)
	if err != nil {
		return nil, false, fmt.Errorf("updating filestorage: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		var storage regionopenapi.StorageV2Read
		if err := json.Unmarshal(respBody, &storage); err != nil {
			return nil, false, fmt.Errorf("unmarshaling filestorage: %w", err)
		}

		return &storage, false, nil
	case http.StatusConflict:
		return nil, true, nil
	default:
		return nil, false, fmt.Errorf("updating filestorage: status %d, body %q: %w", resp.StatusCode, respBody, coreclient.ErrUnexpectedStatus)
	}
}

// DeleteFileStorage deletes a file storage resource.
// Returns ErrResourceNotFound if the file storage does not exist.
func (c *APIClient) DeleteFileStorage(ctx context.Context, filestorageID string) error {
	path := c.endpoints.DeleteFileStorage(filestorageID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting filestorage: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("filestorage '%s': %w", filestorageID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting filestorage: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListFileStorageClasses lists all available file storage classes for a region.
func (c *APIClient) ListFileStorageClasses(ctx context.Context, regionID string) (regionopenapi.StorageClassListV2Read, error) {
	path := c.endpoints.ListFileStorageClasses(regionID)

	return coreclient.ListResource[regionopenapi.StorageClassV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "filestorageclasses",
			ResourceID:     regionID,
			ResourceIDType: "region",
		},
	)
}

// ListVolumeClasses lists block storage volume classes available in a region.
func (c *APIClient) ListVolumeClasses(ctx context.Context, regionID string) (regionopenapi.VolumeClassListV2Read, error) {
	path := c.endpoints.ListVolumeClasses(regionID)

	return coreclient.ListResource[regionopenapi.VolumeClassV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "volumeclasses",
			ResourceID:     regionID,
			ResourceIDType: "region",
		},
	)
}

// ListVolumes lists block storage volumes for a project in a region.
func (c *APIClient) ListVolumes(ctx context.Context, orgID, projectID, regionID, networkID string) (regionopenapi.VolumesV2Read, error) {
	path := c.endpoints.ListVolumes(orgID, projectID, regionID, networkID)

	return coreclient.ListResource[regionopenapi.VolumeV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "volumes",
			ResourceID:     projectID,
			ResourceIDType: "project",
		},
	)
}

// CreateVolume creates a block storage volume.
func (c *APIClient) CreateVolume(ctx context.Context, request regionopenapi.VolumeV2Create) (*regionopenapi.VolumeV2Read, error) {
	path := c.endpoints.CreateVolume()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling volume request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("creating volume: %w", err)
	}

	var volume regionopenapi.VolumeV2Read
	if err := json.Unmarshal(respBody, &volume); err != nil {
		return nil, fmt.Errorf("unmarshaling volume: %w", err)
	}

	return &volume, nil
}

// GetVolume gets a specific block storage volume by ID.
func (c *APIClient) GetVolume(ctx context.Context, volumeID string) (*regionopenapi.VolumeV2Read, error) {
	path := c.endpoints.GetVolume(volumeID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting volume: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var volume regionopenapi.VolumeV2Read
		if err := json.Unmarshal(respBody, &volume); err != nil {
			return nil, fmt.Errorf("unmarshaling volume: %w", err)
		}

		return &volume, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("volume '%s': %w", volumeID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting volume: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// DeleteVolume deletes a block storage volume.
func (c *APIClient) DeleteVolume(ctx context.Context, volumeID string) error {
	path := c.endpoints.DeleteVolume(volumeID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting volume: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("volume '%s': %w", volumeID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting volume: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListNetworks lists all networks for a project in a region.
func (c *APIClient) ListNetworks(ctx context.Context, orgID, projectID, regionID string) (regionopenapi.NetworksV2Read, error) {
	path := c.endpoints.ListNetworks(orgID, projectID, regionID)

	return coreclient.ListResource[regionopenapi.NetworkV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "networks",
			ResourceID:     projectID,
			ResourceIDType: "project",
		},
	)
}

// CreateNetwork creates a new network resource.
func (c *APIClient) CreateNetwork(ctx context.Context, request regionopenapi.NetworkV2Create) (*regionopenapi.NetworkV2Read, error) {
	path := c.endpoints.CreateNetwork()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling network request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusCreated)
	if err != nil {
		if resp != nil {
			return nil, &StatusError{StatusCode: resp.StatusCode, Body: string(respBody), Err: err}
		}

		return nil, fmt.Errorf("creating network: %w", err)
	}

	var network regionopenapi.NetworkV2Read
	if err := json.Unmarshal(respBody, &network); err != nil {
		return nil, fmt.Errorf("unmarshaling network: %w", err)
	}

	return &network, nil
}

// GetNetwork gets a specific network by ID.
// Returns ErrResourceNotFound if the network does not exist.
func (c *APIClient) GetNetwork(ctx context.Context, networkID string) (*regionopenapi.NetworkV2Read, error) {
	path := c.endpoints.GetNetwork(networkID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting network: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var network regionopenapi.NetworkV2Read
		if err := json.Unmarshal(respBody, &network); err != nil {
			return nil, fmt.Errorf("unmarshaling network: %w", err)
		}

		return &network, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("network '%s': %w", networkID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting network: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// UpdateNetwork updates a network resource.
func (c *APIClient) UpdateNetwork(ctx context.Context, networkID string, request regionopenapi.NetworkV2Update) (*regionopenapi.NetworkV2Read, error) {
	path := c.endpoints.UpdateNetwork(networkID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling network update request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(reqBody), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("updating network: %w", err)
	}

	var network regionopenapi.NetworkV2Read
	if err := json.Unmarshal(respBody, &network); err != nil {
		return nil, fmt.Errorf("unmarshaling network: %w", err)
	}

	return &network, nil
}

// DeleteNetwork deletes a network resource.
// Returns ErrResourceNotFound if the network does not exist.
func (c *APIClient) DeleteNetwork(ctx context.Context, networkID string) error {
	path := c.endpoints.DeleteNetwork(networkID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting network: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("network '%s': %w", networkID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting network: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListLoadBalancers lists all load balancers for a project in a region.
func (c *APIClient) ListLoadBalancers(ctx context.Context, orgID, projectID, regionID string) (regionopenapi.LoadBalancersV2Read, error) {
	path := c.endpoints.ListLoadBalancers(orgID, projectID, regionID)

	return coreclient.ListResource[regionopenapi.LoadBalancerV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "loadbalancers",
			ResourceID:     projectID,
			ResourceIDType: "project",
		},
	)
}

// CreateLoadBalancer creates a new load balancer.
func (c *APIClient) CreateLoadBalancer(ctx context.Context, request regionopenapi.LoadBalancerV2Create) (*regionopenapi.LoadBalancerV2Read, error) {
	path := c.endpoints.CreateLoadBalancer()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling loadbalancer request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating loadbalancer: %w", err)
	}

	var lb regionopenapi.LoadBalancerV2Read
	if err := json.Unmarshal(respBody, &lb); err != nil {
		return nil, fmt.Errorf("unmarshaling loadbalancer: %w", err)
	}

	return &lb, nil
}

// GetLoadBalancer gets a specific load balancer by ID.
// Returns ErrResourceNotFound if the load balancer does not exist.
func (c *APIClient) GetLoadBalancer(ctx context.Context, loadBalancerID string) (*regionopenapi.LoadBalancerV2Read, error) {
	path := c.endpoints.GetLoadBalancer(loadBalancerID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting loadbalancer: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var lb regionopenapi.LoadBalancerV2Read
		if err := json.Unmarshal(respBody, &lb); err != nil {
			return nil, fmt.Errorf("unmarshaling loadbalancer: %w", err)
		}

		return &lb, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("load balancer '%s': %w", loadBalancerID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting loadbalancer: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// UpdateLoadBalancer updates a load balancer.
func (c *APIClient) UpdateLoadBalancer(ctx context.Context, loadBalancerID string, request regionopenapi.LoadBalancerV2Update) (*regionopenapi.LoadBalancerV2Read, error) {
	path := c.endpoints.UpdateLoadBalancer(loadBalancerID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling loadbalancer update request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(reqBody), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("updating loadbalancer: %w", err)
	}

	var lb regionopenapi.LoadBalancerV2Read
	if err := json.Unmarshal(respBody, &lb); err != nil {
		return nil, fmt.Errorf("unmarshaling loadbalancer: %w", err)
	}

	return &lb, nil
}

// DeleteLoadBalancer deletes a load balancer.
// Returns ErrResourceNotFound if the load balancer does not exist.
func (c *APIClient) DeleteLoadBalancer(ctx context.Context, loadBalancerID string) error {
	path := c.endpoints.DeleteLoadBalancer(loadBalancerID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting loadbalancer: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("load balancer '%s': %w", loadBalancerID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting loadbalancer: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListSSHCertificateAuthorities lists SSH certificate authorities for an org and project.
func (c *APIClient) ListSSHCertificateAuthorities(ctx context.Context, orgID, projectID string) (regionopenapi.SshCertificateAuthoritiesV2Read, error) {
	path := c.endpoints.ListSSHCertificateAuthorities(orgID, projectID)

	return coreclient.ListResource[regionopenapi.SshCertificateAuthorityV2Read](
		ctx,
		c.regionClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "sshCertificateAuthorities",
			ResourceID:     projectID,
			ResourceIDType: "project",
		},
	)
}

// CreateSSHCertificateAuthority creates a new SSH certificate authority.
func (c *APIClient) CreateSSHCertificateAuthority(ctx context.Context, request regionopenapi.SshCertificateAuthorityV2Create) (*regionopenapi.SshCertificateAuthorityV2Read, error) {
	path := c.endpoints.CreateSSHCertificateAuthority()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling ssh certificate authority request: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.regionClient.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating ssh certificate authority: %w", err)
	}

	var ca regionopenapi.SshCertificateAuthorityV2Read
	if err := json.Unmarshal(respBody, &ca); err != nil {
		return nil, fmt.Errorf("unmarshaling ssh certificate authority: %w", err)
	}

	return &ca, nil
}

// GetSSHCertificateAuthority gets a specific SSH certificate authority by ID.
// Returns ErrResourceNotFound if the resource does not exist.
func (c *APIClient) GetSSHCertificateAuthority(ctx context.Context, sshCAID string) (*regionopenapi.SshCertificateAuthorityV2Read, error) {
	path := c.endpoints.GetSSHCertificateAuthority(sshCAID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.regionClient.DoRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting ssh certificate authority: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var ca regionopenapi.SshCertificateAuthorityV2Read
		if err := json.Unmarshal(respBody, &ca); err != nil {
			return nil, fmt.Errorf("unmarshaling ssh certificate authority: %w", err)
		}

		return &ca, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("ssh certificate authority '%s': %w", sshCAID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting ssh certificate authority: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// DeleteSSHCertificateAuthority deletes an SSH certificate authority.
func (c *APIClient) DeleteSSHCertificateAuthority(ctx context.Context, sshCAID string) error {
	path := c.endpoints.DeleteSSHCertificateAuthority(sshCAID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.regionClient.DoRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting ssh certificate authority: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("ssh certificate authority '%s': %w", sshCAID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting ssh certificate authority: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// ListServers lists all servers for a project in a region.
func (c *APIClient) ListServers(ctx context.Context, orgID, projectID, regionID, networkID string) (regionopenapi.ServersV2Read, error) {
	path := c.endpoints.ListServers(orgID, projectID, regionID, networkID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("listing servers: %w", err)
	}

	var servers regionopenapi.ServersV2Read
	if err := json.Unmarshal(respBody, &servers); err != nil {
		return nil, fmt.Errorf("unmarshaling servers: %w", err)
	}

	return servers, nil
}

// CreateServer creates a new server.
func (c *APIClient) CreateServer(ctx context.Context, request regionopenapi.ServerV2Create) (*regionopenapi.ServerV2Read, error) {
	path := c.endpoints.CreateServer()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling server request: %w", err)
	}

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating server: %w", err)
	}

	var server regionopenapi.ServerV2Read
	if err := json.Unmarshal(respBody, &server); err != nil {
		return nil, fmt.Errorf("unmarshaling server: %w", err)
	}

	return &server, nil
}

// CreateServerExpectError attempts a server create that is expected to be rejected
// with the given status, returning the decoded standard error body.
func (c *APIClient) CreateServerExpectError(ctx context.Context, request regionopenapi.ServerV2Create, expectedStatus int) (*coreapi.Error, error) {
	path := c.endpoints.CreateServer()

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling server request: %w", err)
	}

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("creating server: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(respBody, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// GetServer gets a specific server by ID.
func (c *APIClient) GetServer(ctx context.Context, serverID string) (*regionopenapi.ServerV2Read, error) {
	path := c.endpoints.GetServer(serverID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	resp, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodGet, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("getting server: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var server regionopenapi.ServerV2Read
		if err := json.Unmarshal(respBody, &server); err != nil {
			return nil, fmt.Errorf("unmarshaling server: %w", err)
		}

		return &server, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("server '%s': %w", serverID, coreclient.ErrResourceNotFound)
	default:
		return nil, fmt.Errorf("getting server: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}

// GetServerSSHKey retrieves the generated private key for a server.
func (c *APIClient) GetServerSSHKey(ctx context.Context, serverID string) (*regionopenapi.SshKey, error) {
	path := c.endpoints.GetServerSSHKey(serverID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting server SSH key: %w", err)
	}

	var key regionopenapi.SshKey
	if err := json.Unmarshal(respBody, &key); err != nil {
		return nil, fmt.Errorf("unmarshaling server SSH key: %w", err)
	}

	return &key, nil
}

// SatisfyServerProviderCreateGate records a configured provider-create gate as satisfied.
func (c *APIClient) SatisfyServerProviderCreateGate(ctx context.Context, serverID string, request regionopenapi.ServerProviderCreateGateAction) error {
	path := c.endpoints.SatisfyServerProviderCreateGate(serverID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("marshaling provider-create gate request: %w", err)
	}

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, _, err = c.DoInternalRegionRequest(ctx, http.MethodPost, path, bytes.NewReader(reqBody), http.StatusNoContent)
	if err != nil {
		return fmt.Errorf("satisfying provider-create gate: %w", err)
	}

	return nil
}

// GetServerConsoleOutput retrieves a server's console log.
func (c *APIClient) GetServerConsoleOutput(ctx context.Context, serverID string) (*regionopenapi.ConsoleOutput, error) {
	path := c.endpoints.GetServerConsoleOutput(serverID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting server console output: %w", err)
	}

	var output regionopenapi.ConsoleOutput
	if err := json.Unmarshal(respBody, &output); err != nil {
		return nil, fmt.Errorf("unmarshaling server console output: %w", err)
	}

	return &output, nil
}

// UpdateServer updates a server, expecting HTTP 202.
func (c *APIClient) UpdateServer(ctx context.Context, serverID string, request regionopenapi.ServerV2Update) (*regionopenapi.ServerV2Read, error) {
	path := c.endpoints.UpdateServer(serverID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling server update request: %w", err)
	}

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodPut, path, bytes.NewReader(reqBody), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("updating server: %w", err)
	}

	var server regionopenapi.ServerV2Read
	if err := json.Unmarshal(respBody, &server); err != nil {
		return nil, fmt.Errorf("unmarshaling server: %w", err)
	}

	return &server, nil
}

// UpdateServerExpectError attempts a server update that is expected to be rejected
// with the given status, returning the decoded standard error body.
func (c *APIClient) UpdateServerExpectError(ctx context.Context, serverID string, request regionopenapi.ServerV2Update, expectedStatus int) (*coreapi.Error, error) {
	path := c.endpoints.UpdateServer(serverID)

	reqBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshaling server update request: %w", err)
	}

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, respBody, err := c.DoInternalRegionRequest(ctx, http.MethodPut, path, bytes.NewReader(reqBody), expectedStatus)
	if err != nil {
		return nil, fmt.Errorf("updating server: %w", err)
	}

	var apiError coreapi.Error
	if err := json.Unmarshal(respBody, &apiError); err != nil {
		return nil, fmt.Errorf("unmarshaling error response: %w", err)
	}

	return &apiError, nil
}

// StopServer requests that a server be powered off.
func (c *APIClient) StopServer(ctx context.Context, serverID string) error {
	path := c.endpoints.StopServer(serverID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, _, err := c.DoInternalRegionRequest(ctx, http.MethodPost, path, nil, http.StatusAccepted)
	if err != nil {
		return fmt.Errorf("stopping server: %w", err)
	}

	return nil
}

// StartServer requests that a server be powered on.
func (c *APIClient) StartServer(ctx context.Context, serverID string) error {
	path := c.endpoints.StartServer(serverID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	_, _, err := c.DoInternalRegionRequest(ctx, http.MethodPost, path, nil, http.StatusAccepted)
	if err != nil {
		return fmt.Errorf("starting server: %w", err)
	}

	return nil
}

// DeleteServer deletes a server.
func (c *APIClient) DeleteServer(ctx context.Context, serverID string) error {
	path := c.endpoints.DeleteServer(serverID)

	//nolint:bodyclose // DoInternalRegionRequest handles response body closing internally
	resp, _, err := c.DoInternalRegionRequest(ctx, http.MethodDelete, path, nil, 0)
	if err != nil {
		return fmt.Errorf("deleting server: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("server '%s': %w", serverID, coreclient.ErrResourceNotFound)
	default:
		return fmt.Errorf("deleting server: status %d: %w", resp.StatusCode, coreclient.ErrUnexpectedStatus)
	}
}
