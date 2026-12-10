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

//nolint:revive
package handler

import (
	"net/http"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/core/pkg/server/util"
	"github.com/unikorn-cloud/region/pkg/handler/loadbalancer"
	"github.com/unikorn-cloud/region/pkg/handler/sshcertificateauthority"
	"github.com/unikorn-cloud/region/pkg/handler/storage"
	"github.com/unikorn-cloud/region/pkg/handler/volume"
	"github.com/unikorn-cloud/region/pkg/openapi"
)

func (h *Handler) volumeClient() *volume.Client {
	return volume.New(h.ClientArgs)
}

func (h *Handler) GetApiV2Volumes(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2VolumesParams) {
	result, err := h.volumeClient().ListV2(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2Volumes(w http.ResponseWriter, r *http.Request) {
	request := &openapi.VolumeV2Create{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.volumeClient().CreateV2(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) GetApiV2VolumesVolumeID(w http.ResponseWriter, r *http.Request, volumeID openapi.VolumeIDParameter) {
	result, err := h.volumeClient().GetV2(r.Context(), volumeID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV2VolumesVolumeID(w http.ResponseWriter, r *http.Request, volumeID openapi.VolumeIDParameter) {
	request := &openapi.VolumeV2Update{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.volumeClient().UpdateV2(r.Context(), volumeID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) DeleteApiV2VolumesVolumeID(w http.ResponseWriter, r *http.Request, volumeID openapi.VolumeIDParameter) {
	if err := h.volumeClient().DeleteV2(r.Context(), volumeID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) GetApiV2Networks(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2NetworksParams) {
	result, err := h.networkClient().ListV2(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2Networks(w http.ResponseWriter, r *http.Request) {
	request := &openapi.NetworkV2Create{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.networkClient().CreateV2(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) GetApiV2NetworksNetworkID(w http.ResponseWriter, r *http.Request, networkID openapi.NetworkIDParameter) {
	result, err := h.networkClient().GetV2(r.Context(), networkID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV2NetworksNetworkID(w http.ResponseWriter, r *http.Request, networkID openapi.NetworkIDParameter) {
	request := &openapi.NetworkV2Update{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.networkClient().Update(r.Context(), networkID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) DeleteApiV2NetworksNetworkID(w http.ResponseWriter, r *http.Request, networkID openapi.NetworkIDParameter) {
	if err := h.networkClient().DeleteV2(r.Context(), networkID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) PutApiV2NetworksNetworkIDReferencesReference(w http.ResponseWriter, r *http.Request, networkID openapi.NetworkIDParameter, reference openapi.ReferenceParameter) {
	if err := h.networkClient().ReferenceCreateV2(r.Context(), networkID, reference); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	setUncacheable(w)
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) DeleteApiV2NetworksNetworkIDReferencesReference(w http.ResponseWriter, r *http.Request, networkID openapi.NetworkIDParameter, reference openapi.ReferenceParameter) {
	if err := h.networkClient().ReferenceDeleteV2(r.Context(), networkID, reference); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	setUncacheable(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) GetApiV2Securitygroups(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2SecuritygroupsParams) {
	result, err := h.securityGroupClient().ListV2(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2Securitygroups(w http.ResponseWriter, r *http.Request) {
	request := &openapi.SecurityGroupV2Create{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.securityGroupClient().CreateV2(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) GetApiV2SecuritygroupsSecurityGroupID(w http.ResponseWriter, r *http.Request, securityGroupID openapi.SecurityGroupIDParameter) {
	result, err := h.securityGroupClient().GetV2(r.Context(), securityGroupID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV2SecuritygroupsSecurityGroupID(w http.ResponseWriter, r *http.Request, securityGroupID openapi.SecurityGroupIDParameter) {
	request := &openapi.SecurityGroupV2Update{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.securityGroupClient().UpdateV2(r.Context(), securityGroupID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) DeleteApiV2SecuritygroupsSecurityGroupID(w http.ResponseWriter, r *http.Request, securityGroupID openapi.SecurityGroupIDParameter) {
	if err := h.securityGroupClient().DeleteV2(r.Context(), securityGroupID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) loadBalancerClient() *loadbalancer.Client {
	return loadbalancer.New(h.ClientArgs)
}

func (h *Handler) GetApiV2Loadbalancers(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2LoadbalancersParams) {
	result, err := h.loadBalancerClient().ListV2(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2Loadbalancers(w http.ResponseWriter, r *http.Request) {
	request := &openapi.LoadBalancerV2Create{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.loadBalancerClient().CreateV2(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) GetApiV2LoadbalancersLoadBalancerID(w http.ResponseWriter, r *http.Request, loadBalancerID openapi.LoadBalancerIDParameter) {
	result, err := h.loadBalancerClient().GetV2(r.Context(), loadBalancerID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV2LoadbalancersLoadBalancerID(w http.ResponseWriter, r *http.Request, loadBalancerID openapi.LoadBalancerIDParameter) {
	request := &openapi.LoadBalancerV2Update{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.loadBalancerClient().UpdateV2(r.Context(), loadBalancerID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) DeleteApiV2LoadbalancersLoadBalancerID(w http.ResponseWriter, r *http.Request, loadBalancerID openapi.LoadBalancerIDParameter) {
	if err := h.loadBalancerClient().DeleteV2(r.Context(), loadBalancerID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) sshCertificateAuthorityClient() *sshcertificateauthority.Client {
	return sshcertificateauthority.New(h.ClientArgs)
}

func (h *Handler) GetApiV2Sshcertificateauthorities(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2SshcertificateauthoritiesParams) {
	result, err := h.sshCertificateAuthorityClient().ListV2(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2Sshcertificateauthorities(w http.ResponseWriter, r *http.Request) {
	request := &openapi.SshCertificateAuthorityV2Create{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.sshCertificateAuthorityClient().CreateV2(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) GetApiV2SshcertificateauthoritiesSshCertificateAuthorityID(w http.ResponseWriter, r *http.Request, sshCertificateAuthorityID openapi.SshCertificateAuthorityIDParameter) {
	result, err := h.sshCertificateAuthorityClient().GetV2(r.Context(), sshCertificateAuthorityID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) DeleteApiV2SshcertificateauthoritiesSshCertificateAuthorityID(w http.ResponseWriter, r *http.Request, sshCertificateAuthorityID openapi.SshCertificateAuthorityIDParameter) {
	if err := h.sshCertificateAuthorityClient().DeleteV2(r.Context(), sshCertificateAuthorityID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) storageClient() *storage.Client {
	return storage.New(h.ClientArgs)
}

func (h *Handler) GetApiV2Filestorage(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2FilestorageParams) {
	result, err := h.storageClient().ListV2(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2Filestorage(w http.ResponseWriter, r *http.Request) {
	request := &openapi.StorageV2Create{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.storageClient().CreateV2(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) DeleteApiV2FilestorageFilestorageID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter) {
	if err := h.storageClient().Delete(r.Context(), filestorageID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) GetApiV2FilestorageFilestorageID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter) {
	result, err := h.storageClient().Get(r.Context(), filestorageID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetApiV2FilestorageFilestorageIDSnapshots(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, params openapi.GetApiV2FilestorageFilestorageIDSnapshotsParams) {
	result, err := h.storageClient().ListSnapshots(r.Context(), filestorageID, params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2FilestorageFilestorageIDSnapshots(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter) {
	request := &openapi.FileStorageSnapshotV2Create{}
	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.storageClient().CreateSnapshot(r.Context(), filestorageID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) PostApiV2FilestorageFilestorageIDSnapshotsFilestorageSnapshotIDRestore(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, snapshotID openapi.FilestorageSnapshotIDParameter) {
	request := &openapi.FileStorageSnapshotRestoreV2Create{}
	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.storageClient().RestoreV2(r.Context(), filestorageID, snapshotID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) DeleteApiV2FilestorageFilestorageIDSnapshotsFilestorageSnapshotID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, snapshotID openapi.FilestorageSnapshotIDParameter) {
	if err := h.storageClient().DeleteSnapshot(r.Context(), filestorageID, snapshotID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) GetApiV2FilestorageFilestorageIDSnapshotsFilestorageSnapshotID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, snapshotID openapi.FilestorageSnapshotIDParameter) {
	result, err := h.storageClient().GetSnapshot(r.Context(), filestorageID, snapshotID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetApiV2FilestorageFilestorageIDDirectoryquotas(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, params openapi.GetApiV2FilestorageFilestorageIDDirectoryquotasParams) {
	result, err := h.storageClient().ListDirectoryQuotas(r.Context(), filestorageID, params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV2FilestorageFilestorageIDDirectoryquotas(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter) {
	request := &openapi.FileStorageDirectoryQuotaV2Create{}
	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.storageClient().CreateDirectoryQuota(r.Context(), filestorageID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) DeleteApiV2FilestorageFilestorageIDDirectoryquotasFilestorageDirectoryQuotaID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, directoryQuotaID openapi.FilestorageDirectoryQuotaIDParameter) {
	if err := h.storageClient().DeleteDirectoryQuota(r.Context(), filestorageID, directoryQuotaID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) GetApiV2FilestorageFilestorageIDDirectoryquotasFilestorageDirectoryQuotaID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, directoryQuotaID openapi.FilestorageDirectoryQuotaIDParameter) {
	result, err := h.storageClient().GetDirectoryQuota(r.Context(), filestorageID, directoryQuotaID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV2FilestorageFilestorageIDDirectoryquotasFilestorageDirectoryQuotaID(w http.ResponseWriter, r *http.Request, filestorageID openapi.FilestorageIDParameter, directoryQuotaID openapi.FilestorageDirectoryQuotaIDParameter) {
	request := &openapi.FileStorageDirectoryQuotaV2Update{}
	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.storageClient().UpdateDirectoryQuota(r.Context(), filestorageID, directoryQuotaID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) PutApiV2FilestorageFilestorageID(w http.ResponseWriter, r *http.Request, fileStorageID openapi.FilestorageIDParameter) {
	request := &openapi.StorageV2Update{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.storageClient().Update(r.Context(), fileStorageID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) GetApiV2Filestorageclasses(w http.ResponseWriter, r *http.Request, params openapi.GetApiV2FilestorageclassesParams) {
	result, err := h.storageClient().ListClasses(r.Context(), params)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}
