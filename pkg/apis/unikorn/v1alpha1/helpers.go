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

package v1alpha1

import (
	"fmt"
	"maps"
	"net"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/region/pkg/constants"
	regionids "github.com/unikorn-cloud/region/pkg/ids"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
)

// Paused implements the ReconcilePauser interface.
func (c *Identity) Paused() bool {
	return c.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (c *Identity) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(c.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary.
func (c *Identity) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (c *Identity) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// Paused implements the ReconcilePauser interface.
func (c *Network) Paused() bool {
	return c.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (c *Network) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(c.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary.
func (c *Network) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (c *Network) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// EffectiveReservations returns the reservations the provider should use when
// reconciling a network.  Explicit reservations win; otherwise the defaults apply.
func (c *Network) EffectiveReservations() *NetworkReservations {
	if c.Spec.Reservations != nil {
		return c.Spec.Reservations.DeepCopy()
	}

	return &NetworkReservations{
		PrefixLength:                 constants.DefaultNetworkReservationPrefixLength,
		ProviderReservedPrefixLength: ptr.To(constants.DefaultNetworkProviderReservedPrefixLength),
	}
}

// Paused implements the ReconcilePauser interface.
func (c *SecurityGroup) Paused() bool {
	return c.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (c *SecurityGroup) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(c.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary.
func (c *SecurityGroup) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (c *SecurityGroup) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// Paused implements the ReconcilePauser interface.
func (c *LoadBalancer) Paused() bool {
	return c.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (c *LoadBalancer) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(c.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary. The condition records the spec generation it was
// evaluated against on every outcome, so a reader can tell a result for the
// current spec from one left over from a previous spec.
func (c *LoadBalancer) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	setProvisioningCondition(&c.Status.Conditions, c.Generation, status, reason, message)
}

// ProvisioningConditionCurrent reports whether the Available condition was
// evaluated against the current spec generation. A missing condition or an
// unstamped (zero) generation is not current: it cannot be verified, so it must
// not be read as a result for this spec.
func (c *LoadBalancer) ProvisioningConditionCurrent() bool {
	return provisioningConditionCurrent(c.Status.Conditions, c.Generation)
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (c *LoadBalancer) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// Paused implements the ReconcilePauser interface.
func (c *Volume) Paused() bool {
	return c.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (c *Volume) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(c.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary.
func (c *Volume) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// SetHealthCondition sets the provider-observed health of a Volume.
func (c *Volume) SetHealthCondition(status corev1.ConditionStatus, reason unikornv1core.HealthConditionReason, message string) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionHealthy, status, string(reason), message)
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (c *Volume) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// ConditionUserDataRecorded says the provider holds the server's user-data record.
const ConditionUserDataRecorded unikornv1core.ConditionType = "UserDataRecorded"

// SetUserDataRecorded marks knowledge of the provider's durable user-data record.
// When current, the record holds the spec's user data, and the condition is
// stamped with the spec generation; otherwise the stamp is zero.
func (c *Server) SetUserDataRecorded(current bool) {
	var observed int64
	if current {
		observed = c.Generation
	}

	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{
		Type:               string(ConditionUserDataRecorded),
		Status:             metav1.ConditionTrue,
		ObservedGeneration: observed,
		Reason:             "Recorded",
		Message:            "the provider holds the user-data record",
	})
}

// UserDataRecorded reports whether the provider's user-data record is known.
func (c *Server) UserDataRecorded() bool {
	return meta.IsStatusConditionTrue(c.Status.Conditions, string(ConditionUserDataRecorded))
}

// Paused implements the ReconcilePauser interface.
func (c *Server) Paused() bool {
	return c.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (c *Server) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(c.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary. The condition records the spec generation it was
// evaluated against on every outcome, so a reader can tell a result for the
// current spec from one left over from a previous spec.
func (c *Server) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	setProvisioningCondition(&c.Status.Conditions, c.Generation, status, reason, message)
}

// ProvisioningConditionCurrent reports whether the Available condition was
// evaluated against the current spec generation. A missing condition or an
// unstamped (zero) generation is not current: it cannot be verified, so it must
// not be read as a result for this spec. Current says nothing about success;
// the condition's status and reason carry that.
func (c *Server) ProvisioningConditionCurrent() bool {
	return provisioningConditionCurrent(c.Status.Conditions, c.Generation)
}

// setProvisioningCondition sets the Available condition stamped with the spec
// generation it was evaluated against.
func setProvisioningCondition(conditions *[]metav1.Condition, generation int64, status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	meta.SetStatusCondition(conditions, metav1.Condition{
		Type:               string(unikornv1core.ConditionAvailable),
		Status:             metav1.ConditionStatus(status),
		ObservedGeneration: generation,
		Reason:             string(reason),
		Message:            message,
	})
}

// provisioningConditionCurrent reports whether the Available condition carries
// a non-zero stamp for the given generation.
func provisioningConditionCurrent(conditions []metav1.Condition, generation int64) bool {
	condition := meta.FindStatusCondition(conditions, string(unikornv1core.ConditionAvailable))
	if condition == nil {
		return false
	}

	return condition.ObservedGeneration != 0 && condition.ObservedGeneration == generation
}

// SetHealthCondition sets the Healthy condition with a reason drawn from the
// health vocabulary. Like a Volume health verdict, it is derived from provider
// observation, informational, and does not gate lifecycle decisions.
func (c *Server) SetHealthCondition(status corev1.ConditionStatus, reason unikornv1core.HealthConditionReason, message string) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionHealthy, status, string(reason), message)
}

// SetActiveCondition sets the generic core Active condition to a server lifecycle
// state. Unlike the provisioning and health axes — whose status and message are
// independent of the reason — the Active condition's status and message are pure
// projections of its reason (see ActiveConditionReason.ConditionStatus and
// Message), so this setter takes only the reason and derives the rest. That makes
// an inconsistent (status, reason) pair unrepresentable.
func (c *Server) SetActiveCondition(reason ActiveConditionReason) {
	unikornv1core.UpdateCondition(&c.Status.Conditions, unikornv1core.ConditionActive, reason.ConditionStatus(), string(reason), reason.Message())
}

// GetActiveCondition reads the Active condition, narrowing its reason to the
// server's domain-owned lifecycle/power vocabulary via core's generic typed
// handling.
func GetActiveCondition(r unikornv1core.StatusConditionReader) (*unikornv1core.TypedCondition[ActiveConditionReason], error) {
	return unikornv1core.GetTypedCondition[ActiveConditionReason](r, unikornv1core.ConditionActive)
}

// ConditionStatus projects a lifecycle reason onto the Active condition's boolean
// status: a server is Active (True) only when it is running; every other state
// (pending, queued, building, rebuilding, rebooting, stopping, stopped, errored)
// is not-running (False).
// ConditionStatus projects a reason onto the boolean Active status: True only
// when Running, False for every other reason.
//
// Active=False means "not currently running/live", NOT "unhealthy": a
// deliberately Stopped server is False here yet perfectly healthy. Consumers
// gate on the reason, never on this boolean as a health signal; health is the
// separate Healthy condition.
func (r ActiveConditionReason) ConditionStatus() corev1.ConditionStatus {
	if r == ActiveConditionReasonRunning {
		return corev1.ConditionTrue
	}

	return corev1.ConditionFalse
}

// Message returns a user-facing description of a lifecycle state. The Active
// condition's message is a pure function of its reason (the provisioning and
// health axes, by contrast, carry independent operator detail), so it is derived
// here rather than supplied by callers.
func (r ActiveConditionReason) Message() string {
	switch r {
	case ActiveConditionReasonPending:
		return "the server is awaiting provider scheduling"
	case ActiveConditionReasonQueued:
		return "the server is queued awaiting hardware"
	case ActiveConditionReasonBuilding:
		return "the server is being built"
	case ActiveConditionReasonRebuilding:
		return "the server is being rebuilt"
	case ActiveConditionReasonRebooting:
		return "the server is being rebooted"
	case ActiveConditionReasonRunning:
		return "the server is running"
	case ActiveConditionReasonStopping:
		return "the server is stopping"
	case ActiveConditionReasonStopped:
		return "the server is stopped"
	case ActiveConditionReasonError:
		return "the server is in an error state"
	}

	return ""
}

func (c *Server) ProviderCreateGateConfigured(conditionType string) bool {
	for _, gate := range c.Spec.ProviderCreateGates {
		if gate.ConditionType == conditionType {
			return true
		}
	}

	return false
}

func (c *Server) ProviderCreateGateStatusRead(conditionType string) (*ServerProviderCreateGateStatus, bool) {
	for i := range c.Status.ProviderCreateGates {
		if c.Status.ProviderCreateGates[i].ConditionType == conditionType {
			return &c.Status.ProviderCreateGates[i], true
		}
	}

	return nil, false
}

// ProviderCreateGateStatusWrite records a gate's status. It replaces the whole
// entry, so outputs are an explicit argument: pass the outputs to keep, or nil
// to clear them. The map is copied.
func (c *Server) ProviderCreateGateStatusWrite(conditionType string, status corev1.ConditionStatus, actor, reason, message string, outputs map[string]string) {
	now := metav1.Now()
	gate := ServerProviderCreateGateStatus{
		ConditionType:      conditionType,
		Status:             status,
		LastTransitionTime: now,
		Actor:              actor,
		Reason:             reason,
		Message:            message,
		Outputs:            maps.Clone(outputs),
	}

	existing, ok := c.ProviderCreateGateStatusRead(conditionType)
	if !ok {
		c.Status.ProviderCreateGates = append(c.Status.ProviderCreateGates, gate)

		return
	}

	if existing.Status == status {
		gate.LastTransitionTime = existing.LastTransitionTime
	}

	*existing = gate
}

func (c *Server) RemainingProviderCreateGates() []string {
	out := make([]string, 0, len(c.Spec.ProviderCreateGates))

	for _, gate := range c.Spec.ProviderCreateGates {
		status, ok := c.ProviderCreateGateStatusRead(gate.ConditionType)
		if !ok || status.Status != corev1.ConditionTrue {
			out = append(out, gate.ConditionType)
		}
	}

	return out
}

func (c *Server) ProviderCreateGatesReady() bool {
	return len(c.RemainingProviderCreateGates()) == 0
}

// ProviderCreateGatesReset returns every configured gate to Unknown for a
// provider-create retry, clearing its outputs: the next satisfying report
// sets them again, before the next create.
func (c *Server) ProviderCreateGatesReset(actor, reason, message string) {
	for _, gate := range c.Spec.ProviderCreateGates {
		c.ProviderCreateGateStatusWrite(gate.ConditionType, corev1.ConditionUnknown, actor, reason, message, nil)
	}
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (c *Server) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// organizationIDFromLabels recovers a typed organization ID from a resource's
// labels. It returns an error if the label is missing or is not a valid UUID, so
// callers fail closed with a clean error rather than panicking or making an
// authorization decision on a malformed value.
func organizationIDFromLabels(labels map[string]string) (identityids.OrganizationID, error) {
	id, err := identityids.ParseOrganizationID(labels[coreconstants.OrganizationLabel])
	if err != nil {
		return identityids.OrganizationID{}, fmt.Errorf("%w: invalid organization ID in resource labels", err)
	}

	return id, nil
}

// organizationAndProjectIDFromLabels recovers both the typed organization and
// project IDs from a resource's labels, with the same fail-closed semantics as
// organizationIDFromLabels. The two are recovered together because every
// project-scoped check needs both and a malformed value is a 500 either way, so
// the API surface gains nothing from discriminating which one was bad.
func organizationAndProjectIDFromLabels(labels map[string]string) (identityids.OrganizationID, identityids.ProjectID, error) {
	organizationID, err := organizationIDFromLabels(labels)
	if err != nil {
		return identityids.OrganizationID{}, identityids.ProjectID{}, err
	}

	projectID, err := identityids.ParseProjectID(labels[coreconstants.ProjectLabel])
	if err != nil {
		return identityids.OrganizationID{}, identityids.ProjectID{}, fmt.Errorf("%w: invalid project ID in resource labels", err)
	}

	return organizationID, projectID, nil
}

// regionIDFromLabels recovers the typed region ID from a resource's labels, with
// the same fail-closed semantics as organizationIDFromLabels: a malformed stored
// value is a consistency bug, so it surfaces as an error rather than propagating
// an unchecked string.
func regionIDFromLabels(labels map[string]string) (regionids.RegionID, error) {
	id, err := regionids.ParseRegionID(labels[constants.RegionLabel])
	if err != nil {
		return regionids.RegionID{}, fmt.Errorf("%w: invalid region ID in resource labels", err)
	}

	return id, nil
}

// OrganizationID returns the server's owning organization ID as a typed identifier.
func (c *Server) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// RegionID returns the server's owning region ID as a typed identifier.
func (c *Server) RegionID() (regionids.RegionID, error) {
	return regionIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the server's owning organization and project
// IDs as typed identifiers.
func (c *Server) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// ResolvedSSHInjection returns the effective create-time SSH injection mode.
// Older servers predate this field, so fall back to the legacy contract:
// CA-backed servers use the CA path, all others use the identity keypair.
func (c *Server) ResolvedSSHInjection() ServerSSHInjection {
	if c.Spec.SSHInjection != nil {
		return *c.Spec.SSHInjection
	}

	if c.Spec.SSHCertificateAuthorityID != nil {
		return ServerSSHInjectionCA
	}

	return ServerSSHInjectionIdentityKeypair
}

// UsesIdentitySSHKey returns true when Region requested identity-scoped SSH
// keypair injection for this server.
func (c *Server) UsesIdentitySSHKey() bool {
	return c.ResolvedSSHInjection() == ServerSSHInjectionIdentityKeypair
}

// ImageID returns the server's image as a typed identifier. It returns an error
// if the image is unset, so read paths surface a clean error rather than
// dereferencing a nil image. The ID itself is already a typed, UUID-validated
// field on the spec.
func (c *Server) ImageID() (regionids.ImageID, error) {
	if c.Spec.Image == nil {
		return regionids.ImageID{}, fmt.Errorf("%w: server has no image", coreerrors.ErrConsistency)
	}

	return c.Spec.Image.ID, nil
}

// OrganizationID returns the network's owning organization ID as a typed identifier.
func (c *Network) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the network's owning organization and project
// IDs as typed identifiers.
func (c *Network) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// NetworkID returns the network's own ID as a typed identifier, recovered
// fail-closed from its resource name (the network is named after its UUID).
func (c *Network) NetworkID() (regionids.NetworkID, error) {
	id, err := regionids.ParseNetworkID(c.Name)
	if err != nil {
		return regionids.NetworkID{}, fmt.Errorf("%w: invalid network ID in resource name", err)
	}

	return id, nil
}

// OrganizationID returns the security group's owning organization ID as a typed identifier.
func (c *SecurityGroup) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the security group's owning organization and
// project IDs as typed identifiers.
func (c *SecurityGroup) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// OrganizationID returns the load balancer's owning organization ID as a typed identifier.
func (c *LoadBalancer) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the load balancer's owning organization and
// project IDs as typed identifiers.
func (c *LoadBalancer) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// OrganizationID returns the volume's owning organization ID as a typed identifier.
func (c *Volume) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the volume's owning organization and project
// IDs as typed identifiers.
func (c *Volume) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// RegionID returns the volume's owning region ID as a typed identifier.
func (c *Volume) RegionID() (regionids.RegionID, error) {
	return regionIDFromLabels(c.Labels)
}

// NetworkID returns the volume's anchoring network ID as a typed identifier.
func (c *Volume) NetworkID() (regionids.NetworkID, error) {
	id, err := regionids.ParseNetworkID(c.Spec.NetworkID)
	if err != nil {
		return regionids.NetworkID{}, fmt.Errorf("%w: invalid network ID on volume", err)
	}

	return id, nil
}

// OrganizationID returns the SSH certificate authority's owning organization ID as a typed identifier.
func (c *SSHCertificateAuthority) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the SSH certificate authority's owning
// organization and project IDs as typed identifiers.
func (c *SSHCertificateAuthority) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// OrganizationID returns the file storage's owning organization ID as a typed identifier.
func (s *FileStorage) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(s.Labels)
}

// OrganizationAndProjectID returns the file storage's owning organization and
// project IDs as typed identifiers.
func (s *FileStorage) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(s.Labels)
}

// OrganizationID returns the snapshot's owning organization ID as a typed identifier.
func (s *FileStorageSnapshot) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(s.Labels)
}

// OrganizationAndProjectID returns the snapshot's owning organization and
// project IDs as typed identifiers.
func (s *FileStorageSnapshot) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(s.Labels)
}

// OrganizationID returns the directory quota's owning organization ID as a typed identifier.
func (s *FileStorageDirectoryQuota) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(s.Labels)
}

// OrganizationAndProjectID returns the directory quota's owning organization and
// project IDs as typed identifiers.
func (s *FileStorageDirectoryQuota) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(s.Labels)
}

// OrganizationID returns the identity's owning organization ID as a typed identifier.
func (c *Identity) OrganizationID() (identityids.OrganizationID, error) {
	return organizationIDFromLabels(c.Labels)
}

// OrganizationAndProjectID returns the identity's owning organization and project
// IDs as typed identifiers.
func (c *Identity) OrganizationAndProjectID() (identityids.OrganizationID, identityids.ProjectID, error) {
	return organizationAndProjectIDFromLabels(c.Labels)
}

// Static assertions that the project-scoped resources satisfy the identity
// scope-reader interfaces (which embed OrganizationScopeReader), so a drift in
// the accessor signatures becomes a compile error.
var (
	_ identityids.ProjectScopeReader = (*Server)(nil)
	_ identityids.ProjectScopeReader = (*Network)(nil)
	_ identityids.ProjectScopeReader = (*SecurityGroup)(nil)
	_ identityids.ProjectScopeReader = (*LoadBalancer)(nil)
	_ identityids.ProjectScopeReader = (*Volume)(nil)
	_ identityids.ProjectScopeReader = (*SSHCertificateAuthority)(nil)
	_ identityids.ProjectScopeReader = (*FileStorage)(nil)
	_ identityids.ProjectScopeReader = (*FileStorageSnapshot)(nil)
	_ identityids.ProjectScopeReader = (*FileStorageDirectoryQuota)(nil)
	_ identityids.ProjectScopeReader = (*Identity)(nil)
)

func (s *RegionOpenstackNetworkSpec) UseProviderNetworks() bool {
	return s != nil && s.ProviderNetworks != nil && s.ProviderNetworks.Network != nil
}

// Paused implements the ReconcilePauser interface.
func (s *FileStorage) Paused() bool {
	return s.Spec.Pause
}

// StatusConditionRead scans the status conditions for an existing condition whose type
// matches.
func (s *FileStorage) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(s.Status.Conditions, t)
}

// SetProvisioningCondition sets the Available condition with a reason drawn from
// the provisioning vocabulary.
func (s *FileStorage) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&s.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// Paused implements the ReconcilePauser interface.
func (s *FileStorageSnapshot) Paused() bool {
	return s.Spec.Pause
}

// StatusConditionRead returns a snapshot condition by type.
func (s *FileStorageSnapshot) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(s.Status.Conditions, t)
}

// SetProvisioningCondition updates the snapshot's Available lifecycle condition.
func (s *FileStorageSnapshot) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&s.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// ResourceLabels satisfies the managed resource interface.
func (s *FileStorageSnapshot) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// Paused implements the ReconcilePauser interface.
func (s *FileStorageDirectoryQuota) Paused() bool {
	return s.Spec.Pause
}

// StatusConditionRead returns a directory quota condition by type.
func (s *FileStorageDirectoryQuota) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(s.Status.Conditions, t)
}

// SetProvisioningCondition updates the directory quota's Available lifecycle condition.
func (s *FileStorageDirectoryQuota) SetProvisioningCondition(status corev1.ConditionStatus, reason unikornv1core.ProvisioningConditionReason, message string) {
	unikornv1core.UpdateCondition(&s.Status.Conditions, unikornv1core.ConditionAvailable, status, string(reason), message)
}

// ResourceLabels satisfies the managed resource interface.
func (s *FileStorageDirectoryQuota) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// StatusConditionRead lets a snapshot policy status be read through the typed
// condition accessors (GetAvailableCondition et al): it carries its own
// conditions, so it satisfies StatusConditionReader even though it is a
// subresource rather than a top-level managed resource.
func (s *FileStorageSnapshotPolicyStatus) StatusConditionRead(t unikornv1core.ConditionType) (*metav1.Condition, error) {
	return unikornv1core.GetCondition(s.Conditions, t)
}

// ResourceLabels generates a set of labels to uniquely identify the resource
// if it were to be placed in a single global namespace.
func (s *FileStorage) ResourceLabels() (labels.Set, error) {
	//nolint:nilnil
	return nil, nil
}

// StaticName generates a fixed and unique name for a region, used for naming
// resources that are dynamically defined for a region.
func (r *Region) StaticName() string {
	return string(r.Spec.Provider) + "." + r.Name
}

// BlockedNetworkPrefix returns the first blocked prefix that overlaps the
// given network prefix, or nil if the network prefix may be used.
// Overlap is either way round: inside a blocked prefix, or containing one.
func (r *Region) BlockedNetworkPrefix(prefix *net.IPNet) *unikornv1core.IPv4Prefix {
	for i := range r.Spec.BlockedNetworkPrefixes {
		blocked := &r.Spec.BlockedNetworkPrefixes[i]

		// Both are network aligned, so overlap means one contains the other's base.
		if blocked.Contains(prefix.IP) || prefix.Contains(blocked.IP) {
			return blocked
		}
	}

	return nil
}

// VLANSpec returns allocatable VLANs for a region, if any are defined.
func (r *Region) VLANSpec() *VLANSpec {
	switch r.Spec.Provider {
	// These do nothing.  You should get a compile time failure if something
	// is not defined ala Rust.
	case ProviderKubernetes:
	case ProviderOpenstack:
		if r.Spec.Openstack != nil && r.Spec.Openstack.Network != nil && r.Spec.Openstack.Network.ProviderNetworks != nil {
			return r.Spec.Openstack.Network.ProviderNetworks.VLAN
		}
	case ProviderSimulated:
	}

	return nil
}

// LoadBalancerFlavorID returns the provider flavor a load balancer size maps
// to, or false when the region does not configure load balancer sizes.
func (r *Region) LoadBalancerFlavorID(size LoadBalancerSize) (string, bool) {
	if r == nil || r.Spec.Openstack == nil || r.Spec.Openstack.LoadBalancer == nil {
		return "", false
	}

	flavors := &r.Spec.Openstack.LoadBalancer.Flavors

	switch size {
	case LoadBalancerSizeSmall:
		return flavors.Small, true
	case LoadBalancerSizeMedium:
		return flavors.Medium, true
	case LoadBalancerSizeLarge:
		return flavors.Large, true
	}

	return "", false
}

// DefaultLoadBalancerSize returns the size given to a new load balancer that
// requests none, or empty when the region does not configure load balancer
// sizes.
func (r *Region) DefaultLoadBalancerSize() LoadBalancerSize {
	if r == nil || r.Spec.Openstack == nil || r.Spec.Openstack.LoadBalancer == nil {
		return ""
	}

	return r.Spec.Openstack.LoadBalancer.DefaultSize
}

// SetDeletionHeldCondition marks the provider delete as held, or released once
// it has been sent.
func (c *Server) SetDeletionHeldCondition(held bool, reason DeletionHeldConditionReason, message string) {
	status := corev1.ConditionFalse
	if held {
		status = corev1.ConditionTrue
	}

	unikornv1core.UpdateCondition(&c.Status.Conditions, ConditionDeletionHeld, status, string(reason), message)
}

// GetDeletionHeldCondition reads the DeletionHeld condition.
func GetDeletionHeldCondition(r unikornv1core.StatusConditionReader) (*unikornv1core.TypedCondition[DeletionHeldConditionReason], error) {
	return unikornv1core.GetTypedCondition[DeletionHeldConditionReason](r, ConditionDeletionHeld)
}
