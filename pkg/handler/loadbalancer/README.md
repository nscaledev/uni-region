# Load Balancer

## Purpose

`pkg/handler/loadbalancer` handles `v2` load balancers.

This package is mostly about three things:

- linkage to a parent network
- quota/allocation coordination
- stronger semantic validation than many other handlers

So although it follows the common `v2` model, it is one of the more
domain-specific resource handlers.

## Distinctive Behaviour

- load balancers are network-linked and inherit region/project context from the
  selected network
- create and update both use sagas so allocation changes and resource mutation
  can be compensated on failure
- listener, pool, and member shapes are validated aggressively:
  - DNS-label listener names
  - protocol restrictions
  - port ranges
  - member uniqueness
  - health-check constraints
- requested VIP validation is tied to the selected network's prefix
- `provisioningStatus=provisioned` in a read means the controller completed a
  successful pass for the spec generation shown in that read, and such a pass
  requires Octavia `ACTIVE` with matching listeners, pools, members and
  monitors. A result stamped for an earlier generation, or unstamped (written
  before stamping existed), reads `provisioning` with reason `Provisioning` and
  message "awaiting reconciliation of the current specification", so the
  response to an accepted update that changes the spec of an evaluated load
  balancer reads `provisioning`. A metadata-only update (name or description)
  leaves the generation unchanged and keeps the current result. Exceptions:
  deletion stays `deprovisioning` and never-evaluated stays `pending`. A paused
  load balancer (`spec.pause`), including one paused at upgrade, is not
  restamped and reads `provisioning` until unpaused and reconciled; an
  unreachable provider likewise keeps a stale result reading `provisioning`
  for the outage. Reads go straight to the API server, so every read after
  such an update shows the new spec and reads `provisioning` until the
  controller has applied it.
  See [`common.ProjectScopedReadMetadata`](../common/README.md#projectscopedreadmetadata).
- `status.listeners[].members[].operatingStatus` is observed member health from
  the controller's last successful pass, so it lags the provider by up to a
  poll. It uses the provider-neutral vocabulary (`online`, `offline`, `error`,
  `noMonitor`, `draining`), and a member with no recognised status is omitted.
  A client waiting for members to take traffic needs, in one read,
  `provisioningStatus=provisioned` and every spec member `online`; `noMonitor`
  is acceptable only for a listener without a `healthCheck` in the same read,
  because a health-checked pool can read `noMonitor` until its first check
  after the monitor is applied. The handler projects the field as stored and
  does not filter it by provisioning state.

## Sizes

`spec.size` (`small`, `medium` or `large`) is the load balancer's capacity
tier. The handler reads the network's `Region` on create and update and
resolves the size to store:

- omitted on create, the region's `defaultSize`; in a region that does not
  configure load balancer sizes, no size, so the provider's default flavor
- omitted on update, the current size
- a requested size equal to that fallback, as is, without consulting the
  region, so a `PUT` that repeats the current size succeeds even after the
  region's sizes were removed
- any other requested size only if the region configures sizes; otherwise 422
  "load balancer sizes are not available in the region"

The resolved size is stored on the resource, so a later change to the region's
default never affects an existing load balancer. Sizes are sticky: once set a
size can change but not be removed, because the API has no way to ask for
none. A load balancer without a size predates sizes. Setting a size on one
replaces it, even if the size's flavor is the provider default. See
[`v1alpha1`](../../apis/unikorn/v1alpha1/README.md) for the region mapping.

Changing the size makes the provider build a replacement load balancer and move
the public IP to it once it is ready (see the
[OpenStack provider](../../providers/internal/openstack/README.md#resizing)):

- the public IP is kept; the private VIP changes, and connections open at the
  switch are reset
- a load balancer created with `vipAddress` cannot change size (422 "size
  cannot be changed for a load balancer created with a vipAddress"), because
  its address cannot move to a replacement while the original holds it
- `status.vipAddress` and `status.listeners` describe the original until the
  switch, then the replacement
- the load balancer reads `provisioning` until the original has been deleted,
  so it never reads `provisioned` while `status.vipAddress` holds the old VIP.
  A client that cannot observe a VIP change, such as the NKS cloud controller,
  waits for `provisioningStatus=provisioned` on the updated generation and then
  reads `status.vipAddress`, which is the new VIP by then
- listener and member changes made during a resize reach only the replacement
- a replacement the provider fails to build leaves the original serving and
  the load balancer reading `error` with a message saying so; changing the
  size recovers it. Changing it back deletes the failed replacement, and to
  retry the same size, change it back and then forward again. A load balancer
  that had no size cannot go back, so it can only change to another size,
  which builds that size and deletes the failed replacement once it serves;
  an operator can instead delete the failed replacement so the same size is
  retried

## Invariants And Guard Rails

- `LoadBalancer v2` resources are labeled with `ResourceAPIVersionLabel=2`, and
  direct object access is gated accordingly.
- A load balancer must belong to an authorized network in the same project.
- Quota allocation and resource mutation should move together as far as the saga
  model can make them move together.
- Deletion is straightforward ownership/lifecycle teardown and does not use the
  extra reference model that some other resources do.

## Caveats

- This package carries more domain validation than many sibling handlers.
- The saga pattern improves consistency, but create/update still remain
  best-effort multi-step workflows rather than true transactions.

## Cross-Package Context

- [../network](../network/README.md) documents the parent linkage model
- [core/pkg/server/saga](https://github.com/nscaledev/uni-core/blob/main/pkg/server/saga/README.md)
  documents the compensating-workflow machinery used here
