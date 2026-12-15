# pkg/providers

## Intention

`pkg/providers` is the provider layer for region.

It sits between handler-level service semantics and concrete cloud backends. Its
job is to turn region-native resources and provider-neutral intermediate types
into real infrastructure operations against a substrate such as OpenStack or a
Kubernetes-backed region.

This is not a pure abstraction boundary in the academic sense. When the service
already has a strong persisted resource model, providers operate directly on
repo-native CRDs. When the thing being exchanged is provider-derived,
transient, or not modeled as a first-class Kubernetes resource, providers use
the neutral contract in [./types](./types/README.md).

The important design goal is shape preservation: higher layers should be able to
reason about regions, identities, networks, images, servers, and related
operations without having to absorb every provider's native object model.

## Links

- [./types](./types/README.md)
- [./util](./util/README.md)
- [./allocation/vlan](./allocation/vlan/README.md)
- [./internal/openstack](./internal/openstack/README.md)
- [./internal/kubernetes](./internal/kubernetes/README.md)
- [./internal/simulated](./internal/simulated/README.md)

`pkg/providers/types` defines the neutral intermediate contract. `pkg/providers/util`
covers narrow provider-support helpers. `pkg/providers/allocation/vlan` covers a
local compensating allocator for provider-network VLAN IDs. The `internal/*`
packages are the concrete provider implementations.

## Invariants And Guard Rails

- Providers read Kubernetes through whichever client they are built with. The
  API server builds them with its direct client, so the Region, the
  credentials Secret and everything else a provider touches are read from the
  API server; controllers build them with their manager's cached client.
- The package exposes two lookup surfaces:
  - `LookupCommon` returns a `types.CommonProvider` for region-level capability
    discovery that every provider must support
  - `LookupCloud` returns a full `types.Provider` for regions that implement the
    full cloud lifecycle surface
- `types.CommonProvider` is the minimum substrate contract:
  - return the effective `Region`
  - return allocatable `Flavor` inventory
  - return Region-scoped `VolumeClass` inventory, including optional
    operator-authored capacity bounds and supported Flavor allowlists
- `types.Provider` extends that common base with the broader image, identity,
  network, security-group, load-balancer, volume, server, console, and snapshot
  lifecycle surfaces. The server surface includes attaching and detaching an
  existing Region `Volume`; attachment intent remains owned by the `Server`.
- The provider abstraction is intentionally mixed:
  - CRD-backed lifecycle operations still speak in repo-native
    `pkg/apis/unikorn/v1alpha1` resource types
  - provider-derived or non-CRD concepts use neutral types from
    [./types](./types/README.md)
- Concrete providers must preserve stable linkage between Unikorn resources and
  cloud-side resources. The mechanism may differ by backend, but the contract is
  the same:
  - higher layers need a reliable way to create, re-find, inspect, and delete
    the real backing resources
  - mirrored provider-state records are not the preferred answer unless the
    state cannot be reconstructed safely enough by other means
- `types.Volume` is the focused create/delete capability embedded in the full
  `types.Provider` contract and consumed through `LookupCloud` by the Volume
  controller. Discovery-only providers remain on `types.CommonProvider` and do
  not implement workload lifecycle:
  - lifecycle intent is the native Region `Volume` CRD
  - provider implementations rediscover their backing object internally before
    create or delete, and project what they read onto the CRD status without
    exposing provider SDK types
  - create success means the rediscovered backing volume is usable, not merely
    that an asynchronous provider request was accepted. Providers return
    `provisioners.ErrYield` while creation is still converging and a typed
    recheck while the backing object is in an error state it may leave
  - delete success means rediscovery confirms the backing volume is absent, not
    merely that an asynchronous provider request was accepted. Accepted delete
    requests return `provisioners.ErrYield` so allocation cleanup and finalizer
    removal wait for provider convergence
  - the same pass projects observed size and health directly onto the native
    Region `Volume` status
  - no backing resource maps to the shared `ErrResourceNotFound` sentinel;
    client/request failures remain Go errors, while successfully observed
    provider `error` and unrecognized/empty `unknown` lifecycle values remain
    successful observations
  - VolumeClass inventory remains on `CommonProvider`; Server attach and
    Volume-based detach are separate capabilities
- `providers.Transient` is the classifier a polling controller passes to core's
  `WithTransient`. It says whether an error means a provider could not be reached
  (network error, timeout, unexpected EOF, 429, any 5xx) rather than gave an
  answer. The server, volume and load-balancer controllers use it, so an outage
  leaves the `Available` condition as it was. The rule lives in
  [`internal/openstack`](./internal/openstack/README.md).
- Provider `Delete*` methods must be idempotent and must tolerate an unrealized
  identity as a no-op. Callers delegate unconditionally; the provider
  self-gates on realized identity rather than the caller gating on readiness or
  status:
  - rediscover backing resources by name rather than trusting recorded status,
    and treat already-absent resources as success
  - when the backing service-principal identity has not been realized (the
    `OpenstackIdentity` is absent, or has no project allocated yet) nothing
    could have been created, so the delete returns cleanly instead of erroring
  - this is safe because finalizer ordering keeps the identity alive until its
    consumers are gone: at delete time it is either realized-and-complete or
    never realized. Callers must therefore never gate a delete on identity
    readiness or recorded status — that belongs to this layer.
- OpenStack Server deletion retains ownership until a fresh Nova lookup confirms
  absence and owned networking cleanup completes.
- `DetachVolume` verifies claimed attachment teardown against both compute and
  block-storage state before the caller releases its claim. Per-Volume
  finalizers block Server deletion until this active detach completes, so the
  provider uses the same detach path for removed intent and deleting Servers.
  Transitional or inconsistent claimed state yields for recovery; no provider-side
  administrative reset is attempted. A provider detach `400 Bad Request` also
  yields and retains the claim. A missing provider Volume remains idempotent
  success. `AttachVolume` requires both backing resources and reports semantic
  not-found when either is absent. It returns success only after provider
  observation confirms the claimed attachment is usable. Providers request an
  attachment only after observing their Volume available; accepted asynchronous
  requests and transitional observations yield. Concrete provider conflicts are
  normalized to the shared conflict sentinel; other failures remain available
  to callers for diagnosis.
- Providers must tolerate changing backing credentials and region state rather
  than assuming client material is static for process lifetime.
  Credential rotation, secret refresh, and region configuration refresh are part
  of the provider contract, not incidental operational concerns.
- Substrate health is a per-region concern, never a process-wide one. `New`
  initializes every region's provider at startup, but a region that fails to
  initialize is logged and skipped rather than failing the call:
  - provider construction authenticates against a remote cloud, so failing the
    call would let one region's outage decide whether the process runs at all,
    taking every healthy region down with it and blocking deploys until somebody
    else's substrate was repaired
  - a startup check is also the wrong moment to establish substrate health,
    because it is a runtime property: credentials and certificates can expire
    while the process is up, where construction-time validation neither prevents
    nor detects the failure
  - a skipped region is in the same state as one created after startup: absent
    from the cache, and retried on demand at the next lookup, so it recovers
    without a restart
  - the failure is not remembered, so a region whose substrate is permanently
    misconfigured is re-initialized on every lookup. That is the accepted cost
    of self-healing without a restart
  - a build runs outside the cache lock, and concurrent lookups of one missing
    region wait for a single build: the region's entry goes in the cache before
    its build starts, and comes out again if the build fails. Building a
    provider authenticates against the cloud, so a build held under the lock
    made every region's lookup, in the controllers and the API server, wait out
    one unreachable region's build each time that region was looked up: the dial
    timeout, about 30 seconds, for an endpoint that does not answer, and up to
    the 60 second request timeout for each of the build's requests to one that
    accepts and then hangs
  - a region is built successfully at most once per process, and a build on
    lookup runs on a background context, never a caller's. Builds at startup run
    on the context `New` is given, which lives as long as the process, so the
    difference only shows at shutdown. In the API server a build starts an image
    refresher that runs until the process exits: a second successful build would
    leave one polling the image service every minute with nothing holding it,
    and a caller's context would stop it when that caller returned. A failed
    build is retried on the next lookup, which leaks nothing only because the
    refresher starts after the build's first image fetch succeeds
  - a lookup cannot give up on a build: lookups take no context, so every lookup
    of a region waits out its build, even after an API client has gone. That is
    the accepted cost of not tying a provider to any caller. Lookups that wait
    on one build also share its result: if it fails, they all get its error,
    where before each waiter tried again in turn
  - callers that want startup to gate on more than this own that policy
    themselves; see `Options.WarmImageCache`
- The provider layer is allowed to carry compensating local mechanisms where the
  underlying substrate is insufficient on its own:
  - OpenStack image caching exists because raw image API behaviour is too slow
    and awkward to expose directly. Each API replica has its own cache, so only
    listing uses it; `GetImage` and `DeleteImage` read the one image from Glance,
    and so see writes made through any replica. `DeleteImage` reads once, for
    ownership and snapshot routing together
  - VLAN allocation exists because provider-network segmentation IDs are not
    allocated for us
- The provider layer is also where substrate quirks are normalized or fenced
  off. Providers may need to compensate for fuzzy list filters, missing
  allocation primitives, incomplete metadata, or other cloud-specific
  behaviour so higher layers can operate against a more stable contract.

## Backend Patterns

- [./internal/openstack](./internal/openstack/README.md) is the real full cloud
  provider:
  - it implements the full `types.Provider` contract
  - it prefers deterministic lookup against OpenStack over broad mirrored CRD
    state
  - it resolves existing Cinder volumes and realizes server-owned attachment
    intent through Nova volume-attachment create/delete operations
  - it still carries a shrinking amount of persisted provider state via
    `OpenstackIdentity`
- [./internal/kubernetes](./internal/kubernetes/README.md) currently implements
  only `types.CommonProvider`:
  - it exposes a Kubernetes-backed region as a cloud-like substrate
  - it exports curated node-class-backed flavor inventory for higher layers that
    can consume the normal region shape
  - it returns empty block-storage `VolumeClass` inventory because the
    Kubernetes-backed substrate does not currently expose a Region block-storage
    class surface
- [./internal/simulated](./internal/simulated/README.md) implements the full
  interface in contract-shaped but deliberately incomplete form:
  - it exists to push broad integration coverage left
  - it is useful for deterministic load, race, and bottleneck testing at higher
    layers without requiring a real cloud deployment
  - volume create and server volume attach/detach are currently explicit
    unsupported behavior; volume delete is an idempotent no-op because the
    simulated provider cannot create backing volume state

## Caveats

- This is not a “write once, run everywhere” cloud abstraction. Provider
  differences still matter, and some of them are important enough that they
  appear directly in provider-specific code and docs.
- The mixed abstraction style is deliberate, but it does mean the provider
  boundary is not perfectly uniform. Some operations feel cloud-neutral, while
  others necessarily carry repo-native lifecycle and tenancy semantics.
- Stable linkage is a hard requirement, but the implementation strategy can be
  fragile:
  - deterministic lookup depends on stable naming, metadata, and scoping
    conventions
  - persisted provider-state records risk drift and race conditions if they
    duplicate cloud reality instead of anchoring genuinely unreconstructable
    state
- Credential handling remains one of the sharpest edges in this layer. Some
  current flows still rely on service-managed secret material and delegated
  application credentials that the wider platform would ideally stop exposing.
- Some provider-specific compensating mechanisms are valuable but architectural
  debt at the same time. Caches, local allocators, and compatibility bridges are
  signs that the substrate contract is imperfect, not proof that those patterns
  should expand unchecked.

## TODO

- Keep reducing persisted provider-state patterns in favour of deterministic or
  otherwise reconstructable linkage where that can be done safely.
- Continue shrinking flows that require the service to own or expose private
  credential material.
- Revisit mixed abstraction areas where provider-neutral logic has drifted into
  concrete provider packages because of historical coupling.

## Cross-Package Context

- [../handler](../handler/README.md) and specific handler packages depend on
  this layer to turn service API operations into real substrate behaviour
- [./types](./types/README.md) defines the contract surface concrete providers
  satisfy
- [../apis/unikorn/v1alpha1](../apis/unikorn/v1alpha1/README.md) defines the
  repo-native resources providers consume directly where a strong stored model
  already exists
