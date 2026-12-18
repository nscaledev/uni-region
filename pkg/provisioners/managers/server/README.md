# Server

`pkg/provisioners/managers/server` is the richest manager provisioner in the tree.

Distinctive behaviour:

- maintains explicit reference edges from a server to consumed networks,
  security groups, and optional SSH certificate authority
- blocks on identity readiness before provider create; delegates delete
  unconditionally so the provider can handle unrealized identities idempotently
- blocks provider create while any configured `providerCreateGates` remain
  unsatisfied. The wait is a typed `provisioners.Yield` naming the outstanding
  gates on the `Available` condition: gates are satisfied by a separate service,
  so this wait can legitimately be long, and a bare sentinel would make it
  indistinguishable from every other wait on the create path
- preflight checks may still wait inside the provider, after other validation
  succeeds (a pinned host that is not available is a recheck); those waits are
  not recorded as lifecycle transitions
- an unknown network or security group ID is a typed
  `Recheck(DependencyNotReady)`, not a 10s yield: the cache may not have seen it
  yet, or it may never exist, and only the poll is safe for both; a dependency
  that is `Errored` is a recheck too
- augments provider create options with managed cloud-init parts for SSH CA use
- retries provider-accepted create attempts that later land in provider error,
  deleting the failed provider server before a bounded re-attempt, but only for
  servers that have never been successfully provisioned; once the attempt cap is
  reached it aborts terminally rather than retrying further. Before it arms a
  delete on a recorded failure it reads the server afresh (`UpdateServerState`):
  a server that is no longer failed is not deleted, and a failed read (other
  than not found) returns the error with nothing deleted. At the cap it does not
  read: nothing is deleted there, and a fresh read every poll would throw away
  the project's kept lists. A capped server stays `Errored` until an operator
  resets the counter, whatever happens to it in the cloud
- clears or updates consumed-resource references during reprovision and teardown

Create recovery and rebuild recovery deliberately use different state:

| Initial create failure | Image or user-data rebuild failure |
|---|---|
| Server never launched | Server previously launched |
| Delete/recreate, bounded by the existing flag | Nothing to recover |
| `ProviderCreateFailures` | None here; Nova metadata records accepted user data |
| Exhaustion is operator-terminal | The failure surfaces on the `Available` and `Active` conditions |
| Edge wake: `ProviderCreateFailure` via `providerCreateFailureUpdate` | No wake needed: the poll re-reads the server |

The rebuild reconcile lives in the OpenStack provider's existing-server path and
leaves the create retry counter and predicate code untouched. It decides only from
the fresh provider read; see the provider README for the row-by-row pass order.
When the provider reports that Nova holds the server's
[user-data record](../../../providers/internal/openstack/README.md#user-data-record),
the provider sets `UserDataRecorded=True` in Server status. The reconciler
persists it with the rest of status and retries a failed write.

Settlement for the create path is watch-predicate-driven (`pkg/managers/server`)
over a helper exported from this package: `providerCreateFailureUpdate` over
`ProviderCreateFailure` wakes the reconciler to run the bounded delete-and-retry.
That helper is genuinely shared — the provisioner makes the delete-and-retry
decision through the same function the watch predicate fires on, so the trigger and
the action cannot drift.

This is the clearest controller-side expression of the lifecycle DAG model:

- network/security-group/SSH-CA edges are explicit and blocking
- provider-create gates are pre-provider-create coordination points; they delay
  provider create but are not deletion blockers
- provider-side server lifecycle is delegated
- cloud-init augmentation translates higher-level SSH CA semantics into machine
  bootstrap material

### Create preconditions

`checkCreatePreconditions` is what a create needs: the identity, networks and
security groups ready, then the provider-create gates satisfied. The check is
cheap cache reads, the gates last. It protects a create, and is not the answer
for a server Nova already has: the controller polls, so on such a server it would
run every period, and a security group briefly not ready (mid rule edit) would
mark every server on it waiting and skip their observation.

Nothing stored says whether Nova has a server. `status.scheduledAt` feeds only
the scheduling histogram (`transitions.go`) and is never read to decide this. So
the decision is the provider's, in two places:

- `Provision`, while `status.provisionedAt` is nil, runs the check against the
  cache. A pass carries on as before. A failure asks the provider
  `ServerKnown`, which reads the project's kept server list (never forcing a
  fresh one; see the OpenStack provider's
  [Kept Lists](../../providers/internal/openstack/README.md#kept-lists)).
  - Not found: the failure is returned as it is (terminal, user action,
    recheck or yield). Core polls the resource at the slot after any of them,
    so a verdict read from a stale list clears on the next poll.
  - Found: the failure is ignored and the pass goes on to the create retry
    handler and `CreateServer`. The retry handler MUST run when the server is
    found: a failed create that Nova holds is deleted and retried from there,
    and its gates are reset, so it would otherwise wait for ever.
  - Lookup error: returned.
- `ServerCreateOptions.CreatePreconditions` is the same check; `CreateServer`
  runs it once a fresh read says Nova has no such server, before the port, the
  floating IP or the placement preflight, and returns its errors as they are
  (user action and terminal stay). A server Nova has never reaches it.

A kept list can be a minute old, so `ServerKnown` can be wrong either way, and
both are safe. A server that is gone but still listed carries on to the
provider, whose fresh read finds it missing and runs the check. A server just
created but not listed shows a failing check's verdict for one poll: a create
retires the project's lists, so the next pass lists afresh and finds it. A token with no project keeps no list;
the server is then not known.

### Image gate

The API accepts an image that is still uploading or converting, so the server
controller waits for it. `types.CheckServerImage` reads the image straight from
the image service (`GetImageUncached`; the image cache is off in the controller)
and runs last of the create preconditions, the only one that reads the cloud,
and again before the rebuild submit in the OpenStack provider, because the
preconditions never run on a booted server. In `Provision` an image verdict that
needs the user or is terminal is returned as it is; the provider's own run of
the preconditions, before it creates, returns it the same way:

| Image | Result |
| --- | --- |
| Ready and fits the flavor | proceed |
| Pending or Creating | `Recheck(DependencyNotReady)`, at the poll slot |
| Failed (Glance killed, deleted, pending delete or deactivated) | `UserActionRequired(Errored)`: select a different image |
| Ready but architecture, disk or virtualization does not fit | `UserActionRequired(Errored)` |
| Gone, or one the client filters out (schema or signature checks, not the organization's) | `Terminal(DependencyNotFound)`: "not available", as the image may exist but be unusable |

Not `provisioners.DependencyNotReady`: that is a 10s yield, and only the image
service can clear this wait. Not `DependencyFailed`: core reports it as a
provisioning status and callers would poll forever. The controller polls, so a
reactivated image passes on the next poll. The fit check lives here, not only in
the API, because an uploading image reports size 0 and passes the API check. A
flavor the region no longer offers skips the fit check, as an update does.

### Volume precondition

The create preconditions wait for every Volume the server asks for to be claimed
by it. Only the Volume controller writes claims, and granting never reads this
server's condition, so the wait cannot deadlock it. They run only for a server
Nova does not have; the Volume controller's waiting row on the server is the
report after that.

| Volume | Result |
| --- | --- |
| Claimed by this server | proceed |
| Claimed by another server | `Recheck(DependencyNotReady, "volume V is held by another server")` |
| Not yet claimed | `Yield(DependencyNotReady, "waiting for volume V to be claimed")` (10s: the Volume controller claims within seconds) |
| Gone or being deleted | `Terminal(DependencyNotFound)` |

A server is not guaranteed to have every volume claimed when it boots: the
Volume controller can move a claim to an older asker just before the holder's
create is sent, and the newer server then boots without the volume. See the
Volume controller's
[Claims](../volume/README.md#claims) section.

A volume held by another server is a Recheck, not `provisioners.DependencyNotReady`:
only another service can clear the wait, so it is polled at the poll slot, not a
10s yield. The controller
reads Volumes from the cache (the server-controller role has list/watch on
volumes for this).

References to resources the spec no longer names are released when the provider
reports the port converged (`ServerCreateResult.PortConverged`), and only then:
a group the spec has just dropped is off the port once it has converged, and may
still be on it before. The release decides from that fact, not from the shape of
the error the pass returned.

### SSH CA reference

The SSH certificate authority is read only to build the boot's user data, so its
reference follows the boot, not the port. It is decided first in each pass,
from the stored `ProvisionedAt`, before anything that can fail the pass:

- while the stored server has not booted it is taken, and held across every
  pass whatever the pass returned, so the CA cannot be deleted while a create
  may still need it;
- once the stored server has booted it is released, and never taken again.
  Re-adding it on every poll would write to a CA that many servers share.

The release keys on the stored boot, not the one a pass observes: released on
the pass that first sees the boot, a status write that then failed would lose
`ProvisionedAt` and leave a create that needs a CA the user may already have
deleted. So the release lands one pass later. A failed release is logged at
Info and left to the next poll, never returned: many servers share a CA, so the
release meets write conflicts, all at once on the upgrade that first releases
it, and returning one would show a booted server as errored for a pass.

After boot the CA may therefore be deleted, as it could between passes before
servers polled. Deleting it does not revoke it: the booted guest keeps the key it
was given, and an image-only rebuild keeps the stored user data, CA part included
(see the provider's [payload policy](../../../providers/internal/openstack/README.md#user-data-record)).
A booted server whose CA is gone
builds its create options without the CA part instead of failing, so it is not
`Errored` for ever; a server Nova lost is then re-created without CA logins,
because its user deleted the CA. A user-data change after that deletion also
rebuilds without the CA part, as a re-create does. The CA is still read on every
pass, from the informer cache, so a re-create picks it up while it exists. Before boot a
missing CA stays an error.

Deprovisioning retains consumed-resource references and the Server's finalizer
until provider deletion succeeds. During failed-create retry, deletion yields
also preserve `ProviderCreateRetrying`, attempt count, runtime state and satisfied
create gates across restart, without emitting readiness events. Cleanup success
resumes the existing absence check/reset before gates can admit another attempt.

### Bulk deletes

One controller serves every region from one worker pool. In INST-1821 a bulk
delete of about 1,080 servers in one project stalled server observation in
every region. The evidence points to shared Nova reads dominating the slow
passes. At 16:37 UTC 2,226 ordinary reconciles started while 464 passes that
ended in Network conflicts still averaged 12.53 seconds. The overall average
improved then only because the workload mix changed.

A delete pass is a Deprovision call: the provider's checks and DELETE, then the
release of consumed-resource references. A Network or security group 409 in
that release yields the whole pass. The 10 second requeue happens outside the
worker, but the next pass repeats the provider checks before it reaches the
release again. Two measures bound this:

- At most `--server-max-concurrent-deletes` Deprovision calls run at once. It
  limits concurrent Deprovision calls; it does not reserve workers for any
  other stage. A pass that finds every slot held yields with reason
  `Deprovisioning` before it looks up a provider or contacts the cloud. Core
  still writes the Server's status for that yield. The slot is taken without
  waiting, because a reconcile must not block, and it is released however the
  pass ends.
- A reference release that conflicts is retried with backoff before the pass
  yields. Each attempt is Core's `manager.RemoveResourceReference`: a cached
  read, an update with optimistic locking, and a missing resource counted as
  released. Only the conflict it reports as `provisioners.ErrYield` is retried.
  A retry that runs out yields as before.

`--server-max-concurrent-deletes` and `--max-concurrency` are independent
counts. Neither is derived from or clamped to the other. Both have defaults
from the node's CPU count: `--max-concurrency` is the CPU count, and
`--server-max-concurrent-deletes` a quarter of it, rounded down, at least one.
The chart sets them with `serverController.maxConcurrency` and
`serverController.maxConcurrentDeletes`, both unset by default, and omits a
value that is not positive. Workers are goroutines waiting on I/O, so their
count bounds requests in flight, not CPU use. The production example is 128
workers and 32 delete slots, which a 128-CPU node gets by default.

The controller reads both counts as parsed, after any `extraFlags` override. A
count that is not positive falls back to its default with a warning, so a bad
value never stops the controller. It then logs the counts in force. When the
delete cap is not below the worker count, as on a one-CPU node or with a
lowered `--max-concurrency`, it also warns that no worker is guaranteed for
observation, but keeps both counts.

The provider also spaces the DELETEs it re-sends while Nova deletes a server:
see the OpenStack provider README.

## Managed cloud-init augmentation

A server with an SSH certificate authority gets one managed part appended to
its user-data in a MIME multipart, even when it has no user-data of its own:
a `text/x-shellscript` named
`00-unikorn-ssh-certificate-authority` that writes the CA key and an
`sshd_config.d` drop-in, then reloads sshd.

Why a shell script, not cloud-config:

- cloud-config parts are merged, and cloud-init's default merge replaces
  lists, so a cloud-config part wiped the customer's `runcmd` and
  `write_files`. A `merge_how` rule does not save it: with
  `dict(no_replace)`, a customer key left empty (`runcmd:`) keeps its null and
  drops ours.
- Scripts are never merged. cloud-init runs them once per instance through
  `scripts_user`, the same module and time as `runcmd`. A reboot does not
  re-run it, so operators may remove the CA or edit sshd and it stays that way.
  A rebuild from a fresh image runs it again; so does a new instance-id
  (e.g. a new server made from a snapshot). A rebuild from a snapshot of the
  same server keeps the instance-id and cloud-init's record, so it does not.
- Its name sorts before the customer's `scripts_user` scripts (`runcmd`,
  `part-NNN`), so it runs first among them. cloud-init marks `scripts_user`
  as done before running any script, so if a customer script that ran first
  rebooted, ours would never run. Customer per-boot, per-instance and
  per-once scripts run in earlier modules whatever their name: one that
  reboots once delays ours by a boot; one that reboots every boot or never
  ends stops ours, as it stops the rest of their boot.
- Cost: it runs in cloud-init's final stage, after sshd has started (the old
  `write_files` ran before), so CA logins work only once first boot finishes.
  A boothook would run earlier, but from inside cloud-init's init stage, which
  systemd orders before sshd: restarting sshd from there can deadlock boot.

Customer user-data must reach cloud-init exactly as sent:

- A single payload is labelled `text/x-not-multipart`, so cloud-init detects
  its type itself. We never choose a type for the customer. It is
  quoted-printable in binary mode, so every byte, line endings included,
  survives: unencoded, cloud-init reads it as Latin-1 and corrupts any
  non-ASCII text, losing the whole cloud-config. Mostly-ASCII text grows a
  little (base64 would add a third), which matters near the provider's
  user-data size limit.
- MIME user-data is split into its top-level parts, copied raw
  (`NextRawPart`); a MIME message that is not multipart is one part. Decoding
  quoted-printable and writing it back changed the bytes and could break all
  user-data. Like cloud-init, we treat user-data as MIME only if
  `mime-version:` is in its first 4096 bytes and, as Python's email parser
  requires, its first line is a header. If the first line is blank instead,
  the parser drops it, and so do we.
- Stored MIME user-data that Go cannot parse (the API rejects it now) is
  wrapped whole rather than failing, so the server still reconciles.

Validation at the API (`ValidateUserData`, `ValidateManagedUserData`) accepts
what cloud-init's own detection accepts (longest prefix first, case
insensitive, leading whitespace ignored), and rejects `#part-handler`
(unstable in cloud-init) where used openly: as the payload or as a top-level
part. A part's type is read as cloud-init reads it: the declared type, sniffed
from the body only for `text/plain`, `text/x-not-multipart` and
`text/x-shellscript` (a missing or broken header counts as `text/plain`).
Multipart without `MIME-Version` is rejected, since cloud-init ignores it, and
so is user-data that is not UTF-8, which cloud-init's handlers cannot use.
Rejection is at the API only; the provisioner passes stored user-data
through so existing servers still reconcile.

Known gaps:

- A part-handler buried in gzip, a transfer encoding, a nested multipart, an
  archive or an `#include` is not rejected. It can only harm the customer's
  own server, e.g. by taking over our part.
- A customer part named `00-unikorn-ssh-certificate-authority` is overwritten
  by ours, and one named to sort before it runs first.
- Stored multipart without `MIME-Version` on a CA server (accepted before)
  is now wrapped whole, so on a rebuild or recreate cloud-init ignores it, as
  it always did without a CA.
- Go's multipart reader takes the line ending of the first boundary for all
  of them; Python accepts any. Mixed CRLF and LF boundaries split differently.
- We always send `multipart/mixed`. A customer `multipart/digest` whose parts
  have no `Content-Type` is read differently with a CA.
- A customer may set their own `TrustedUserCAKeys` (sshd takes the first value
  it reads) or drop `scripts_user` from cloud-init's module lists; both are
  their call.

## Cloud-init tests

`make test-cloud-init` runs the tests tagged `cloudinit` against real
cloud-init in an image built from `testdata/cloudinit` (a pinned Ubuntu 24.04
base, with whatever cloud-init Ubuntu currently ships for it, as a new customer
VM would get). The tests can therefore go red when Ubuntu ships a new
cloud-init, with no change on our side; that is the point, as it is the version
customers boot. They check what cloud-init does with our output, never its
shape:

- Boot tests run cloud-init's four stages in a container, once with the
  customer's user-data alone and once with ours added. Each input has a
  hard-coded expected outcome for the first boot, so two equally broken boots
  cannot pass; then markers, files across the filesystem, status, warnings and
  failed stages must match, and `sshd -T` must show the CA. A reboot clears
  `/run` as a real one does.
- Fast tests run cloud-init's Python on payloads: detection parity with
  cloud-init's own prefix table, part-handler rejection, and that every
  customer part reaches a cloud-init handler unchanged.

Limits: a container is not a VM (no systemd; `systemctl` and `service` are
shims that log calls), NoCloud stands in for OpenStack, and only one
cloud-init version is tested.

## Transition Emission

A pass reports what it observed changing by diffing the status it read against
the status it wrote. `Provision` snapshots the server before anything can write
to it and emits from a `defer`, so a waiting or yielding pass reports its
transition too.

The snapshot must be a copy. Aliasing the server puts the provider's writes on
both sides of the diff, and every transition is silently swallowed — no error,
no log, just a stream that goes quiet.

One event, one record. Only an `Active` change is reported, to
`provisioninglog.StreamLifecycle`, which core documents as the lifecycle stream.

`Healthy` is deliberately not reported. Both conditions are derived from the same
provider read in the same pass, so a health line sat alongside the lifecycle one
saying the same thing: a server that stops produces `Active=Stopped` *and*
`Healthy=Degraded`, and the second carries no fact the first does not.

`Healthy` only makes sense for a cluster; a single server's state is the `Active`
condition. There is a `TODO: move this` on `setServerHealthStatus`.

The duration histograms record on the first arrival at `Running` from any earlier
state. The lifecycle path is Pending → Building → Running for VMs and Pending →
Queued → Building → Running for baremetal, so a strict Pending → Running
predicate would miss every observation. Each server contributes at most one
observation of each per persisted status, keyed off the nil-to-set transition of
the timestamp being measured rather than off the state change, so a stop/start
cycle does not double count.

It is not yet exactly-once. The emission runs inside `Provision`, before core
persists the status, so a pass whose status write does not land -- an optimistic
lock conflict, a missing RBAC verb, the process dying in between -- emits a
record and observes a duration that the next pass, reading the same unchanged
status, emits and observes again. core's own rule is to emit only once the change
is persisted, which needs a hook this package does not have. Until it does, a
lost status write costs a duplicate rather than a silence, which is the better
failure of the two. A timestamp predating the resource
(clock skew between the controller and Nova) is logged and dropped.

Metric label names — the region and flavour display names — are resolved from the
provider only when an observation is actually recorded, which is once in a
server's life. Resolving them per pass would put two provider reads on every
reconcile to label a metric that almost never fires.

### Server State Gauge

`unikorn_region_server_state` counts servers by state (the lowercased `Active`
reason, empty before the first observation), region ID and region name. The
instances dashboard reads it. It keeps the old monitor's name and its `state`,
`region_id` and `region_name` labels; the flavour labels are dropped, as no panel
reads them from the gauge (the histograms keep them).

A per-resource reconcile cannot compute a count over every server, so the gauge
counts at scrape time, from the manager's cache:

- Cost: one walk over the cached Servers and Regions per scrape, without copying
  them (`UnsafeDisableDeepCopy`). No API server or cloud call. The count is
  bounded by a 5 second timeout, so it cannot hold up the rest of `/metrics`.
- The Region informer is started in `Initialize`, as nothing else in this
  controller watches regions, so a scrape never waits for one to sync.
- Like the old monitor, it leaves out servers being deleted, servers with no
  region label, and other namespaces. When it cannot count, it reports no series,
  not a partial count.

Differences from the old monitor:

- The old monitor left out servers whose region, identity or Nova read failed,
  and servers Nova did not have yet. The gauge counts them from status: a server
  not yet in Nova counts as pending.
- A region whose cloud is down therefore keeps its last counts, where it used to
  drop out. There is no per-region outage signal yet; core's
  `reconcile_outcomes_total` has no region label.
- It runs in every replica. The controller runs one.

The gauge is a stopgap. The lifecycle state is on the CR, so in the long run the
resource exporter that already reads `Available` (`uni_resource_*`) should count
it, and the dashboard move there.

## Caveats

- Reference maintenance here is easy to underappreciate, but it is central to
  keeping server deletion and dependent-resource blocking semantics correct.
- Provider create retry state is stored on `Server.status.providerCreateFailures`.
  Provider create failures return `ErrYield` (a fixed-interval requeue) until the
  configured attempt cap is reached. At the cap the provisioner returns the core
  `provisioners.Terminal` disposition: the reconciler writes `Errored` and the
  server is looked at again only at the poll slot, instead of looping every yield
  interval on a failure that cannot self-heal. The Warning event fires only when
  the cap is first reached, not on every poll after it. The counter is tested against the
  prospective attempt and clamped to the cap, so it settles at the cap and cannot
  drift on re-reconcile or controller restart (an already-drifted counter heals
  back down on its next pass). Recovery is deliberately out of band: the terminal
  state is sticky until an operator resets `providerCreateFailures`, which re-arms
  the retry on the next reconcile. Changing retry behaviour must preserve these
  invariants.
- The delete-and-retry decision lives in the single `ProviderCreateFailure`
  predicate, shared with the controller watch predicate
  (`pkg/managers/server`) so the trigger and the action cannot drift. It fails
  closed: a rebuild destroys data, so any signal that the server has ever booted
  blocks it. In steady state the main guard is `launchedAt` (mirrored
  from Nova `launched_at`, which Nova sets at first boot and never clears).
  `Server.status.provisionedAt` is a durable, write-once copy of that same Nova
  signal that the retry reset never clears; it closes the one window `launchedAt`
  alone cannot — a launched server whose `launchedAt` is wiped by an in-flight
  retry reset, or a re-reconcile against a flaky provider. A reconciler-owned
  `Available`/Provisioned condition would be unsuitable for this: it is
  re-derived every reconcile and legitimately flips to `Errored`/`Provisioning`
  on a controller restart against a flaky provider — exactly when a rebuild would
  be catastrophic. The post-launch phases are retained as further defence in
  depth so losing any single status field cannot re-arm the rebuild path.
  Existing servers predating the latch backfill it on the next poll once booted
  and are covered by the `launchedAt` backstop until then.
- `Server.status.macAddress` is projected from the provider read, once the
  server reaches `ACTIVE` — see
  [`pkg/providers/internal/openstack`](../../../providers/internal/openstack/README.md).
  It is not recorded at port-create time: that value is the ephemeral Neutron MAC
  for baremetal, which Ironic later rebinds to the real NIC MAC. The retry reset
  deliberately leaves it intact (like `provisionedAt`) so it never flickers to
  unset; a stale value self-heals on the next observation.
- Provider create retries also emit Kubernetes events and structured logs on
  retry start, retry readiness after delete, and retry exhaustion; avoid
  per-reconcile emissions while deletion is still converging.
- The provisioner currently trusts the API not to supply repeated network or
  security-group IDs, even though the code still carries explicit TODOs to
  reject duplicates.

## TODO

- Reject repeated network IDs in server specifications at the API boundary
  rather than relying on provisioner-side reference maintenance to behave
  sensibly.
- Reject repeated security-group IDs in server specifications for the same
  reason.
