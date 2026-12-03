# Volume

This package is the controller factory for `Volume` reconciliation.

It registers watches for Region `Volume` generation changes and Server Volume
intent, loads the Region scheme and provider registry, and delegates lifecycle behavior to
[`pkg/provisioners/managers/volume`](../../provisioners/managers/volume/README.md).
The shared core reconciler owns finalizer and lifecycle-condition handling. A
provider yield schedules fixed-delay polling and retains
`Available=False/Provisioning`; provider success marks the Volume provisioned,
while a typed terminal provider error records its safe `Available=False`
reason/message without continued polling. Kubernetes increments generation when
marking a resource for deletion, so the generation predicate also enqueues
deprovisioning.

The Server handler never claims a Volume; this controller does. It indexes
Servers by the Volumes they ask for (spec) or hold a status row for, with a
controller-runtime field index read from the cache, so finding a Volume's askers
costs no API call. A Server create or spec change enqueues every Volume in both
the old and new attachment sets. A Server deletion transition also enqueues its
requested Volumes.

Before provider attachment, each Volume reconciliation places its canonical
resource reference on the Server. Those references keep a deleting Server
available while the Volume controllers actively detach provider attachments.
After detachment, each controller removes only its own reference before
releasing its claim.

`VolumeStatus.ProvisionedAt` records the first successful discovery of backing
storage. Later generation events continue reconciliation, but a missing
backing volume is never recreated under the same Region Volume ID. Provider loss
is reported through `Healthy` by the pass that observed it.

## Polling

The controller polls. Cinder moves a volume underneath us — size, attachment
state, and the `error` family — and none of that writes to the CRD, so no watch
can fire for it. Each pass observes from its own fresh read; there is no separate
observer.

Core decides the next pass from the outcome: a volume still moving yields and
is read again in ten seconds; everything else, success and every failure,
waits for the poll slot. Nothing parks, so a volume whose backing storage has
gone keeps reporting it until it is replaced. Cinder's error family, a bare
`error` included, is a recheck: reported, and read again at the next poll. A
bare `error` is not treated as a failed create because, once the controller has
restarted, a failed create cannot be told from a working volume gone to `error`
(`ProvisionedAt` stamps on first sight), and the second may hold data an
operator can recover; telling its owner to replace it would lose that data.

The controller passes `WithTransient(providers.Transient)`, as the server
controller does: a pass that cannot reach the cloud leaves the condition as it
was. See
[`pkg/providers/internal/openstack`](../../providers/internal/openstack/README.md).
