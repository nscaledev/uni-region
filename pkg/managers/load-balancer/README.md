# Load Balancer

This package is the controller factory for `LoadBalancer` reconciliation.

It is structurally standard: it wires the `LoadBalancer` watch into the
load-balancer provisioner. A spec change triggers a reconcile so provider state
can converge on the desired load-balancer topology, and polling keeps it there.

## Polling

The controller polls. Octavia moves a load balancer underneath us — member
health, and topology changed out of band — and none of that writes to the CRD,
so no watch can fire for it. Each pass converges the topology from its own
fresh reads; there is no separate observer.

Core decides the next pass from the outcome: a load balancer still moving
(an Octavia `PENDING_*` state, or a mutation this pass made) yields and is read
again in ten seconds; everything else, success and every failure, waits for the
poll slot. Nothing parks, so a load balancer in Octavia `ERROR` is retried once
a poll rather than every ten seconds.

The controller passes `WithTransient(providers.Transient)`, as the server and
volume controllers do: a pass that cannot reach the cloud leaves the condition
as it was. See
[`pkg/providers/internal/openstack`](../../providers/internal/openstack/README.md).

## Cross-Package Context

- [../../provisioners/managers/load-balancer](../../provisioners/managers/load-balancer/README.md)
  documents the resource-specific provision and deprovision behavior
- [../../providers/internal/openstack](../../providers/internal/openstack/README.md)
  documents the OpenStack Octavia implementation that backs real regions
