# Network

`pkg/provisioners/managers/network` provisions cloud networks once the backing
identity/service-principal context is ready.

Distinctive behaviour:

- blocks on parent identity readiness before provider create
- delegates provider delete on deprovision regardless of readiness; the provider
  no-ops idempotently when the identity was never realized, so cleanup is never
  gated on readiness or best-effort recorded status
- skips the provider delete when the identity resource no longer exists, as its
  cloud project went with it; allocation cleanup still runs
- deletes identity-side quota allocation on deprovision for `v2` networks only
- carries explicit `v1` compatibility debt in that allocation cleanup path

This package is where the hidden service-principal edge behind `Network v2`
turns into provider-scoped network creation.

## Region VLAN pool capacity

The network controller reports three gauges on `/metrics` for each OpenStack
Region with a physical network field and explicit VLAN segments:

- `unikorn_region_vlan_pool_size`: VLAN IDs in the Region VLAN pool.
- `unikorn_region_vlan_pool_reserved`: distinct VLAN reservations in that pool.
- `unikorn_region_vlan_pool_unreserved`: Unreserved VLANs in that pool.

The gauges read cached `Region` and `VLANAllocation` resources. They use the
[allocator's pool calculation](../../../providers/allocation/vlan/README.md)
and count each in-pool VLAN reservation once. A missing allocation record
means zero *recorded* reservations; these gauges do not measure Neutron use.
A Region remains in the metrics during deletion until its resource is gone.

Each gauge has `region_id` (the Region resource name) and `region_name` (its
display name). It does not set `namespace`; the scrape target supplies that
label. It has no VLAN ID or network ID label. If either cache read fails, none
of these gauges emit a series for that collection instead of reporting zero.

## TODO

- Remove the `v1` compatibility branch in deprovision once legacy networks no
  longer need to coexist with discrete `v2` allocation cleanup.
