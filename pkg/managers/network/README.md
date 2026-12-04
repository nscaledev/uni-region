# Network

This package is the controller factory for `Network` reconciliation.

It is structurally standard and delegates the interesting work to
[`pkg/provisioners/managers/network`](../../provisioners/managers/network/README.md).

During setup, this factory prepares the cache to read `Region` and
`VLANAllocation` resources. These cache informers start when the controller
starts. The network controller uses the cached data to report Region VLAN pool
metrics. These reads do not trigger reconciliation or change a VLAN
reservation.
