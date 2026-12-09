# UNI Region VLAN pool capacity

The [central dashboard](https://observability-grafana.nscale.teleport.sh/d/uni-vlan-pool-overview)
shows current capacity. Its colours do not show whether an alert is firing.

## Low headroom or exhaustion

1. Read the environment, cluster, namespace, Region ID, and unallocated count
   from the alert. Filter the dashboard by cluster and Region. Read the total,
   allocated, and unallocated counts and the unallocated percentage. At zero,
   new UNI-managed customer networks will fail to get a VLAN.
2. If networks are unused, delete them through their normal lifecycle. Check
   that UNI releases their VLAN allocations after provider deletion. Do not
   delete allocation entries by hand. A failed Neutron deletion can retain a
   VLAN allocation to prevent VLAN reuse. Reconciliation may consume freed
   VLANs immediately. Treat cleanup as temporary relief, not a capacity increase.
3. Before adding capacity, agree on a UNI-dedicated VLAN range with FrontEnd
   Networking and the OpenStack owner. Require confirmation that the network
   team provisioned the VLANs on the required switches. Require confirmation
   that Neutron is configured to accept the range. Obtain change approval before
   applying the UNI Region update. You can prepare a PR while these steps are
   pending. Do not merge or manually apply the UNI change until they are complete.
4. Update the UNI Region through the approved change path. VLAN IDs end at
   4094. Do not remove IDs that networks still use.

   Check that each range has `startId <= endId`. A reversed range reports
   4,094 IDs even when the Region was not intended to use them all.

   Confirm the approved Region update reached the live cluster, then restart
   the UNI Region network controller. The controller does not refresh its VLAN
   range from a Region change without a restart. The restart affects the
   controller for all Regions in the cluster. Use the affected cluster context
   and wait for the rollout:

   ```sh
   kubectl --context "<cluster-context>" -n unikorn-region \
     rollout restart deployment/unikorn-region-network-controller
   kubectl --context "<cluster-context>" -n unikorn-region \
     rollout status deployment/unikorn-region-network-controller --timeout=5m
   ```

5. Check the dashboard. Confirm that the alert clears. Confirm that the
   running allocator can use the new range. If approved, test provisioning
   through UNI. Check that the allocation uses the added range. A test that
   uses an old VLAN does not verify the new range. Do not treat a larger
   dashboard pool as proof that the allocator or network path works.

## Capacity feed missing

This warning fires if the whole environment has no `size` samples or no
`unreserved` samples for 10 minutes. It does not mean the pool has zero
unallocated VLAN IDs. It cannot identify one missing Region.

1. Check central Mimir for recent `unikorn_region_vlan_pool_size` and
   `unikorn_region_vlan_pool_unreserved` samples. Match the alert's cluster
   and environment labels.
2. Check the UNI network-controller metrics target and the OTel collection
   path. Escalate a wider collection outage to the observability team.
3. When samples return, check each expected Region on the dashboard. Confirm
   that the warning clears. Investigate an absent Region separately: one
   missing Region does not trigger this warning.

These metrics count UNI VLAN allocations within the configured pool. They do
not measure VLANs used directly in Neutron.
