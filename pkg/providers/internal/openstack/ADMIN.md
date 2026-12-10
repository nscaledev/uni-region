# OpenStack Provider Administration

`pkg/providers/internal/openstack` provides the driver for OpenStack-backed
regions.

## Initial Setup

An OpenStack cloud may be shared with workloads other than UNI. The region
provider therefore avoids requiring a long-lived full administrator credential
at runtime and supports multiple Unikorn deployments cohabiting on the same
cloud, for example staging and production regions.

Install the required OpenStack policies before registering the region. Follow
the instructions in the
[UNI OpenStack Policy repository][policy-repo].

[policy-repo]: https://github.com/nscaledev/uni-python-unikorn-openstack-policy)

## Configure OpenStack Provider Credentials

Use `hack/openstack/configure` to produce the provider environment consumed by
the region registration step. It accepts the usual OpenStack CLI authentication
inputs: a standard `openrc`, existing `OS_*` variables, or `OS_CLOUD`.

The default `create` mode creates or updates the Keystone domain, project, user,
and role grants used by the region provider.

The prefix names the **Unikorn deployment** (for example `staging` or
`production`), not a region. It becomes the Keystone domain name, and a single
domain hosts every region belonging to that deployment on a given cloud. Because
a cloud is typically shared by several deployments, each cohabiting deployment
must use a distinct, stable prefix or they will share a domain and collide. Run
`configure` once per deployment per cloud, not once per region. Keep the output
in a secret store because it contains the provider user's password.

```bash
provider_env="${TMPDIR:-/tmp}/staging.openstack.env"

hack/openstack/configure \
    --openrc /path/to/admin-openrc \
    --prefix staging \
    --output "${provider_env}"
```

By default, `configure` grants the provider user these roles:

- domain roles: `member`, `load-balancer_member`, and `manager`
- project roles: `member` and `manager`

Set `UNIKORN_OPENSTACK_INCLUDE_LEGACY_MEMBER_ROLE=true` when targeting older
OpenStack deployments where Neutron still requires the `_member_` role. Override
`UNIKORN_OPENSTACK_DOMAIN_ROLES` or `UNIKORN_OPENSTACK_PROJECT_ROLES` only when
the target cloud's policy model has intentionally diverged from the defaults.

If the provider user already exists, `configure` sets it to the supplied or
generated password. Source the existing provider env file, set
`UNIKORN_OPENSTACK_PASSWORD`, or pass `--password` when re-running the script and
the password must stay stable.

When the OpenStack resources are managed elsewhere, use `existing` mode to
validate and re-emit an already supplied provider env file without creating
domains, projects, users, or role grants:

```bash
. "${provider_env}"

hack/openstack/configure \
    --mode existing \
    --output "${provider_env}"
```

The generated file contains the values needed by region registration:

```bash
UNIKORN_OPENSTACK_AUTH_URL=...
UNIKORN_OPENSTACK_DOMAIN_ID=...
UNIKORN_OPENSTACK_PROJECT_ID=...
UNIKORN_OPENSTACK_USER_ID=...
UNIKORN_OPENSTACK_PASSWORD=...
```

It may also include optional selectors such as
`UNIKORN_OPENSTACK_EXTERNAL_NETWORK_ID`, `UNIKORN_OPENSTACK_FLAVOR_ID`, or
`UNIKORN_OPENSTACK_IMAGE_ID` when those values were supplied or discovered.

## Register The Region

For persistent regions, put the credentials from the provider env file in a
password manager and sync them to Kubernetes as a Secret. The Secret referenced
by the `Region` must contain these keys:

```yaml
apiVersion: v1
kind: Secret
metadata:
  namespace: unikorn-region
  name: gb-north-1-openstack-credentials
stringData:
  domain-id: ...
  project-id: ...
  user-id: ...
  password: ...
```

Once that Secret exists, use `hack/openstack/register-region` to create or
update the `Region` resource and reference the Secret by name:

```bash
export UNIKORN_OPENSTACK_AUTH_URL=https://openstack.gb-north-1.unikorn-cloud.org:5000

hack/openstack/register-region \
    --namespace unikorn-region \
    --region-id c7e8492f-c320-4278-8201-48cd38fed38b \
    --display-name gb-north-1 \
    --secret-name gb-north-1-openstack-credentials
```

`register-region` references the existing Kubernetes Secret. It does not write
OpenStack credentials to the cluster by default.

For local or test regions where direct Kubernetes Secret creation is acceptable,
pass `--create-secret` with the provider env file:

```bash
hack/openstack/register-region \
    --provider-env "${provider_env}" \
    --namespace unikorn-region \
    --region-id c7e8492f-c320-4278-8201-48cd38fed38b \
    --display-name gb-north-1 \
    --secret-name gb-north-1-openstack-credentials \
    --create-secret
```

Pass `--organization-id` to restrict the region to a single organization. If it
is omitted, the region is visible to all organizations.

`register-region` also prints `REGION_PROVIDER`, `OPENSTACK_REGION_ID`, and
`TEST_REGION_ID` entries for local test environments. The fixture setup infers
the provider from `TEST_REGION_ID` and uses `REGION_PROVIDER` as a safeguard
against accidentally targeting the wrong kind of Region. If
`UNIKORN_OPENSTACK_FLAVOR_ID` or `UNIKORN_OPENSTACK_IMAGE_ID` are present, it
also prints the matching `TEST_SERVER_FLAVOR_ID` and `TEST_SERVER_IMAGE_ID`
entries used by the server lifecycle tests. Those entries can be ignored for
persistent region setup.

For additional configuration options for individual OpenStack services, consult
the CRD documentation:

```bash
kubectl explain regions.region.unikorn-cloud.org
```

Block storage class inventory is configured on the `Region` itself. The domain
term is `VolumeClass`; for OpenStack those entries map to Cinder volume types
internally. A `VolumeClass` is provider inventory owned by a Region, not a
project-owned resource and not something users create or delete. Operators
provide the user-facing metadata because encryption and QoS/performance limits
are often configured natively on the storage backend and may not be reliably
derivable from Cinder volume type metadata. Operators may also publish
`minimumSizeGiB` and `maximumSizeGiB` independently. Each configured bound must
be a positive whole number of GiB; when both are present, the maximum must be
greater than or equal to the minimum. These are Region configuration metadata,
not values discovered from Cinder. Operators may additionally set
`supportedFlavors.ids` to a unique list of Region Flavor UUIDs. A non-empty list
is a compatibility allowlist for Server attachment; an omitted selector or
omitted/empty IDs prevents Volumes of that class from attaching to Servers but
does not prevent standalone Volume creation. Admission validates UUID shape and
uniqueness but does not check that the Flavors currently exist in the provider.

VolumeClass selection is fail-closed. Only Cinder volume type IDs explicitly
listed in `spec.openstack.blockStorage.volumeClasses.selector.ids` are exported.
Missing `volumeClasses` configuration, a missing selector, or nil/empty IDs
exports no VolumeClasses. Before rolling out a release with these semantics, add
the curated production volume type IDs to every affected production `Region`
resource or its VolumeClass inventory will become empty.

The resulting `Region` shape is equivalent to:

```yaml
apiVersion: region.unikorn-cloud.org/v1alpha1
kind: Region
metadata:
  namespace: unikorn-region
  name: c7e8492f-c320-4278-8201-48cd38fed38b
  labels:
    unikorn-cloud.org/name: gb-north-1
spec:
  provider: openstack
  openstack:
    endpoint: https://openstack.gb-north-1.unikorn-cloud.org:5000
    serviceAccountSecret:
      namespace: unikorn-region
      name: gb-north-1-openstack-credentials
    identity:
      clusterRoles:
      - member
      - load-balancer_member
    blockStorage:
      volumeClasses:
        selector:
          ids:
          - cda67b98-331d-4d4f-911e-b1fd64611b0b
        metadata:
        - id: cda67b98-331d-4d4f-911e-b1fd64611b0b
          supportedFlavors:
            ids:
            - 967b535a-9445-4864-a3f2-518b3a4f21df
          minimumSizeGiB: 10
          maximumSizeGiB: 2048
          media: nvme
          performance:
            maxIOPS: 25000
            maxThroughputMiBps: 500
          encrypted: true
```

### Load Balancer Sizes

Users choose a load balancer size, `small`, `medium` or `large`, and the
`Region` maps each one to an Octavia flavor. Every region offers the same
sizes, so a region that configures any must map all three. Create a flavor
for each size first, for example:

```bash
openstack loadbalancer flavorprofile create --name amphora-4c \
    --provider amphora --flavor-data '{"compute_flavor": "<nova flavor id>"}'
openstack loadbalancer flavor create --name lb-medium \
    --flavorprofile amphora-4c --enable
```

Then add the mapping to the `Region`:

```yaml
spec:
  openstack:
    loadBalancer:
      # Optional, defaults to small.
      defaultSize: small
      flavors:
        small: <octavia flavor id>
        medium: <octavia flavor id>
        large: <octavia flavor id>
```

A new load balancer that requests no size gets `defaultSize`, and that size is
stored on it, so changing the default later does not affect existing load
balancers. Without the block the region offers no sizes: a request for one is
rejected and new load balancers use Octavia's default flavor, as do load
balancers created before sizes existed.

- Deploy the release that understands sizes to every region controller before
  configuring sizes. A load balancer created while the API knows sizes and the
  controller does not is built without the size tag, and the newer controller
  then rebuilds it once, which changes its private VIP.
- Remapping a size to another flavor does not rebuild load balancers already
  built at that size; only new load balancers and later resizes use the new
  flavor.
- Removing the block leaves sized load balancers running, but resizing one, or
  rebuilding one whose Octavia load balancer is gone, fails until the block is
  restored.
- A resize builds a second Octavia load balancer alongside the first, so the
  service project needs room for both until the old one is deleted.

A load balancer created in the rollout window above has a size but an
untagged Octavia load balancer, which the controller treats as one to replace.
To keep it, and its private VIP, tag it with its size before the newer
controller reaches it:

```bash
openstack loadbalancer set --tag size=<spec.size> lb-<load balancer id>
```

This is the only recovery for one created with a `vipAddress`: its address
cannot move to a replacement while the original holds it, so without the tag
it reports a terminal error.

A resize whose replacement Octavia fails to build, for example for lack of
capacity, leaves the original serving and the load balancer reading `error`.
The failed replacement stays, tagged with the new size and in `ERROR`, until
the user changes the size. A load balancer that had no size, including one
from the rollout window above, cannot change back, so to retry the same size
once the cause is fixed, delete the failed replacement and the controller
builds it again at its next poll:

```bash
openstack loadbalancer list --name lb-<load balancer id> --tags size=<spec.size>
openstack loadbalancer delete --cascade <failed replacement id>
```

Rolling the controller back to a release without sizes mid-resize leaves two
Octavia load balancers with the same name, which the older controller reports
as a consistency error until the newer one returns and finishes the resize.
The older controller otherwise ignores sizes and floating IP descriptions.

## Changing A Service Catalog Endpoint

**Changing a service's endpoint in Keystone requires the region controllers to be
restarted.** This applies to moving an existing endpoint — a hostname change, a
TLS cutover, an endpoint migration — and equally to *enabling a new service*, for
example turning on Octavia for a region that did not have it.

The region service authenticates once per credential and keeps the resulting
client, and that client resolves every service endpoint through the catalog it was
handed at login. It does not re-read the catalog when the token refreshes. So
until the process restarts it keeps calling whatever the catalog said when it
started, and a service added afterwards is not in that catalog at all.

The symptom points away from the cause. Compute, network, block storage,
load-balancer or Ironic calls fail against an endpoint the operator has already
changed, or a newly enabled service reports its endpoint as not found, while
Keystone itself is healthy and every other region works. Nothing logs the
staleness, because from the controller's point of view the catalog it holds is the
catalog it was given.

After any catalog change, roll the region deployments:

```shell
kubectl --namespace unikorn-region rollout restart deployment \
    --selector app.kubernetes.io/instance=<release name>
kubectl --namespace unikorn-region rollout status deployment \
    --selector app.kubernetes.io/instance=<release name>
```

The controllers hold their own clients, so every one that talks to the affected
service needs restarting, not just the API. Restarting the whole release is the
simple answer.
