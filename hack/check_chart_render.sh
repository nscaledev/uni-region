#!/usr/bin/env bash
# Copyright 2026 Nscale.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Assertions on the rendered chart. Reads go directly to the API server, so
# every kind read singly needs a get permission, no kind needs watch, and
# Secrets are only ever read. The API server's grace period covers its
# shutdown.
# `make lint` runs this script.
set -euo pipefail

die() { echo "FAIL: $*" >&2; exit 1; }

out=$(helm template test charts/region)

# server_verbs prints the sorted verbs the server role grants on a resource.
server_verbs() {
	resource="$1" yq -r '
		select(.kind == "ClusterRole" and .metadata.name == "test-server") |
		.rules[] |
		select(.resources[] == strenv(resource)) |
		.verbs[]
	' <<<"$out" | sort -u | paste -sd, -
}

# Direct reads require get; list and watch cannot authorize an API-server GET.
for resource in \
	filestorageclasses filestoragedirectoryquotas filestorages filestoragesnapshots \
	identities loadbalancers \
	networks openstackidentities regions securitygroups servers \
	sshcertificateauthorities volumes; do
	[[ "$(server_verbs "$resource")" == *get* ]] || die "expected get on $resource for the server"
done

# No informers are run, so no kind may be watched.
if yq -r '
	select(.kind == "ClusterRole" and .metadata.name == "test-server") |
	.rules[] | select(.verbs[] == "watch") | .resources[]
' <<<"$out" | grep -q .; then
	die "expected no watch verbs for the server"
fi

# Secrets are only ever read, one GET at a time.
[[ "$(server_verbs secrets)" == "get" ]] || die "expected only get on secrets for the server"

# The API server sleeps in preStop so endpoint removal propagates before it
# stops serving. It then drains for 10s (shutdownTimeout in
# cmd/unikorn-region-controller) and serves metrics for up to 35s until a
# final scrape (core's RunWithMetrics). The grace period covers all three,
# or SIGKILL loses the final scrape.
server_spec() {
	yq -r 'select(.kind == "Deployment" and .metadata.name == "test-server") | .spec.template.spec'"$1" <<<"$out"
}
sleep=$(server_spec '.containers[0].lifecycle.preStop.sleep.seconds // 0')
(( sleep > 0 )) || die "expected a preStop sleep on the server"
grace=$(server_spec '.terminationGracePeriodSeconds // 30')
(( grace > sleep + 45 )) || die "expected a termination grace period over $((sleep + 45))s for the server, got ${grace}s"

echo "chart render checks OK"
