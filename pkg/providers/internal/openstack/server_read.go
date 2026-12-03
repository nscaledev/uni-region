/*
Copyright 2026 Nscale.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package openstack

import (
	"context"
	"time"

	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"

	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
)

// serverLists keeps each project's Nova servers.  One reader per project,
// shared across credentials: a pinned server is created with the Region admin
// credential and read with the service principal's, both scoped to one
// project, and both see the same rows.  See the README's Kept Lists section.
//
//nolint:gochecknoglobals
var serverLists = newKeptLists[servers.Server]("server list")

// RetireServerLists stops every server list of the project opened before now
// answering a later read.  Deferred by the Nova server mutations, so it runs
// once the request has returned, whether or not it succeeded: a failed request
// may still have been acted on.
func (c *ComputeClient) RetireServerLists() {
	serverLists.retire(c.projectID)
}

// serverNamed matches the Nova server a Region server is provisioned as.
func serverNamed(server *unikornv1.Server) func(*servers.Server) bool {
	name := server.Labels[coreconstants.NameLabel]

	return func(x *servers.Server) bool {
		return x.Name == name
	}
}

// ServerKnown reports whether the project has the server, from the list GetServer
// reads through, if one opened within keptListTTL is kept: it never forces a
// fresh list the way a not-found GetServer does.  A write that has returned
// retires the lists, so a server just created is found by the next call.  A
// token with no project keeps nothing, and listing on every call is what this
// avoids, so it is not known.  See the README's Kept Lists section.
func (c *ComputeClient) ServerKnown(ctx context.Context, server *unikornv1.Server) (bool, error) {
	if c.projectID == "" {
		return false, nil
	}

	kept, err := serverLists.since(ctx, c.projectID, "", time.Now().Add(-keptListTTL), c.ListServers)
	if err != nil {
		return false, err
	}

	return kept.index(serverNamed(server)) >= 0, nil
}
