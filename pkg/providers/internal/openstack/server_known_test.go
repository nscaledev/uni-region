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

//nolint:testpackage
package openstack

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestServerKnownNeverForcesAFreshList pins the prefilter's cost: a server the
// kept list does not show is not looked for in a list opened after the call, as
// GetServer does for a create. Forced fresh, every pass of a server waiting on a
// dependency would list the whole project.
func TestServerKnownNeverForcesAFreshList(t *testing.T) {
	t.Parallel()

	nova := newListNova(t, listBody("server-1"), listBody("server-1", "server-2"))
	client := nova.client(t, "user")

	nova.release()

	known, err := client.ServerKnown(t.Context(), namedServer("server-1"))
	require.NoError(t, err)
	require.True(t, known)

	known, err = client.ServerKnown(t.Context(), namedServer("server-2"))
	require.NoError(t, err)
	require.False(t, known, "the kept list does not show server-2, and it is not looked for again")

	require.EqualValues(t, 1, nova.lists.Load(), "reads within the TTL must be answered from the kept list")
}

// TestServerKnownWithNoProjectIsNotKnown pins that a token with no project has
// nothing to keep a list under, and listing on every call is what the prefilter
// exists to avoid.
func TestServerKnownWithNoProjectIsNotKnown(t *testing.T) {
	t.Parallel()

	nova := newListNova(t, listBody("server-1"), listBody("server-1"))
	nova.project = ""
	client := nova.client(t, "user")

	nova.release()

	known, err := client.ServerKnown(t.Context(), namedServer("server-1"))
	require.NoError(t, err)
	require.False(t, known)
	require.Zero(t, nova.lists.Load(), "a client with no project must not list")
}

// TestServerKnownFindsAServerOnceACreateHasReturned pins that a pass right after
// a create does not read a list that predates it: the write retires the kept
// lists, even a failed one, so the next call lists afresh and finds the server.
func TestServerKnownFindsAServerOnceACreateHasReturned(t *testing.T) {
	t.Parallel()

	nova := newListNova(t, listBody(), listBody("server-1"))
	client := nova.client(t, "user")

	nova.release()

	known, err := client.ServerKnown(t.Context(), namedServer("server-1"))
	require.NoError(t, err)
	require.False(t, known)

	clientMethodCall(t, client, "CreateServer")()

	known, err = client.ServerKnown(t.Context(), namedServer("server-1"))
	require.NoError(t, err)
	require.True(t, known)
	require.EqualValues(t, 2, nova.lists.Load())
}

// TestServerKnownReturnsAListError pins that a list that fails is no answer:
// not found would make the provisioner wait on a server Nova may have.
func TestServerKnownReturnsAListError(t *testing.T) {
	t.Parallel()

	nova := newListNova(t, listBody(), listBody())
	client := nova.client(t, "user")

	nova.release()
	nova.server.Close()

	known, err := client.ServerKnown(t.Context(), namedServer("server-1"))
	require.Error(t, err)
	require.False(t, known)
}
