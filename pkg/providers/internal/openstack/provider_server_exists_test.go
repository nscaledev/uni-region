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
	"time"

	"github.com/stretchr/testify/require"

	coreclient "github.com/unikorn-cloud/core/pkg/client"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// novaProvider is a Provider whose service principal logs in to the nova.
func novaProvider(t *testing.T, nova *listNova) (*Provider, *unikornv1.Identity) {
	t.Helper()

	scheme, err := coreclient.NewScheme(unikornv1.AddToScheme)
	require.NoError(t, err)

	openstackIdentity := &unikornv1.OpenstackIdentity{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "identity"},
		Spec: unikornv1.OpenstackIdentitySpec{
			UserID:    ptr.To("user"),
			Password:  ptr.To("password"),
			ProjectID: ptr.To(nova.project),
		},
	}

	region := &unikornv1.Region{
		Spec: unikornv1.RegionSpec{
			Openstack: &unikornv1.RegionOpenstackSpec{Endpoint: nova.server.URL + "/v3/"},
		},
	}

	provider := NewTestProvider(fake.NewClientBuilder().WithScheme(scheme).WithObjects(openstackIdentity).Build(), region)

	return provider, &unikornv1.Identity{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "identity"}}
}

// TestServerExistsIsAFreshReadThatRetiresNothing pins the volume handover's
// lookup. Not found comes only from a list opened after the call, so a server
// the kept list misses is looked for again; and it must not retire the project's
// lists, as UpdateServerState does, or every handover check would cost a list for
// every reader of the project.
func TestServerExistsIsAFreshReadThatRetiresNothing(t *testing.T) {
	t.Parallel()

	nova := newListNova(t, listBody("server-1"), listBody("server-1", "server-2"))
	provider, identity := novaProvider(t, nova)

	nova.release()

	// Fills the kept list, which does not show server-2.
	known, err := provider.ServerKnown(t.Context(), identity, namedServer("server-2"))
	require.NoError(t, err)
	require.False(t, known)

	before := projectNotBefore(nova.project)

	exists, err := provider.ServerExists(t.Context(), identity, namedServer("server-2"))
	require.NoError(t, err)
	require.True(t, exists, "a server missing from the kept list is looked for in a fresh one")

	exists, err = provider.ServerExists(t.Context(), identity, namedServer("missing"))
	require.NoError(t, err)
	require.False(t, exists)

	require.Equal(t, before, projectNotBefore(nova.project), "the reads must not have retired the project's lists")
}

// projectNotBefore is the line no list of the project may be opened before and
// still answer.
func projectNotBefore(projectID string) time.Time {
	p := serverLists.project(projectID)

	p.lock.Lock()
	defer p.lock.Unlock()

	return p.notBefore
}

// TestServerExistsReturnsAnUnclearRead pins that a read that fails is an error:
// false would move a claim off a server Nova may have.
func TestServerExistsReturnsAnUnclearRead(t *testing.T) {
	t.Parallel()

	// Logs in, then answers every list with a body that is not one.
	nova := newListNova(t, "{", "{")
	provider, identity := novaProvider(t, nova)

	nova.release()

	exists, err := provider.ServerExists(t.Context(), identity, namedServer("server-1"))
	require.Error(t, err)
	require.False(t, exists)
}
