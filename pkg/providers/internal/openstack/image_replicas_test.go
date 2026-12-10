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

package openstack_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	identityids "github.com/unikorn-cloud/identity/pkg/ids"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	regionids "github.com/unikorn-cloud/region/pkg/ids"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack"
	"github.com/unikorn-cloud/region/pkg/providers/types"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// fakeGlance keeps images in memory and serves the parts of the Glance v2 API
// the image create, get, list and delete paths call, counting requests by
// route so a test can pin how many each provider operation makes.
type fakeGlance struct {
	http.Handler

	lock     sync.Mutex
	images   map[string]map[string]any
	requests map[string]int
}

func newFakeGlance() *fakeGlance {
	g := &fakeGlance{
		images:   map[string]map[string]any{},
		requests: map[string]int{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /images", g.list)
	mux.HandleFunc("POST /images", g.create)
	mux.HandleFunc("POST /images/{id}/import", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("GET /images/{id}", g.get)
	mux.HandleFunc("DELETE /images/{id}", g.delete)

	g.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.lock.Lock()
		g.requests[r.Method+" "+r.URL.Path]++
		g.lock.Unlock()

		mux.ServeHTTP(w, r)
	})

	return g
}

// requestsSince returns the requests, by method and path, made since the
// given snapshot of requestCounts.
func (g *fakeGlance) requestsSince(before map[string]int) map[string]int {
	since := map[string]int{}

	for route, count := range g.requestCounts() {
		if count -= before[route]; count != 0 {
			since[route] = count
		}
	}

	return since
}

func (g *fakeGlance) requestCounts() map[string]int {
	g.lock.Lock()
	defer g.lock.Unlock()

	return maps.Clone(g.requests)
}

func (g *fakeGlance) list(w http.ResponseWriter, _ *http.Request) {
	g.lock.Lock()
	defer g.lock.Unlock()

	list := make([]map[string]any, 0, len(g.images))
	for _, image := range g.images {
		list = append(list, image)
	}

	writeJSON(w, http.StatusOK, map[string]any{"images": list})
}

func (g *fakeGlance) create(w http.ResponseWriter, r *http.Request) {
	g.lock.Lock()
	defer g.lock.Unlock()

	image := map[string]any{}
	if err := json.NewDecoder(r.Body).Decode(&image); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	id := string(uuid.NewUUID())
	image["id"] = id
	image["status"] = "queued"
	g.images[id] = image

	writeJSON(w, http.StatusCreated, image)
}

func (g *fakeGlance) get(w http.ResponseWriter, r *http.Request) {
	g.lock.Lock()
	defer g.lock.Unlock()

	image, ok := g.images[r.PathValue("id")]
	if !ok {
		http.NotFound(w, r)
		return
	}

	writeJSON(w, http.StatusOK, image)
}

func (g *fakeGlance) delete(w http.ResponseWriter, r *http.Request) {
	g.lock.Lock()
	defer g.lock.Unlock()

	id := r.PathValue("id")
	if _, ok := g.images[id]; !ok {
		http.NotFound(w, r)
		return
	}

	delete(g.images, id)
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// newReplica builds a provider as one API server replica would, with its own
// image cache, against the shared Glance.
func newReplica(t *testing.T, k8s client.Client, region *unikornv1.Region, secret *corev1.Secret, glanceURL string) *openstack.Provider {
	t.Helper()

	imageClient := openstack.NewTestImageClient(glanceURL+"/", nil)

	p, err := openstack.NewTestProviderWithImageClient(t.Context(), k8s, region, secret, imageClient)
	require.NoError(t, err)

	return p
}

// newReplicas builds n API server replicas, each with its own image cache,
// against one fake Glance.
func newReplicas(t *testing.T, n int) (*fakeGlance, []*openstack.Provider) {
	t.Helper()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "openstack"},
		Data:       map[string][]byte{"password": []byte("secret")},
	}

	region := regionFixture()
	region.Namespace = "default"
	region.Name = "region"
	region.Spec.Openstack.ServiceAccountSecret = &unikornv1.NamespacedObject{
		Namespace: secret.Namespace,
		Name:      secret.Name,
	}

	k8s := getClient(t, []client.Object{region.DeepCopy(), secret.DeepCopy()})

	glance := newFakeGlance()
	glanceServer := httptest.NewServer(glance)
	t.Cleanup(glanceServer.Close)

	replicas := make([]*openstack.Provider, n)
	for i := range replicas {
		replicas[i] = newReplica(t, k8s, region, secret, glanceServer.URL)
	}

	return glance, replicas
}

// customImage is an image create request owned by organizationID, or global
// when that is nil.
func customImage(organizationID *string) *types.Image {
	return &types.Image{
		Name:           "custom",
		OrganizationID: organizationID,
		Architecture:   types.X86_64,
		Virtualization: types.Any,
		OS: types.ImageOS{
			Kernel:  types.Linux,
			Family:  "debian",
			Distro:  "ubuntu",
			Version: "24.04",
		},
	}
}

const customImageURI = "https://images.example.com/custom.raw"

// TestImageWritesVisibleAcrossReplicas pins that an image created through one
// API replica can be read and deleted through another, and that the deletion
// is seen by the first, each before any image cache refresh. It also pins the
// Glance request budget: listing makes no request once the cache is warm, a
// get makes one read, and a delete makes one read and one delete.
func TestImageWritesVisibleAcrossReplicas(t *testing.T) {
	t.Parallel()

	glance, replicas := newReplicas(t, 2)
	replicaA, replicaB := replicas[0], replicas[1]

	// Warmup lists once per replica; listing afterwards is served by the cache.
	require.Equal(t, map[string]int{"GET /images": 2}, glance.requestCounts())

	query, err := replicaA.QueryImages()
	require.NoError(t, err)

	before := glance.requestCounts()
	_, err = query.List(t.Context())
	require.NoError(t, err)
	require.Empty(t, glance.requestsSince(before))

	organizationID := identityids.MustParseOrganizationID("d47ac10b-58cc-4372-a567-0e02b2c3d479")

	created, err := replicaA.CreateImage(t.Context(), customImage(ptr.To(organizationID.String())), customImageURI)
	require.NoError(t, err)

	imageID, err := regionids.ParseImageID(created.ID)
	require.NoError(t, err)

	imagePath := "/images/" + created.ID

	before = glance.requestCounts()
	got, err := replicaB.GetImage(t.Context(), organizationID, imageID)
	require.NoError(t, err)
	require.Equal(t, created.ID, got.ID)
	require.Equal(t, map[string]int{"GET " + imagePath: 1}, glance.requestsSince(before))

	before = glance.requestCounts()
	err = replicaB.DeleteImage(t.Context(), organizationID, imageID)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"GET " + imagePath: 1, "DELETE " + imagePath: 1}, glance.requestsSince(before))

	_, err = replicaA.GetImage(t.Context(), organizationID, imageID)
	require.ErrorIs(t, err, coreerrors.ErrResourceNotFound)
}

// TestDeleteImageRequiresOwnership pins that deleting an image owned by
// another organization, or by none, fails as not found after its one Glance
// read and without a Glance DELETE, leaving the image for its owner to delete.
func TestDeleteImageRequiresOwnership(t *testing.T) {
	t.Parallel()

	owner := identityids.MustParseOrganizationID("d47ac10b-58cc-4372-a567-0e02b2c3d479")
	other := identityids.MustParseOrganizationID("e58bd21c-69dd-4483-b678-1f13c3d4e580")

	cases := []struct {
		name    string
		ownerID *string
	}{
		{name: "owned by another organization", ownerID: ptr.To(owner.String())},
		{name: "global", ownerID: nil},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			glance, replicas := newReplicas(t, 1)
			replica := replicas[0]

			created, err := replica.CreateImage(t.Context(), customImage(c.ownerID), customImageURI)
			require.NoError(t, err)

			imageID, err := regionids.ParseImageID(created.ID)
			require.NoError(t, err)

			imagePath := "/images/" + created.ID

			before := glance.requestCounts()
			err = replica.DeleteImage(t.Context(), other, imageID)
			require.ErrorIs(t, err, coreerrors.ErrResourceNotFound)
			require.Equal(t, map[string]int{"GET " + imagePath: 1}, glance.requestsSince(before))

			if c.ownerID == nil {
				// A global image has no owner to delete it; it stays visible.
				_, err = replica.GetImage(t.Context(), other, imageID)
				require.NoError(t, err)

				return
			}

			before = glance.requestCounts()
			err = replica.DeleteImage(t.Context(), owner, imageID)
			require.NoError(t, err)
			require.Equal(t, map[string]int{"GET " + imagePath: 1, "DELETE " + imagePath: 1}, glance.requestsSince(before))

			_, err = replica.GetImage(t.Context(), owner, imageID)
			require.ErrorIs(t, err, coreerrors.ErrResourceNotFound)
		})
	}
}
