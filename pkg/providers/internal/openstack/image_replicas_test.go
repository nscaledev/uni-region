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

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// fakeGlance keeps images in memory and serves the parts of the Glance v2 API
// the image create, get, list and delete paths call.
type fakeGlance struct {
	lock   sync.Mutex
	images map[string]map[string]any
}

func newFakeGlance() http.Handler {
	g := &fakeGlance{images: map[string]map[string]any{}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /images", g.list)
	mux.HandleFunc("POST /images", g.create)
	mux.HandleFunc("POST /images/{id}/import", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("GET /images/{id}", g.get)
	mux.HandleFunc("DELETE /images/{id}", g.delete)

	return mux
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

// TestImageWritesVisibleAcrossReplicas pins that an image created through one
// API replica can be read and deleted through another, and that the deletion
// is seen by the first, each before any image cache refresh.
func TestImageWritesVisibleAcrossReplicas(t *testing.T) {
	t.Parallel()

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

	glance := httptest.NewServer(newFakeGlance())
	t.Cleanup(glance.Close)

	replicaA := newReplica(t, k8s, region, secret, glance.URL)
	replicaB := newReplica(t, k8s, region, secret, glance.URL)

	organizationID := identityids.MustParseOrganizationID("d47ac10b-58cc-4372-a567-0e02b2c3d479")
	organizationIDString := organizationID.String()

	request := &types.Image{
		Name:           "custom",
		OrganizationID: &organizationIDString,
		Architecture:   types.X86_64,
		Virtualization: types.Any,
		OS: types.ImageOS{
			Kernel:  types.Linux,
			Family:  "debian",
			Distro:  "ubuntu",
			Version: "24.04",
		},
	}

	created, err := replicaA.CreateImage(t.Context(), request, "https://images.example.com/custom.raw")
	require.NoError(t, err)

	imageID, err := regionids.ParseImageID(created.ID)
	require.NoError(t, err)

	got, err := replicaB.GetImage(t.Context(), organizationID, imageID)
	require.NoError(t, err)
	require.Equal(t, created.ID, got.ID)

	require.NoError(t, replicaB.DeleteImage(t.Context(), imageID))

	_, err = replicaA.GetImage(t.Context(), organizationID, imageID)
	require.ErrorIs(t, err, coreerrors.ErrResourceNotFound)
}
