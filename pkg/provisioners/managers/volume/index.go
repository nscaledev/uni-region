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

package volume

import (
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ServerVolumeIndex is the Server field index the controller finds a Volume's
// askers by. See the README's Claims section.
const ServerVolumeIndex = "volumes.region.unikorn-cloud.org/id"

// ServerVolumeIndexFunc indexes a Server by every Volume it asks for in spec
// and every Volume it has a status row for. The second lets the Volume's pass
// find a row left by a Server that stopped asking.
func ServerVolumeIndexFunc(object client.Object) []string {
	server, ok := object.(*unikornv1.Server)
	if !ok {
		return nil
	}

	ids := make([]string, 0, len(server.Spec.Volumes)+len(server.Status.Volumes))
	seen := map[string]struct{}{}

	add := func(id string) {
		if _, ok := seen[id]; ok {
			return
		}

		seen[id] = struct{}{}

		ids = append(ids, id)
	}

	for i := range server.Spec.Volumes {
		add(server.Spec.Volumes[i].ID)
	}

	for i := range server.Status.Volumes {
		add(server.Status.Volumes[i].ID)
	}

	return ids
}
