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
	"maps"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/stretchr/testify/require"

	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/providers/internal/openstack"
	"github.com/unikorn-cloud/region/pkg/providers/types"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

//nolint:gochecknoglobals
var bootProperties = []string{
	"hw_architecture",
	"hw_cdrom_bus",
	"hw_disk_bus",
	"hw_firmware_type",
	"hw_machine_type",
	"hw_scsi_model",
}

// snapshotProperties returns the properties a Nova snapshot of a server booted
// from source ends up with: Nova copies the source image's properties, then
// applies the metadata in the create image request on top.
func snapshotProperties(source, requested map[string]string) map[string]any {
	properties := make(map[string]any, len(source)+len(requested))

	for k, v := range source {
		properties[k] = v
	}

	for k, v := range requested {
		properties[k] = v
	}

	return properties
}

func TestSnapshotKeepsSourceBootProperties(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name                 string
		source               map[string]string
		expectedArchitecture types.Architecture
	}{
		{
			name: "x86_64 image booted on the default machine type with an IDE cdrom",
			source: map[string]string{
				"hw_cdrom_bus": "ide",
			},
			expectedArchitecture: types.X86_64,
		},
		{
			name: "aarch64 image that sets only hw_architecture",
			source: map[string]string{
				"hw_architecture": "aarch64",
			},
			expectedArchitecture: types.Aarch64,
		},
		{
			name: "image uploaded through Region",
			source: map[string]string{
				"architecture":     "x86_64",
				"hw_disk_bus":      "scsi",
				"hw_firmware_type": "uefi",
				"hw_machine_type":  "q35",
				"hw_scsi_model":    "virtio-scsi",
			},
			expectedArchitecture: types.X86_64,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			region := architectureRegion(nil, nil)

			sourceProperties := make(map[string]any, len(tc.source))
			for k, v := range tc.source {
				sourceProperties[k] = v
			}

			source, err := openstack.ConvertImageForRegion(&images.Image{
				ID:         "source-image",
				Properties: sourceProperties,
			}, region)
			require.NoError(t, err)

			organizationID := "organization-id"

			source.Name = "snapshot"
			source.OrganizationID = &organizationID
			source.Tags = map[string]string{"source": "snapshot"}

			identity := &unikornv1.Identity{
				ObjectMeta: metav1.ObjectMeta{Name: "identity-id"},
			}

			requested, err := openstack.SnapshotImageMetadata(source, identity)
			require.NoError(t, err)

			properties := snapshotProperties(tc.source, requested)

			for _, key := range bootProperties {
				expected, ok := tc.source[key]
				if !ok {
					require.NotContains(t, properties, key)

					continue
				}

				require.Equal(t, expected, properties[key], key)
			}

			snapshot, err := openstack.ConvertImageForRegion(&images.Image{
				ID:         "snapshot-image",
				Properties: properties,
			}, region)
			require.NoError(t, err)

			require.Equal(t, tc.expectedArchitecture, snapshot.Architecture)
			require.Equal(t, &organizationID, snapshot.OrganizationID)
			require.Equal(t, "identity-id", snapshot.IdentityID)
			require.Equal(t, source.Tags, snapshot.Tags)
		})
	}
}

func TestUploadedImageGetsBootProperties(t *testing.T) {
	t.Parallel()

	cases := []struct {
		architecture types.Architecture
		machineType  string
	}{
		{architecture: types.X86_64, machineType: "q35"},
		{architecture: types.Aarch64, machineType: "virt"},
	}

	for _, tc := range cases {
		t.Run(string(tc.architecture), func(t *testing.T) {
			t.Parallel()

			properties, err := openstack.CreateImageMetadata(&types.Image{
				Name:         "uploaded",
				Architecture: tc.architecture,
			})
			require.NoError(t, err)

			expected := map[string]string{
				"architecture":     string(tc.architecture),
				"hw_disk_bus":      "scsi",
				"hw_firmware_type": "uefi",
				"hw_machine_type":  tc.machineType,
				"hw_scsi_model":    "virtio-scsi",
			}

			actual := maps.Clone(properties)
			maps.DeleteFunc(actual, func(k, _ string) bool {
				_, ok := expected[k]

				return !ok
			})

			require.Equal(t, expected, actual)
		})
	}
}
