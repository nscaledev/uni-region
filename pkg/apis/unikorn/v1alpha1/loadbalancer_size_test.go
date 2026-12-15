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

package v1alpha1_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	structuraldefaulting "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Every region offers the same sizes, so a region that configures any must
// map them all.
func TestRegionLoadBalancerSchema(t *testing.T) {
	t.Parallel()

	schema := crdSchema(t, regionCRDFile)

	loadBalancer := requireSchemaProperty(t, schema, "spec", "openstack", "loadBalancer")
	require.Equal(t, []string{"flavors"}, loadBalancer.Required)

	flavors := requireSchemaProperty(t, loadBalancer, "flavors")
	require.ElementsMatch(t, []string{"small", "medium", "large"}, flavors.Required)

	defaultSize := requireSchemaProperty(t, loadBalancer, "defaultSize")
	require.NotNil(t, defaultSize.Default)
	require.JSONEq(t, `"small"`, string(defaultSize.Default.Raw))
}

func TestRegionLoadBalancerValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		mutate   func(loadBalancer, flavors map[string]any)
		expected bool
	}{
		{name: "complete", expected: true},
		{name: "default size", mutate: func(lb, _ map[string]any) { lb["defaultSize"] = "large" }, expected: true},
		{name: "unknown default size", mutate: func(lb, _ map[string]any) { lb["defaultSize"] = "huge" }},
		{name: "missing flavors", mutate: func(lb, _ map[string]any) { delete(lb, "flavors") }},
		{name: "missing size", mutate: func(_, flavors map[string]any) { delete(flavors, "medium") }},
		{name: "empty flavor ID", mutate: func(_, flavors map[string]any) { flavors["large"] = "" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			flavors := map[string]any{
				"small":  "small-flavor",
				"medium": "medium-flavor",
				"large":  "large-flavor",
			}

			loadBalancer := map[string]any{"flavors": flavors}
			if tc.mutate != nil {
				tc.mutate(loadBalancer, flavors)
			}

			valid := newCRDValidator(t, regionCRDFile).validatesUnstructured(t, regionWithLoadBalancer(loadBalancer))
			require.Equal(t, tc.expected, valid)
		})
	}
}

func TestRegionLoadBalancerDefaultSize(t *testing.T) {
	t.Parallel()

	resource := regionWithLoadBalancer(map[string]any{
		"flavors": map[string]any{
			"small":  "small-flavor",
			"medium": "medium-flavor",
			"large":  "large-flavor",
		},
	})

	structuraldefaulting.Default(resource, newCRDValidator(t, regionCRDFile).structural)

	size, found, err := unstructured.NestedString(resource, "spec", "openstack", "loadBalancer", "defaultSize")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "small", size)
}

func regionWithLoadBalancer(loadBalancer map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "region.unikorn-cloud.org/v1alpha1",
		"kind":       "Region",
		"metadata": map[string]any{
			"name":      "region",
			"namespace": "default",
		},
		"spec": map[string]any{
			"provider": "openstack",
			"openstack": map[string]any{
				"endpoint": "https://openstack.example.com:5000",
				"serviceAccountSecret": map[string]any{
					"name":      "credentials",
					"namespace": "default",
				},
				"loadBalancer": loadBalancer,
			},
		},
	}
}
