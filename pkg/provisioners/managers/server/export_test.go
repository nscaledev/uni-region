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

package server

import (
	"context"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/providers"
	"github.com/unikorn-cloud/region/pkg/providers/types"
	"github.com/unikorn-cloud/region/pkg/provisioners/internal/base"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ClassifyDependencyForTest exposes the dependency-gate classification (the
// classifyDependency arm) for unit testing. The receiver is unused by it.
func ClassifyDependencyForTest(cli client.Client, resource unikornv1core.ManagableResourceInterface) error {
	return (&Provisioner{}).classifyDependency(cli, resource)
}

// BlockUntilResourceReadyForTest exposes blockUntilResourceReady (the fetch +
// NotFound-is-terminal arm) for unit testing.
func BlockUntilResourceReadyForTest(ctx context.Context, server *unikornv1.Server, cli client.Client, id string, resource unikornv1core.ManagableResourceInterface) error {
	return (&Provisioner{server: server}).blockUntilResourceReady(ctx, cli, id, resource)
}

// CheckCreatePreconditionsForTest exposes checkCreatePreconditions so the
// provider-create-gate arm can be asserted directly. Reaching it through
// Provision would require a provider and an identity that are irrelevant to the
// gate decision.
func CheckCreatePreconditionsForTest(ctx context.Context, server *unikornv1.Server, cli client.Client, provider types.Provider, identity *unikornv1.Identity) error {
	return (&Provisioner{server: server}).checkCreatePreconditions(ctx, cli, provider, identity)
}

func CloudInitPrefixesForTest() map[string]string {
	prefixes := map[string]string{}

	for _, p := range cloudInitPrefixes() {
		prefixes[p.prefix] = p.contentType
	}

	return prefixes
}

func DetectContentTypeForTest(userData []byte) string {
	return detectContentType(userData)
}

func ServerCreateOptionsForTest(ctx context.Context, server *unikornv1.Server, cli client.Client) (*types.ServerCreateOptions, error) {
	provisioner := &Provisioner{
		server:  server,
		options: NewOptions(),
	}

	return provisioner.serverCreateOptions(ctx, cli)
}

func NewForTest(server *unikornv1.Server, providers providers.Providers, options *Options, recorders ...record.EventRecorder) *Provisioner {
	if options == nil {
		options = NewOptions()
	}

	provisioner := &Provisioner{
		server:  server,
		options: options,
		Base: base.Base{
			Providers: providers,
		},
	}

	if len(recorders) > 0 {
		provisioner.recorder = recorders[0]
	}

	return provisioner
}

// EmitTransitions exercises the diff a pass makes between the status it read and
// the status it wrote.
func EmitTransitions(ctx context.Context, p *Provisioner, scheme *runtime.Scheme, before *unikornv1.Server, provider types.Provider) {
	p.emitTransitions(ctx, scheme, before, provider)
}

func ClearResourceReferencesForTest(ctx context.Context, cli client.Client, resources client.ObjectList, options *client.ListOptions, reference string) error {
	return clearResourceReferences(ctx, cli, resources, options, reference)
}

func AcquireDeleteSlotForTest(o *Options) (func(), bool) {
	return o.acquireDeleteSlot()
}
