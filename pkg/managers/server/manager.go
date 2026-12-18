/*
Copyright 2024-2025 the Unikorn Authors.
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

	"go.opentelemetry.io/otel"

	coreclient "github.com/unikorn-cloud/core/pkg/client"
	coremanager "github.com/unikorn-cloud/core/pkg/manager"
	"github.com/unikorn-cloud/core/pkg/manager/options"
	"github.com/unikorn-cloud/core/pkg/util"
	unikornv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	"github.com/unikorn-cloud/region/pkg/managers"
	"github.com/unikorn-cloud/region/pkg/providers"
	"github.com/unikorn-cloud/region/pkg/provisioners/managers/server"

	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// Factory provides methods that can build a type specific controller.
type Factory struct {
	managers.ProvidersInit

	// options is retained so Initialize can attach the metrics, which cannot
	// be built until OpenTelemetry is up.
	options *server.Options
}

var _ interface {
	coremanager.ControllerFactory
	coremanager.ControllerInitializer
} = &Factory{}

// Metadata returns the application, version and revision.
func (*Factory) Metadata() util.ServiceDescriptor {
	return constants.ServiceDescriptor()
}

// Options returns any options to be added to the CLI flags and passed to the reconciler.
func (f *Factory) Options() coremanager.ControllerOptions {
	f.options = server.NewOptions()

	return f.options
}

// Initialize builds the provider cache and the lifecycle metrics.  core sets
// OpenTelemetry up before calling this, and not before Options, which is why
// the instruments are attached here rather than constructed with the options.
func (f *Factory) Initialize(ctx context.Context, manager manager.Manager, options *options.Options) error {
	// core builds the controller from these options after this returns.
	options.MaxConcurrentReconciles = f.options.SetConcurrency(ctx, options.MaxConcurrentReconciles)

	if err := f.ProvidersInit.Initialize(ctx, manager, options); err != nil {
		return err
	}

	meter := otel.GetMeterProvider().Meter(constants.Application)

	metrics, err := server.NewMetrics(meter)
	if err != nil {
		return err
	}

	f.options.SetMetrics(metrics)

	// The state gauge reads regions, which nothing else here watches.  Start
	// their informer with the cache, so a scrape never waits for one to sync.
	if _, err := manager.GetCache().GetInformer(ctx, &unikornv1.Region{}); err != nil {
		return err
	}

	if err := server.RegisterStateGauge(meter, manager.GetCache(), options.Namespace); err != nil {
		return err
	}

	return nil
}

// Reconciler returns a new reconciler instance.
func (f *Factory) Reconciler(options *options.Options, controllerOptions coremanager.ControllerOptions, manager manager.Manager) reconcile.Reconciler {
	// Nova moves a server underneath us -- power state, health, and the image
	// reference on a rebuild -- and none of that writes to the CRD, so no watch
	// fires.  A pass that cannot reach the cloud leaves the condition alone.
	// See the README.
	return coremanager.NewReconciler(options, controllerOptions, manager, f.ProvisionerCreate(server.New), coremanager.WithPolling(), coremanager.WithTransient(providers.Transient))
}

func providerCreateFailureUpdate(e event.TypedUpdateEvent[*unikornv1.Server]) bool {
	if e.ObjectOld == nil || e.ObjectNew == nil {
		return false
	}

	return !server.ProviderCreateFailure(e.ObjectOld) && server.ProviderCreateFailure(e.ObjectNew)
}

// RegisterWatches adds any watches that would trigger a reconcile.
func (*Factory) RegisterWatches(manager manager.Manager, controller controller.Controller) error {
	// Any changes to the server spec, trigger a reconcile.
	serverPredicate := predicate.Or(
		predicate.TypedGenerationChangedPredicate[*unikornv1.Server]{},
		predicate.TypedFuncs[*unikornv1.Server]{
			UpdateFunc: providerCreateFailureUpdate,
		},
	)

	if err := controller.Watch(source.Kind(manager.GetCache(), &unikornv1.Server{}, &handler.TypedEnqueueRequestForObject[*unikornv1.Server]{}, serverPredicate)); err != nil {
		return err
	}

	return nil
}

// Schemes allows controllers to add types to the client beyond
// the defaults defined in this repository.
func (*Factory) Schemes() []coreclient.SchemeAdder {
	return []coreclient.SchemeAdder{
		unikornv1.AddToScheme,
	}
}
