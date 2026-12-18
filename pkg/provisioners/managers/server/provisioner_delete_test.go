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

package server_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"sync"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreclient "github.com/unikorn-cloud/core/pkg/client"
	coreoptions "github.com/unikorn-cloud/core/pkg/manager/options"
	"github.com/unikorn-cloud/core/pkg/provisioners"
	regionv1 "github.com/unikorn-cloud/region/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/region/pkg/constants"
	mockproviders "github.com/unikorn-cloud/region/pkg/providers/mock"
	"github.com/unikorn-cloud/region/pkg/providers/types"
	mocktypes "github.com/unikorn-cloud/region/pkg/providers/types/mock"
	serverprovisioner "github.com/unikorn-cloud/region/pkg/provisioners/managers/server"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/handler"
)

const testReference = "server.region.unikorn-cloud.org/test"

func referencedNetwork() *regionv1.Network {
	network := &regionv1.Network{}
	network.Name = "network-1"
	network.Namespace = "default"
	network.Finalizers = []string{"other", testReference}

	return network
}

// conflictingUpdates fails the first count updates with a conflict, as a bulk
// delete does when every worker removes its reference from the same network.
func conflictingUpdates(count int) interceptor.Funcs {
	return interceptor.Funcs{
		Update: func(ctx context.Context, cli client.WithWatch, object client.Object, opts ...client.UpdateOption) error {
			if count > 0 {
				count--

				return kerrors.NewConflict(schema.GroupResource{}, object.GetName(), errCAConflict)
			}

			return cli.Update(ctx, object, opts...)
		},
	}
}

func TestClearResourceReferencesRetriesConflict(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()
	cli := testProvisionClientWithInterceptor(t, conflictingUpdates(2), network)

	require.NoError(t, serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference))

	require.NoError(t, cli.Get(t.Context(), client.ObjectKeyFromObject(network), network))
	require.Equal(t, []string{"other"}, network.Finalizers)
}

func TestClearResourceReferencesYieldsWhenConflictsPersist(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()
	cli := testProvisionClientWithInterceptor(t, conflictingUpdates(100), network)

	err := serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference)
	require.ErrorIs(t, err, provisioners.ErrYield)

	require.NoError(t, cli.Get(t.Context(), client.ObjectKeyFromObject(network), network))
	require.Equal(t, []string{"other", testReference}, network.Finalizers, "still held, for the next pass to release")
}

// TestClearResourceReferencesToleratesADeletedResource pins that a network
// deleted between the list and the update counts as released.
func TestClearResourceReferencesToleratesADeletedResource(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()

	deleted := interceptor.Funcs{
		Update: func(_ context.Context, _ client.WithWatch, object client.Object, _ ...client.UpdateOption) error {
			return kerrors.NewNotFound(schema.GroupResource{}, object.GetName())
		},
	}

	cli := testProvisionClientWithInterceptor(t, deleted, network)

	require.NoError(t, serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference))
}

func TestClearResourceReferencesSkipsUnreferencedResources(t *testing.T) {
	t.Parallel()

	network := referencedNetwork()
	network.Finalizers = []string{"other"}

	unexpected := interceptor.Funcs{
		Update: func(_ context.Context, _ client.WithWatch, _ client.Object, _ ...client.UpdateOption) error {
			t.Error("unexpected update of a resource this server does not reference")

			return nil
		},
	}

	cli := testProvisionClientWithInterceptor(t, unexpected, network)

	require.NoError(t, serverprovisioner.ClearResourceReferencesForTest(t.Context(), cli, &regionv1.NetworkList{}, &client.ListOptions{Namespace: "default"}, testReference))
}

// productionOptions parses the production example flags, 128 workers and the
// 32 delete slots, through the same flag sets the controller uses.
func productionOptions(t *testing.T, args ...string) (*coreoptions.Options, *serverprovisioner.Options) {
	t.Helper()

	core := &coreoptions.Options{}
	server := serverprovisioner.NewOptions()

	flags := pflag.NewFlagSet("server-controller", pflag.ContinueOnError)
	core.AddFlags(flags)
	server.AddFlags(flags)

	require.NoError(t, flags.Parse(append([]string{"--max-concurrency=128", "--server-max-concurrent-deletes=32"}, args...)))
	core.MaxConcurrentReconciles = server.SetConcurrency(t.Context(), core.MaxConcurrentReconciles)

	return core, server
}

// TestDeleteSlotsUseTheLastParsedFlags pins that a Helm extraFlags override,
// which follows the chart's own flag, is the value in force.
func TestDeleteSlotsDefaultToAQuarterOfTheCPUCount(t *testing.T) {
	t.Parallel()

	require.Equal(t, max(runtime.NumCPU()/4, 1), serverprovisioner.NewOptions().MaxConcurrentDeletes)
}

func TestDeleteSlotsUseTheLastParsedFlags(t *testing.T) {
	t.Parallel()

	core, server := productionOptions(t, "--server-max-concurrent-deletes=32", "--max-concurrency=64", "--server-max-concurrent-deletes=8")
	require.Equal(t, 64, core.MaxConcurrentReconciles)
	require.Equal(t, 8, server.MaxConcurrentDeletes)

	for range 8 {
		_, ok := serverprovisioner.AcquireDeleteSlotForTest(server)
		require.True(t, ok)
	}

	_, ok := serverprovisioner.AcquireDeleteSlotForTest(server)
	require.False(t, ok)
}

// TestConcurrencyFallsBackToDefaults pins that a count that is not positive
// runs with its default instead of stopping the controller.
func TestConcurrencyFallsBackToDefaults(t *testing.T) {
	t.Parallel()

	quarter := max(runtime.NumCPU()/4, 1)

	for name, tc := range map[string]struct{ workers, deletes, wantWorkers, wantDeletes int }{
		"zero workers":     {0, 8, runtime.NumCPU(), 8},
		"negative workers": {-1, 8, runtime.NumCPU(), 8},
		"zero deletes":     {128, 0, 128, quarter},
		"negative deletes": {128, -1, 128, quarter},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := serverprovisioner.NewOptions()
			options.MaxConcurrentDeletes = tc.deletes

			require.Equal(t, tc.wantWorkers, options.SetConcurrency(t.Context(), tc.workers))
			require.Equal(t, tc.wantDeletes, options.MaxConcurrentDeletes)

			for range tc.wantDeletes {
				_, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
				require.True(t, ok)
			}

			_, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
			require.False(t, ok)
		})
	}
}

// TestDeleteSlotsAllowACapAtTheWorkerCount pins that a delete cap at or above
// the worker count, as on a one-CPU node or with a low --max-concurrency, keeps
// both counts as set. The controller logs a warning instead.
func TestDeleteSlotsAllowACapAtTheWorkerCount(t *testing.T) {
	t.Parallel()

	for _, deletes := range []int{4, 8} {
		options := serverprovisioner.NewOptions()
		options.MaxConcurrentDeletes = deletes

		require.Equal(t, 4, options.SetConcurrency(t.Context(), 4))
		require.Equal(t, deletes, options.MaxConcurrentDeletes)
	}
}

func TestDeprovisionYieldsWhenDeleteSlotsAreHeld(t *testing.T) {
	t.Parallel()

	options := serverprovisioner.NewOptions()
	options.MaxConcurrentDeletes = 1
	options.SetConcurrency(t.Context(), 128)

	release, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
	require.True(t, ok)

	// No provider expectations: a capped pass must not reach the cloud.
	server := testProvisionServer()
	prov := serverprovisioner.NewForTest(server, mockproviders.NewMockProviders(gomock.NewController(t)), options)

	err := prov.Deprovision(coreclient.NewContext(t.Context(), testProvisionClient(t, server)))
	require.ErrorIs(t, err, provisioners.ErrYield)

	_, ok = serverprovisioner.AcquireDeleteSlotForTest(options)
	require.False(t, ok, "a yielded pass holds no slot")

	release()

	release, ok = serverprovisioner.AcquireDeleteSlotForTest(options)
	require.True(t, ok)

	release()
}

// TestDeprovisionReleasesTheSlotWhateverTheProviderReturns pins that a pass
// returns its slot when the provider fails or yields, not only on success.
func TestDeprovisionReleasesTheSlotWhateverTheProviderReturns(t *testing.T) {
	t.Parallel()

	for name, result := range map[string]error{
		"error": errProviderBoom,
		"yield": provisioners.Yield(unikornv1core.ConditionReasonDeprovisioning, "waiting for the provider to finish deleting the server"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := serverprovisioner.NewOptions()
			options.MaxConcurrentDeletes = 1
			options.SetConcurrency(t.Context(), 128)

			ctrl := gomock.NewController(t)
			server := testProvisionServer()

			provider := mocktypes.NewMockProvider(ctrl)
			provider.EXPECT().DeleteServer(gomock.Any(), gomock.Any(), server).Return(result)

			providers := mockproviders.NewMockProviders(ctrl)
			providers.EXPECT().LookupCloud(testRegionID).Return(provider, nil)

			cli := testProvisionClient(t, server, testProvisionIdentity())
			prov := serverprovisioner.NewForTest(server, providers, options)

			require.ErrorIs(t, prov.Deprovision(coreclient.NewContext(t.Context(), cli)), result)

			release, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
			require.True(t, ok, "the slot is free again")

			release()
		})
	}
}

// TestBulkDeleteLeavesWorkersForObservation drives the production options
// through a controller-runtime priority queue and the production worker
// count. Every delete slot is held by a provider delete that does not
// return, more deletes are queued behind them, and an observation pass for a
// server in another region is queued at the low priority polls use. The
// observation must complete while the held deletes are still in the cloud,
// and the excess deletes must yield without looking up a provider.
//
// It proves the cap and the worker pool together: it does not run core's
// reconciler, so the status write a yielded delete makes and the 10 second
// requeue after it are not exercised, and a yielded key is not re-queued.
func TestBulkDeleteLeavesWorkersForObservation(t *testing.T) {
	t.Parallel()

	const (
		healthyRegion = "region-2"
		excessDeletes = 200
	)

	core, options := productionOptions(t)
	slots := options.MaxConcurrentDeletes

	ctrl := gomock.NewController(t)
	identity := testProvisionIdentity()

	held := make(chan struct{}, slots)
	gate := make(chan struct{})

	deleting := mocktypes.NewMockProvider(ctrl)
	deleting.EXPECT().DeleteServer(gomock.Any(), gomock.Any(), gomock.Any()).Times(slots).DoAndReturn(
		func(context.Context, *regionv1.Identity, *regionv1.Server) error {
			held <- struct{}{}

			<-gate

			return nil
		})

	healthy := mocktypes.NewMockProvider(ctrl)
	healthy.EXPECT().CreateServer(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(types.ServerCreateResult{PortConverged: true}, nil)

	// Exactly one lookup per slot: an excess delete never reaches the cloud.
	providers := mockproviders.NewMockProviders(ctrl)
	providers.EXPECT().LookupCloud(testRegionID).Times(slots).Return(deleting, nil)
	providers.EXPECT().LookupCloud(healthyRegion).Return(healthy, nil)

	objects := []client.Object{identity}
	passes := map[string]func(context.Context) error{}

	for i := range slots + excessDeletes {
		server := testProvisionServer()
		objects = append(objects, server)
		prov := serverprovisioner.NewForTest(server, providers, options)
		passes[fmt.Sprintf("delete-%d", i)] = prov.Deprovision
	}

	observed := testProvisionServer(func(server *regionv1.Server) {
		server.Labels[constants.RegionLabel] = healthyRegion
	})
	objects = append(objects, observed)
	passes["observe"] = serverprovisioner.NewForTest(observed, providers, options).Provision

	ctx := coreclient.NewContext(t.Context(), testProvisionClient(t, objects...))

	queue := priorityqueue.New[string]("server")

	// ShutDown panics when called twice.
	shutdown := sync.OnceFunc(queue.ShutDown)
	defer shutdown()

	for key := range passes {
		if key != "observe" {
			queue.AddWithOpts(priorityqueue.AddOpts{}, key)
		}
	}

	queue.AddWithOpts(priorityqueue.AddOpts{Priority: ptr.To(handler.LowPriority)}, "observe")

	finished := make(chan struct{}, len(passes))
	results := runWorkers(ctx, queue, passes, core.MaxConcurrentReconciles, func(string) {
		finished <- struct{}{}
	})

	for range slots {
		<-held
	}

	// No held delete can return before the gate opens, so the first passes to
	// finish are exactly the excess deletes and the observation. Wait for all
	// of them before opening it: an excess delete still running then could
	// take a slot a held delete frees.
	for range excessDeletes + 1 {
		<-finished
	}

	snapshot := results.snapshot()
	require.NoError(t, snapshot["observe"], "observation completes while every delete slot is held")

	yielded, deleted := tallyDeletes(t, snapshot)
	require.Zero(t, deleted, "no held delete has returned")
	require.Equal(t, excessDeletes, yielded, "every delete past the cap yields")

	close(gate)
	shutdown()
	results.wait()

	yielded, deleted = tallyDeletes(t, results.snapshot())
	require.Equal(t, excessDeletes, yielded)
	require.Equal(t, slots, deleted, "every delete in a slot completes")

	for range slots {
		_, ok := serverprovisioner.AcquireDeleteSlotForTest(options)
		require.True(t, ok, "every held slot is released")
	}
}

// workerResults records each pass's error as the workers finish them.
type workerResults struct {
	lock    sync.Mutex
	errs    map[string]error
	workers sync.WaitGroup
}

func (r *workerResults) snapshot() map[string]error {
	r.lock.Lock()
	defer r.lock.Unlock()

	return maps.Clone(r.errs)
}

func (r *workerResults) wait() {
	r.workers.Wait()
}

// runWorkers runs count workers that each take the highest-priority key, run
// its pass, record the result and mark the key done, as a controller's
// workers do. done is called after the result is recorded.
func runWorkers(ctx context.Context, queue priorityqueue.PriorityQueue[string], passes map[string]func(context.Context) error, count int, done func(string)) *workerResults {
	results := &workerResults{errs: map[string]error{}}

	for range count {
		results.workers.Go(func() {
			for {
				key, _, shutdown := queue.GetWithPriority()
				if shutdown {
					return
				}

				err := passes[key](ctx)

				results.lock.Lock()
				results.errs[key] = err
				results.lock.Unlock()

				done(key)
				queue.Done(key)
			}
		})
	}

	return results
}

// tallyDeletes counts delete passes that yielded and that completed, and
// fails on any other outcome.
func tallyDeletes(t *testing.T, results map[string]error) (int, int) {
	t.Helper()

	yielded, deleted := 0, 0

	for key, err := range results {
		switch {
		case key == "observe":
		case errors.Is(err, provisioners.ErrYield):
			yielded++
		default:
			require.NoError(t, err)

			deleted++
		}
	}

	return yielded, deleted
}
