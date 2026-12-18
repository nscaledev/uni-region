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

package openstack

import (
	"sync"
	"time"
)

// serverDeleteResendInterval spaces the DELETEs sent to a server Nova is still
// deleting. Nova suppresses a duplicate asynchronous deletion, but each one is
// still a nova-api call, and teardown polls every yield interval: a bulk delete
// sent about 62 per server. A re-send is only needed to recover a deletion that
// failed synchronous cleanup, which can wait this long.
const serverDeleteResendInterval = 5 * time.Minute

// serverDeleteRecord remembers when each Nova server was last sent DELETE, so
// teardown polls between sends. It is per process: a restart costs one DELETE
// per deleting server. The zero value is ready to use.
type serverDeleteRecord struct {
	lock sync.Mutex
	sent map[string]time.Time
	// now is overridden by tests.
	now func() time.Time
}

func (r *serverDeleteRecord) clock() time.Time {
	if r.now != nil {
		return r.now()
	}

	return time.Now()
}

// due reports whether the Nova server should be sent DELETE on this pass.
func (r *serverDeleteRecord) due(id string) bool {
	r.lock.Lock()
	defer r.lock.Unlock()

	sent, ok := r.sent[id]

	return !ok || r.clock().Sub(sent) >= serverDeleteResendInterval
}

// record notes an accepted DELETE. It drops records too old to hold off a
// send, so the map holds only deletions still in flight.
func (r *serverDeleteRecord) record(id string) {
	r.lock.Lock()
	defer r.lock.Unlock()

	now := r.clock()

	if r.sent == nil {
		r.sent = map[string]time.Time{}
	}

	for key, sent := range r.sent {
		if now.Sub(sent) >= serverDeleteResendInterval {
			delete(r.sent, key)
		}
	}

	r.sent[id] = now
}
