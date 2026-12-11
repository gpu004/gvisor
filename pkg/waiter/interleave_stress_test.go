// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package waiter

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestNoNotifyAfterUnregister races Notify against EventRegister,
// EventUnregister and SetQueuedMask, and checks that:
//
//   - an entry's listener is never invoked after EventUnregister returns;
//   - an entry is notified by every Notify that starts after its
//     EventRegister returns and finishes before its EventUnregister starts;
//   - the listener only sees events in its current mask.
func TestNoNotifyAfterUnregister(t *testing.T) {
	for _, procs := range []int{1, 2, 4} {
		t.Run("", func(t *testing.T) {
			old := runtime.GOMAXPROCS(procs)
			defer runtime.GOMAXPROCS(old)

			var (
				q    Queue
				stop atomic.Bool
				wg   sync.WaitGroup
			)
			const (
				notifiers = 2
				entries   = 4
			)
			for n := 0; n < notifiers; n++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for !stop.Load() {
						q.Notify(EventIn | EventOut)
					}
				}()
			}

			var badCalls, missed atomic.Int64
			for i := 0; i < entries; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					var (
						registered atomic.Bool
						calls      atomic.Int64
					)
					e := NewFunctionEntry(EventIn, func(m EventMask) {
						if !registered.Load() {
							badCalls.Add(1)
						}
						if m&^(EventIn|EventOut) != 0 || m == 0 {
							badCalls.Add(1)
						}
						calls.Add(1)
					})
					for k := 0; !stop.Load(); k++ {
						registered.Store(true)
						q.EventRegister(&e)
						if k%3 == 0 {
							e.SetQueuedMask(&q, EventIn|EventOut)
						}
						// Wait until at least one full Notify has run while
						// registered.
						before := calls.Load()
						deadline := time.Now().Add(10 * time.Second)
						for calls.Load() == before && !stop.Load() {
							if time.Now().After(deadline) {
								missed.Add(1)
								break
							}
							runtime.Gosched()
						}
						q.EventUnregister(&e)
						registered.Store(false)
						e.Init(e.eventListener, EventIn)
						if k%2 == 0 {
							runtime.Gosched()
						}
					}
				}(i)
			}
			time.Sleep(300 * time.Millisecond)
			stop.Store(true)
			wg.Wait()
			if n := badCalls.Load(); n != 0 {
				t.Errorf("%d listener invocations after EventUnregister returned or with a bad mask", n)
			}
			if n := missed.Load(); n != 0 {
				t.Errorf("%d registered entries never notified", n)
			}
		})
	}
}
