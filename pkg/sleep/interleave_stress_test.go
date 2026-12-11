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

package sleep

import (
	"math/rand"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lostWakeupTimeout is how long a producer waits for the consumer to observe
// an assertion before declaring the wakeup lost.
const lostWakeupTimeout = 10 * time.Second

// wakeupStress runs nprod producers, each owning one Waker, against a single
// consumer goroutine. Each producer publishes a sequence number, asserts its
// waker and waits until the consumer acknowledges that sequence number. A lost
// wakeup leaves a producer waiting forever, which is reported as a failure.
//
// If clearRandomly is set, the consumer also clears random wakers and then
// re-checks the published state, as correct users of Clear must.
//
// If migrate is set, the consumer periodically calls Done and moves all wakers
// to a fresh Sleeper; assertions must survive the move.
func wakeupStress(t *testing.T, nprod, iters int, clearRandomly, migrate bool) {
	type slot struct {
		w       Waker
		pending atomic.Int64
		ack     atomic.Int64
	}
	slots := make([]slot, nprod)
	index := make(map[*Waker]int, nprod)
	for i := range slots {
		index[&slots[i].w] = i
	}

	var (
		consumed sync.WaitGroup
		failed   atomic.Bool
	)

	consumed.Add(1)
	go func() {
		defer consumed.Done()
		rng := rand.New(rand.NewSource(1))
		s := &Sleeper{}
		for i := range slots {
			s.AddWaker(&slots[i].w)
		}
		s.AddWaker(&stopWaker)
		ackIfPending := func(i int) {
			slots[i].ack.Store(slots[i].pending.Load())
		}
		for n := 0; ; n++ {
			w := s.Fetch(true)
			if w == &stopWaker {
				s.Done()
				return
			}
			ackIfPending(index[w])
			if clearRandomly && n%3 == 0 {
				j := rng.Intn(nprod)
				slots[j].w.Clear()
				// The waker may have been asserted between the last Fetch and
				// Clear; re-check the condition it guards.
				ackIfPending(j)
			}
			if migrate && n%17 == 0 {
				s.Done()
				s = &Sleeper{}
				for i := range slots {
					s.AddWaker(&slots[i].w)
				}
				s.AddWaker(&stopWaker)
			}
			if n%5 == 0 {
				runtime.Gosched()
			}
		}
	}()

	var prods sync.WaitGroup
	for p := 0; p < nprod; p++ {
		prods.Add(1)
		go func(p int) {
			defer prods.Done()
			sl := &slots[p]
			for i := int64(1); i <= int64(iters) && !failed.Load(); i++ {
				sl.pending.Store(i)
				sl.w.Assert()
				deadline := time.Now().Add(lostWakeupTimeout)
				for sl.ack.Load() < i {
					if time.Now().After(deadline) {
						failed.Store(true)
						t.Errorf("producer %d: assertion %d never observed by the sleeper (lost wakeup)", p, i)
						return
					}
					runtime.Gosched()
				}
			}
		}(p)
	}
	prods.Wait()
	stopWaker.Assert()
	consumed.Wait()
	stopWaker.Clear()
}

// stopWaker is asserted to terminate the consumer in wakeupStress.
var stopWaker Waker

func gomaxprocsVariants(t *testing.T, fn func(t *testing.T)) {
	for _, procs := range []int{1, 2, 4} {
		t.Run("", func(t *testing.T) {
			old := runtime.GOMAXPROCS(procs)
			defer runtime.GOMAXPROCS(old)
			fn(t)
		})
	}
}

// TestNoLostWakeupAssertVsFetch races Assert in many goroutines against a
// blocking Fetch loop.
func TestNoLostWakeupAssertVsFetch(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		wakeupStress(t, 4, 20000, false, false)
	})
}

// TestNoLostWakeupWithClear additionally races Clear against Assert.
func TestNoLostWakeupWithClear(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		wakeupStress(t, 4, 20000, true, false)
	})
}

// TestNoLostWakeupAcrossDone moves wakers between Sleepers (Done/AddWaker)
// while they are being asserted.
func TestNoLostWakeupAcrossDone(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		wakeupStress(t, 4, 20000, true, true)
	})
}

// TestAssertAndFetchPingPong bounces control between two goroutines with
// AssertAndFetch; a lost wakeup deadlocks both.
func TestAssertAndFetchPingPong(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		const rounds = 20000
		var (
			wa, wb Waker
			sa, sb Sleeper
		)
		sa.AddWaker(&wa)
		sb.AddWaker(&wb)
		done := make(chan struct{})
		// The two goroutines strictly alternate, so no assertion is ever
		// coalesced with a previous one.
		go func() {
			sb.Fetch(true)
			for i := 0; i < rounds-1; i++ {
				sb.AssertAndFetch(&wa)
			}
			wa.Assert()
		}()
		go func() {
			defer close(done)
			for i := 0; i < rounds; i++ {
				sa.AssertAndFetch(&wb)
			}
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("AssertAndFetch ping-pong deadlocked (lost wakeup)")
		}
	})
}
