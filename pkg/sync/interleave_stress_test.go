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

package sync

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// stressDuration bounds the wall time of each stress test below.
const stressDuration = 300 * time.Millisecond

// gomaxprocsVariants runs fn once for each of several GOMAXPROCS values, so
// that both preemption-driven (GOMAXPROCS=1) and truly parallel interleavings
// are exercised.
func gomaxprocsVariants(t *testing.T, fn func(t *testing.T)) {
	for _, procs := range []int{1, 2, 4} {
		t.Run("", func(t *testing.T) {
			old := runtime.GOMAXPROCS(procs)
			defer runtime.GOMAXPROCS(old)
			fn(t)
		})
	}
}

// TestSeqCountNoTornReads checks that a reader critical section for which
// ReadOk returns true never observes a partially-applied write.
func TestSeqCountNoTornReads(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		const nfields = 8
		var (
			seq  SeqCount
			data [nfields]uint64
			stop atomic.Bool
			torn atomic.Int64
			ok   atomic.Int64
		)

		var wg WaitGroup
		// Single writer: every field is set to the same value per write.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for v := uint64(1); !stop.Load(); v++ {
				seq.BeginWrite()
				for i := range data {
					atomic.StoreUint64(&data[i], v)
					if i == nfields/2 && v%7 == 0 {
						runtime.Gosched()
					}
				}
				seq.EndWrite()
				if v%3 == 0 {
					runtime.Gosched()
				}
			}
		}()

		const readers = 3
		for r := 0; r < readers; r++ {
			wg.Add(1)
			go func(r int) {
				defer wg.Done()
				var snap [nfields]uint64
				for n := 0; !stop.Load(); n++ {
					epoch := seq.BeginRead()
					for i := range snap {
						snap[i] = atomic.LoadUint64(&data[i])
						if (n+r)%11 == 0 && i == 1 {
							runtime.Gosched()
						}
					}
					if !seq.ReadOk(epoch) {
						continue
					}
					ok.Add(1)
					for i := 1; i < nfields; i++ {
						if snap[i] != snap[0] {
							torn.Add(1)
							t.Errorf("torn read accepted by ReadOk (epoch %d): %v", epoch, snap)
							return
						}
					}
				}
			}(r)
		}

		time.Sleep(stressDuration)
		stop.Store(true)
		wg.Wait()
		if ok.Load() == 0 {
			t.Fatalf("no successful reads; test is vacuous")
		}
		t.Logf("successful reads: %d, torn: %d", ok.Load(), torn.Load())
	})
}

// TestSeqCountBeginWriteOkExclusive checks that BeginWriteOk admits at most
// one writer per epoch when many goroutines race to upgrade the same reader
// epoch, and that the epoch remains consistent.
func TestSeqCountBeginWriteOkExclusive(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		var (
			seq     SeqCount
			inside  atomic.Int32
			counter uint64 // protected by seq write sections
			wins    atomic.Uint64
			stop    atomic.Bool
		)
		var wg WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for !stop.Load() {
					epoch := seq.BeginRead()
					if !seq.BeginWriteOk(epoch) {
						continue
					}
					if n := inside.Add(1); n != 1 {
						t.Errorf("%d concurrent writers admitted by BeginWriteOk", n)
					}
					counter++
					runtime.Gosched()
					inside.Add(-1)
					wins.Add(1)
					seq.EndWrite()
				}
			}()
		}
		time.Sleep(stressDuration)
		stop.Store(true)
		wg.Wait()
		if counter != wins.Load() {
			t.Errorf("counter = %d, want %d (lost update)", counter, wins.Load())
		}
		if e := seq.BeginRead(); uint64(e) != 2*wins.Load() {
			t.Errorf("epoch = %d, want %d", e, 2*wins.Load())
		}
	})
}

// TestGateCloseWaitsForAllLeaves checks that Gate.Close does not return while
// any goroutine that successfully Entered has not yet Left, and that no Enter
// succeeds after Close has begun returning.
func TestGateCloseWaitsForAllLeaves(t *testing.T) {
	gomaxprocsVariants(t, func(t *testing.T) {
		const iters = 400
		for it := 0; it < iters; it++ {
			var (
				g       Gate
				inside  atomic.Int32
				started atomic.Int32
				closed  atomic.Bool
				wg      WaitGroup
			)
			const users = 6
			for u := 0; u < users; u++ {
				wg.Add(1)
				go func(u int) {
					defer wg.Done()
					for k := 0; ; k++ {
						if !g.Enter() {
							return
						}
						if closed.Load() {
							t.Errorf("Enter succeeded after Close returned")
						}
						inside.Add(1)
						if k == 0 {
							started.Add(1)
						}
						if (k+u)%2 == 0 {
							runtime.Gosched()
						}
						inside.Add(-1)
						g.Leave()
					}
				}(u)
			}
			// Close only once every user is cycling through the gate, so that
			// Close usually races with in-flight Leaves.
			for started.Load() != users {
				runtime.Gosched()
			}
			closeDone := make(chan struct{})
			go func() {
				g.Close()
				close(closeDone)
			}()
			select {
			case <-closeDone:
			case <-time.After(10 * time.Second):
				t.Fatalf("iteration %d: Close did not return after all users left (lost wakeup)", it)
			}
			if n := inside.Load(); n != 0 {
				t.Fatalf("iteration %d: Close returned with %d goroutines inside the gate", it, n)
			}
			closed.Store(true)
			wg.Wait()
		}
	})
}
