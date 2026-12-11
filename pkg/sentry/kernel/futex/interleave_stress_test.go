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

package futex

import (
	"fmt"
	"math/rand"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/hostarch"
)

// sameBucketAddr returns an address other than 0 that hashes to the same
// private bucket as address 0.
func sameBucketAddr(t *testing.T, limit uint) hostarch.Addr {
	want := bucketIndexForAddr(0)
	for a := hostarch.Addr(4); uint(a) < limit; a += 4 {
		if bucketIndexForAddr(a) == want {
			return a
		}
	}
	t.Skipf("no address below %d shares a bucket with address 0", limit)
	return 0
}

// TestRequeueNoLostWakeup races Wake, Requeue and WaitComplete (as by a
// waiter interrupted by a signal) on a pair of futexes, and checks that:
//
//   - every waiter that is not interrupted is eventually woken, i.e. Requeue
//     never drops a waiter from all buckets;
//   - the number of waiters that observe a wakeup equals the sum of the
//     counts returned by Wake and Requeue;
//   - no waiter remains queued once all waiters have completed.
func TestRequeueNoLostWakeup(t *testing.T) {
	const dataSize = 1 << 16
	type addrCase struct {
		name string
		a, b hostarch.Addr
	}
	cases := []addrCase{
		{"adjacent", 0, 4},
		{"same-bucket", 0, sameBucketAddr(t, dataSize)},
		{"same-addr", 0, 0},
	}
	for _, private := range []bool{true, false} {
		for _, c := range cases {
			for _, procs := range []int{1, 2, 4} {
				name := fmt.Sprintf("%s/%s/procs=%d", futexKind(private), c.name, procs)
				t.Run(name, func(t *testing.T) {
					old := runtime.GOMAXPROCS(procs)
					defer runtime.GOMAXPROCS(old)
					for round := 0; round < 20; round++ {
						requeueStressRound(t, private, c.a, c.b, int64(round), dataSize)
						if t.Failed() {
							return
						}
					}
				})
			}
		}
	}
}

func requeueStressRound(t *testing.T, private bool, addrA, addrB hostarch.Addr, seed int64, dataSize uint) {
	const nwaiters = 48
	m := NewManager()
	d := newTestData(dataSize)

	var (
		prepared   atomic.Int32
		finished   atomic.Int32
		observed   atomic.Int64 // waiters that observed a wakeup
		lostWaiter atomic.Int32
		ops        atomic.Int64 // futex operations issued by the driver
	)
	for i := 0; i < nwaiters; i++ {
		go func(i int) {
			defer finished.Add(1)
			w := NewWaiter()
			addr := addrA
			if i%5 == 4 {
				addr = addrB
			}
			if err := m.WaitPrepare(w, d, addr, private, 0, ^uint32(0)); err != nil {
				t.Errorf("WaitPrepare: %v", err)
				prepared.Add(1)
				return
			}
			prepared.Add(1)
			if i%4 == 0 {
				// Interrupted waiter: give up after a variable number of
				// driver operations, racing with Wake/Requeue moving it
				// between buckets.
				for target := int64(i * 3); ops.Load() < target && finished.Load() < nwaiters-1; {
					runtime.Gosched()
				}
				m.WaitComplete(w, d)
				if w.woken() {
					observed.Add(1)
				}
				return
			}
			select {
			case <-w.C:
				observed.Add(1)
			case <-time.After(20 * time.Second):
				lostWaiter.Add(1)
			}
			m.WaitComplete(w, d)
		}(i)
	}

	for prepared.Load() != nwaiters {
		runtime.Gosched()
	}

	rng := rand.New(rand.NewSource(seed))
	var issued int64
	deadline := time.Now().Add(30 * time.Second)
	for finished.Load() != nwaiters {
		if time.Now().After(deadline) {
			t.Fatalf("waiters still blocked after 30s of continuous wakes (lost from all buckets?): finished=%d/%d", finished.Load(), nwaiters)
		}
		var (
			n   int
			err error
		)
		switch rng.Intn(6) {
		case 0:
			n, err = m.Wake(d, addrA, private, ^uint32(0), 1)
		case 1:
			n, err = m.Wake(d, addrB, private, ^uint32(0), 1)
		case 2:
			n, err = m.Requeue(d, addrA, addrB, private, rng.Intn(2), rng.Intn(4))
		case 3:
			n, err = m.Requeue(d, addrB, addrA, private, rng.Intn(2), rng.Intn(4))
		case 4:
			n, err = m.RequeueCmp(d, addrA, addrB, private, 0, rng.Intn(2), rng.Intn(4))
		case 5:
			n, err = m.WakeOp(d, addrA, addrB, private, rng.Intn(2), rng.Intn(2), 0 /* SET 0, CMP_EQ 0 */)
		}
		if err != nil {
			t.Fatalf("futex op: %v", err)
		}
		issued += int64(n)
		ops.Add(1)
		if rng.Intn(3) == 0 {
			runtime.Gosched()
		}
	}

	if n := lostWaiter.Load(); n != 0 {
		t.Errorf("%d waiters never woken", n)
	}
	if got := observed.Load(); got != issued {
		t.Errorf("waiters observing a wakeup = %d, sum of Wake/Requeue counts = %d", got, issued)
	}
	for _, addr := range []hostarch.Addr{addrA, addrB} {
		k, err := getKey(d, addr, private)
		if err != nil {
			t.Fatalf("getKey: %v", err)
		}
		b := m.lockBucket(&k)
		if w := b.waiters.Front(); w != nil {
			t.Errorf("bucket for %#x still holds waiter %p after all waiters completed", addr, w)
		}
		b.mu.Unlock()
	}
}
