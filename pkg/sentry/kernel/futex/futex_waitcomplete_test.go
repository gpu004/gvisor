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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

// TestWaitCompleteReportsWake checks that a waiter that stops waiting on w.C
// (as an interrupted or timed out FUTEX_WAIT does) learns from WaitComplete
// whether a concurrent Wake already consumed it.
func TestWaitCompleteReportsWake(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(2 * sizeofInt32)

			// Not woken: WaitComplete removes the waiter itself.
			w := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			if m.WaitComplete(w, d) {
				t.Errorf("WaitComplete without wake: got true, want false")
			}
			if n, err := m.Wake(d, 0, private, ^uint32(0), 1); err != nil || n != 0 {
				t.Errorf("Wake after WaitComplete: got (%d, %v), want (0, nil)", n, err)
			}

			// Woken, but the waiter abandoned w.C before reading it.
			w = newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			if n, err := m.Wake(d, 0, private, ^uint32(0), 1); err != nil || n != 1 {
				t.Fatalf("Wake: got (%d, %v), want (1, nil)", n, err)
			}
			if !m.WaitComplete(w, d) {
				t.Errorf("WaitComplete after wake: got false, want true")
			}

			// Requeued but not woken.
			w = newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			if n, err := m.Requeue(d, 0, sizeofInt32, private, 0, 1); err != nil || n != 0 {
				t.Fatalf("Requeue: got (%d, %v), want (0, nil)", n, err)
			}
			if m.WaitComplete(w, d) {
				t.Errorf("WaitComplete after requeue: got true, want false")
			}

			// Requeued, then woken at the new address.
			w = newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			if _, err := m.Requeue(d, 0, sizeofInt32, private, 0, 1); err != nil {
				t.Fatalf("Requeue: %v", err)
			}
			if n, err := m.Wake(d, sizeofInt32, private, ^uint32(0), 1); err != nil || n != 1 {
				t.Fatalf("Wake at requeued address: got (%d, %v), want (1, nil)", n, err)
			}
			if !m.WaitComplete(w, d) {
				t.Errorf("WaitComplete after requeue and wake: got false, want true")
			}
		})
	}
}

// TestWaitCompleteAfterUnlockPI checks that a LockPI waiter that stops waiting
// on w.C (as an interrupted or timed out FUTEX_LOCK_PI does) learns from
// WaitComplete that UnlockPI already made it the owner.
func TestWaitCompleteAfterUnlockPI(t *testing.T) {
	const (
		owner  = 1
		waiter = 2
	)
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(sizeofInt32)
			if locked, err := m.LockPI(NewWaiter(), d, 0, owner, private, false); err != nil || !locked {
				t.Fatalf("LockPI(owner): got (%t, %v), want (true, nil)", locked, err)
			}

			w := NewWaiter()
			if locked, err := m.LockPI(w, d, 0, waiter, private, false); err != nil || locked {
				t.Fatalf("LockPI(waiter): got (%t, %v), want (false, nil)", locked, err)
			}
			if err := m.UnlockPI(d, 0, owner, private); err != nil {
				t.Fatalf("UnlockPI: %v", err)
			}
			if v, _ := d.LoadUint32(0); v&linux.FUTEX_TID_MASK != waiter {
				t.Fatalf("futex word after UnlockPI: got %#x, want owner %d", v, waiter)
			}
			if !m.WaitComplete(w, d) {
				t.Errorf("WaitComplete after ownership transfer: got false, want true")
			}
		})
	}

	// A waiter that gives up before UnlockPI is not made the owner.
	m := NewManager()
	d := newTestData(sizeofInt32)
	if locked, err := m.LockPI(NewWaiter(), d, 0, owner, true, false); err != nil || !locked {
		t.Fatalf("LockPI(owner): got (%t, %v), want (true, nil)", locked, err)
	}
	w := NewWaiter()
	if locked, err := m.LockPI(w, d, 0, waiter, true, false); err != nil || locked {
		t.Fatalf("LockPI(waiter): got (%t, %v), want (false, nil)", locked, err)
	}
	if m.WaitComplete(w, d) {
		t.Errorf("WaitComplete before UnlockPI: got true, want false")
	}
	if err := m.UnlockPI(d, 0, owner, true); err != nil {
		t.Fatalf("UnlockPI: %v", err)
	}
	if v, _ := d.LoadUint32(0); v&linux.FUTEX_TID_MASK != 0 {
		t.Errorf("futex word after UnlockPI with no waiters: got %#x, want unowned", v)
	}
}
