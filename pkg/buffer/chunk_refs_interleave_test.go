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

package buffer

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/refs"
)

// These tests exercise the refs template (pkg/refs/refs_template.go) through
// its chunkRefs instantiation.

// TestTryIncRefSpuriousFailureTrace replays, step by step, an interleaving of
// two TryIncRef calls (A and B) and a DecRef of the last held reference (H).
// TryIncRef is two atomic adds; the replay stops A between them.
//
//	A: Add(+spec)        count = spec+1, int32 = 1: A will succeed
//	H: DecRef            count = spec,   int32 = 0, v != 0: no destroy
//	B: TryIncRef         count = 2*spec, int32 = 0: B fails
//	A: Add(-spec+1)      count = 1: A holds a live reference
//
// B returns false ("already freed") although the object is never destroyed
// and remains alive with one reference. The test documents that behavior.
func TestTryIncRefSpuriousFailureTrace(t *testing.T) {
	const speculativeRef = 1 << 32
	old := refs.GetLeakMode()
	refs.SetLeakMode(refs.NoLeakChecking)
	defer refs.SetLeakMode(old)

	var r chunkRefs
	r.InitRefs() // H holds the only reference.
	destroyed := false

	// A, first half of TryIncRef.
	if v := r.refCount.Add(speculativeRef); int32(v) == 0 {
		t.Fatalf("A: unexpected failure")
	}
	// H drops the last real reference.
	r.DecRef(func() { destroyed = true })
	// B.
	bOK := r.TryIncRef()
	// A, second half of TryIncRef.
	r.refCount.Add(-speculativeRef + 1)

	t.Logf("B.TryIncRef() = %v, destroyed = %v, final refs = %d", bOK, destroyed, r.ReadRefs())
	if !bOK && !destroyed && r.ReadRefs() == 1 {
		t.Logf("TryIncRef failed while the object stayed alive (spurious failure)")
	}
	if destroyed {
		t.Errorf("object destroyed while A holds a reference")
	}
	if got := r.ReadRefs(); got != 1 {
		t.Errorf("final refs = %d, want 1", got)
	}
	r.DecRef(func() { destroyed = true })
	if !destroyed {
		t.Errorf("object not destroyed after the last DecRef")
	}
}

// TestTryIncRefDecRefStress races TryIncRef against DecRef of the last
// reference and checks the safety properties that must hold under any
// interleaving:
//
//   - the destructor runs exactly once, and only when no reference is held;
//   - a successful TryIncRef never resurrects a destroyed object;
//   - the count returns to zero.
func TestTryIncRefDecRefStress(t *testing.T) {
	old := refs.GetLeakMode()
	refs.SetLeakMode(refs.NoLeakChecking)
	defer refs.SetLeakMode(old)

	for _, procs := range []int{2, 4} {
		prev := runtime.GOMAXPROCS(procs)
		for round := 0; round < 20000; round++ {
			var (
				r          chunkRefs
				destroyed  atomic.Int32
				start      sync.WaitGroup
				wg         sync.WaitGroup
				afterDeath atomic.Int32
			)
			r.InitRefs()
			destroy := func() { destroyed.Add(1) }
			start.Add(1)
			for g := 0; g < 2; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					start.Wait()
					if r.TryIncRef() {
						if destroyed.Load() != 0 {
							afterDeath.Add(1)
						}
						r.DecRef(destroy)
					}
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				start.Wait()
				r.DecRef(destroy)
			}()
			start.Done()
			wg.Wait()
			if d := destroyed.Load(); d != 1 {
				t.Fatalf("round %d: destructor ran %d times", round, d)
			}
			if n := afterDeath.Load(); n != 0 {
				t.Fatalf("round %d: TryIncRef succeeded after destruction", round)
			}
			if v := r.ReadRefs(); v != 0 {
				t.Fatalf("round %d: final refs = %d", round, v)
			}
		}
		runtime.GOMAXPROCS(prev)
	}
}
