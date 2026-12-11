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

package time

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/sync"
)

// TestSeqAtomicParametersNoTornReads checks that SeqAtomicLoadParameters (a
// seqatomic template instance) never returns a value mixing two stores.
func TestSeqAtomicParametersNoTornReads(t *testing.T) {
	for _, procs := range []int{1, 2, 4} {
		t.Run("", func(t *testing.T) {
			old := runtime.GOMAXPROCS(procs)
			defer runtime.GOMAXPROCS(old)
			var (
				seq   sync.SeqCount
				p     Parameters
				stop  atomic.Bool
				loads atomic.Int64
				wg    sync.WaitGroup
			)
			wg.Add(1)
			go func() {
				defer wg.Done()
				for v := int64(1); !stop.Load(); v++ {
					SeqAtomicStoreParameters(&seq, &p, Parameters{
						BaseCycles: TSCValue(v),
						BaseRef:    ReferenceNS(v),
						Frequency:  uint64(v),
					})
				}
			}()
			for r := 0; r < 3; r++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for !stop.Load() {
						got := SeqAtomicLoadParameters(&seq, &p)
						if int64(got.BaseCycles) != int64(got.BaseRef) || uint64(got.BaseRef) != got.Frequency {
							t.Errorf("torn load: %+v", got)
							return
						}
						loads.Add(1)
					}
				}()
			}
			time.Sleep(300 * time.Millisecond)
			stop.Store(true)
			wg.Wait()
			if loads.Load() == 0 {
				t.Fatalf("no loads completed")
			}
		})
	}
}
