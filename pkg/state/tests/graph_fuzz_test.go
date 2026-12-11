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

package tests

import (
	"bytes"
	"context"
	"runtime"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/wire"
)

// fuzzLoads counts the inputs that FuzzGraphLoad loaded successfully.
var fuzzLoads atomic.Uint64

// FuzzGraphLoad loads arbitrary bytes, derived by mutating saved random
// graphs, into a gRoot. The graph engine decodes into memory with unsafe
// pointer operations, so the fuzzer is most useful under -race, which enables
// checkptr instrumentation. A malformed stream must make Load fail, not
// corrupt memory; any successfully loaded graph is saved again and the heap
// is periodically garbage collected, so that a corrupted pointer is likely to
// be dereferenced.
func FuzzGraphLoad(f *testing.F) {
	for seed := int64(0); seed < 4; seed++ {
		opts := graphOptions{nodes: 8, all: seed%2 == 0, windows: state.GraphEngineEnabled()}
		f.Add(saveBytes(f, randomGraph(seed, opts)))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// Only exercise the graph engine. The legacy engine allocates
		// whatever counts the stream contains (see wire.loadPayload), so
		// it runs out of memory on most mutated inputs. Similarly, the
		// graph engine allocates a buffer of the length in the header
		// before reading the stream, so skip lengths that the input
		// cannot satisfy.
		hdr, err := state.ReadHeaderMode(&wire.Reader{Reader: bytes.NewReader(data)})
		if err != nil || !hdr.Graph || hdr.Length > uint64(len(data)) {
			return
		}
		root := new(gRoot)
		if _, err := state.Load(context.Background(), bytes.NewReader(data), root); err != nil {
			return
		}
		var buf bytes.Buffer
		if _, err := state.Save(context.Background(), &buf, root); err != nil {
			// A graph that loaded but cannot be saved is not a memory
			// safety problem; only report it.
			t.Logf("Save of loaded graph failed: %v", err)
		}
		if fuzzLoads.Add(1)%64 == 0 {
			runtime.GC()
		}
	})
}
