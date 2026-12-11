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
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/wire"
)

// loadTimeout bounds the time to load a fuzzed stream.
const loadTimeout = 10 * time.Second

// gcInterval is the number of loads between garbage collections, which crash
// if a load left invalid pointers in reachable memory.
const gcInterval = 32

// loads counts calls to checkLoad.
var loads int

// fuzzSeeds returns valid streams of random graphs saved by both engines.
func fuzzSeeds(t testing.TB) [][]byte {
	prev := state.GraphEngineEnabled()
	defer state.EnableGraphEngine(prev)
	var seeds [][]byte
	for _, graph := range []bool{false, true} {
		state.EnableGraphEngine(graph)
		for _, opts := range []graphOptions{
			{nodes: 1},
			{nodes: 3, all: true},
			{nodes: 5, all: true, windows: graph},
			{nodes: 5, all: true, windows: graph, interior: graph},
		} {
			for seed := int64(0); seed < 3; seed++ {
				seeds = append(seeds, saveBytes(t, randomGraph(seed, opts)))
			}
		}
	}
	return seeds
}

// checkLoad loads data, which may be invalid, into a new gRoot. Load must
// return an error or a graph that can be traversed and saved again; it must
// not crash, hang or corrupt memory.
func checkLoad(t *testing.T, data []byte) {
	timer := time.AfterFunc(loadTimeout, func() {
		// Panicking in another goroutine crashes the process, which the
		// fuzzer reports with the input.
		panic(fmt.Sprintf("Load of %d bytes did not return within %v", len(data), loadTimeout))
	})
	defer timer.Stop()
	loads++
	if loads%gcInterval == 0 {
		defer runtime.GC()
	}
	root := new(gRoot)
	if _, err := state.Load(context.Background(), bytes.NewReader(data), root); err != nil {
		return
	}
	reachable(root, func(n *gNode) {
		_ = fmt.Sprint(n.name, n.strs, len(n.vals), len(n.window), len(n.byID))
	})
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, root); err != nil {
		t.Errorf("Save of a successfully loaded graph failed: %v", err)
	}
}

// FuzzLoad checks that Load handles arbitrary streams.
func FuzzLoad(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(checkLoad)
}

// TestLoadMutatedStreams loads valid streams with random corruptions: flipped
// bits, overwritten bytes, deleted and duplicated ranges.
func TestLoadMutatedStreams(t *testing.T) {
	iters := 1000
	if testing.Short() {
		iters = 200
	}
	seed := int64(1)
	if v, err := strconv.Atoi(os.Getenv("STATE_MUTATION_ITERS")); err == nil {
		iters = v
		seed = time.Now().UnixNano()
	}
	if v, err := strconv.ParseInt(os.Getenv("STATE_MUTATION_SEED"), 10, 64); err == nil {
		seed = v
	}
	// Print the seed before any load, which may crash the process.
	fmt.Fprintf(os.Stderr, "TestLoadMutatedStreams: seed %d\n", seed)
	dump := os.Getenv("STATE_MUTATION_DUMP")
	r := rand.New(rand.NewSource(seed))
	seeds := fuzzSeeds(t)
	// STATE_MUTATION_ENGINE=graph mutates only graph engine streams.
	graphOnly := os.Getenv("STATE_MUTATION_ENGINE") == "graph"
	if graphOnly {
		seeds = slices.DeleteFunc(seeds, func(s []byte) bool { return !isGraphStream(s) })
	}
	for i := 0; i < iters; i++ {
		data := bytes.Clone(seeds[r.Intn(len(seeds))])
		for m := 1 + r.Intn(4); m > 0 && len(data) > 0; m-- {
			p := r.Intn(len(data))
			switch r.Intn(5) {
			case 0:
				data[p] ^= 1 << r.Intn(8)
			case 1:
				data[p] = byte(r.Intn(256))
			case 2:
				data[p] = []byte{0, 1, 0x7f, 0x80, 0xff}[r.Intn(5)]
			case 3:
				q := p + r.Intn(len(data)-p+1)
				data = append(data[:p], data[q:]...)
			case 4:
				q := p + r.Intn(min(len(data)-p, 16)+1)
				data = append(data[:q], append(bytes.Clone(data[p:q]), data[q:]...)...)
			}
		}
		if graphOnly && !isGraphStream(data) {
			continue
		}
		if dump != "" {
			if err := os.WriteFile(dump, data, 0644); err != nil {
				t.Fatalf("WriteFile failed: %v", err)
			}
		}
		if !t.Run(fmt.Sprint(i), func(t *testing.T) {
			checkLoad(t, data)
		}) {
			t.Logf("input: %x", data)
		}
	}
}

// isGraphStream returns true if data starts with the header of a graph engine
// object graph.
func isGraphStream(data []byte) bool {
	hdr, err := state.ReadHeaderMode(&wire.Reader{Reader: bytes.NewReader(data)})
	return err == nil && hdr.Object && hdr.Graph
}

// TestHostileTargetOffsets checks that Load rejects pointers whose target
// offset is changed to a location of an incompatible type, and accepts one
// changed to a compatible location.
func TestHostileTargetOffsets(t *testing.T) {
	prev := state.GraphEngineEnabled()
	defer state.EnableGraphEngine(prev)
	state.EnableGraphEngine(true)

	var n gNode
	innerX := unsafe.Offsetof(n.inner) + unsafe.Offsetof(n.inner.x)
	arrX := unsafe.Offsetof(n.arr) + unsafe.Offsetof(n.arr[0].x)
	for _, off := range []uintptr{innerX, arrX, unsafe.Offsetof(n.next), unsafe.Offsetof(n.name), unsafe.Offsetof(n.f64), unsafe.Offsetof(n.inner) + unsafe.Offsetof(n.inner.p), innerX + 1, innerX + 4} {
		if innerX >= 0x80 || off >= 0x80 {
			t.Fatalf("offsets %d, %d do not fit in one byte", innerX, off)
		}
	}

	a := &gNode{id: 1}
	b := &gNode{id: 2, intPtr: &a.inner.x}
	data := saveBytes(t, &gRoot{entries: []*gNode{a, b}})
	// The target is encoded as an odd uvarint (the object plus a flag for
	// the offset) followed by the offset.
	at := -1
	for i := 0; i+1 < len(data); i++ {
		if data[i]&1 == 1 && data[i] < 0x80 && data[i+1] == byte(innerX) {
			if at >= 0 {
				t.Fatalf("target offset is ambiguous in %x", data)
			}
			at = i + 1
		}
	}
	if at < 0 {
		t.Fatalf("target offset not found in %x", data)
	}

	for _, test := range []struct {
		name string
		off  uintptr
		ok   bool
	}{
		{"same", innerX, true},
		{"compatible", arrX, true},
		{"pointer", unsafe.Offsetof(n.next), false},
		{"string", unsafe.Offsetof(n.name), false},
		{"float", unsafe.Offsetof(n.f64), false},
		{"inner_pointer", unsafe.Offsetof(n.inner) + unsafe.Offsetof(n.inner.p), false},
		{"misaligned", innerX + 1, false},
		{"straddling", innerX + 4, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			mut := bytes.Clone(data)
			mut[at] = byte(test.off)
			root := new(gRoot)
			_, err := state.Load(context.Background(), bytes.NewReader(mut), root)
			if !test.ok {
				if err == nil {
					t.Fatalf("Load succeeded with an *int64 at offset %d of gNode", test.off)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load failed: %v", err)
			}
			want := unsafe.Add(unsafe.Pointer(root.entries[0]), test.off)
			if got := unsafe.Pointer(root.entries[1].intPtr); got != want {
				t.Errorf("intPtr = %p, want %p", got, want)
			}
		})
	}
}
