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

package state

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/state/wire"
)

// TestGraphEmptyArrayChunk checks that Load rejects an array chunk with no
// elements. An empty chunk that starts at the end of its array would
// otherwise be decoded at a pointer just past the end of the array's
// allocation, which is invalid (and fatal with checkptr, as under -race).
func TestGraphEmptyArrayChunk(t *testing.T) {
	saved := []uint8{42, 43}
	var buf bytes.Buffer
	if _, err := saveGraph(t.Context(), &buf, &saved); err != nil {
		t.Fatalf("saveGraph: %v", err)
	}
	r := bytes.NewReader(buf.Bytes())
	hdr, err := ReadHeaderMode(&wire.Reader{Reader: r})
	if err != nil {
		t.Fatalf("ReadHeaderMode: %v", err)
	}
	graph := buf.Bytes()[buf.Len()-r.Len():]

	// The stream ends with the only array object's chunks: one chunk
	// starting at element 0 with 2 elements, 42 and 43. Append an empty
	// chunk at element 2, the end of the array.
	oneChunk := []byte{1, 0, 2, 42, 43}
	if !bytes.HasSuffix(graph, oneChunk) {
		t.Fatalf("unexpected encoding % x, want suffix % x", graph, oneChunk)
	}
	twoChunks := []byte{2, 0, 2, 42, 43, 0, 0}
	modified := append(slices.Clone(graph[:len(graph)-len(oneChunk)]), twoChunks...)

	var checkpoint bytes.Buffer
	if err := writeGraphHeader(&wire.Writer{Writer: &checkpoint}, uint64(len(modified))); err != nil {
		t.Fatal(err)
	}
	checkpoint.Write(modified)
	if hdr.Length != uint64(len(graph)) {
		t.Fatalf("header length %d, want %d", hdr.Length, len(graph))
	}

	var loaded []uint8
	const want = "invalid chunk"
	if _, err := Load(t.Context(), &checkpoint, &loaded); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Load = %v (loaded %v), want error containing %q", err, loaded, want)
	}
}
