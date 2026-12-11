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
	"io"
	"testing"

	"gvisor.dev/gvisor/pkg/state/wire"
)

func TestLoadGraphLengthBeyondInput(t *testing.T) {
	for _, length := range []uint64{1, readStreamChunk + 1, maxStreamLength} {
		var buf bytes.Buffer
		w := wire.Writer{Writer: &buf}
		wire.SaveUint(&w, length|objectFlag|graphObjectFlag)
		buf.WriteString("data")
		var root int
		if _, err := Load(t.Context(), bytes.NewReader(buf.Bytes()), &root); err == nil {
			t.Errorf("Load of a stream of %d bytes with header length %d succeeded", buf.Len(), length)
		}
	}
}

func TestReadStream(t *testing.T) {
	data := make([]byte, readStreamChunk+5)
	for i := range data {
		data[i] = byte(i)
	}
	for _, n := range []int{0, 1, readStreamChunk, readStreamChunk + 1, len(data)} {
		got, err := readStream(bytes.NewReader(data), uint64(n))
		if err != nil || !bytes.Equal(got, data[:n]) {
			t.Errorf("readStream(%d) = %d bytes, %v; want %d bytes", n, len(got), err, n)
		}
		if _, err := readStream(bytes.NewReader(data[:n]), uint64(n)+1); err != io.EOF && err != io.ErrUnexpectedEOF {
			t.Errorf("readStream(%d) of %d bytes: got %v, want EOF", n+1, n, err)
		}
	}
}

func TestGraphEmptyChunkAtArrayEnd(t *testing.T) {
	root := []int64{5, 6}
	var buf bytes.Buffer
	if _, err := Save(t.Context(), &buf, &root); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	// Replace the backing array's chunk (position 0, count 2, and two
	// int64s) with an empty chunk at position 2, and fix the length in the
	// header. The stream is valid, and must not form pointers beyond the
	// array (which checkptr reports).
	data := buf.Bytes()
	chunk := []byte{0, 2, 5, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.HasSuffix(data, chunk) {
		t.Fatalf("unexpected encoding %x", data)
	}
	data = append(data[:len(data)-len(chunk)], 2, 0)
	data[0] -= byte(len(chunk) - 2)
	var loaded []int64
	if _, err := Load(t.Context(), bytes.NewReader(data), &loaded); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded) != 2 || loaded[0] != 0 || loaded[1] != 0 {
		t.Errorf("loaded %v, want [0 0]", loaded)
	}
}
