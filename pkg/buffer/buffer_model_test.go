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
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

// This file checks Buffer against a reference model in which every buffer is
// a plain []byte. A random sequence of operations is applied to a small set
// of buffers and to their models; after every operation the contents and
// sizes of all buffers must match their models and the internal invariants of
// Buffer, View and chunk must hold. Because all buffers are checked after
// every operation, any write through one buffer that leaks into another
// (broken copy-on-write) or any chunk that is returned to its pool while still
// in use (and is then reused) shows up as a content mismatch.

const modelSlots = 3

// modelOp is one operation of the model test. The meaning of the integer
// arguments depends on kind.
type modelOp struct {
	kind   int
	s, d   int
	a, b   int
	c      int
	data   []byte
	stride byte
}

const (
	opAppend = iota
	opPrepend
	opAppendCopy
	opTrimFront
	opTruncate
	opGrowTo
	opClone
	opDeepClone
	opMerge
	opRelease
	opPullUpWrite
	opReadAt
	opSubApply
	opSubApplyUntil
	opReadToWriter
	opWriteFromReader
	opBufferRead
	opReadByte
	opChecksum
	opTransfer
	opMakeWithView
	opApply
	opSaveRestore
	numOps
)

var opNames = [...]string{
	"Append", "Prepend", "AppendCopy", "TrimFront", "Truncate", "GrowTo",
	"Clone", "DeepClone", "Merge", "Release", "PullUpWrite", "ReadAt",
	"SubApply", "SubApplyUntil", "ReadToWriter", "WriteFromReader",
	"BufferRead", "ReadByte", "Checksum", "Transfer", "MakeWithView", "Apply", "SaveRestore",
}

func (op modelOp) String() string {
	return fmt.Sprintf("%s(s=%d d=%d a=%d b=%d c=%d len=%d)", opNames[op.kind], op.s, op.d, op.a, op.b, op.c, len(op.data))
}

// opDecoder turns an arbitrary byte string into a sequence of operations, so
// that the same harness can be driven by math/rand and by the Go fuzzer.
type opDecoder struct {
	in []byte
}

func (d *opDecoder) byte() byte {
	if len(d.in) == 0 {
		return 0
	}
	b := d.in[0]
	d.in = d.in[1:]
	return b
}

// size returns a small size biased towards chunk-size boundaries.
func (d *opDecoder) size() int {
	b := int(d.byte())
	switch b % 8 {
	case 0:
		return 0
	case 1:
		return 1 + b%8
	case 2:
		return 63 + b%3 // 63, 64, 65
	case 3:
		return 127 + b%3
	case 4:
		return 200 + int(d.byte())
	default:
		return b % 70
	}
}

func decodeOps(in []byte) []modelOp {
	d := &opDecoder{in: in}
	var ops []modelOp
	for len(d.in) > 0 {
		op := modelOp{
			kind: int(d.byte()) % numOps,
			s:    int(d.byte()) % modelSlots,
			d:    int(d.byte()) % modelSlots,
		}
		op.a = d.size()
		op.b = d.size()
		op.c = int(d.byte())
		n := d.size()
		op.stride = d.byte()
		op.data = make([]byte, n)
		for i := range op.data {
			op.data[i] = byte(i)*op.stride + byte(op.c) + 1
		}
		ops = append(ops, op)
	}
	return ops
}

type modelState struct {
	bufs   [modelSlots]Buffer
	models [modelSlots][]byte
}

// newViewFor returns a view holding data whose read index is pre bytes into
// its chunk and which has extra bytes of capacity after the data.
func newViewFor(data []byte, pre, extra int) *View {
	v := NewView(pre + len(data) + extra)
	v.Grow(pre)
	v.TrimFront(pre)
	v.Write(data)
	return v
}

func clampLen(n, max int) int {
	if max <= 0 {
		return 0
	}
	if n > max {
		return n % (max + 1)
	}
	return n
}

func (st *modelState) apply(op modelOp) error {
	b := &st.bufs[op.s]
	m := st.models[op.s]
	size := len(m)
	switch op.kind {
	case opAppend:
		if err := b.Append(newViewFor(op.data, op.b%5, op.a)); err != nil {
			return err
		}
		st.models[op.s] = append(m, op.data...)
	case opPrepend:
		if err := b.Prepend(newViewFor(op.data, op.b, op.a%3)); err != nil {
			return err
		}
		st.models[op.s] = append(append([]byte{}, op.data...), m...)
	case opAppendCopy:
		b.AppendCopy(op.data, op.a)
		st.models[op.s] = append(m, op.data...)
	case opTrimFront:
		n := clampLen(op.a, size+2)
		b.TrimFront(int64(n))
		if n > size {
			n = size
		}
		st.models[op.s] = m[n:]
	case opTruncate:
		n := clampLen(op.a, size+2)
		b.Truncate(int64(n))
		if n < size {
			st.models[op.s] = m[:n]
		}
	case opGrowTo:
		n := size + op.a%80
		zero := op.c%2 == 0
		b.GrowTo(int64(n), zero)
		if zero {
			st.models[op.s] = append(m, make([]byte, n-size)...)
		} else {
			// The contents of the grown region are unspecified; adopt
			// whatever the buffer holds. Other buffers are still
			// checked for interference.
			got := b.Flatten()
			if len(got) != n {
				return fmt.Errorf("GrowTo(%d, false): size %d", n, len(got))
			}
			st.models[op.s] = append(m, got[size:]...)
		}
	case opClone:
		if op.s == op.d {
			return nil
		}
		st.bufs[op.d].Release()
		st.bufs[op.d] = b.Clone()
		st.models[op.d] = append([]byte{}, m...)
	case opDeepClone:
		if op.s == op.d {
			return nil
		}
		st.bufs[op.d].Release()
		st.bufs[op.d] = b.DeepClone()
		st.models[op.d] = append([]byte{}, m...)
	case opMerge:
		if op.s == op.d {
			return nil
		}
		st.bufs[op.d].Merge(b)
		st.models[op.d] = append(st.models[op.d], m...)
		st.models[op.s] = nil
	case opRelease:
		b.Release()
		st.models[op.s] = nil
	case opPullUpWrite:
		off := clampLen(op.a, size)
		n := clampLen(op.b, size-off)
		v, ok := b.PullUp(off, n)
		if !ok {
			return fmt.Errorf("PullUp(%d, %d) failed on size %d", off, n, size)
		}
		s := v.AsSlice()
		if len(s) != n {
			return fmt.Errorf("PullUp(%d, %d) returned %d bytes", off, n, len(s))
		}
		if !bytes.Equal(s, m[off:off+n]) {
			return fmt.Errorf("PullUp(%d, %d) = %x, want %x", off, n, s, m[off:off+n])
		}
		// Write through the returned memory, as PacketBuffer does
		// when pushing headers.
		for i := range s {
			s[i] = byte(i) ^ byte(op.c) ^ 0xa5
		}
		mm := append([]byte{}, m...)
		copy(mm[off:], s)
		st.models[op.s] = mm
	case opReadAt:
		off := clampLen(op.a, size+2)
		p := make([]byte, op.b)
		n, err := b.ReadAt(p, int64(off))
		want := 0
		if off < size {
			want = copy(make([]byte, op.b), m[off:])
		}
		if n != want {
			return fmt.Errorf("ReadAt(len=%d, off=%d) = %d, want %d", op.b, off, n, want)
		}
		if n > 0 && !bytes.Equal(p[:n], m[off:off+n]) {
			return fmt.Errorf("ReadAt(len=%d, off=%d) data mismatch", op.b, off)
		}
		if n < len(p) && err != io.EOF {
			return fmt.Errorf("ReadAt(len=%d, off=%d) short read with err=%v", op.b, off, err)
		}
	case opSubApply, opSubApplyUntil:
		off := clampLen(op.a, size+2)
		n := op.b
		var got []byte
		calls := 0
		stopAfter := op.c%3 + 1
		if op.kind == opSubApply {
			b.SubApply(off, n, func(v *View) {
				got = append(got, v.AsSlice()...)
			})
		} else {
			b.SubApplyUntil(off, n, func(v *View) bool {
				got = append(got, v.AsSlice()...)
				calls++
				return calls < stopAfter
			})
		}
		var want []byte
		if off < size {
			want = m[off:min(size, off+n)]
		}
		if op.kind == opSubApplyUntil {
			if !bytes.HasPrefix(want, got) {
				return fmt.Errorf("SubApplyUntil(%d, %d) = %x, want prefix of %x", off, n, got, want)
			}
		} else if !bytes.Equal(got, want) {
			return fmt.Errorf("SubApply(%d, %d) = %x, want %x", off, n, got, want)
		}
	case opApply:
		var got []byte
		b.Apply(func(v *View) { got = append(got, v.AsSlice()...) })
		if !bytes.Equal(got, m) {
			return fmt.Errorf("Apply = %x, want %x", got, m)
		}
	case opReadToWriter:
		count := clampLen(op.a, size+2)
		var w bytes.Buffer
		n, err := b.ReadToWriter(&w, int64(count))
		want := min(count, size)
		if err != nil || int(n) != want || !bytes.Equal(w.Bytes(), m[:want]) {
			return fmt.Errorf("ReadToWriter(%d) = %d, %v, %x; want %d, %x", count, n, err, w.Bytes(), want, m[:want])
		}
	case opWriteFromReader:
		n, err := b.WriteFromReader(bytes.NewReader(op.data), int64(len(op.data)))
		if err != nil || int(n) != len(op.data) {
			return fmt.Errorf("WriteFromReader = %d, %v", n, err)
		}
		st.models[op.s] = append(m, op.data...)
	case opBufferRead:
		p := make([]byte, op.a)
		n, err := b.read(p)
		want := min(op.a, size)
		if n != want || !bytes.Equal(p[:n], m[:n]) {
			return fmt.Errorf("read(%d) = %d, %v; want %d", op.a, n, err, want)
		}
		st.models[op.s] = m[n:]
	case opReadByte:
		c, err := b.readByte()
		if size == 0 {
			if err != io.EOF {
				return fmt.Errorf("readByte on empty buffer: err=%v", err)
			}
			return nil
		}
		if err != nil || c != m[0] {
			return fmt.Errorf("readByte = %d, %v; want %d", c, err, m[0])
		}
		st.models[op.s] = m[1:]
	case opChecksum:
		off := clampLen(op.a, size+1)
		got := b.Checksum(off)
		var want uint16
		if off < size {
			want = checksum.Checksum(m[off:], 0)
		}
		if got != want {
			return fmt.Errorf("Checksum(%d) = %#x, want %#x", off, got, want)
		}
	case opTransfer:
		// This is the pattern used by stack.PacketData.ReadFrom: share
		// a prefix of s into d without copying, then drop it from s.
		if op.s == op.d {
			return nil
		}
		n := clampLen(op.a, size)
		clone := b.Clone()
		clone.Truncate(int64(n))
		st.bufs[op.d].Merge(&clone)
		b.TrimFront(int64(n))
		st.models[op.d] = append(st.models[op.d], m[:n]...)
		st.models[op.s] = m[n:]
	case opMakeWithView:
		b.Release()
		*b = MakeWithView(newViewFor(op.data, op.b%3, op.a))
		st.models[op.s] = append([]byte{}, op.data...)
	case opSaveRestore:
		data := b.saveData()
		b.Release()
		b.loadData(context.Background(), data)
	default:
		panic("unknown op")
	}
	return nil
}

// check verifies that every buffer matches its model and that the internal
// invariants hold across all buffers.
func (st *modelState) check() error {
	// refs counts the views, over all live buffers, that point at each
	// chunk. Since the harness holds no other references, this must be
	// exactly the chunk's reference count.
	refs := make(map[*chunk]int64)
	for i := range st.bufs {
		b := &st.bufs[i]
		m := st.models[i]
		var sum int64
		var flat []byte
		for v := b.data.Front(); v != nil; v = v.Next() {
			if v.chunk == nil {
				return fmt.Errorf("buf %d: view with nil chunk", i)
			}
			if v.read < 0 || v.read > v.write || v.write > len(v.chunk.data) {
				return fmt.Errorf("buf %d: view indices read=%d write=%d cap=%d", i, v.read, v.write, len(v.chunk.data))
			}
			if v.Size() == 0 {
				return fmt.Errorf("buf %d: empty view in list", i)
			}
			sum += int64(v.Size())
			refs[v.chunk]++
			flat = append(flat, v.AsSlice()...)
		}
		if sum != b.size {
			return fmt.Errorf("buf %d: size field %d != sum of view sizes %d", i, b.size, sum)
		}
		if int(b.Size()) != len(m) {
			return fmt.Errorf("buf %d: Size() = %d, model %d", i, b.Size(), len(m))
		}
		if !bytes.Equal(flat, m) {
			return fmt.Errorf("buf %d: contents\n got %x\nwant %x", i, flat, m)
		}
		if f := b.Flatten(); !bytes.Equal(f, m) && !(len(f) == 0 && len(m) == 0) {
			return fmt.Errorf("buf %d: Flatten mismatch", i)
		}
	}
	for c, n := range refs {
		if got := c.ReadRefs(); got != n {
			return fmt.Errorf("chunk %p (cap %d): refcount %d, but referenced by %d live views", c, len(c.data), got, n)
		}
	}
	return nil
}

func (st *modelState) release() {
	for i := range st.bufs {
		st.bufs[i].Release()
	}
}

// runModel applies ops and returns the index of the first failing operation
// and its error, or -1, nil.
func runModel(ops []modelOp) (idx int, err error) {
	st := &modelState{}
	defer st.release()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	for i, op := range ops {
		idx = i
		if err := st.apply(op); err != nil {
			return i, err
		}
		if err := st.check(); err != nil {
			return i, fmt.Errorf("after op: %w", err)
		}
	}
	return -1, nil
}

// shrinkOps greedily removes operations while the sequence still fails.
func shrinkOps(ops []modelOp) []modelOp {
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(ops); i++ {
			cand := append(append([]modelOp{}, ops[:i]...), ops[i+1:]...)
			if _, err := runModel(cand); err != nil {
				ops = cand
				changed = true
				i--
			}
		}
	}
	return ops
}

func reportFailure(t *testing.T, ops []modelOp) {
	t.Helper()
	idx, err := runModel(ops)
	min := shrinkOps(ops[:idx+1])
	_, minErr := runModel(min)
	var sb strings.Builder
	for _, op := range min {
		fmt.Fprintf(&sb, "  %v\n", op)
	}
	t.Fatalf("model divergence at op %d: %v\nminimal sequence (%d ops), error %v:\n%s", idx, err, len(min), minErr, sb.String())
}

func TestBufferModel(t *testing.T) {
	iters := 3000
	if testing.Short() {
		iters = 300
	}
	for seed := int64(0); seed < int64(iters); seed++ {
		rng := rand.New(rand.NewSource(seed))
		in := make([]byte, 9*(20+rng.Intn(60)))
		rng.Read(in)
		ops := decodeOps(in)
		if _, err := runModel(ops); err != nil {
			t.Logf("seed %d", seed)
			reportFailure(t, ops)
		}
	}
}

func FuzzBufferModel(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 1, 2, 3, 2, 1})
	f.Fuzz(func(t *testing.T, in []byte) {
		ops := decodeOps(in)
		if _, err := runModel(ops); err != nil {
			reportFailure(t, ops)
		}
	})
}

// The following is a model test of View on its own: a few views, some of them
// sharing chunks through Clone, against []byte models.

const (
	vopNew = iota
	vopClone
	vopWrite
	vopWriteAt
	vopReadFrom
	vopRead
	vopReadByte
	vopReadAt
	vopTrimFront
	vopCapLength
	vopGrow
	vopWriteTo
	vopReset
	vopRelease
	numVOps
)

type viewModelState struct {
	views  [modelSlots]*View
	models [modelSlots][]byte
}

func (st *viewModelState) apply(op modelOp) error {
	if op.kind != vopNew && st.views[op.s] == nil {
		return nil
	}
	v := st.views[op.s]
	m := st.models[op.s]
	size := len(m)
	switch op.kind {
	case vopNew:
		if v != nil {
			v.Release()
		}
		st.views[op.s] = newViewFor(op.data, op.b%4, op.a%9)
		st.models[op.s] = append([]byte{}, op.data...)
	case vopClone:
		if op.s == op.d {
			return nil
		}
		if st.views[op.d] != nil {
			st.views[op.d].Release()
		}
		st.views[op.d] = v.Clone()
		st.models[op.d] = append([]byte{}, m...)
	case vopWrite:
		n, err := v.Write(op.data)
		if n != len(op.data) || err != nil {
			return fmt.Errorf("Write = %d, %v", n, err)
		}
		st.models[op.s] = append(append([]byte{}, m...), op.data...)
	case vopWriteAt:
		off := clampLen(op.a, size)
		data := op.data[:clampLen(len(op.data), size-off)]
		n, err := v.WriteAt(data, off)
		if n != len(data) || err != nil {
			return fmt.Errorf("WriteAt(%d, off=%d) = %d, %v", len(data), off, n, err)
		}
		mm := append([]byte{}, m...)
		copy(mm[off:], data)
		st.models[op.s] = mm
	case vopReadFrom:
		n, err := v.ReadFrom(bytes.NewReader(op.data))
		if int(n) != len(op.data) || err != nil {
			return fmt.Errorf("ReadFrom = %d, %v", n, err)
		}
		st.models[op.s] = append(append([]byte{}, m...), op.data...)
	case vopRead:
		p := make([]byte, op.a)
		n, err := v.Read(p)
		want := min(op.a, size)
		if n != want || !bytes.Equal(p[:n], m[:n]) {
			return fmt.Errorf("Read(%d) = %d, %v", op.a, n, err)
		}
		if op.a > 0 && size == 0 && err != io.EOF {
			return fmt.Errorf("Read on empty view: err %v", err)
		}
		st.models[op.s] = m[n:]
	case vopReadByte:
		c, err := v.ReadByte()
		if size == 0 {
			if err != io.EOF {
				return fmt.Errorf("ReadByte on empty view: %v", err)
			}
			return nil
		}
		if c != m[0] || err != nil {
			return fmt.Errorf("ReadByte = %d, %v", c, err)
		}
		st.models[op.s] = m[1:]
	case vopReadAt:
		off := clampLen(op.a, size)
		p := make([]byte, op.b)
		n, err := v.ReadAt(p, off)
		want := min(op.b, size-off)
		if n != want || err != nil || !bytes.Equal(p[:n], m[off:off+n]) {
			return fmt.Errorf("ReadAt(%d, %d) = %d, %v", op.b, off, n, err)
		}
	case vopTrimFront:
		n := clampLen(op.a, size)
		v.TrimFront(n)
		st.models[op.s] = m[n:]
	case vopCapLength:
		n := op.a
		v.CapLength(n)
		if n < size {
			st.models[op.s] = m[:n]
		}
	case vopGrow:
		n := op.a % 40
		v.Grow(n)
		// The grown bytes are unspecified; adopt them.
		got := v.AsSlice()
		if len(got) != size+n {
			return fmt.Errorf("Grow(%d): size %d, want %d", n, len(got), size+n)
		}
		st.models[op.s] = append(append([]byte{}, m...), got[size:]...)
	case vopWriteTo:
		var w bytes.Buffer
		n, err := v.WriteTo(&w)
		if int(n) != size || err != nil || !bytes.Equal(w.Bytes(), m) {
			return fmt.Errorf("WriteTo = %d, %v", n, err)
		}
		st.models[op.s] = nil
	case vopReset:
		v.Reset()
		st.models[op.s] = nil
	case vopRelease:
		v.Release()
		st.views[op.s] = nil
		st.models[op.s] = nil
	}
	return nil
}

func (st *viewModelState) check() error {
	refs := make(map[*chunk]int64)
	for i, v := range st.views {
		if v == nil {
			continue
		}
		if v.read < 0 || v.read > v.write || v.write > len(v.chunk.data) {
			return fmt.Errorf("view %d: indices read=%d write=%d cap=%d", i, v.read, v.write, len(v.chunk.data))
		}
		refs[v.chunk]++
		if !bytes.Equal(v.AsSlice(), st.models[i]) && !(v.Size() == 0 && len(st.models[i]) == 0) {
			return fmt.Errorf("view %d: contents\n got %x\nwant %x", i, v.AsSlice(), st.models[i])
		}
	}
	for c, n := range refs {
		if got := c.ReadRefs(); got != n {
			return fmt.Errorf("chunk %p: refcount %d, referenced by %d views", c, got, n)
		}
	}
	return nil
}

func runViewModel(ops []modelOp) (idx int, err error) {
	st := &viewModelState{}
	defer func() {
		for _, v := range st.views {
			if v != nil {
				v.Release()
			}
		}
	}()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	for i, op := range ops {
		idx = i
		op.kind %= numVOps
		if err := st.apply(op); err != nil {
			return i, err
		}
		if err := st.check(); err != nil {
			return i, fmt.Errorf("after %v: %w", op, err)
		}
	}
	return -1, nil
}

func TestViewModel(t *testing.T) {
	for seed := int64(0); seed < 3000; seed++ {
		rng := rand.New(rand.NewSource(seed))
		in := make([]byte, 9*(20+rng.Intn(60)))
		rng.Read(in)
		ops := decodeOps(in)
		if idx, err := runViewModel(ops); err != nil {
			t.Fatalf("seed %d: op %d: %v", seed, idx, err)
		}
	}
}

// shortReader returns its data and then io.EOF, possibly in several reads.
type shortReader struct {
	data  []byte
	chunk int
}

func (r *shortReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.chunk)], r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestWriteFromReaderShortReader(t *testing.T) {
	for _, tc := range []struct {
		name  string
		data  int
		count int64
		chunk int
	}{
		{"short", 3, 10, 3},
		{"short multi-read", 100, 1000, 7},
		{"short across chunks", MaxChunkSize + 10, 3 * MaxChunkSize, 4096},
		{"empty", 0, 10, 1},
		{"exact", 50, 50, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, tc.data)
			for i := range data {
				data[i] = byte(i * 7)
			}
			type result struct {
				n   int64
				err error
				got []byte
			}
			done := make(chan result, 1)
			go func() {
				var b Buffer
				defer b.Release()
				n, err := b.WriteFromReader(&shortReader{data: data, chunk: tc.chunk}, tc.count)
				done <- result{n, err, b.Flatten()}
			}()
			select {
			case r := <-done:
				want := min(int64(tc.data), tc.count)
				if r.n != want || r.err != nil || !bytes.Equal(r.got, data[:want]) {
					t.Errorf("WriteFromReader = %d, %v (len %d); want %d, nil", r.n, r.err, len(r.got), want)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("WriteFromReader(reader of %d bytes, count=%d) did not return", tc.data, tc.count)
			}
		})
	}
}

// TestConcurrentCloneWrites writes through PullUp into several clones of one
// buffer from different goroutines, as happens when a packet is cloned and
// delivered to several endpoints. Each clone must see only its own writes;
// run with -race to also check the ordering of copy-on-write against the
// in-place write of the last owner.
func TestConcurrentCloneWrites(t *testing.T) {
	const workers = 4
	for iter := 0; iter < 200; iter++ {
		orig := []byte(strings.Repeat("0123456789abcdef", 12))
		var b Buffer
		for i := 0; i < len(orig); i += 50 {
			b.Append(NewViewWithData(orig[i:min(i+50, len(orig))]))
		}
		clones := make([]Buffer, workers)
		for i := range clones {
			clones[i] = b.Clone()
		}
		b.Release()
		errs := make(chan error, workers)
		for w := 0; w < workers; w++ {
			go func(w int) {
				c := &clones[w]
				defer c.Release()
				want := append([]byte{}, orig...)
				for k := 0; k < 20; k++ {
					off := (k*7 + w*3) % (len(orig) - 30)
					n := 1 + (k*5+w)%30
					v, ok := c.PullUp(off, n)
					if !ok {
						errs <- fmt.Errorf("worker %d: PullUp(%d, %d) failed", w, off, n)
						return
					}
					s := v.AsSlice()
					for i := range s {
						s[i] = byte(w*16 + k)
					}
					copy(want[off:], s)
				}
				if got := c.Flatten(); !bytes.Equal(got, want) {
					errs <- fmt.Errorf("worker %d: contents\n got %q\nwant %q", w, got, want)
					return
				}
				errs <- nil
			}(w)
		}
		for w := 0; w < workers; w++ {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
}
