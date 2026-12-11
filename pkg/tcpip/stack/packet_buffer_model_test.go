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

package stack

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

// This file checks PacketBuffer against a reference model. Each packet is
// modelled as the flat byte contents of its underlying buffer (reserved
// header space included) plus the reserved, pushed and consumed counters and
// the offset and length of every header. Random operations are applied to a
// few packets, some of them sharing memory through Clone, CloneToInbound and
// the Data() helpers that move data between packets without copying. After
// every operation every live packet must match its model, so a header or data
// write through one packet that is visible in another one is reported.

const pkSlots = 3

type pkModel struct {
	all      []byte
	reserved int
	pushed   int
	consumed int
	hdrs     [numHeaderType]headerInfo
}

func (m *pkModel) clone() *pkModel {
	c := *m
	c.all = append([]byte{}, m.all...)
	return &c
}

func (m *pkModel) dataOffset() int { return m.reserved + m.consumed }

type pkOp struct {
	kind int
	s, d int
	a, b int
	c    int
	data []byte
}

const (
	pkNew = iota
	pkPush
	pkConsume
	pkHeaderWrite
	pkDataConsume
	pkDataPullUpWrite
	pkAppendView
	pkAppendCopy
	pkTrimFront
	pkCapLength
	pkReadTo
	pkReadFrom
	pkReadFromPacketData
	pkMerge
	pkClone
	pkCloneToInbound
	pkDeepCopy
	pkDecRef
	pkToBuffer
	pkCloneWriteBoth
	pkReserve
	pkPayloadSince
	pkChecksum
	pkMergeFragment
	numPkOps
)

var pkOpNames = [...]string{
	"New", "Push", "Consume", "HeaderWrite", "DataConsume", "DataPullUpWrite",
	"AppendView", "AppendCopy", "TrimFront", "CapLength", "ReadTo", "ReadFrom",
	"ReadFromPacketData", "Merge", "Clone", "CloneToInbound", "DeepCopy",
	"DecRef", "ToBuffer", "CloneWriteBoth", "Reserve", "PayloadSince",
	"Checksum", "MergeFragment",
}

func (op pkOp) String() string {
	return fmt.Sprintf("%s(s=%d d=%d a=%d b=%d c=%d len=%d)", pkOpNames[op.kind], op.s, op.d, op.a, op.b, op.c, len(op.data))
}

func decodePkOps(in []byte) []pkOp {
	next := func() int {
		if len(in) == 0 {
			return 0
		}
		b := in[0]
		in = in[1:]
		return int(b)
	}
	var ops []pkOp
	for len(in) > 0 {
		op := pkOp{
			kind: next() % numPkOps,
			s:    next() % pkSlots,
			d:    next() % pkSlots,
			a:    next(),
			b:    next(),
			c:    next(),
		}
		n := next() % 90
		if n > 80 {
			n = 200 + next()
		}
		op.data = make([]byte, n)
		for i := range op.data {
			op.data[i] = byte(i*op.c + op.a + 1)
		}
		ops = append(ops, op)
	}
	return ops
}

// multiViewBuffer returns a buffer holding data split over several views.
func multiViewBuffer(data []byte, split int) buffer.Buffer {
	var b buffer.Buffer
	if split <= 0 {
		split = 1
	}
	for len(data) > 0 {
		n := min(split, len(data))
		v := buffer.NewView(n + split%3)
		v.Write(data[:n])
		b.Append(v)
		data = data[n:]
	}
	return b
}

type pkState struct {
	pks    [pkSlots]*PacketBuffer
	models [pkSlots]*pkModel
}

func fill(s []byte, seed int) {
	for i := range s {
		s[i] = byte(i*13+seed) ^ 0x5a
	}
}

func (st *pkState) drop(i int) {
	if st.pks[i] != nil {
		st.pks[i].DecRef()
		st.pks[i] = nil
		st.models[i] = nil
	}
}

func (st *pkState) apply(op pkOp) error {
	if op.kind != pkNew && st.pks[op.s] == nil {
		return nil
	}
	pk := st.pks[op.s]
	m := st.models[op.s]
	switch op.kind {
	case pkNew:
		st.drop(op.s)
		reserve := []int{0, 14, 34, 54, 64, 100}[op.a%6]
		st.pks[op.s] = NewPacketBuffer(PacketBufferOptions{
			ReserveHeaderBytes: reserve,
			Payload:            multiViewBuffer(op.data, 1+op.b%70),
		})
		st.models[op.s] = &pkModel{
			all:      append(make([]byte, reserve), op.data...),
			reserved: reserve,
		}
	case pkPush:
		typ := headerType(op.b % int(numHeaderType))
		size := 1 + op.a%30
		if m.hdrs[typ].length > 0 || m.pushed+size > m.reserved {
			return nil
		}
		s := pk.push(typ, size)
		if len(s) != size {
			return fmt.Errorf("push(%d, %d) returned %d bytes", typ, size, len(s))
		}
		fill(s, op.c)
		m.pushed += size
		m.hdrs[typ] = headerInfo{offset: -m.pushed, length: size}
		copy(m.all[m.reserved-m.pushed:], s)
	case pkConsume:
		typ := headerType(op.b % int(numHeaderType))
		size := 1 + op.a%40
		if m.hdrs[typ].length > 0 {
			return nil
		}
		s, ok := pk.consume(typ, size)
		wantOK := m.dataOffset()+size <= len(m.all)
		if ok != wantOK {
			return fmt.Errorf("consume(%d, %d) ok=%t, want %t", typ, size, ok, wantOK)
		}
		if !ok {
			return nil
		}
		if want := m.all[m.dataOffset() : m.dataOffset()+size]; !bytes.Equal(s, want) {
			return fmt.Errorf("consume(%d, %d) = %x, want %x", typ, size, s, want)
		}
		m.hdrs[typ] = headerInfo{offset: m.consumed, length: size}
		m.consumed += size
	case pkHeaderWrite:
		// Rewrite a header in place, as forwarding (TTL) and NAT do.
		typ := headerType(op.b % int(numHeaderType))
		h := m.hdrs[typ]
		s := pk.headerTypeSlice(typ)
		if len(s) != h.length {
			return fmt.Errorf("header %d: %d bytes, want %d", typ, len(s), h.length)
		}
		fill(s, op.c)
		copy(m.all[m.reserved+h.offset:], s)
	case pkDataConsume:
		n := op.a % 50
		s, ok := pk.Data().Consume(n)
		wantOK := m.dataOffset()+n <= len(m.all)
		if ok != wantOK {
			return fmt.Errorf("Data().Consume(%d) ok=%t, want %t", n, ok, wantOK)
		}
		if !ok {
			return nil
		}
		if want := m.all[m.dataOffset() : m.dataOffset()+n]; !bytes.Equal(s, want) && n > 0 {
			return fmt.Errorf("Data().Consume(%d) = %x, want %x", n, s, want)
		}
		m.consumed += n
	case pkDataPullUpWrite:
		n := op.a % 120
		s, ok := pk.Data().PullUp(n)
		wantOK := m.dataOffset()+n <= len(m.all)
		if ok != wantOK {
			return fmt.Errorf("Data().PullUp(%d) ok=%t, want %t", n, ok, wantOK)
		}
		if !ok || n == 0 {
			return nil
		}
		if want := m.all[m.dataOffset() : m.dataOffset()+n]; !bytes.Equal(s, want) {
			return fmt.Errorf("Data().PullUp(%d) = %x, want %x", n, s, want)
		}
		fill(s, op.c)
		copy(m.all[m.dataOffset():], s)
	case pkAppendView:
		v := buffer.NewView(len(op.data) + op.b%5)
		v.Write(op.data)
		pk.Data().AppendView(v)
		m.all = append(m.all, op.data...)
	case pkAppendCopy:
		src := st.pks[op.d]
		if src == nil || op.d == op.s {
			return nil
		}
		pk.Data().AppendCopy(src.Data(), op.b%200)
		sm := st.models[op.d]
		m.all = append(m.all, sm.all[sm.dataOffset():]...)
	case pkTrimFront:
		size := len(m.all) - m.dataOffset()
		n := op.a % (size + 3)
		pk.Data().TrimFront(n)
		if n >= size {
			m.all = m.all[:m.dataOffset()]
		} else {
			m.all = append(m.all[:m.dataOffset():m.dataOffset()], m.all[m.dataOffset()+n:]...)
		}
	case pkCapLength:
		size := len(m.all) - m.dataOffset()
		n := op.a % (size + 3)
		pk.Data().CapLength(n)
		if n < size {
			m.all = m.all[:m.dataOffset()+n]
		}
	case pkReadTo:
		var w bytes.Buffer
		peek := op.b%2 == 0
		n, err := pk.Data().ReadTo(&w, peek)
		want := m.all[m.dataOffset():]
		if err != nil || n != len(want) || !bytes.Equal(w.Bytes(), want) {
			return fmt.Errorf("ReadTo = %d, %v, %x; want %x", n, err, w.Bytes(), want)
		}
		if !peek {
			m.all = m.all[:m.dataOffset()]
		}
	case pkReadFrom:
		src := multiViewBuffer(op.data, 1+op.b%40)
		n := pk.Data().ReadFrom(&src, op.a)
		want := min(op.a, len(op.data))
		rest := src.Flatten()
		src.Release()
		if n != want {
			return fmt.Errorf("ReadFrom(%d) = %d, want %d", op.a, n, want)
		}
		if !bytes.Equal(rest, op.data[want:]) && len(rest)+len(op.data[want:]) > 0 {
			return fmt.Errorf("ReadFrom(%d) left %x in src, want %x", op.a, rest, op.data[want:])
		}
		m.all = append(m.all, op.data[:want]...)
	case pkReadFromPacketData:
		src := st.pks[op.d]
		if src == nil || op.d == op.s {
			return nil
		}
		sm := st.models[op.d]
		size := len(sm.all) - sm.dataOffset()
		n := op.a % (size + 1)
		pk.Data().ReadFromPacketData(src.Data(), n)
		m.all = append(m.all, sm.all[sm.dataOffset():sm.dataOffset()+n]...)
		sm.all = append(sm.all[:sm.dataOffset():sm.dataOffset()], sm.all[sm.dataOffset()+n:]...)
	case pkMerge:
		src := st.pks[op.d]
		if src == nil || op.d == op.s {
			return nil
		}
		sm := st.models[op.d]
		pk.Data().Merge(src.Data())
		m.all = append(m.all, sm.all[sm.dataOffset():]...)
		// src's buffer is now empty; it can only be released.
		st.drop(op.d)
	case pkClone:
		if op.d == op.s {
			return nil
		}
		st.drop(op.d)
		st.pks[op.d] = pk.Clone()
		st.models[op.d] = m.clone()
	case pkCloneToInbound:
		if op.d == op.s {
			return nil
		}
		st.drop(op.d)
		st.pks[op.d] = pk.CloneToInbound()
		st.models[op.d] = &pkModel{
			all:      append([]byte{}, m.all...),
			reserved: m.reserved - m.pushed,
		}
	case pkDeepCopy:
		nh := m.hdrs[networkHeader]
		th := m.hdrs[transportHeader]
		if op.d == op.s || nh.length == 0 {
			return nil
		}
		// Only well-formed layouts: headers laid out in type order,
		// all pushed or all consumed.
		pos := m.reserved - m.pushed
		for typ := headerType(0); typ < numHeaderType; typ++ {
			h := m.hdrs[typ]
			if h.length == 0 {
				continue
			}
			if m.reserved+h.offset != pos {
				return nil
			}
			pos += h.length
		}
		reserve := []int{0, 20, 64}[op.b%3]
		start := m.reserved + nh.offset
		npk := pk.DeepCopyForForwarding(reserve)
		st.drop(op.d)
		st.pks[op.d] = npk
		nm := &pkModel{
			all:      append(make([]byte, reserve), m.all[start:]...),
			reserved: reserve,
		}
		nm.hdrs[networkHeader] = headerInfo{offset: 0, length: nh.length}
		nm.consumed = nh.length
		if th.length > 0 {
			nm.hdrs[transportHeader] = headerInfo{offset: nh.length, length: th.length}
			nm.consumed += th.length
		}
		st.models[op.d] = nm
	case pkDecRef:
		st.drop(op.s)
	case pkToBuffer:
		b := pk.ToBuffer()
		got := b.Flatten()
		b.Release()
		if want := m.all[m.reserved-m.pushed:]; !bytes.Equal(got, want) && len(want) > 0 {
			return fmt.Errorf("ToBuffer = %x, want %x", got, want)
		}
	case pkCloneWriteBoth:
		// Clone, then rewrite every header and the start of the data in
		// both copies.
		if op.d == op.s {
			return nil
		}
		st.drop(op.d)
		st.pks[op.d] = pk.Clone()
		st.models[op.d] = m.clone()
		for _, i := range []int{op.s, op.d} {
			p, pm := st.pks[i], st.models[i]
			for typ := headerType(0); typ < numHeaderType; typ++ {
				h := pm.hdrs[typ]
				if h.length == 0 {
					continue
				}
				s := p.headerTypeSlice(typ)
				fill(s, op.c+i)
				copy(pm.all[pm.reserved+h.offset:], s)
			}
			if n := min(8, len(pm.all)-pm.dataOffset()); n > 0 {
				s, _ := p.Data().PullUp(n)
				fill(s, op.c+i+100)
				copy(pm.all[pm.dataOffset():], s)
			}
		}
	case pkReserve:
		if m.reserved != 0 {
			return nil
		}
		r := 1 + op.a%60
		pk.ReserveHeaderBytes(r)
		m.reserved = r
		m.all = append(make([]byte, r), m.all...)
	case pkPayloadSince:
		typ := headerType(op.b % int(numHeaderType))
		h := m.hdrs[typ]
		if h.length == 0 {
			return nil
		}
		// PayloadSince assumes headers are laid out in type order.
		pos := m.reserved - m.pushed
		for t := headerType(0); t < numHeaderType; t++ {
			if m.hdrs[t].length == 0 {
				continue
			}
			if m.reserved+m.hdrs[t].offset != pos {
				return nil
			}
			pos += m.hdrs[t].length
		}
		v := PayloadSince(PacketHeader{pk: pk, typ: typ})
		got := v.AsSlice()
		want := m.all[m.reserved+h.offset:]
		v.Release()
		if !bytes.Equal(got, want) {
			return fmt.Errorf("PayloadSince(%d) = %x, want %x", typ, got, want)
		}
		tv := pk.ToView()
		got = tv.AsSlice()
		want = m.all[m.reserved-m.pushed:]
		eq := bytes.Equal(got, want)
		tv.Release()
		if !eq && len(want) > 0 {
			return fmt.Errorf("ToView mismatch")
		}
	case pkChecksum:
		var want uint16
		if d := m.all[m.dataOffset():]; len(d) > 0 {
			want = checksum.Checksum(d, 0)
		}
		if got := pk.Data().Checksum(); got != want {
			return fmt.Errorf("Data().Checksum() = %#x, want %#x", got, want)
		}
	case pkMergeFragment:
		src := st.pks[op.d]
		if src == nil || op.d == op.s {
			return nil
		}
		sm := st.models[op.d]
		MergeFragment(pk, src)
		m.all = append(m.all, sm.all[sm.dataOffset():]...)
		st.drop(op.d)
	}
	return nil
}

func (st *pkState) check() error {
	for i, pk := range st.pks {
		if pk == nil {
			continue
		}
		m := st.models[i]
		if pk.reserved != m.reserved || pk.pushed != m.pushed || pk.consumed != m.consumed {
			return fmt.Errorf("pk %d: reserved/pushed/consumed = %d/%d/%d, want %d/%d/%d", i, pk.reserved, pk.pushed, pk.consumed, m.reserved, m.pushed, m.consumed)
		}
		if got := pk.buf.Flatten(); !bytes.Equal(got, m.all) && len(m.all) > 0 {
			return fmt.Errorf("pk %d: contents\n got %x\nwant %x", i, got, m.all)
		}
		if int(pk.buf.Size()) != len(m.all) {
			return fmt.Errorf("pk %d: buf size %d, want %d", i, pk.buf.Size(), len(m.all))
		}
		if got, want := pk.Size(), len(m.all)-(m.reserved-m.pushed); got != want {
			return fmt.Errorf("pk %d: Size() = %d, want %d", i, got, want)
		}
		if got, want := pk.Data().Size(), len(m.all)-m.dataOffset(); got != want {
			return fmt.Errorf("pk %d: Data().Size() = %d, want %d", i, got, want)
		}
		if pk.Size() != pk.HeaderSize()+pk.Data().Size() {
			return fmt.Errorf("pk %d: Size %d != HeaderSize %d + Data().Size %d", i, pk.Size(), pk.HeaderSize(), pk.Data().Size())
		}
		if pk.AvailableHeaderBytes() != m.reserved-m.pushed {
			return fmt.Errorf("pk %d: AvailableHeaderBytes = %d", i, pk.AvailableHeaderBytes())
		}
		for typ := headerType(0); typ < numHeaderType; typ++ {
			h := m.hdrs[typ]
			// The offset of an absent (zero-length) header is not
			// meaningful.
			if got := pk.headers[typ]; got.length != h.length || (h.length > 0 && got != h) {
				return fmt.Errorf("pk %d: header %d = %+v, want %+v", i, typ, pk.headers[typ], h)
			}
			// Read without PullUp so that checking does not change the
			// layout of the buffer.
			got := Range{pk: pk, offset: m.reserved + h.offset, length: h.length}.ToSlice()
			want := m.all[m.reserved+h.offset : m.reserved+h.offset+h.length]
			if !bytes.Equal(got, want) && h.length > 0 {
				return fmt.Errorf("pk %d: header %d = %x, want %x", i, typ, got, want)
			}
		}
		if got, want := pk.Data().AsRange().ToSlice(), m.all[m.dataOffset():]; !bytes.Equal(got, want) && len(want) > 0 {
			return fmt.Errorf("pk %d: data = %x, want %x", i, got, want)
		}
		var sl []byte
		for _, s := range pk.AsSlices() {
			sl = append(sl, s...)
		}
		if want := m.all[m.reserved-m.pushed:]; !bytes.Equal(sl, want) && len(want) > 0 {
			return fmt.Errorf("pk %d: AsSlices = %x, want %x", i, sl, want)
		}
	}
	return nil
}

func runPkModel(ops []pkOp) (idx int, err error) {
	st := &pkState{}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
		for i := range st.pks {
			if st.pks[i] != nil {
				func() {
					defer func() { recover() }()
					st.drop(i)
				}()
			}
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

func reportPkFailure(t *testing.T, ops []pkOp) {
	t.Helper()
	idx, err := runPkModel(ops)
	min := ops[:idx+1]
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(min); i++ {
			cand := append(append([]pkOp{}, min[:i]...), min[i+1:]...)
			if _, err := runPkModel(cand); err != nil {
				min = cand
				changed = true
				i--
			}
		}
	}
	_, minErr := runPkModel(min)
	var sb strings.Builder
	for _, op := range min {
		fmt.Fprintf(&sb, "  %v\n", op)
	}
	t.Fatalf("model divergence at op %d: %v\nminimal sequence (%d ops), error %v:\n%s", idx, err, len(min), minErr, sb.String())
}

func TestPacketBufferModel(t *testing.T) {
	iters := 3000
	if testing.Short() {
		iters = 300
	}
	for seed := int64(0); seed < int64(iters); seed++ {
		rng := rand.New(rand.NewSource(seed))
		in := make([]byte, 7*(10+rng.Intn(60)))
		rng.Read(in)
		// Start every packet slot with a packet.
		ops := []pkOp{}
		for i := 0; i < pkSlots; i++ {
			ops = append(ops, decodePkOps([]byte{pkNew, byte(i), 0, byte(rng.Intn(256)), byte(rng.Intn(256)), 3, byte(rng.Intn(80))})...)
		}
		ops = append(ops, decodePkOps(in)...)
		if _, err := runPkModel(ops); err != nil {
			t.Logf("seed %d", seed)
			reportPkFailure(t, ops)
		}
	}
}

func FuzzPacketBufferModel(f *testing.F) {
	f.Add([]byte{0, 0, 0, 4, 3, 2, 50, 1, 0, 0, 7, 2, 1, 0, 14, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		ops := decodePkOps(in)
		if _, err := runPkModel(ops); err != nil {
			reportPkFailure(t, ops)
		}
	})
}

// headerTypeSlice returns the writable memory of header typ, as
// PacketHeader.Slice does.
func (pk *PacketBuffer) headerTypeSlice(typ headerType) []byte {
	return PacketHeader{pk: pk, typ: typ}.Slice()
}
