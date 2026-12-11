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

package fragmentation

import (
	"bytes"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The tests in this file check Fragmentation against a small reference model
// of IP reassembly (RFC 815 / RFC 5722 / RFC 8200 section 4.5):
//
//   - an exact duplicate of an accepted fragment (same range and same M flag)
//     is ignored and the first copy's data wins;
//   - any other overlap abandons the whole datagram;
//   - a fragment beyond the end set by the final fragment, or a second final
//     fragment with a different end, abandons the whole datagram;
//   - a datagram is complete only once its final fragment (M=0) and every
//     byte before it have been received.

const propBlockSize = 8

func propPkt(data []byte) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append([]byte(nil), data...)),
	})
}

type modelFrag struct {
	first, last uint16
	more        bool
}

// modelDatagram is the reference model of one datagram being reassembled.
type modelDatagram struct {
	frags []modelFrag
	// total is the datagram length, known once the final fragment is in.
	total    int
	hasTotal bool
	data     [1 << 16]byte
	proto    uint8
	hasProto bool
}

type modelResult struct {
	err     bool
	invalid bool
	done    bool
	data    []byte
	proto   uint8
}

func (m *modelDatagram) process(first, last uint16, more bool, proto uint8, data []byte) modelResult {
	if first%propBlockSize != 0 || (more && (int(last)-int(first)+1)%propBlockSize != 0) {
		// Malformed fragment: rejected without affecting the datagram.
		return modelResult{err: true, invalid: true}
	}
	for _, f := range m.frags {
		if f.first == first && f.last == last {
			if f.more != more {
				return modelResult{err: true}
			}
			// Exact duplicate: ignored.
			return modelResult{}
		}
		if !(last < f.first || f.last < first) {
			return modelResult{err: true}
		}
	}
	if m.hasTotal && int(last) >= m.total {
		return modelResult{err: true}
	}
	if !more {
		if m.hasTotal && m.total != int(last)+1 {
			return modelResult{err: true}
		}
		for _, f := range m.frags {
			if f.last > last {
				return modelResult{err: true}
			}
		}
		m.total = int(last) + 1
		m.hasTotal = true
	}
	m.frags = append(m.frags, modelFrag{first, last, more})
	copy(m.data[first:int(last)+1], data)
	if first == 0 && !m.hasProto {
		m.proto = proto
		m.hasProto = true
	}
	if !m.hasTotal {
		return modelResult{}
	}
	covered := 0
	for _, f := range m.frags {
		covered += int(f.last) - int(f.first) + 1
	}
	if covered != m.total {
		return modelResult{}
	}
	return modelResult{done: true, data: append([]byte(nil), m.data[:m.total]...), proto: m.proto}
}

// checkAccounting checks that f.memSize equals the memory held by the live
// reassemblers and stays within [0, highLimit].
func checkAccounting(t *testing.T, f *Fragmentation, where string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := 0
	n := 0
	for r := f.rList.Front(); r != nil; r = r.Next() {
		sum += r.memSize
		n++
	}
	if n != len(f.reassemblers) {
		t.Fatalf("%s: list has %d reassemblers, map has %d", where, n, len(f.reassemblers))
	}
	if f.memSize != sum {
		t.Fatalf("%s: f.memSize = %d, want sum of live reassemblers' memSize = %d (%d live)", where, f.memSize, sum, n)
	}
	if f.memSize < 0 || f.memSize > f.highLimit {
		t.Fatalf("%s: f.memSize = %d outside [0, %d]", where, f.memSize, f.highLimit)
	}
}

type fragOp struct {
	id          uint32
	first, last uint16
	more        bool
	proto       uint8
	data        []byte
}

// genDatagram splits a random payload into block-aligned fragments and
// returns them in random order with random duplicates and, sometimes,
// malformed extra fragments.
func genDatagram(rng *rand.Rand, id uint32, maxLen int) []fragOp {
	n := 1 + rng.Intn(maxLen)
	payload := make([]byte, n)
	rng.Read(payload)
	proto := uint8(rng.Intn(256))
	var ops []fragOp
	for off := 0; off < n; {
		size := propBlockSize * (1 + rng.Intn(8))
		if rng.Intn(4) == 0 {
			size = propBlockSize * (1 + rng.Intn(64))
		}
		if off+size >= n {
			size = n - off
		}
		ops = append(ops, fragOp{
			id:    id,
			first: uint16(off),
			last:  uint16(off + size - 1),
			more:  off+size < n,
			proto: proto + uint8(off),
			data:  payload[off : off+size],
		})
		off += size
	}
	// Duplicates, some with different contents (first copy must win).
	for i, k := 0, rng.Intn(3); i < k; i++ {
		d := ops[rng.Intn(len(ops))]
		if rng.Intn(2) == 0 {
			alt := append([]byte(nil), d.data...)
			alt[rng.Intn(len(alt))] ^= 0xff
			d.data = alt
		}
		ops = append(ops, d)
	}
	// Sometimes malformed fragments: partial overlaps, fragments beyond the
	// end, sub-ranges of fragments and misaligned fragments.
	nBad := 0
	if rng.Intn(3) == 0 {
		nBad = 1 + rng.Intn(3)
	}
	for ; nBad > 0; nBad-- {
		var first, size int
		switch rng.Intn(5) {
		case 4: // Straddles the start of a fragment.
			o := ops[rng.Intn(len(ops))]
			first = int(o.first) - propBlockSize
			if first < 0 {
				first = 0
			}
			size = int(o.first) - first + propBlockSize*(1+rng.Intn(2))
		case 0: // Overlap that straddles a fragment boundary.
			first = propBlockSize * rng.Intn((n+propBlockSize-1)/propBlockSize)
			size = propBlockSize * (1 + rng.Intn(4))
		case 1: // Beyond end.
			first = (n + propBlockSize - 1) / propBlockSize * propBlockSize
			first += propBlockSize * rng.Intn(4)
			size = propBlockSize
		case 3: // Non-final fragment whose size is not block aligned.
			first = propBlockSize * rng.Intn((n+propBlockSize-1)/propBlockSize)
			size = propBlockSize + 1 + rng.Intn(propBlockSize-1)
		case 2: // Sub-range of a fragment.
			o := ops[rng.Intn(len(ops))]
			first = int(o.first)
			size = int(o.last) - int(o.first) + 1
			if size > propBlockSize && rng.Intn(4) != 0 {
				size = (size - 1) / propBlockSize * propBlockSize
			} else {
				size = propBlockSize * 2
			}
		}
		if first+size <= 0xffff {
			data := make([]byte, size)
			rng.Read(data)
			ops = append(ops, fragOp{
				id:    id,
				first: uint16(first),
				last:  uint16(first + size - 1),
				more:  rng.Intn(2) == 0,
				proto: proto,
				data:  data,
			})
		}
	}
	rng.Shuffle(len(ops), func(i, j int) { ops[i], ops[j] = ops[j], ops[i] })
	return ops
}

func runProcess(f *Fragmentation, op fragOp) (modelResult, error) {
	p := propPkt(op.data)
	defer p.DecRef()
	res, proto, done, err := f.Process(FragmentID{ID: op.id}, op.first, op.last, op.more, op.proto, p)
	if err != nil {
		return modelResult{err: true}, err
	}
	out := modelResult{done: done, proto: proto}
	if res != nil {
		out.data = res.Data().AsRange().ToSlice()
		res.DecRef()
	}
	return out, nil
}

// TestReassemblyMatchesModel feeds interleaved random datagrams to
// Fragmentation and to the model and compares every result.
func TestReassemblyMatchesModel(t *testing.T) {
	var nDone, nErr, nInvalid int
	defer func() {
		t.Logf("datagrams reassembled: %d, abandoned: %d, invalid fragments: %d", nDone, nErr, nInvalid)
		if nDone == 0 || nErr == 0 || nInvalid == 0 {
			t.Errorf("generator did not exercise every outcome")
		}
	}()
	for seed := int64(0); seed < 400; seed++ {
		rng := rand.New(rand.NewSource(seed))
		clock := faketime.NewManualClock()
		f := NewFragmentation(propBlockSize, HighFragThreshold, LowFragThreshold, time.Minute, clock, nil)
		models := map[uint32]*modelDatagram{}
		var ops []fragOp
		maxLen := 512
		if seed%10 == 0 {
			maxLen = 65000
		}
		for id := uint32(0); id < 4; id++ {
			ops = append(ops, genDatagram(rng, id, maxLen)...)
		}
		rng.Shuffle(len(ops), func(i, j int) { ops[i], ops[j] = ops[j], ops[i] })
		for i, op := range ops {
			m := models[op.id]
			if m == nil {
				m = &modelDatagram{}
				models[op.id] = m
			}
			want := m.process(op.first, op.last, op.more, op.proto, op.data)
			if (want.err && !want.invalid) || want.done {
				delete(models, op.id)
			}
			switch {
			case want.invalid:
				nInvalid++
			case want.err:
				nErr++
			case want.done:
				nDone++
			}
			got, err := runProcess(f, op)
			where := fmt.Sprintf("seed %d op %d (id=%d [%d,%d] more=%t)", seed, i, op.id, op.first, op.last, op.more)
			if got.err != want.err || got.done != want.done {
				t.Fatalf("%s: got err=%t (%v) done=%t, model wants err=%t done=%t", where, got.err, err, got.done, want.err, want.done)
			}
			if want.done {
				if !bytes.Equal(got.data, want.data) {
					t.Fatalf("%s: reassembled payload differs from model (len %d vs %d)", where, len(got.data), len(want.data))
				}
				if got.proto != want.proto {
					t.Fatalf("%s: proto = %d, want first fragment's %d", where, got.proto, want.proto)
				}
			}
			checkAccounting(t, f, where)
		}
		// Whatever is left is incomplete and must time out, freeing memory.
		clock.Advance(time.Minute)
		checkAccounting(t, f, fmt.Sprintf("seed %d after timeout", seed))
		f.mu.Lock()
		if len(f.reassemblers) != 0 || f.memSize != 0 {
			t.Errorf("seed %d: after timeout %d reassemblers and memSize %d remain", seed, len(f.reassemblers), f.memSize)
		}
		f.mu.Unlock()
		f.Release()
	}
}

// TestNoFinalFragmentNeverCompletes checks that a datagram whose fragments
// all have M=1 is never reported as reassembled, even when the fragments
// cover every possible offset (IPv4 lets a fragment end at offset 65535).
// The fragment ending at 65535 may be rejected.
func TestNoFinalFragmentNeverCompletes(t *testing.T) {
	f := NewFragmentation(propBlockSize, HighFragThreshold, LowFragThreshold, time.Minute, faketime.NewManualClock(), nil)
	defer f.Release()
	const chunk = 8192
	for first := 0; first < 1<<16; first += chunk {
		op := fragOp{first: uint16(first), last: uint16(first + chunk - 1), more: true, data: make([]byte, chunk)}
		got, err := runProcess(f, op)
		if err != nil && op.last != 0xffff {
			t.Fatalf("fragment [%d,%d]: unexpected error %v", op.first, op.last, err)
		}
		if got.done {
			t.Fatalf("fragment [%d,%d] M=1: datagram reported complete with %d bytes although no final fragment was received", op.first, op.last, len(got.data))
		}
	}
}

// TestEvictionKeepsReassemblerUsable floods the reassembler with many small
// incomplete datagrams and checks that memory stays within limits and that a
// fresh datagram still reassembles afterwards.
func TestEvictionKeepsReassemblerUsable(t *testing.T) {
	const high, low = 64 << 10, 32 << 10
	rng := rand.New(rand.NewSource(1))
	f := NewFragmentation(propBlockSize, high, low, time.Minute, faketime.NewManualClock(), nil)
	defer f.Release()
	for id := uint32(0); id < 5000; id++ {
		op := fragOp{id: id, first: uint16(8 * (1 + rng.Intn(100))), last: 0, more: true, data: make([]byte, 8)}
		op.last = op.first + 7
		if _, err := runProcess(f, op); err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		checkAccounting(t, f, fmt.Sprintf("flood id %d", id))
	}
	// A legitimate datagram after the flood.
	payload := make([]byte, 3000)
	rng.Read(payload)
	id := uint32(1 << 20)
	var got modelResult
	for off := 0; off < len(payload); off += 1000 {
		var err error
		got, err = runProcess(f, fragOp{id: id, first: uint16(off), last: uint16(off + 999), more: off+1000 < len(payload), data: payload[off : off+1000]})
		if err != nil {
			t.Fatalf("legit fragment at %d: %v", off, err)
		}
	}
	if !got.done || !bytes.Equal(got.data, payload) {
		t.Fatalf("datagram after flood: done=%t len=%d, want reassembled %d bytes", got.done, len(got.data), len(payload))
	}
	checkAccounting(t, f, "after legit datagram")
}

type countingTimeoutHandler struct {
	calls     int
	withFirst int
}

func (h *countingTimeoutHandler) OnReassemblyTimeout(pkt *stack.PacketBuffer) {
	h.calls++
	if pkt != nil {
		h.withFirst++
	}
}

// TestTimeoutFreesAndNotifies checks that every incomplete datagram times out
// exactly once, no earlier than the timeout after its first fragment, that
// the handler sees the first fragment when one arrived, and that the memory
// is freed.
func TestTimeoutFreesAndNotifies(t *testing.T) {
	const timeout = 30 * time.Second
	const spacing = 500 * time.Microsecond
	const n = 50
	clock := faketime.NewManualClock()
	h := &countingTimeoutHandler{}
	f := NewFragmentation(propBlockSize, HighFragThreshold, LowFragThreshold, timeout, clock, h)
	defer f.Release()
	withFirst := 0
	for id := uint32(0); id < n; id++ {
		first := uint16(0)
		if id%2 == 1 {
			first = 16
		} else {
			withFirst++
		}
		if _, err := runProcess(f, fragOp{id: id, first: first, last: first + 7, more: true, data: make([]byte, 8)}); err != nil {
			t.Fatal(err)
		}
		if id != n-1 {
			clock.Advance(spacing)
		}
	}
	// Now is spacing*(n-1) after the first datagram was created.
	elapsed := spacing * (n - 1)
	clock.Advance(timeout - elapsed - time.Microsecond)
	if h.calls != 0 {
		t.Fatalf("%d timeouts 1us before the first datagram's timeout", h.calls)
	}
	for i := 1; i <= n; i++ {
		clock.Advance(time.Microsecond)
		if h.calls != i {
			t.Fatalf("at the timeout of datagram %d: %d timeouts, want %d", i-1, h.calls, i)
		}
		if i != n {
			clock.Advance(spacing - time.Microsecond)
			if h.calls != i {
				t.Fatalf("1us before the timeout of datagram %d: %d timeouts, want %d", i, h.calls, i)
			}
		}
	}
	if h.withFirst != withFirst {
		t.Fatalf("timeouts with first fragment = %d, want %d", h.withFirst, withFirst)
	}
	checkAccounting(t, f, "after timeout")
	if f.memSize != 0 {
		t.Fatalf("memSize = %d after all datagrams timed out", f.memSize)
	}
}

// raceReleaseWithProcess processes a fragment of datagram id while the
// release job times the same datagram out. r.mu is held while both
// goroutines line up so that the processing goroutine is inside
// reassembler.process (without f.mu) when the release job, holding f.mu,
// waits for r.mu.
func raceReleaseWithProcess(t *testing.T, f *Fragmentation, clock *faketime.ManualClock, timeout time.Duration, id uint32, size int) {
	t.Helper()
	if _, err := runProcess(f, fragOp{id: id, first: 0, last: 7, more: true, data: make([]byte, 8)}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	r := f.reassemblers[FragmentID{ID: id}]
	f.mu.Unlock()
	r.mu.Lock()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		runProcess(f, fragOp{id: id, first: 8, last: uint16(8 + size - 1), more: true, data: make([]byte, size)})
	}()
	time.Sleep(time.Millisecond)
	go func() {
		defer wg.Done()
		clock.Advance(timeout)
	}()
	time.Sleep(time.Millisecond)
	r.mu.Unlock()
	wg.Wait()
}

// TestConcurrentReleaseAccounting checks that f.memSize ends up equal to the
// memory held by live reassemblers whatever the interleaving of Process and
// a concurrent release.
func TestConcurrentReleaseAccounting(t *testing.T) {
	const timeout = time.Second
	leaks := 0
	for iter := 0; iter < 50; iter++ {
		clock := faketime.NewManualClock()
		f := NewFragmentation(propBlockSize, HighFragThreshold, LowFragThreshold, timeout, clock, nil)
		raceReleaseWithProcess(t, f, clock, timeout, 1, 1000)
		f.mu.Lock()
		live, mem := len(f.reassemblers), f.memSize
		f.mu.Unlock()
		if live == 0 && mem != 0 {
			leaks++
			if leaks == 1 {
				t.Errorf("iteration %d: no live reassemblers but f.memSize = %d", iter, mem)
			}
		}
		f.Release()
	}
	if leaks > 0 {
		t.Errorf("f.memSize leaked in %d of 50 iterations", leaks)
	}
}

// TestConcurrentProcessStress runs Process from two goroutines, with small
// memory limits to force cross-goroutine eviction, while a third goroutine
// fires reassembly timeouts. After everything has timed out f.memSize must
// be zero.
func TestConcurrentProcessStress(t *testing.T) {
	const timeout = time.Millisecond
	clock := faketime.NewManualClock()
	f := NewFragmentation(propBlockSize, 32<<10, 16<<10, timeout, clock, nil)
	defer f.Release()
	stop := make(chan struct{})
	var tw sync.WaitGroup
	tw.Add(1)
	go func() {
		defer tw.Done()
		for {
			select {
			case <-stop:
				return
			default:
				clock.Advance(timeout)
			}
		}
	}()
	var wg sync.WaitGroup
	for g := uint32(0); g < 2; g++ {
		wg.Add(1)
		go func(g uint32) {
			defer wg.Done()
			data := make([]byte, 1000)
			for i := uint32(0); i < 3000; i++ {
				id := g<<24 | i/4
				off := uint16(8 + 1000*(i%4))
				runProcess(f, fragOp{id: id, first: off, last: off + 999, more: true, data: data})
			}
		}(g)
	}
	wg.Wait()
	close(stop)
	tw.Wait()
	clock.Advance(time.Hour)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reassemblers) != 0 || f.memSize != 0 {
		t.Errorf("after all datagrams timed out: %d reassemblers, f.memSize = %d, want 0 and 0", len(f.reassemblers), f.memSize)
	}
}

// TestPacketFragmenterRoundTrip checks that outgoing fragmentation followed
// by reassembly is the identity, that offsets are block aligned and that
// only the last fragment may be short.
func TestPacketFragmenterRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for iter := 0; iter < 2000; iter++ {
		hdrLen := rng.Intn(64)
		dataLen := rng.Intn(8000)
		if hdrLen+dataLen == 0 {
			dataLen = 1
		}
		mtu := uint32(propBlockSize * (1 + rng.Intn(200)))
		whole := make([]byte, hdrLen+dataLen)
		rng.Read(whole)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: hdrLen,
			Payload:            buffer.MakeWithData(append([]byte(nil), whole[hdrLen:]...)),
		})
		copy(pkt.TransportHeader().Push(hdrLen), whole[:hdrLen])

		pf := MakePacketFragmenter(pkt, mtu, 0)
		wantCount := (len(whole) + int(mtu) - 1) / int(mtu)
		if got := pf.RemainingFragmentCount(); got != wantCount {
			t.Fatalf("iter %d: fragment count %d, want %d", iter, got, wantCount)
		}
		f := NewFragmentation(propBlockSize, HighFragThreshold, LowFragThreshold, time.Minute, faketime.NewManualClock(), nil)
		var frags []fragOp
		next := 0
		for {
			fp, off, copied, more := pf.BuildNextFragment()
			data := fp.Data().AsRange().ToSlice()
			fp.DecRef()
			if off != next || off%propBlockSize != 0 || copied != len(data) {
				t.Fatalf("iter %d: fragment at offset %d (want %d), copied %d, len %d", iter, off, next, copied, len(data))
			}
			if more && copied != int(mtu) {
				t.Fatalf("iter %d: non-final fragment has %d bytes, want %d", iter, copied, mtu)
			}
			if copied == 0 || copied > int(mtu) {
				t.Fatalf("iter %d: fragment size %d not in [1, %d]", iter, copied, mtu)
			}
			frags = append(frags, fragOp{first: uint16(off), last: uint16(off + copied - 1), more: more, data: data})
			next += copied
			if !more {
				break
			}
		}
		if pf.RemainingFragmentCount() != 0 || next != len(whole) {
			t.Fatalf("iter %d: %d fragments remain, %d of %d bytes emitted", iter, pf.RemainingFragmentCount(), next, len(whole))
		}
		pf.Release()
		pkt.DecRef()

		rng.Shuffle(len(frags), func(i, j int) { frags[i], frags[j] = frags[j], frags[i] })
		var got modelResult
		for i, fr := range frags {
			var err error
			got, err = runProcess(f, fr)
			if err != nil || got.done != (i == len(frags)-1) {
				t.Fatalf("iter %d: reassembling fragment %d: done=%t err=%v", iter, i, got.done, err)
			}
		}
		if !bytes.Equal(got.data, whole) {
			t.Fatalf("iter %d: round trip changed the payload", iter)
		}
		f.Release()
	}
}
