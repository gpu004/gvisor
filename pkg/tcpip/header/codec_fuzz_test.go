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

package header

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// This file holds property tests and fuzz targets for the packet codecs in
// this package. Every target holds two kinds of property:
//   - parsing arbitrary bytes never panics, never loops forever and never
//     reads outside the buffer it was given; and
//   - where a validation function accepts a packet, every accessor on it is
//     safe and agrees with an independent reference parser.

// refChecksum is RFC 1071 section 4.1 transcribed directly.
func refChecksum(buf []byte, initial uint16) uint16 {
	sum := uint64(initial)
	for i := 0; i+1 < len(buf); i += 2 {
		sum += uint64(buf[i])<<8 | uint64(buf[i+1])
	}
	if len(buf)%2 == 1 {
		sum += uint64(buf[len(buf)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// --------------------------- IPv6 extension headers ---------------------------

type refIPv6Hdr struct {
	// id is the identifier of the header found at offset.
	id IPv6ExtensionHeaderIdentifier
	// offset is the offset of the header from the start of the fixed header.
	offset int
	// raw is true if the header is returned as a raw payload.
	raw bool
	// rawLen is the number of bytes in a raw payload.
	rawLen int
}

// refWalkIPv6 walks the extension headers in data (the bytes after the fixed
// header) the way RFC 8200 section 4 describes, using int arithmetic. It
// returns the headers it finds and whether the walk ended in an error.
func refWalkIPv6(nextHdr IPv6ExtensionHeaderIdentifier, data []byte) ([]refIPv6Hdr, bool) {
	var hdrs []refIPv6Hdr
	off := 0
	for {
		rem := data[off:]
		switch nextHdr {
		case IPv6HopByHopOptionsExtHdrIdentifier, IPv6RoutingExtHdrIdentifier, IPv6DestinationOptionsExtHdrIdentifier:
			if len(rem) < 2 {
				return hdrs, true
			}
			l := (int(rem[1]) + 1) * 8
			if len(rem) < l {
				return hdrs, true
			}
			hdrs = append(hdrs, refIPv6Hdr{id: nextHdr, offset: IPv6FixedHeaderSize + off})
			nextHdr = IPv6ExtensionHeaderIdentifier(rem[0])
			off += l
		case IPv6FragmentExtHdrIdentifier, IPv6ExperimentExtHdrIdentifier:
			if len(rem) < 8 {
				return hdrs, true
			}
			hdrs = append(hdrs, refIPv6Hdr{id: nextHdr, offset: IPv6FixedHeaderSize + off})
			isNonFirstFragment := nextHdr == IPv6FragmentExtHdrIdentifier && binary.BigEndian.Uint16(rem[2:])>>3 != 0
			nextHdr = IPv6ExtensionHeaderIdentifier(rem[0])
			off += 8
			if isNonFirstFragment {
				hdrs = append(hdrs, refIPv6Hdr{id: nextHdr, offset: IPv6FixedHeaderSize + off, raw: true, rawLen: len(data) - off})
				return hdrs, false
			}
		case IPv6NoNextHeaderIdentifier:
			return hdrs, false
		default:
			hdrs = append(hdrs, refIPv6Hdr{id: nextHdr, offset: IPv6FixedHeaderSize + off, raw: true, rawLen: len(rem)})
			return hdrs, false
		}
	}
}

// checkIPv6PayloadIterator runs an IPv6PayloadIterator over data and checks
// it against refWalkIPv6.
func checkIPv6PayloadIterator(t *testing.T, nextHdr IPv6ExtensionHeaderIdentifier, data []byte) {
	t.Helper()
	want, wantErr := refWalkIPv6(nextHdr, data)

	it := MakeIPv6PayloadIterator(nextHdr, buffer.MakeWithData(append([]byte(nil), data...)))
	defer it.Release()
	var got []refIPv6Hdr
	gotErr := false
	// Every header consumes at least one byte, plus one final raw header.
	for steps := 0; ; steps++ {
		if steps > len(data)+2 {
			t.Fatalf("iterator did not terminate after %d steps; nextHdr=%d data=%x", steps, nextHdr, data)
		}
		id := it.NextHeaderIdentifier()
		h, done, err := it.Next()
		if err != nil {
			gotErr = true
			break
		}
		if done {
			break
		}
		r := refIPv6Hdr{id: id, offset: int(it.HeaderOffset())}
		switch h := h.(type) {
		case IPv6RawPayloadHeader:
			r.raw = true
			r.rawLen = int(h.Buf.Size())
			if h.Identifier != id {
				t.Fatalf("raw header identifier = %d, want %d", h.Identifier, id)
			}
		case IPv6HopByHopOptionsExtHdr:
			checkIPv6Options(t, h.ipv6OptionsExtHdr)
		case IPv6DestinationOptionsExtHdr:
			checkIPv6Options(t, h.ipv6OptionsExtHdr)
		case IPv6RoutingExtHdr:
			_ = h.SegmentsLeft()
		case IPv6FragmentExtHdr:
			_, _, _, _ = h.FragmentOffset(), h.More(), h.ID(), h.IsAtomic()
		}
		h.Release()
		got = append(got, r)
	}

	if gotErr != wantErr {
		t.Fatalf("iterator error = %t, reference error = %t; nextHdr=%d data=%x\n got  %+v\n want %+v", gotErr, wantErr, nextHdr, data, got, want)
	}
	if len(got) != len(want) {
		t.Fatalf("iterator returned %d headers, reference %d; nextHdr=%d data=%x\n got  %+v\n want %+v", len(got), len(want), nextHdr, data, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("header %d = %+v, reference %+v; nextHdr=%d data=%x", i, got[i], want[i], nextHdr, data)
		}
	}
}

// checkIPv6Options iterates the options of a Hop-by-Hop or Destination
// Options header and checks that the iterator terminates and that every
// reported offset lies within the options area.
func checkIPv6Options(t *testing.T, h ipv6OptionsExtHdr) {
	t.Helper()
	size := uint32(h.buf.Size())
	// Iterate over a clone so that the header can still be released.
	clone := h.buf.Clone()
	defer clone.Release()
	it := ipv6OptionsExtHdr{clone}.Iter()
	prev := uint32(0)
	for steps := uint32(0); ; steps++ {
		if steps > size+1 {
			t.Fatalf("options iterator did not terminate")
		}
		opt, done, err := it.Next()
		if off := it.OptionOffset(); off > size || off < prev {
			t.Fatalf("OptionOffset() = %d, previous %d, options size %d", off, prev, size)
		} else {
			prev = off
		}
		if err != nil || done {
			return
		}
		switch o := opt.(type) {
		case *IPv6UnknownExtHdrOption:
			_ = o.UnknownAction()
			o.Data.Release()
		case *IPv6RouterAlertOption:
			_ = o.Value
		}
	}
}

func FuzzIPv6PayloadIterator(f *testing.F) {
	f.Add(uint8(IPv6HopByHopOptionsExtHdrIdentifier), []byte{6, 0, 1, 4, 0, 0, 0, 0, 1, 2, 3, 4})
	f.Add(uint8(IPv6FragmentExtHdrIdentifier), []byte{17, 0, 0, 8, 0, 0, 0, 1, 9, 9})
	f.Add(uint8(IPv6RoutingExtHdrIdentifier), []byte{60, 0, 0, 1, 0, 0, 0, 0, 59, 0, 5, 2, 0, 0, 0, 0})
	f.Add(uint8(IPv6DestinationOptionsExtHdrIdentifier), []byte{6, 0, 0x81, 2, 1, 2, 1, 0})
	f.Fuzz(func(t *testing.T, nextHdr uint8, data []byte) {
		checkIPv6PayloadIterator(t, IPv6ExtensionHeaderIdentifier(nextHdr), data)
	})
}

// TestIPv6PayloadIteratorLargeExtHdrOffset checks HeaderOffset after
// extension headers of every possible length, including those of 256 bytes
// or more.
func TestIPv6PayloadIteratorLargeExtHdrOffset(t *testing.T) {
	for l := 0; l <= 255; l++ {
		size := (l + 1) * 8
		data := make([]byte, size+20)
		data[0] = uint8(TCPProtocolNumber)
		data[1] = uint8(l)
		// PadN filling the options area.
		data[2] = 1
		data[3] = uint8(min(size-4, 255))
		if size-4 > 255 {
			// Use a chain of PadN options.
			for p := 2; p < size; {
				n := min(size-p-2, 255)
				if size-p < 2 {
					data[p] = 0
					p++
					continue
				}
				data[p], data[p+1] = 1, uint8(n)
				p += 2 + n
			}
		}
		checkIPv6PayloadIterator(t, IPv6HopByHopOptionsExtHdrIdentifier, data)
	}
}

// refTryParseTransportProtocol is a step-bounded transcription of Linux's
// ipv6_skip_exthdr applied to the semantics of TryParseTransportProtocol.
func refTryParseTransportProtocol(b []byte) (tcpip.TransportProtocolNumber, bool) {
	data := b[IPv6MinimumSize:]
	nxt := b[IPv6NextHeaderOffset]
	proto := tcpip.TransportProtocolNumber(nxt)
	for IsExtensionHeader(nxt) {
		if len(data) < 2 {
			return proto, false
		}
		var l int
		switch IPv6ExtensionHeaderIdentifier(nxt) {
		case IPv6FragmentExtHdrIdentifier:
			if len(data) < 8 {
				return proto, false
			}
			if binary.BigEndian.Uint16(data[2:4])&^7 != 0 {
				return tcpip.TransportProtocolNumber(data[0]), false
			}
			l = 8
		case IPv6HopByHopOptionsExtHdrIdentifier, IPv6RoutingExtHdrIdentifier, IPv6DestinationOptionsExtHdrIdentifier:
			l = (int(data[1]) + 1) * 8
		case IPv6AuthenticationExtHdrIdentifier:
			l = (int(data[1]) + 2) * 4
		default:
			return proto, false
		}
		if l > len(data) {
			return proto, false
		}
		nxt = data[0]
		proto = tcpip.TransportProtocolNumber(nxt)
		data = data[l:]
	}
	return proto, len(data) != 0
}

// runWithTimeout runs fn and fails the test if it does not return in time.
func runWithTimeout(t *testing.T, d time.Duration, desc string, fn func()) {
	t.Helper()
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		fn()
	}()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatalf("%s did not return within %s", desc, d)
	}
}

func checkTryParseTransportProtocol(t *testing.T, b []byte) {
	t.Helper()
	if len(b) < IPv6MinimumSize {
		if _, ok := IPv6(b).TryParseTransportProtocol(); ok {
			t.Fatalf("TryParseTransportProtocol succeeded on %d bytes", len(b))
		}
		return
	}
	var gotProto tcpip.TransportProtocolNumber
	var gotOK bool
	runWithTimeout(t, 2*time.Second, "TryParseTransportProtocol", func() {
		gotProto, gotOK = IPv6(b).TryParseTransportProtocol()
	})
	wantProto, wantOK := refTryParseTransportProtocol(b)
	if gotProto != wantProto || gotOK != wantOK {
		t.Fatalf("TryParseTransportProtocol(%x) = (%d, %t), reference (%d, %t)", b, gotProto, gotOK, wantProto, wantOK)
	}
}

func FuzzTryParseTransportProtocol(f *testing.F) {
	seed := make([]byte, IPv6MinimumSize+16)
	seed[IPv6NextHeaderOffset] = uint8(IPv6HopByHopOptionsExtHdrIdentifier)
	seed[IPv6MinimumSize] = uint8(TCPProtocolNumber)
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		checkTryParseTransportProtocol(t, b)
	})
}

// TestTryParseTransportProtocolMaxLength checks extension headers whose
// length field is at its maximum value.
func TestTryParseTransportProtocolMaxLength(t *testing.T) {
	for _, id := range []IPv6ExtensionHeaderIdentifier{IPv6HopByHopOptionsExtHdrIdentifier, IPv6RoutingExtHdrIdentifier, IPv6DestinationOptionsExtHdrIdentifier, IPv6AuthenticationExtHdrIdentifier} {
		for _, l := range []uint8{253, 254, 255} {
			b := make([]byte, IPv6MinimumSize+64)
			b[0] = IPv6Version << ipVersionShift
			b[IPv6NextHeaderOffset] = uint8(id)
			b[IPv6MinimumSize] = uint8(id)
			b[IPv6MinimumSize+1] = l
			checkTryParseTransportProtocol(t, b)
		}
	}
}

// ----------------------------------- IPv4 -----------------------------------

func checkIPv4(t *testing.T, b []byte) {
	t.Helper()
	h := IPv4(b)
	if !h.IsValid(len(b)) {
		return
	}
	// Every accessor must be safe on a packet that passed IsValid.
	_, _, _, _, _ = h.ID(), h.Protocol(), h.Flags(), h.More(), h.TTL()
	_, _, _ = h.FragmentOffset(), h.TransportProtocol(), h.Checksum()
	_, _ = h.SourceAddress(), h.DestinationAddress()
	_, _ = h.SourceAddressSlice(), h.DestinationAddressSlice()
	_, _ = h.TOS()
	if got, want := len(h.Payload()), int(h.TotalLength())-int(h.HeaderLength()); got != want {
		t.Fatalf("len(Payload()) = %d, want %d", got, want)
	}
	if got, want := h.CalculateChecksum(), refChecksum(b[:h.HeaderLength()], 0); got != want {
		t.Fatalf("CalculateChecksum() = %#04x, reference %#04x", got, want)
	}

	opts := h.Options()
	if got, want := len(opts), int(h.HeaderLength())-IPv4MinimumSize; got != want {
		t.Fatalf("len(Options()) = %d, want %d", got, want)
	}
	it := opts.MakeIterator()
	consumed := 0
	for steps := 0; ; steps++ {
		if steps > len(opts)+1 {
			t.Fatalf("option iterator did not terminate on %x", opts)
		}
		opt, done, perr := it.Next()
		if perr != nil {
			if int(perr.Pointer) < IPv4MinimumSize || int(perr.Pointer) >= int(h.HeaderLength()) {
				t.Fatalf("parameter problem pointer %d outside options [%d, %d) for %x", perr.Pointer, IPv4MinimumSize, h.HeaderLength(), opts)
			}
			break
		}
		if done {
			if consumed != len(opts) {
				t.Fatalf("iterator done after %d of %d option bytes", consumed, len(opts))
			}
			break
		}
		if int(it.ErrCursor) != IPv4MinimumSize+consumed {
			t.Fatalf("ErrCursor = %d, want %d", it.ErrCursor, IPv4MinimumSize+consumed)
		}
		if got := opt.Contents(); !bytes.Equal(got, opts[consumed:consumed+len(got)]) || int(opt.Size()) != len(got) {
			t.Fatalf("option contents %x (size %d) do not match buffer at %d", got, opt.Size(), consumed)
		}
		consumed += int(opt.Size())
		switch o := opt.(type) {
		case *IPv4OptionTimestamp:
			_, _, _ = o.Pointer(), o.Flags(), o.Overflow()
		case *IPv4OptionRecordRoute:
			_ = o.Pointer()
		case *IPv4OptionRouterAlert:
			_ = o.Value()
		case *IPv4OptionExperiment:
			_ = o.Value()
		}
	}

	// The incremental checksum update helpers must agree with a full
	// recompute when the header checksum starts out correct.
	c := append([]byte(nil), b...)
	ch := IPv4(c)
	ch.SetChecksum(0)
	ch.SetChecksum(^ch.CalculateChecksum())
	if !ch.IsChecksumValid() {
		t.Fatalf("freshly computed checksum is not valid")
	}
	var a [4]byte
	copy(a[:], b[len(b)-min(len(b), 4):])
	newAddr := netip.AddrFrom4(a)
	ch.SetSourceAddressWithChecksumUpdate(newAddr)
	if !ch.IsChecksumValid() || ch.SourceAddress() != newAddr {
		t.Fatalf("SetSourceAddressWithChecksumUpdate(%s) left an invalid checksum on %x", newAddr, c)
	}
	a[0] ^= 0x5a
	newAddr = netip.AddrFrom4(a)
	ch.SetDestinationAddressWithChecksumUpdate(newAddr)
	if !ch.IsChecksumValid() || ch.DestinationAddress() != newAddr {
		t.Fatalf("SetDestinationAddressWithChecksumUpdate(%s) left an invalid checksum on %x", newAddr, c)
	}
}

func FuzzIPv4(f *testing.F) {
	seed := make([]byte, 28)
	IPv4(seed).Encode(&IPv4Fields{TotalLength: 28, TTL: 64, Protocol: 17,
		SrcAddr: netip.MustParseAddr("10.0.0.1"), DstAddr: netip.MustParseAddr("10.0.0.2")})
	f.Add(seed)
	withOpts := make([]byte, 40)
	copy(withOpts, []byte{0x45 + 4, 0, 0, 40})
	copy(withOpts[20:], []byte{68, 12, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 7, 3, 4, 0})
	f.Add(withOpts)
	f.Fuzz(func(t *testing.T, b []byte) {
		checkIPv4(t, b)
	})
}

// TestIPv4EncodeRoundTrip checks that Encode followed by the accessors gives
// back the encoded fields.
func TestIPv4EncodeRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	for i := 0; i < 5000; i++ {
		var src, dst [4]byte
		rng.Read(src[:])
		rng.Read(dst[:])
		var opts IPv4OptionsSerializer
		if rng.Intn(2) == 0 {
			opts = append(opts, &IPv4SerializableRouterAlertOption{})
		}
		if rng.Intn(2) == 0 {
			opts = append(opts, &IPv4SerializableNOPOption{})
		}
		f := IPv4Fields{
			TOS:            uint8(rng.Intn(256)),
			TotalLength:    uint16(rng.Intn(1 << 16)),
			ID:             uint16(rng.Intn(1 << 16)),
			Flags:          uint8(rng.Intn(8)),
			FragmentOffset: uint16(rng.Intn(1<<13)) * 8,
			TTL:            uint8(rng.Intn(256)),
			Protocol:       uint8(rng.Intn(256)),
			Checksum:       uint16(rng.Intn(1 << 16)),
			SrcAddr:        netip.AddrFrom4(src),
			DstAddr:        netip.AddrFrom4(dst),
			Options:        opts,
		}
		b := make([]byte, IPv4MaximumHeaderSize)
		h := IPv4(b)
		h.Encode(&f)
		tos, _ := h.TOS()
		if tos != f.TOS || h.TotalLength() != f.TotalLength || h.ID() != f.ID || h.Flags() != f.Flags ||
			h.FragmentOffset() != f.FragmentOffset || h.TTL() != f.TTL || h.Protocol() != f.Protocol ||
			h.Checksum() != f.Checksum || h.SourceAddress() != f.SrcAddr || h.DestinationAddress() != f.DstAddr ||
			int(h.HeaderLength()) != IPv4MinimumSize+int(opts.Length()) || IPVersion(b) != IPv4Version {
			t.Fatalf("Encode(%+v) round trip mismatch: %x", f, b[:h.HeaderLength()])
		}
		// EncodePartial must produce the same checksum as a full recompute.
		h.SetChecksum(0)
		saved := h.TotalLength()
		h.SetTotalLength(0)
		partial := checksum.Checksum(b[:h.HeaderLength()], 0)
		h.EncodePartial(partial, saved)
		if !h.IsChecksumValid() {
			t.Fatalf("EncodePartial left an invalid checksum: %x", b[:h.HeaderLength()])
		}
	}
}

// ------------------------------------ TCP ------------------------------------

// refTCPOptions is an independent parser for the options that
// ParseTCPOptions extracts.
func refTCPOptions(b []byte) TCPOptions {
	var opts TCPOptions
	for i := 0; i < len(b); {
		switch b[i] {
		case TCPOptionEOL:
			return opts
		case TCPOptionNOP:
			i++
			continue
		}
		if i+1 >= len(b) {
			return opts
		}
		l := int(b[i+1])
		if i+l > len(b) {
			return opts
		}
		switch b[i] {
		case TCPOptionTS:
			if l != 10 {
				return opts
			}
			opts.TS = true
			opts.TSVal = binary.BigEndian.Uint32(b[i+2:])
			opts.TSEcr = binary.BigEndian.Uint32(b[i+6:])
		case TCPOptionSACK:
			if l < 2 || (l-2)%8 != 0 {
				return opts
			}
			opts.SACKBlocks = []SACKBlock{}
			for j := i + 2; j < i+l; j += 8 {
				opts.SACKBlocks = append(opts.SACKBlocks, SACKBlock{
					Start: seqnum.Value(binary.BigEndian.Uint32(b[j:])),
					End:   seqnum.Value(binary.BigEndian.Uint32(b[j+4:])),
				})
			}
		default:
			if l < 2 {
				return opts
			}
		}
		i += l
	}
	return opts
}

func tcpOptionsEqual(a, b TCPOptions) bool {
	if a.TS != b.TS || a.TSVal != b.TSVal || a.TSEcr != b.TSEcr || len(a.SACKBlocks) != len(b.SACKBlocks) || (a.SACKBlocks == nil) != (b.SACKBlocks == nil) {
		return false
	}
	for i := range a.SACKBlocks {
		if a.SACKBlocks[i] != b.SACKBlocks[i] {
			return false
		}
	}
	return true
}

func checkTCP(t *testing.T, b []byte, srcAddr, dstAddr netip.Addr) {
	t.Helper()
	if got, want := ParseTCPOptions(b), refTCPOptions(b); !tcpOptionsEqual(got, want) {
		t.Fatalf("ParseTCPOptions(%x) = %+v, reference %+v", b, got, want)
	}
	_ = ParseSynOptions(b, false)
	_ = ParseSynOptions(b, true)

	// TCPValid reads the data offset field, so its callers check for a
	// minimum size header first.
	if len(b) < TCPMinimumSize {
		return
	}
	h := TCP(b)
	_, _, ok := TCPValid(h, func() uint16 { return 0 }, 0, srcAddr, dstAddr, true)
	if !ok {
		return
	}
	// TCPValid accepted the header, so every accessor must be safe.
	_, _, _, _ = h.SourcePort(), h.DestinationPort(), h.SequenceNumber(), h.AckNumber()
	_, _, _, _ = h.Flags(), h.WindowSize(), h.Checksum(), h.UrgentPointer()
	_ = h.Payload()
	_ = h.ParsedOptions()

	// The checksum of the whole segment, computed from scratch, must be
	// valid, and stay valid after every incremental update helper.
	c := append([]byte(nil), b...)
	ch := TCP(c)
	payload := c[ch.DataOffset():]
	setFull := func() {
		ch.SetChecksum(0)
		xsum := PseudoHeaderChecksum(TCPProtocolNumber, srcAddr, dstAddr, uint16(len(c)))
		xsum = checksum.Checksum(payload, xsum)
		ch.SetChecksum(^ch.CalculateChecksum(xsum))
	}
	valid := func() bool {
		return ch.IsChecksumValid(srcAddr, dstAddr, checksum.Checksum(payload, 0), uint16(len(payload)))
	}
	setFull()
	if !valid() {
		t.Fatalf("full checksum not valid on %x", c)
	}
	ch.SetSourcePortWithChecksumUpdate(binary.BigEndian.Uint16(c[len(c)-2:]) ^ 0x1234)
	if !valid() {
		t.Fatalf("SetSourcePortWithChecksumUpdate broke the checksum on %x", c)
	}
	ch.SetDestinationPortWithChecksumUpdate(ch.SourcePort() + 7)
	if !valid() {
		t.Fatalf("SetDestinationPortWithChecksumUpdate broke the checksum on %x", c)
	}
	var a [4]byte
	copy(a[:], c[:4])
	newSrc := netip.AddrFrom4(a)
	ch.UpdateChecksumPseudoHeaderAddress(srcAddr, newSrc, true)
	srcAddr = newSrc
	if !valid() {
		t.Fatalf("UpdateChecksumPseudoHeaderAddress broke the checksum on %x", c)
	}
}

func FuzzTCP(f *testing.F) {
	seed := make([]byte, 40)
	TCP(seed).Encode(&TCPFields{SrcPort: 1, DstPort: 2, DataOffset: 32, Flags: TCPFlagAck})
	EncodeTSOption(1, 2, seed[20:])
	EncodeNOP(seed[30:])
	EncodeNOP(seed[31:])
	f.Add(seed, []byte{10, 0, 0, 1, 10, 0, 0, 2})
	sack := make([]byte, 30)
	EncodeSACKBlocks([]SACKBlock{{1, 2}, {3, 4}, {5, 6}}, sack)
	f.Add(sack, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	// A timestamp option that ends exactly at the end of the buffer.
	f.Add([]byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2}, []byte{})
	f.Fuzz(func(t *testing.T, b []byte, addrs []byte) {
		var s, d [4]byte
		copy(s[:], addrs)
		if len(addrs) > 4 {
			copy(d[:], addrs[4:])
		}
		checkTCP(t, b, netip.AddrFrom4(s), netip.AddrFrom4(d))
	})
}

// TestTCPOptionRoundTrip checks that the option encoders produce options
// ParseTCPOptions and ParseSynOptions read back unchanged.
func TestTCPOptionRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for i := 0; i < 20000; i++ {
		b := make([]byte, TCPOptionsMaximumSize)
		off := 0
		mss := uint16(TCPMinimumSendMSS + rng.Intn(1<<16-TCPMinimumSendMSS))
		ws := rng.Intn(MaxWndScale + 1)
		tsVal, tsEcr := rng.Uint32(), rng.Uint32()
		var sacks []SACKBlock
		for j := rng.Intn(5); j > 0; j-- {
			sacks = append(sacks, SACKBlock{seqnum.Value(rng.Uint32()), seqnum.Value(rng.Uint32())})
		}
		syn := rng.Intn(2) == 0
		if syn {
			off += EncodeMSSOption(uint32(mss), b[off:])
			off += EncodeWSOption(ws, b[off:])
			off += EncodeSACKPermittedOption(b[off:])
		}
		for j := rng.Intn(3); j > 0; j-- {
			off += EncodeNOP(b[off:])
		}
		off += EncodeTSOption(tsVal, tsEcr, b[off:])
		var wantSACK []SACKBlock
		if !syn {
			n := EncodeSACKBlocks(sacks, b[off:])
			if n != 0 {
				wantSACK = sacks[:(n-2)/8]
			}
			off += n
		}
		off += AddTCPOptionPadding(b, off)
		b = b[:off]
		if off%4 != 0 {
			t.Fatalf("options not padded to 4 bytes: %x", b)
		}
		parsed := ParseTCPOptions(b)
		if !parsed.TS || parsed.TSVal != tsVal || parsed.TSEcr != tsEcr || len(parsed.SACKBlocks) != len(wantSACK) {
			t.Fatalf("ParseTCPOptions(%x) = %+v", b, parsed)
		}
		for j := range wantSACK {
			if parsed.SACKBlocks[j] != wantSACK[j] {
				t.Fatalf("SACK block %d = %v, want %v", j, parsed.SACKBlocks[j], wantSACK[j])
			}
		}
		if syn {
			so := ParseSynOptions(b, true)
			if so.MSS != mss || so.WS != ws || !so.TS || so.TSVal != tsVal || so.TSEcr != tsEcr || !so.SACKPermitted {
				t.Fatalf("ParseSynOptions(%x) = %+v, want MSS=%d WS=%d", b, so, mss, ws)
			}
		}
	}
}

// ------------------------------------ UDP ------------------------------------

func FuzzUDP(f *testing.F) {
	f.Add([]byte{0, 1, 0, 2, 0, 12, 0, 0, 1, 2, 3, 4}, []byte{10, 0, 0, 1, 10, 0, 0, 2})
	f.Fuzz(func(t *testing.T, b []byte, addrs []byte) {
		var s, d [4]byte
		copy(s[:], addrs)
		if len(addrs) > 4 {
			copy(d[:], addrs[4:])
		}
		src, dst := netip.AddrFrom4(s), netip.AddrFrom4(d)
		if len(b) < UDPMinimumSize {
			return
		}
		h := UDP(b)
		payload := b[UDPMinimumSize:]
		lengthValid, _ := UDPValid(h, func() uint16 { return checksum.Checksum(payload, 0) }, uint16(len(payload)), IPv4ProtocolNumber, src, dst, false)
		if lengthValid != (int(h.Length()) >= UDPMinimumSize && int(h.Length()) <= len(b)) {
			t.Fatalf("UDPValid length verdict %t for length field %d and %d bytes", lengthValid, h.Length(), len(b))
		}
		if !lengthValid {
			return
		}
		c := append([]byte(nil), b[:h.Length()]...)
		ch := UDP(c)
		payload = c[UDPMinimumSize:]
		ch.SetChecksum(0)
		xsum := PseudoHeaderChecksum(UDPProtocolNumber, src, dst, ch.Length())
		xsum = checksum.Checksum(payload, xsum)
		ch.SetChecksum(normalizeChecksum(^ch.CalculateChecksum(xsum)))
		valid := func() bool { return ch.IsChecksumValid(src, dst, checksum.Checksum(payload, 0)) }
		if !valid() {
			t.Fatalf("full UDP checksum not valid on %x", c)
		}
		ch.SetSourcePortWithChecksumUpdate(ch.SourcePort() ^ 0xbeef)
		ch.SetDestinationPortWithChecksumUpdate(ch.DestinationPort() + 1)
		if !valid() || ch.Checksum() == 0 {
			t.Fatalf("port update broke the UDP checksum on %x (checksum %#04x)", c, ch.Checksum())
		}
		newDst := netip.AddrFrom4([4]byte{s[3], s[2], s[1], s[0]})
		ch.UpdateChecksumPseudoHeaderAddress(dst, newDst, true)
		dst = newDst
		if !valid() || ch.Checksum() == 0 {
			t.Fatalf("address update broke the UDP checksum on %x (checksum %#04x)", c, ch.Checksum())
		}
	})
}

// ------------------------------------ NDP ------------------------------------

// touchNDPOption calls every accessor of opt.
func touchNDPOption(opt NDPOption) {
	_ = opt.String()
	switch o := opt.(type) {
	case NDPSourceLinkLayerAddressOption:
		_ = o.EthernetAddress()
	case NDPTargetLinkLayerAddressOption:
		_ = o.EthernetAddress()
	case NDPNonceOption:
		_ = o.Nonce()
	case NDPPrefixInformation:
		_, _, _, _ = o.PrefixLength(), o.OnLinkFlag(), o.AutonomousAddressConfigurationFlag(), o.Prefix()
		_, _, _ = o.ValidLifetime(), o.PreferredLifetime(), o.Subnet()
	case NDPRecursiveDNSServer:
		_ = o.Lifetime()
		_, _ = o.Addresses()
	case NDPDNSSearchList:
		_ = o.Lifetime()
		_, _ = o.DomainNames()
	case NDPRouteInformation:
		_, _, _ = o.PrefixLength(), o.RoutePreference(), o.RouteLifetime()
		_, _ = o.Prefix()
	}
}

func checkNDPOptions(t *testing.T, b []byte) {
	t.Helper()
	it, err := NDPOptions(b).Iter(true)
	if err != nil {
		// The unchecked iterator must still terminate without panicking.
		it, _ = NDPOptions(b).Iter(false)
		for steps := 0; ; steps++ {
			if steps > len(b) {
				t.Fatalf("NDP option iterator did not terminate on %x", b)
			}
			opt, done, err := it.Next()
			if done || err != nil {
				return
			}
			touchNDPOption(opt)
		}
	}
	// The integrity check passed, so iteration must not fail and every
	// accessor of every option must be safe.
	for steps := 0; ; steps++ {
		if steps > len(b) {
			t.Fatalf("NDP option iterator did not terminate on %x", b)
		}
		opt, done, err := it.Next()
		if err != nil {
			t.Fatalf("Next() = %s after a successful integrity check on %x", err, b)
		}
		if done {
			return
		}
		touchNDPOption(opt)
		if r, ok := opt.(NDPRouteInformation); ok {
			if _, err := r.Prefix(); err != nil {
				t.Fatalf("Prefix() = %s on a route information option that passed validation", err)
			}
		}
		if r, ok := opt.(NDPRecursiveDNSServer); ok {
			if _, err := r.Addresses(); err != nil {
				t.Fatalf("Addresses() = %s on an option that passed validation", err)
			}
		}
		if r, ok := opt.(NDPDNSSearchList); ok {
			if _, err := r.DomainNames(); err != nil {
				t.Fatalf("DomainNames() = %s on an option that passed validation", err)
			}
		}
	}
}

func FuzzNDPOptions(f *testing.F) {
	f.Add([]byte{1, 1, 1, 2, 3, 4, 5, 6})
	f.Add([]byte{3, 4, 64, 0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{31, 3, 0, 0, 0, 0, 0, 1, 3, 'a', 'b', 'c', 3, 'c', 'o', 'm', 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{24, 2, 48, 8, 0, 0, 0, 1, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0})
	f.Add([]byte{24, 3, 96, 0x18, 0, 0, 0, 1, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{25, 3, 0, 0, 0, 0, 0, 1, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		checkNDPOptions(t, b)
	})
}

// TestNDPOptionsSerializeRoundTrip checks that serialized options are read
// back with the same kind and body.
func TestNDPOptionsSerializeRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	for i := 0; i < 5000; i++ {
		var s NDPOptionsSerializer
		for j := rng.Intn(5); j >= 0; j-- {
			switch rng.Intn(4) {
			case 0:
				lla := make([]byte, 6)
				rng.Read(lla)
				s = append(s, NDPSourceLinkLayerAddressOption(lla))
			case 1:
				lla := make([]byte, 6)
				rng.Read(lla)
				s = append(s, NDPTargetLinkLayerAddressOption(lla))
			case 2:
				n := make([]byte, 6+8*rng.Intn(3))
				rng.Read(n)
				s = append(s, NDPNonceOption(n))
			case 3:
				pi := make([]byte, ndpPrefixInformationLength)
				rng.Read(pi)
				pi[ndpPrefixInformationFlagsOffset] &^= ndpPrefixInformationReserved1FlagsMask
				clear(pi[ndpPrefixInformationReserved2Offset:][:ndpPrefixInformationReserved2Length])
				s = append(s, NDPPrefixInformation(pi))
			}
		}
		b := make([]byte, s.Length())
		if n := NDPOptions(b).Serialize(s); n != len(b) {
			t.Fatalf("Serialize wrote %d bytes, Length() = %d", n, len(b))
		}
		it, err := NDPOptions(b).Iter(true)
		if err != nil {
			t.Fatalf("Iter(true) on serialized options: %s", err)
		}
		for j, want := range s {
			got, done, err := it.Next()
			if err != nil || done {
				t.Fatalf("option %d: done=%t err=%v", j, done, err)
			}
			if got.kind() != want.kind() {
				t.Fatalf("option %d kind = %d, want %d", j, got.kind(), want.kind())
			}
			var wantBody, gotBody []byte
			switch w := want.(type) {
			case NDPSourceLinkLayerAddressOption:
				wantBody, gotBody = []byte(w), []byte(got.(NDPSourceLinkLayerAddressOption))
			case NDPTargetLinkLayerAddressOption:
				wantBody, gotBody = []byte(w), []byte(got.(NDPTargetLinkLayerAddressOption))
			case NDPNonceOption:
				wantBody, gotBody = []byte(w), []byte(got.(NDPNonceOption))
			case NDPPrefixInformation:
				wantBody, gotBody = []byte(w), []byte(got.(NDPPrefixInformation))
			}
			if !bytes.Equal(gotBody[:len(wantBody)], wantBody) {
				t.Fatalf("option %d body = %x, want %x", j, gotBody, wantBody)
			}
		}
		if _, done, err := it.Next(); !done || err != nil {
			t.Fatalf("extra options after round trip: done=%t err=%v", done, err)
		}
	}
}

// ---------------------------- IGMPv3 / MLDv2 / ARP ----------------------------

func FuzzMulticastReports(f *testing.F) {
	f.Add([]byte{0x22, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 224, 0, 0, 1, 10, 0, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= igmpv3ReportGroupAddressRecordsOffset {
			it := IGMPv3Report(b).GroupAddressRecords()
			for steps := 0; ; steps++ {
				if steps > len(b) {
					t.Fatalf("IGMPv3 record iterator did not terminate")
				}
				r, res := it.Next()
				if res != IGMPv3ReportGroupAddressRecordIteratorNextOk {
					break
				}
				_, _, _ = r.RecordType(), r.AuxDataLen(), r.GroupAddress()
				srcs, ok := r.Sources()
				if !ok {
					t.Fatalf("Sources() failed on a record the iterator returned: %x", r)
				}
				for n := 0; !srcs.Done(); n++ {
					if n > len(r) {
						t.Fatalf("address iterator did not terminate")
					}
					srcs.Next()
				}
			}
		}
		if len(b) >= mldv2ReportMulticastAddressRecordsOffset {
			it := MLDv2Report(b).MulticastAddressRecords()
			for steps := 0; ; steps++ {
				if steps > len(b) {
					t.Fatalf("MLDv2 record iterator did not terminate")
				}
				r, res := it.Next()
				if res != MLDv2ReportMulticastAddressRecordIteratorNextOk {
					break
				}
				_, _, _ = r.RecordType(), r.AuxDataLen(), r.MulticastAddress()
				srcs, ok := r.Sources()
				if !ok {
					t.Fatalf("Sources() failed on a record the iterator returned: %x", r)
				}
				for !srcs.Done() {
					srcs.Next()
				}
			}
		}
		if len(b) >= IGMPv3QueryMinimumSize {
			q := IGMPv3Query(b)
			_, _, _, _ = q.MaximumResponseCode(), q.GroupAddress(), q.QuerierRobustnessVariable(), q.QuerierQueryInterval()
			if srcs, ok := q.Sources(); ok {
				for !srcs.Done() {
					srcs.Next()
				}
			}
		}
		if len(b) >= MLDv2QueryMinimumSize {
			q := MLDv2Query(b)
			_, _, _, _ = q.MaximumResponseCode(), q.MulticastAddress(), q.QuerierRobustnessVariable(), q.QuerierQueryInterval()
			if srcs, ok := q.Sources(); ok {
				for !srcs.Done() {
					srcs.Next()
				}
			}
		}
		if a := ARP(b); a.IsValid() {
			_, _, _, _, _ = a.Op(), a.HardwareAddressSender(), a.ProtocolAddressSender(), a.HardwareAddressTarget(), a.ProtocolAddressTarget()
		}
	})
}

// TestUDPPortUpdateChecksum checks, for every possible new source port, that
// the incremental update leaves a valid checksum and never transmits 0, which
// would mean "no checksum" on IPv4 (RFC 768).
func TestUDPPortUpdateChecksum(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.7")
	orig := []byte{0x30, 0x39, 0x00, 0x35, 0x00, 0x0d, 0, 0, 'h', 'e', 'l', 'l', 'o'}
	for port := 0; port <= 0xffff; port++ {
		b := append([]byte(nil), orig...)
		h := UDP(b)
		payload := b[UDPMinimumSize:]
		xsum := PseudoHeaderChecksum(UDPProtocolNumber, src, dst, h.Length())
		xsum = checksum.Checksum(payload, xsum)
		h.SetChecksum(normalizeChecksum(^h.CalculateChecksum(xsum)))
		h.SetSourcePortWithChecksumUpdate(uint16(port))
		if h.Checksum() == 0 || !h.IsChecksumValid(src, dst, checksum.Checksum(payload, 0)) {
			t.Fatalf("SetSourcePortWithChecksumUpdate(%d) gave checksum %#04x on %x", port, h.Checksum(), b)
		}
	}
}

// TestNDPRouteInformationAllLengths runs checkNDPOptions over Route
// Information options with every Length field and Prefix Length value.
func TestNDPRouteInformationAllLengths(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for lengthField := 1; lengthField <= 4; lengthField++ {
		for prefixLength := 0; prefixLength <= 255; prefixLength++ {
			b := make([]byte, lengthField*lengthByteUnits)
			rng.Read(b)
			b[0], b[1], b[2] = byte(ndpRouteInformationType), byte(lengthField), byte(prefixLength)
			checkNDPOptions(t, b)
		}
	}
}
