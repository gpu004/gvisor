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

package ipv6_test

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	fcSrc = netip.AddrFrom16([16]byte{0xfd, 15: 1})
	fcDst = netip.AddrFrom16([16]byte{0xfd, 15: 2})
)

const fcPort = 4242

type fcHost struct {
	s   *stack.Stack
	ep  *channel.Endpoint
	udp tcpip.Endpoint
}

func newFCHost(t *testing.T) *fcHost {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		Clock:              faketime.NewManualClock(),
	})
	ep := channel.New(16, 65535, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv6ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(fcDst, 64),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: netip.PrefixFrom(fcDst, 64).Masked(), NIC: 1}})
	var wq waiter.Queue
	u, err := s.NewEndpoint(udp.ProtocolNumber, header.IPv6ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	if err := u.Bind(tcpip.FullAddress{Addr: fcDst, Port: fcPort}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	t.Cleanup(func() {
		u.Close()
		ep.Close()
		s.Close()
		s.Wait()
	})
	return &fcHost{s: s, ep: ep, udp: u}
}

// fcUDP returns a UDP datagram (header and payload) with a valid checksum.
func fcUDP(payload []byte) []byte {
	b := make([]byte, header.UDPMinimumSize+len(payload))
	copy(b[header.UDPMinimumSize:], payload)
	u := header.UDP(b)
	u.Encode(&header.UDPFields{SrcPort: fcPort, DstPort: fcPort, Length: uint16(len(b))})
	xsum := header.PseudoHeaderChecksum(udp.ProtocolNumber, fcSrc, fcDst, uint16(len(b)))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return b
}

// fcFragment builds an IPv6 packet carrying data as a fragment. If destOpts,
// an 8-byte Destination Options header (unfragmentable part) precedes the
// Fragment header.
func fcFragment(destOpts bool, id uint32, offset int, more bool, data []byte) []byte {
	var ext []byte
	if destOpts {
		// Next header = Fragment, length 0, one PadN option of 4 bytes.
		ext = append(ext, byte(header.IPv6FragmentExtHdrIdentifier), 0, 1, 4, 0, 0, 0, 0)
	}
	frag := make([]byte, 8)
	frag[0] = byte(udp.ProtocolNumber)
	fo := uint16(offset/8) << 3
	if more {
		fo |= 1
	}
	binary.BigEndian.PutUint16(frag[2:], fo)
	binary.BigEndian.PutUint32(frag[4:], id)
	ext = append(ext, frag...)

	b := make([]byte, header.IPv6MinimumSize+len(ext)+len(data))
	first := header.IPv6FragmentExtHdrIdentifier
	if destOpts {
		first = header.IPv6DestinationOptionsExtHdrIdentifier
	}
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(ext) + len(data)),
		TransportProtocol: tcpip.TransportProtocolNumber(first),
		HopLimit:          64,
		SrcAddr:           fcSrc,
		DstAddr:           fcDst,
	})
	copy(b[header.IPv6MinimumSize:], ext)
	copy(b[header.IPv6MinimumSize+len(ext):], data)
	return b
}

func (h *fcHost) inject(raw []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	h.ep.InjectInbound(header.IPv6ProtocolNumber, pkt)
	pkt.DecRef()
}

func (h *fcHost) read() ([]byte, bool) {
	var b bytes.Buffer
	if _, err := h.udp.Read(&b, tcpip.ReadOptions{}); err != nil {
		return nil, false
	}
	return b.Bytes(), true
}

func fcSend(h *fcHost, destOpts bool, id uint32, dgram []byte, chunk int) {
	for off := 0; off < len(dgram); off += chunk {
		end := off + chunk
		if end > len(dgram) {
			end = len(dgram)
		}
		h.inject(fcFragment(destOpts, id, off, end < len(dgram), dgram[off:end]))
	}
}

// TestReassembledPayloadLengthLimit checks RFC 8200 section 4.5: a datagram
// whose reassembled Payload Length (unfragmentable extension headers plus the
// fragmentable part) would exceed 65,535 octets must be discarded.
func TestReassembledPayloadLengthLimit(t *testing.T) {
	payload := make([]byte, 65535-header.UDPMinimumSize)
	rand.New(rand.NewSource(1)).Read(payload)
	dgram := fcUDP(payload) // 65535 bytes of fragmentable data.

	t.Run("NoUnfragmentableHeaders", func(t *testing.T) {
		h := newFCHost(t)
		fcSend(h, false, 1, dgram, 8000)
		if got, ok := h.read(); !ok || !bytes.Equal(got, payload) {
			t.Fatalf("65535-byte payload length datagram not delivered (ok=%t, %d bytes)", ok, len(got))
		}
	})
	t.Run("WithDestinationOptions", func(t *testing.T) {
		h := newFCHost(t)
		fcSend(h, true, 1, dgram, 8000)
		if got, ok := h.read(); ok {
			t.Errorf("datagram with reassembled Payload Length %d > 65535 was delivered (%d bytes)", 8+len(dgram), len(got))
		}
	})
}

// TestAtomicFragmentDoesNotInterfere checks RFC 6946: an atomic fragment is
// processed on its own and does not disturb a reassembly in progress that
// uses the same Identification.
func TestAtomicFragmentDoesNotInterfere(t *testing.T) {
	h := newFCHost(t)
	big := make([]byte, 2000)
	rand.New(rand.NewSource(2)).Read(big)
	bigDgram := fcUDP(big)
	small := []byte("atomic fragment payload")

	h.inject(fcFragment(false, 7, 0, true, bigDgram[:1000]))
	h.inject(fcFragment(false, 7, 0, false, fcUDP(small)))
	if got, ok := h.read(); !ok || !bytes.Equal(got, small) {
		t.Fatalf("atomic fragment not delivered on its own (ok=%t, got %q)", ok, got)
	}
	h.inject(fcFragment(false, 7, 1000, false, bigDgram[1000:]))
	if got, ok := h.read(); !ok || !bytes.Equal(got, big) {
		t.Fatalf("datagram with the atomic fragment's ID not reassembled (ok=%t, %d bytes)", ok, len(got))
	}
}

// TestOverlapDiscardsDatagram checks RFC 8200 section 4.5: overlapping
// fragments abandon the datagram, and a later complete retransmission is
// reassembled.
func TestOverlapDiscardsDatagram(t *testing.T) {
	h := newFCHost(t)
	data := make([]byte, 3000)
	rand.New(rand.NewSource(3)).Read(data)
	dgram := fcUDP(data)
	h.inject(fcFragment(false, 9, 0, true, dgram[:1000]))
	h.inject(fcFragment(false, 9, 992, true, dgram[992:2000])) // Overlaps by 8 bytes.
	h.inject(fcFragment(false, 9, 1000, true, dgram[1000:2000]))
	h.inject(fcFragment(false, 9, 2000, false, dgram[2000:]))
	if got, ok := h.read(); ok {
		t.Fatalf("datagram with overlapping fragments delivered (%d bytes)", len(got))
	}
	// The remaining fragments started a new reassembly; complete it.
	h.inject(fcFragment(false, 9, 0, true, dgram[:1000]))
	if got, ok := h.read(); !ok || !bytes.Equal(got, data) {
		t.Fatalf("retransmitted datagram not reassembled (ok=%t, %d bytes)", ok, len(got))
	}
}
