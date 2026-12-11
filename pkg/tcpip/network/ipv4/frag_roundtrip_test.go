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

package ipv4_test

import (
	"bytes"
	"math/rand"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type rtHost struct {
	s   *stack.Stack
	ep  *channel.Endpoint
	udp tcpip.Endpoint
}

func newRTHost(t *testing.T, mtu uint32, netProto tcpip.NetworkProtocolNumber, addr tcpip.Address, prefix int) *rtHost {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		Clock:              faketime.NewManualClock(),
	})
	ep := channel.New(1<<12, mtu, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          netProto,
		AddressWithPrefix: netip.PrefixFrom(addr, prefix),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: netip.PrefixFrom(addr, prefix).Masked(), NIC: 1}})
	var wq waiter.Queue
	u, err := s.NewEndpoint(udp.ProtocolNumber, netProto, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	if err := u.Bind(tcpip.FullAddress{Addr: addr, Port: 4242}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	return &rtHost{s: s, ep: ep, udp: u}
}

func (h *rtHost) close() {
	h.udp.Close()
	h.ep.Close()
	h.s.Close()
	h.s.Wait()
}

type rtFrag struct {
	raw        []byte
	offset     int
	payloadLen int
	more       bool
	id         uint32
	fragmented bool
}

// parseRTFrag parses an outgoing IPv4 or IPv6 packet and returns its fragment
// fields.
func parseRTFrag(t *testing.T, netProto tcpip.NetworkProtocolNumber, raw []byte) rtFrag {
	t.Helper()
	f := rtFrag{raw: raw}
	if netProto == header.IPv4ProtocolNumber {
		h := header.IPv4(raw)
		if !h.IsValid(len(raw)) || !h.IsChecksumValid() {
			t.Fatalf("invalid IPv4 packet")
		}
		f.offset = int(h.FragmentOffset())
		f.more = h.More()
		f.payloadLen = int(h.TotalLength()) - int(h.HeaderLength())
		f.id = uint32(h.ID())
		f.fragmented = f.more || f.offset != 0
		return f
	}
	h := header.IPv6(raw)
	if !h.IsValid(len(raw)) {
		t.Fatalf("invalid IPv6 packet")
	}
	if h.NextHeader() != header.IPv6FragmentHeader {
		f.payloadLen = int(h.PayloadLength())
		return f
	}
	fh := header.IPv6Fragment(raw[header.IPv6MinimumSize:])
	f.offset = int(fh.FragmentOffset()) * 8
	f.more = fh.More()
	f.payloadLen = int(h.PayloadLength()) - header.IPv6FragmentHeaderSize
	f.id = fh.ID()
	f.fragmented = true
	return f
}

// TestFragmentRoundTrip sends UDP datagrams of random sizes over a link with
// a random MTU, checks every fragment on the wire, delivers the fragments in
// random order with duplicates to a second stack and checks that the
// datagram arrives unchanged.
func TestFragmentRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name     string
		netProto tcpip.NetworkProtocolNumber
		src, dst tcpip.Address
		prefix   int
		minMTU   int
	}{
		{"IPv4", header.IPv4ProtocolNumber, tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), 24, header.IPv4MinimumMTU},
		{"IPv6", header.IPv6ProtocolNumber, tcpip.AddrFrom16([16]byte{0xfd, 15: 1}), tcpip.AddrFrom16([16]byte{0xfd, 15: 2}), 64, header.IPv6MinimumMTU},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(tc.netProto)))
			for iter := 0; iter < 150; iter++ {
				mtu := uint32(tc.minMTU + rng.Intn(9000-tc.minMTU))
				a := newRTHost(t, mtu, tc.netProto, tc.src, tc.prefix)
				b := newRTHost(t, 65535, tc.netProto, tc.dst, tc.prefix)
				size := rng.Intn(30000)
				payload := make([]byte, size)
				rng.Read(payload)
				var r bytes.Reader
				r.Reset(payload)
				if _, err := a.udp.Write(&r, tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: tc.dst, Port: 4242}}); err != nil {
					t.Fatalf("iter %d: Write(%d bytes, mtu %d): %s", iter, size, mtu, err)
				}
				var frags []rtFrag
				for {
					pkt := a.ep.Read()
					if pkt == nil {
						break
					}
					v := pkt.ToView()
					raw := append([]byte(nil), v.AsSlice()...)
					v.Release()
					pkt.DecRef()
					if len(raw) > int(mtu) {
						t.Fatalf("iter %d: packet of %d bytes exceeds MTU %d", iter, len(raw), mtu)
					}
					frags = append(frags, parseRTFrag(t, tc.netProto, raw))
				}
				if len(frags) == 0 {
					t.Fatalf("iter %d: nothing sent", iter)
				}
				// The fragments must tile the datagram in order, with block
				// aligned offsets, M=1 on all but the last and a common ID.
				next := 0
				for i, f := range frags {
					if len(frags) > 1 && !f.fragmented {
						t.Fatalf("iter %d: fragment %d of %d has no fragment info", iter, i, len(frags))
					}
					if f.offset != next || f.offset%8 != 0 {
						t.Fatalf("iter %d: fragment %d at offset %d, want %d (multiple of 8)", iter, i, f.offset, next)
					}
					if f.more != (i != len(frags)-1) {
						t.Fatalf("iter %d: fragment %d of %d has M=%t", iter, i, len(frags), f.more)
					}
					if f.more && f.payloadLen%8 != 0 {
						t.Fatalf("iter %d: non-final fragment %d payload %d bytes not a multiple of 8", iter, i, f.payloadLen)
					}
					if f.id != frags[0].id {
						t.Fatalf("iter %d: fragment %d id %d, want %d", iter, i, f.id, frags[0].id)
					}
					next += f.payloadLen
				}
				if want := size + header.UDPMinimumSize; next != want {
					t.Fatalf("iter %d: fragments carry %d bytes, want %d", iter, next, want)
				}
				// Deliver in random order with duplicates.
				order := rng.Perm(len(frags))
				for k := rng.Intn(3); k > 0; k-- {
					order = append(order, rng.Intn(len(frags)))
				}
				deliver := append([]int(nil), order...)
				rng.Shuffle(len(deliver), func(i, j int) { deliver[i], deliver[j] = deliver[j], deliver[i] })
				for _, i := range deliver {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: buffer.MakeWithData(append([]byte(nil), frags[i].raw...)),
					})
					b.ep.InjectInbound(tc.netProto, pkt)
					pkt.DecRef()
				}
				var got bytes.Buffer
				res, err := b.udp.Read(&got, tcpip.ReadOptions{NeedRemoteAddr: true})
				if err != nil {
					t.Fatalf("iter %d (size %d, mtu %d, %d fragments, order %v): Read: %s", iter, size, mtu, len(frags), order, err)
				}
				if !bytes.Equal(got.Bytes(), payload) || res.RemoteAddr.Addr != tc.src {
					t.Fatalf("iter %d: received %d bytes from %s, want the %d bytes sent from %s", iter, got.Len(), res.RemoteAddr.Addr, size, tc.src)
				}
				// No second copy may be delivered unless the duplicates
				// alone make up a whole datagram.
				dups := map[int]bool{}
				for _, i := range order[len(frags):] {
					dups[i] = true
				}
				got.Reset()
				if _, err := b.udp.Read(&got, tcpip.ReadOptions{}); err == nil && len(dups) != len(frags) {
					t.Fatalf("iter %d: a second datagram was delivered (%d fragments, order %v)", iter, len(frags), order)
				}
				a.close()
				b.close()
			}
		})
	}
}
