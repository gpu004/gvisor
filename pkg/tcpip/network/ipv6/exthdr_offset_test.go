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
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TestParameterProblemPointerAfterLargeExtHdr checks the ICMPv6 Parameter
// Problem pointer for an unknown option in a Destination Options header that
// follows a Hop-by-Hop Options header of 256 bytes or more.
func TestParameterProblemPointerAfterLargeExtHdr(t *testing.T) {
	localAddr := netip.MustParseAddr("2001:db8::1")
	remoteAddr := netip.MustParseAddr("2001:db8::2")

	for _, hbhLenField := range []uint8{0, 30, 31, 32, 255} {
		s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv6.NewProtocol}})
		e := channel.New(10, 1280, "")
		if err := s.CreateNIC(1, e); err != nil {
			t.Fatalf("CreateNIC: %s", err)
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol:          header.IPv6ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(localAddr, 64),
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress: %s", err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: netip.PrefixFrom(netip.IPv6Unspecified(), 0), NIC: 1}})

		hbhLen := (int(hbhLenField) + 1) * 8
		ext := make([]byte, hbhLen+8)
		// Hop-by-Hop Options header filled with PadN options.
		ext[0] = uint8(header.IPv6DestinationOptionsExtHdrIdentifier)
		ext[1] = hbhLenField
		for p := 2; p < hbhLen; {
			n := min(hbhLen-p-2, 255)
			ext[p], ext[p+1] = 1, uint8(n)
			p += 2 + n
		}
		// Destination Options header with an unknown option whose action is
		// "discard and send ICMP Parameter Problem".
		const unknownOptOffsetInHdr = 2
		copy(ext[hbhLen:], []byte{uint8(header.IPv6NoNextHeaderIdentifier), 0, 0x80, 4, 0, 0, 0, 0})

		pkt := make([]byte, header.IPv6MinimumSize+len(ext))
		header.IPv6(pkt).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(ext)),
			TransportProtocol: tcpip.TransportProtocolNumber(header.IPv6HopByHopOptionsExtHdrIdentifier),
			HopLimit:          64,
			SrcAddr:           remoteAddr,
			DstAddr:           localAddr,
		})
		copy(pkt[header.IPv6MinimumSize:], ext)
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
		e.InjectInbound(header.IPv6ProtocolNumber, pb)
		pb.DecRef()

		reply := e.Read()
		if reply == nil {
			t.Fatalf("hbh length field %d: no ICMP reply", hbhLenField)
		}
		v := reply.ToView()
		b := v.AsSlice()
		icmp := header.ICMPv6(b[header.IPv6MinimumSize:])
		want := uint32(header.IPv6MinimumSize + hbhLen + unknownOptOffsetInHdr)
		if icmp.Type() != header.ICMPv6ParamProblem || icmp.TypeSpecific() != want {
			t.Errorf("hbh length field %d: got ICMPv6 type %d pointer %d, want type %d pointer %d", hbhLenField, icmp.Type(), icmp.TypeSpecific(), header.ICMPv6ParamProblem, want)
		}
		v.Release()
		reply.DecRef()
		e.Close()
		s.Close()
		s.Wait()
	}
}
