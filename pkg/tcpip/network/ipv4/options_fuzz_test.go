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

package ipv4

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// FuzzIPv4OptionHandlers feeds every Timestamp and Record Route option that
// the header option iterator accepts to the option handlers, in every usage.
// The handlers validate the option's pointer and length before writing into
// it, so they must never panic, and a pointer that started inside the option
// must end at most one past its end. (A pointer already past the end means
// the option is full; RFC 791 leaves it unchanged.)
func FuzzIPv4OptionHandlers(f *testing.F) {
	f.Add([]byte{68, 12, 5, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{10, 0, 0, 1})
	f.Add([]byte{68, 12, 5, 0x03, 10, 0, 0, 1, 0, 0, 0, 0}, []byte{10, 0, 0, 1})
	f.Add([]byte{68, 8, 5, 0x00, 0, 0, 0, 0}, []byte{10, 0, 0, 1})
	f.Add([]byte{7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{10, 0, 0, 1})
	clock := tcpip.NewStdClock()
	usages := []optionsUsage{&optionUsageVerify{}, &optionUsageReceive{}, &optionUsageForward{}, &optionUsageEcho{}}
	f.Fuzz(func(t *testing.T, opts []byte, addr []byte) {
		if len(opts) > header.IPv4MaximumOptionsSize {
			return
		}
		var a [4]byte
		copy(a[:], addr)
		localAddress := netip.AddrFrom4(a)
		for _, usage := range usages {
			buf := append([]byte(nil), opts...)
			it := header.IPv4Options(buf).MakeIterator()
			for steps := 0; ; steps++ {
				if steps > len(buf) {
					t.Fatalf("option iterator did not terminate on %x", opts)
				}
				opt, done, perr := it.Next()
				if done || perr != nil {
					break
				}
				before := append([]byte(nil), opt.Contents()...)
				switch o := opt.(type) {
				case *header.IPv4OptionTimestamp:
					inRange := o.Pointer() <= o.Size()
					if handleTimestamp(*o, localAddress, clock, usage) == nil && inRange && int(o.Pointer()) > int(o.Size())+1 {
						t.Fatalf("timestamp pointer %d past end of option of size %d", o.Pointer(), o.Size())
					}
				case *header.IPv4OptionRecordRoute:
					inRange := o.Pointer() <= o.Size()
					if handleRecordRoute(*o, localAddress, usage) == nil && inRange && int(o.Pointer()) > int(o.Size())+1 {
						t.Fatalf("record route pointer %d past end of option of size %d", o.Pointer(), o.Size())
					}
				default:
					continue
				}
				// The handlers write through the option's own slice and
				// must not change its length.
				if got := opt.Contents(); len(got) != len(before) {
					t.Fatalf("option length changed from %d to %d", len(before), len(got))
				}
			}
		}
	})
}
