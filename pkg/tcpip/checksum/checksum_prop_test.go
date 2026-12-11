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

package checksum

import (
	"math/rand"
	"testing"
)

// referenceChecksum is a direct transcription of RFC 1071 section 4.1: the
// one's complement sum of big-endian 16-bit words, with an odd trailing byte
// padded with a zero byte on the right, folded with end-around carry.
func referenceChecksum(buf []byte, initial uint16) uint16 {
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

// checkChecksum compares Checksum and a Checksumer that is fed buf in the
// pieces described by cuts against the reference implementation.
func checkChecksum(t *testing.T, buf []byte, initial uint16, cuts []int) {
	t.Helper()
	want := referenceChecksum(buf, initial)
	if got := Checksum(buf, initial); got != want {
		t.Fatalf("Checksum(%x, %#04x) = %#04x, want %#04x", buf, initial, got, want)
	}

	// The Checksumer starts from 0, so compare against an initial of 0.
	want0 := referenceChecksum(buf, 0)
	var c Checksumer
	prev := 0
	for _, cut := range cuts {
		c.Add(buf[prev:cut])
		prev = cut
	}
	c.Add(buf[prev:])
	if got := c.Checksum(); got != want0 {
		t.Fatalf("Checksumer over %x split at %v = %#04x, want %#04x", buf, cuts, got, want0)
	}
}

// TestChecksumMatchesReference checks every length up to 300 bytes at every
// alignment within an 8-byte word, exercising each of the unrolled and
// alignment paths of calculateChecksum.
func TestChecksumMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	backing := make([]byte, 512+16)
	for iter := 0; iter < 4; iter++ {
		for i := range backing {
			switch iter {
			case 0:
				backing[i] = 0xff
			case 1:
				backing[i] = 0
			default:
				backing[i] = byte(rng.Intn(256))
			}
		}
		for align := 0; align < 8; align++ {
			for n := 0; n <= 300; n++ {
				buf := backing[align : align+n]
				for _, initial := range []uint16{0, 1, 0x00ff, 0xff00, 0xfffe, 0xffff, uint16(rng.Intn(1 << 16))} {
					var cuts []int
					if n > 0 {
						a, b := rng.Intn(n+1), rng.Intn(n+1)
						if a > b {
							a, b = b, a
						}
						cuts = []int{a, b}
					}
					checkChecksum(t, buf, initial, cuts)
				}
			}
		}
	}
}

// TestChecksumerOddSplits checks that feeding bytes one at a time, or in odd
// sized pieces, gives the same result as summing the whole buffer.
func TestChecksumerOddSplits(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for iter := 0; iter < 2000; iter++ {
		n := rng.Intn(200)
		off := rng.Intn(8)
		buf := make([]byte, n+8)[off : off+n]
		rng.Read(buf)
		var cuts []int
		for pos := 0; pos < n; {
			pos += 1 + rng.Intn(9)
			if pos > n {
				break
			}
			cuts = append(cuts, pos)
		}
		checkChecksum(t, buf, uint16(rng.Intn(1<<16)), cuts)
	}
}

// TestCombine checks Combine against the reference one's complement addition
// and the identity Checksum(a||b) == Combine(Checksum(a), Checksum(b)) for
// even-length a.
func TestCombine(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 100000; i++ {
		a, b := uint16(rng.Intn(1<<16)), uint16(rng.Intn(1<<16))
		if got, want := Combine(a, b), referenceChecksum([]byte{byte(b >> 8), byte(b)}, a); got != want {
			t.Fatalf("Combine(%#04x, %#04x) = %#04x, want %#04x", a, b, got, want)
		}
	}
	for i := 0; i < 2000; i++ {
		x := make([]byte, 2*rng.Intn(50))
		y := make([]byte, rng.Intn(100))
		rng.Read(x)
		rng.Read(y)
		whole := append(append([]byte{}, x...), y...)
		if got, want := Combine(Checksum(x, 0), Checksum(y, 0)), Checksum(whole, 0); got != want {
			// Both are valid one's complement representations only if they
			// are equal or are {0, 0xffff}; Combine never produces 0 from a
			// non-zero operand, and neither does Checksum.
			t.Fatalf("Combine(Checksum(%x), Checksum(%x)) = %#04x, want %#04x", x, y, got, want)
		}
	}
}

// FuzzChecksum compares Checksum and Checksumer against the reference
// implementation for arbitrary data, alignment, initial value and split.
func FuzzChecksum(f *testing.F) {
	f.Add([]byte{}, uint8(0), uint16(0), uint16(0))
	f.Add([]byte{0xff, 0xff, 0xff}, uint8(1), uint16(0xffff), uint16(1))
	f.Add(make([]byte, 100), uint8(3), uint16(0x1234), uint16(37))
	f.Fuzz(func(t *testing.T, data []byte, align uint8, initial uint16, split uint16) {
		backing := make([]byte, len(data)+8)
		off := int(align % 8)
		buf := backing[off : off+len(data)]
		copy(buf, data)
		var cuts []int
		if len(buf) > 0 {
			cuts = []int{int(split) % (len(buf) + 1)}
		}
		checkChecksum(t, buf, initial, cuts)
	})
}
