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

package bitmap

import (
	"math/rand"
	"slices"
	"testing"
)

// model is a reference implementation of Bitmap over a fixed number of bits.
type model []bool

func (m model) ones() []uint32 {
	r := []uint32{}
	for i, v := range m {
		if v {
			r = append(r, uint32(i))
		}
	}
	return r
}

// check compares every query on b against m.
func check(t *testing.T, op string, b *Bitmap, m model) {
	t.Helper()
	want := m.ones()
	if got := b.ToSlice(); !slices.Equal(got, want) {
		t.Fatalf("after %s: ToSlice() = %v, want %v", op, got, want)
	}
	if got := b.GetNumOnes(); got != uint32(len(want)) {
		t.Fatalf("after %s: GetNumOnes() = %d, want %d", op, got, len(want))
	}
	if got := b.IsEmpty(); got != (len(want) == 0) {
		t.Fatalf("after %s: IsEmpty() = %t, want %t", op, got, len(want) == 0)
	}
	if b.Size() < len(m) {
		t.Fatalf("after %s: Size() = %d < %d", op, b.Size(), len(m))
	}
	if len(want) > 0 {
		if got := b.Minimum(); got != want[0] {
			t.Fatalf("after %s: Minimum() = %d, want %d", op, got, want[0])
		}
		if got := b.Maximum(); got != want[len(want)-1] {
			t.Fatalf("after %s: Maximum() = %d, want %d", op, got, want[len(want)-1])
		}
	}
	for start := 0; start < b.Size(); start++ {
		wantZero, wantOne := -1, -1
		for i := start; i < b.Size(); i++ {
			v := i < len(m) && m[i]
			if !v && wantZero < 0 {
				wantZero = i
			}
			if v && wantOne < 0 {
				wantOne = i
			}
		}
		z, err := b.FirstZero(uint32(start))
		if (wantZero < 0) != (err != nil) || (err == nil && z != uint32(wantZero)) {
			t.Fatalf("after %s: FirstZero(%d) = %d, %v; want %d", op, start, z, err, wantZero)
		}
		o, err := b.FirstOne(uint32(start))
		if (wantOne < 0) != (err != nil) || (err == nil && o != uint32(wantOne)) {
			t.Fatalf("after %s: FirstOne(%d) = %d, %v; want %d", op, start, o, err, wantOne)
		}
	}
	// Starting past the end is an error.
	if _, err := b.FirstZero(uint32(b.Size())); err == nil {
		t.Fatalf("after %s: FirstZero(Size()) succeeded", op)
	}
	if _, err := b.FirstOne(uint32(b.Size())); err == nil {
		t.Fatalf("after %s: FirstOne(Size()) succeeded", op)
	}
	for _, r := range [][2]int{{0, len(m)}, {1, len(m)}, {63, 65}, {64, 128}, {65, 190}, {70, 70}, {100, 129}, {128, 1000}} {
		var got []uint32
		b.ForEach(uint32(r[0]), uint32(r[1]), func(i uint32) bool {
			got = append(got, i)
			return true
		})
		var want []uint32
		for _, i := range m.ones() {
			if int(i) >= r[0] && int(i) < r[1] {
				want = append(want, i)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("after %s: ForEach(%d, %d) = %v, want %v", op, r[0], r[1], got, want)
		}
	}
}

// TestBitmapModel applies random operations spanning several 64-bit blocks to
// a Bitmap and to a reference model, and compares them after each one.
func TestBitmapModel(t *testing.T) {
	// size is a multiple of 64 so ranges may end at the bitmap's end.
	const size = 256
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 20; iter++ {
		b := New(size)
		m := make(model, size)
		check(t, "New", &b, m)
		for step := 0; step < 60; step++ {
			var op string
			switch rng.Intn(5) {
			case 0, 1:
				i := rng.Intn(size)
				op = "Add"
				b.Add(uint32(i))
				m[i] = true
			case 2:
				i := rng.Intn(size)
				op = "Remove"
				b.Remove(uint32(i))
				m[i] = false
			case 3:
				begin := rng.Intn(size)
				end := begin + rng.Intn(size-begin+1)
				op = "ClearRange"
				b.ClearRange(uint32(begin), uint32(end))
				for i := begin; i < end; i++ {
					m[i] = false
				}
			case 4:
				begin := rng.Intn(size)
				end := begin + rng.Intn(size-begin+1)
				op = "FlipRange"
				b.FlipRange(uint32(begin), uint32(end))
				for i := begin; i < end; i++ {
					m[i] = !m[i]
				}
			}
			check(t, op, &b, m)
		}
		c := b.Clone()
		check(t, "Clone", &c, m)
		c.Reset()
		check(t, "Reset", &c, make(model, size))
		check(t, "Reset of clone", &b, m)
	}
}

// TestRangesWithinOneBlock exercises ClearRange and FlipRange on short and
// empty ranges inside a block other than the first.
func TestRangesWithinOneBlock(t *testing.T) {
	const size = 64 * 4
	for _, r := range [][2]int{{64, 65}, {70, 80}, {127, 128}, {130, 190}, {192, 256}, {64, 64}, {0, 0}, {70, 70}} {
		b := New(size)
		m := make(model, size)
		b.FlipRange(0, size)
		for i := range m {
			m[i] = true
		}
		b.ClearRange(uint32(r[0]), uint32(r[1]))
		for i := r[0]; i < r[1]; i++ {
			m[i] = false
		}
		check(t, "ClearRange", &b, m)
		b.FlipRange(uint32(r[0]), uint32(r[1]))
		for i := r[0]; i < r[1]; i++ {
			m[i] = true
		}
		check(t, "FlipRange", &b, m)
	}
}

func TestGrowSize(t *testing.T) {
	for _, tc := range []struct {
		initial, grow uint32
		want          int
	}{
		{0, 0, 0},
		{0, 1, 64},
		{64, 1, 128},
		{1, 64, 128},
		{64, 65, 192},
		{128, 128, 256},
	} {
		b := New(tc.initial)
		if err := b.Grow(tc.grow); err != nil {
			t.Fatalf("New(%d).Grow(%d): %v", tc.initial, tc.grow, err)
		}
		if got := b.Size(); got != tc.want {
			t.Errorf("New(%d).Grow(%d).Size() = %d, want %d", tc.initial, tc.grow, got, tc.want)
		}
		// All grown bits are usable and unset.
		if z, err := b.FirstZero(0); tc.want > 0 && (err != nil || z != 0) {
			t.Errorf("FirstZero(0) after Grow = %d, %v", z, err)
		}
	}
}

func TestParseRejectsOutOfRange(t *testing.T) {
	for _, input := range []string{
		"4294967296",   // 1<<32 would truncate to bit 0.
		"4294967297",   // Truncates to bit 1.
		"0-4294967296", // Truncates to [0, 0].
		"4294967296-4294967297",
		"a",
		"1-a",
		"-1",
	} {
		if got, err := ParseList(input, 64); err == nil {
			t.Errorf("ParseList(%q, 64) = %v, want error", input, got.ToSlice())
		}
	}
}
