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

package seqnum

import (
	"math"
	"testing"
)

func TestLessThan(t *testing.T) {
	for _, tc := range []struct {
		v, w Value
		want bool
	}{
		{0, 1, true},
		{1, 0, false},
		{5, 5, false},
		// Wraparound: math.MaxUint32 is just before 0.
		{math.MaxUint32, 0, true},
		{0, math.MaxUint32, false},
		{math.MaxUint32 - 10, 10, true},
		{10, math.MaxUint32 - 10, false},
		// Exactly half the space apart: int32(v-w) == MinInt32 < 0.
		{0, 1 << 31, true},
		// Just under half the space apart.
		{0, 1<<31 - 1, true},
		{1<<31 - 1, 0, false},
		{1<<31 + 1, 0, true},
	} {
		if got := tc.v.LessThan(tc.w); got != tc.want {
			t.Errorf("%d.LessThan(%d) = %t, want %t", tc.v, tc.w, got, tc.want)
		}
	}
}

func TestLessThanEq(t *testing.T) {
	for _, tc := range []struct {
		v, w Value
		want bool
	}{
		{0, 1, true},
		{1, 0, false},
		{5, 5, true},
		{math.MaxUint32, math.MaxUint32, true},
		{math.MaxUint32, 0, true},
		{0, math.MaxUint32, false},
	} {
		if got := tc.v.LessThanEq(tc.w); got != tc.want {
			t.Errorf("%d.LessThanEq(%d) = %t, want %t", tc.v, tc.w, got, tc.want)
		}
	}
}

func TestInRange(t *testing.T) {
	for _, tc := range []struct {
		v, a, b Value
		want    bool
	}{
		{5, 5, 10, true},   // Start is inclusive.
		{9, 5, 10, true},   // Last element.
		{10, 5, 10, false}, // End is exclusive.
		{4, 5, 10, false},
		{5, 5, 5, false}, // Empty range.
		// Ranges that wrap around zero.
		{math.MaxUint32, math.MaxUint32 - 1, 2, true},
		{0, math.MaxUint32 - 1, 2, true},
		{1, math.MaxUint32 - 1, 2, true},
		{2, math.MaxUint32 - 1, 2, false},
		{math.MaxUint32 - 2, math.MaxUint32 - 1, 2, false},
	} {
		if got := tc.v.InRange(tc.a, tc.b); got != tc.want {
			t.Errorf("%d.InRange(%d, %d) = %t, want %t", tc.v, tc.a, tc.b, got, tc.want)
		}
	}
}

func TestInWindow(t *testing.T) {
	for _, tc := range []struct {
		v, first Value
		size     Size
		want     bool
	}{
		{100, 100, 10, true},
		{109, 100, 10, true},
		{110, 100, 10, false},
		{99, 100, 10, false},
		{100, 100, 0, false}, // A zero window contains nothing.
		{3, math.MaxUint32 - 5, 10, true},
		{4, math.MaxUint32 - 5, 10, false},
	} {
		if got := tc.v.InWindow(tc.first, tc.size); got != tc.want {
			t.Errorf("%d.InWindow(%d, %d) = %t, want %t", tc.v, tc.first, tc.size, got, tc.want)
		}
	}
}

func TestAddSizeUpdateForward(t *testing.T) {
	for _, tc := range []struct {
		v    Value
		s    Size
		want Value
	}{
		{0, 0, 0},
		{1, 2, 3},
		{math.MaxUint32, 1, 0},
		{math.MaxUint32 - 1, 5, 3},
	} {
		if got := tc.v.Add(tc.s); got != tc.want {
			t.Errorf("%d.Add(%d) = %d, want %d", tc.v, tc.s, got, tc.want)
		}
		if got := tc.v.Size(tc.want); got != tc.s {
			t.Errorf("%d.Size(%d) = %d, want %d", tc.v, tc.want, got, tc.s)
		}
		v := tc.v
		v.UpdateForward(tc.s)
		if v != tc.want {
			t.Errorf("%d.UpdateForward(%d) = %d, want %d", tc.v, tc.s, v, tc.want)
		}
	}
}

// TestOrderProperties checks LessThan/LessThanEq/InRange against each other
// for values near interesting points of the 32-bit space.
func TestOrderProperties(t *testing.T) {
	var pts []Value
	for _, c := range []Value{0, 1 << 31, math.MaxUint32} {
		for d := Value(0); d < 4; d++ {
			pts = append(pts, c+d, c-d)
		}
	}
	for _, v := range pts {
		for _, w := range pts {
			if v-w == 1<<31 {
				// Serial number comparison is undefined for values
				// exactly half the space apart (RFC 1982).
				continue
			}
			if v.LessThan(w) && w.LessThan(v) {
				t.Errorf("%d and %d are each less than the other", v, w)
			}
			if got, want := v.LessThanEq(w), v == w || v.LessThan(w); got != want {
				t.Errorf("%d.LessThanEq(%d) = %t, want %t", v, w, got, want)
			}
			if v.LessThan(w) {
				if !v.InRange(v, w) {
					t.Errorf("%d not in [%d, %d)", v, v, w)
				}
				if w.InRange(v, w) {
					t.Errorf("%d in [%d, %d)", w, v, w)
				}
				if got := v.Add(v.Size(w)); got != w {
					t.Errorf("%d.Add(%d.Size(%d)) = %d", v, v, w, got)
				}
			}
		}
	}
}
