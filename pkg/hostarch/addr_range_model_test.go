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

package hostarch

import (
	"math"
	"testing"

	"golang.org/x/sys/unix"
)

// modelAddrs is the address space used by the exhaustive AddrRange tests,
// including both ends of the full address space.
var modelAddrs = []Addr{0, 1, 2, 3, 4, 5, math.MaxUint64 - 1, math.MaxUint64}

// contains is the reference model for AddrRange.Contains: x is in r iff it is
// one of the addresses in [Start, End).
func contains(r AddrRange, x Addr) bool {
	for a := r.Start; a != r.End; a++ {
		if a == x {
			return true
		}
	}
	return false
}

func wellFormedRanges() []AddrRange {
	var rs []AddrRange
	for _, s := range modelAddrs {
		for _, e := range modelAddrs {
			if s <= e && e-s < 8 {
				rs = append(rs, AddrRange{s, e})
			}
		}
	}
	return rs
}

func TestAddrRangeModel(t *testing.T) {
	rs := wellFormedRanges()
	for _, r := range rs {
		if !r.WellFormed() {
			t.Errorf("%v.WellFormed() = false", r)
		}
		if bad := (AddrRange{r.End + 1, r.End}); bad.WellFormed() && r.End != math.MaxUint64 {
			t.Errorf("%v.WellFormed() = true", bad)
		}
		var n Addr
		for _, x := range modelAddrs {
			want := contains(r, x)
			if want {
				n++
			}
			if got := r.Contains(x); got != want {
				t.Errorf("%v.Contains(%#x) = %t, want %t", r, x, got, want)
			}
			if got, want := r.CanSplitAt(x), want && x != r.Start; got != want {
				t.Errorf("%v.CanSplitAt(%#x) = %t, want %t", r, x, got, want)
			}
		}
		if got := r.Length(); got != n {
			t.Errorf("%v.Length() = %d, want %d", r, got, n)
		}
		for _, r2 := range rs {
			overlap, superset := false, true
			var inter []Addr
			for _, x := range modelAddrs {
				c1, c2 := contains(r, x), contains(r2, x)
				if c1 && c2 {
					overlap = true
					inter = append(inter, x)
				}
				if c2 && !c1 {
					superset = false
				}
			}
			// Overlaps is positional for empty ranges, like
			// IsSupersetOf; only check non-empty ranges.
			if got := r.Overlaps(r2); got != overlap && r.Length() != 0 && r2.Length() != 0 {
				t.Errorf("%v.Overlaps(%v) = %t, want %t", r, r2, got, overlap)
			}
			if got := r.IsSupersetOf(r2); got != superset && r2.Length() != 0 {
				t.Errorf("%v.IsSupersetOf(%v) = %t, want %t", r, r2, got, superset)
			}
			got := r.Intersect(r2)
			if !got.WellFormed() {
				t.Errorf("%v.Intersect(%v) = %v is not well-formed", r, r2, got)
			}
			if got.Length() != Addr(len(inter)) {
				t.Errorf("%v.Intersect(%v) = %v, want %d addresses", r, r2, got, len(inter))
			}
			for _, x := range inter {
				if !got.Contains(x) {
					t.Errorf("%v.Intersect(%v) = %v does not contain %#x", r, r2, got, x)
				}
			}
			if !r.IsSupersetOf(got) && got.Length() != 0 {
				t.Errorf("%v.Intersect(%v) = %v is not a subset of %v", r, r2, got, r)
			}
		}
	}
	// Supersets of empty ranges are positional.
	if !(AddrRange{2, 4}).IsSupersetOf(AddrRange{4, 4}) {
		t.Errorf("[2, 4) is not a superset of [4, 4)")
	}
	if (AddrRange{2, 4}).IsSupersetOf(AddrRange{5, 5}) {
		t.Errorf("[2, 4) is a superset of [5, 5)")
	}
	if (AddrRange{2, 4}).IsSupersetOf(AddrRange{1, 1}) {
		t.Errorf("[2, 4) is a superset of [1, 1)")
	}
	// Disjoint ranges intersect in an empty range within the receiver's bounds.
	if got := (AddrRange{1, 3}).Intersect(AddrRange{4, 6}); got.Length() != 0 || got.Start != 4 {
		t.Errorf("[1, 3).Intersect([4, 6)) = %v, want [4, 4)", got)
	}
}

func TestAddLength(t *testing.T) {
	for _, tc := range []struct {
		v      Addr
		length uint64
		end    Addr
		ok     bool
	}{
		{0, 0, 0, true},
		{0x1000, 0, 0x1000, true},
		{0x1000, 0x1000, 0x2000, true},
		{math.MaxUint64, 0, math.MaxUint64, true},
		{math.MaxUint64 - 1, 1, math.MaxUint64, true},
		{math.MaxUint64, 1, 0, false},
		{1, math.MaxUint64, 0, false},
		{0x1000, math.MaxUint64 - 0xfff, 0, false},
	} {
		end, ok := tc.v.AddLength(tc.length)
		if ok != tc.ok || (ok && end != tc.end) {
			t.Errorf("%#x.AddLength(%#x) = %#x, %t; want %#x, %t", tc.v, tc.length, end, ok, tc.end, tc.ok)
		}
		ar, ok := tc.v.ToRange(tc.length)
		if ok != tc.ok || ar.Start != tc.v || (ok && ar.End != tc.end) {
			t.Errorf("%#x.ToRange(%#x) = %v, %t; want end %#x, %t", tc.v, tc.length, ar, ok, tc.end, tc.ok)
		}
		func() {
			defer func() {
				if r := recover(); (r != nil) == tc.ok {
					t.Errorf("%#x.MustToRange(%#x) panic = %v, want panic %t", tc.v, tc.length, r, !tc.ok)
				}
			}()
			tc.v.MustToRange(tc.length)
		}()
	}
}

func TestAddrRangeAlignment(t *testing.T) {
	for _, tc := range []struct {
		ar         AddrRange
		page, huge bool
	}{
		{AddrRange{0, PageSize}, true, false},
		{AddrRange{0, HugePageSize}, true, true},
		{AddrRange{HugePageSize, 2 * HugePageSize}, true, true},
		{AddrRange{1, PageSize}, false, false},
		{AddrRange{PageSize, PageSize + 1}, false, false},
		{AddrRange{0, HugePageSize + PageSize}, true, false},
		{AddrRange{PageSize, HugePageSize}, true, false},
	} {
		if got := tc.ar.IsPageAligned(); got != tc.page {
			t.Errorf("%v.IsPageAligned() = %t, want %t", tc.ar, got, tc.page)
		}
		if got := tc.ar.IsHugePageAligned(); got != tc.huge {
			t.Errorf("%v.IsHugePageAligned() = %t, want %t", tc.ar, got, tc.huge)
		}
		if got := tc.ar.Start.IsPageAligned(); got != (tc.ar.Start%PageSize == 0) {
			t.Errorf("%#x.IsPageAligned() = %t", tc.ar.Start, got)
		}
	}
}

func TestAccessTypeModel(t *testing.T) {
	all := func(f func(AccessType)) {
		for i := 0; i < 8; i++ {
			f(AccessType{Read: i&1 != 0, Write: i&2 != 0, Execute: i&4 != 0})
		}
	}
	all(func(a AccessType) {
		wantProt := 0
		wantStr := []byte("---")
		if a.Read {
			wantProt |= unix.PROT_READ
			wantStr[0] = 'r'
		}
		if a.Write {
			wantProt |= unix.PROT_WRITE
			wantStr[1] = 'w'
		}
		if a.Execute {
			wantProt |= unix.PROT_EXEC
			wantStr[2] = 'x'
		}
		if got := a.Prot(); got != wantProt {
			t.Errorf("%v.Prot() = %#x, want %#x", a, got, wantProt)
		}
		if got := a.String(); got != string(wantStr) {
			t.Errorf("%+v.String() = %q, want %q", a, got, wantStr)
		}
		if got := a.Any(); got != (wantProt != 0) {
			t.Errorf("%v.Any() = %t", a, got)
		}
		eff := a.Effective()
		if eff.Write != a.Write || eff.Execute != a.Execute || eff.Read != (a.Read || a.Write || a.Execute) {
			t.Errorf("%v.Effective() = %v", a, eff)
		}
		all(func(b AccessType) {
			in := a.Intersect(b)
			un := a.Union(b)
			if got, want := in.Prot(), a.Prot()&b.Prot(); got != want {
				t.Errorf("%v.Intersect(%v) = %v", a, b, in)
			}
			if got, want := un.Prot(), a.Prot()|b.Prot(); got != want {
				t.Errorf("%v.Union(%v) = %v", a, b, un)
			}
			if got, want := a.SupersetOf(b), a.Prot()&b.Prot() == b.Prot(); got != want {
				t.Errorf("%v.SupersetOf(%v) = %t, want %t", a, b, got, want)
			}
		})
	})
}

func TestRoundingModel(t *testing.T) {
	for _, x := range []uint64{0, 1, PageSize - 1, PageSize, PageSize + 1, HugePageSize - 1, HugePageSize,
		HugePageSize + 1, math.MaxUint64 - HugePageSize, math.MaxUint64 - PageSize, math.MaxUint64 - PageSize + 1,
		math.MaxUint64} {
		for _, r := range []struct {
			name  string
			size  uint64
			down  func(uint64) uint64
			up    func(uint64) (uint64, bool)
			must  func(uint64) uint64
			align func(uint64) bool
		}{
			{"Page", PageSize, PageRoundDown[uint64], PageRoundUp[uint64], MustPageRoundUp[uint64], IsPageAligned[uint64]},
			{"HugePage", HugePageSize, HugePageRoundDown[uint64], HugePageRoundUp[uint64], MustHugePageRoundUp[uint64], IsHugePageAligned[uint64]},
			{"CacheLine", CacheLineSize, CacheLineRoundDown[uint64], CacheLineRoundUp[uint64], MustCacheLineRoundUp[uint64], func(x uint64) bool { return CacheLineRoundDown(x) == x }},
		} {
			wantDown := x - x%r.size
			wantUp, wantOK := wantDown, true
			if wantDown != x {
				wantUp = wantDown + r.size
				wantOK = wantUp > wantDown // false on overflow.
			}
			if got := r.down(x); got != wantDown {
				t.Errorf("%sRoundDown(%#x) = %#x, want %#x", r.name, x, got, wantDown)
			}
			got, ok := r.up(x)
			if ok != wantOK || (ok && got != wantUp) {
				t.Errorf("%sRoundUp(%#x) = %#x, %t; want %#x, %t", r.name, x, got, ok, wantUp, wantOK)
			}
			func() {
				defer func() {
					if p := recover(); (p != nil) == wantOK {
						t.Errorf("Must%sRoundUp(%#x) panic = %v, want panic %t", r.name, x, p, !wantOK)
					}
				}()
				if got := r.must(x); got != wantUp {
					t.Errorf("Must%sRoundUp(%#x) = %#x, want %#x", r.name, x, got, wantUp)
				}
			}()
			if got := r.align(x); got != (wantDown == x) {
				t.Errorf("Is%sAligned(%#x) = %t", r.name, x, got)
			}
		}
		pages, ok := ToPagesRoundUp(x)
		wantPages, wantOK := x/PageSize, true
		if x%PageSize != 0 {
			wantPages++
			wantOK = x <= math.MaxUint64-PageMask
		}
		if ok != wantOK || (ok && pages != wantPages) {
			t.Errorf("ToPagesRoundUp(%#x) = %#x, %t; want %#x, %t", x, pages, ok, wantPages, wantOK)
		}
		if got, want := Addr(x).PageOffset(), x%PageSize; got != want {
			t.Errorf("Addr(%#x).PageOffset() = %#x, want %#x", x, got, want)
		}
		if got, want := Addr(x).HugePageOffset(), x%HugePageSize; got != want {
			t.Errorf("Addr(%#x).HugePageOffset() = %#x, want %#x", x, got, want)
		}
	}
}
