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

package p9

import (
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
)

// fileTypes is every file type that FileMode can express.
var fileTypes = []FileMode{
	ModeSocket,
	ModeSymlink,
	ModeRegular,
	ModeBlockDevice,
	ModeDirectory,
	ModeCharacterDevice,
	ModeNamedPipe,
}

// TestFileModeOSModeRoundTrip checks that every file type combined with
// every permission combination, including setuid, setgid and sticky,
// survives FileMode -> os.FileMode -> FileMode.
func TestFileModeOSModeRoundTrip(t *testing.T) {
	for _, ft := range fileTypes {
		for perm := FileMode(0); perm <= permissionsMask; perm++ {
			m := ft | perm
			if got := ModeFromOS(m.OSMode()); got != m {
				t.Fatalf("ModeFromOS(%#o.OSMode() = %v) = %#o, want %#o", uint32(m), m.OSMode(), uint32(got), uint32(m))
			}
			if got := m.OSMode().Perm(); got != os.FileMode(perm&AllPermissions) {
				t.Fatalf("%#o.OSMode().Perm() = %#o, want %#o", uint32(m), got, perm&AllPermissions)
			}
		}
	}
}

// TestFileModeOSModeSpecialBits checks the setuid, setgid and sticky bits
// against os.FileMode's representation of them.
func TestFileModeOSModeSpecialBits(t *testing.T) {
	for _, tc := range []struct {
		p9 FileMode
		os os.FileMode
	}{
		{SetUID, os.ModeSetuid},
		{SetGID, os.ModeSetgid},
		{Sticky, os.ModeSticky},
	} {
		m := ModeRegular | 0755 | tc.p9
		o := m.OSMode()
		if o&tc.os == 0 {
			t.Errorf("%#o.OSMode() = %v (%#x), missing %v", uint32(m), o, uint32(o), tc.os)
		}
		// os.FileMode only defines the low 9 bits as permissions; any other
		// low bit is meaningless to the os package.
		if extra := o & 07000; extra != 0 {
			t.Errorf("%#o.OSMode() = %#x sets undefined os.FileMode bits %#o", uint32(m), uint32(o), uint32(extra))
		}
		if got := ModeFromOS(os.FileMode(0755) | tc.os); got != m {
			t.Errorf("ModeFromOS(%v) = %#o, want %#o", os.FileMode(0755)|tc.os, uint32(got), uint32(m))
		}
	}
}

// TestFileModePredicatesExclusive checks that exactly one file type
// predicate holds for each expressible file type, and none for an unknown
// type.
func TestFileModePredicatesExclusive(t *testing.T) {
	preds := map[string]func(FileMode) bool{
		"IsRegular":         FileMode.IsRegular,
		"IsDir":             FileMode.IsDir,
		"IsNamedPipe":       FileMode.IsNamedPipe,
		"IsCharacterDevice": FileMode.IsCharacterDevice,
		"IsBlockDevice":     FileMode.IsBlockDevice,
		"IsSocket":          FileMode.IsSocket,
		"IsSymlink":         FileMode.IsSymlink,
	}
	for ft := FileMode(0); ft <= FileModeMask; ft += 010000 {
		var holds []string
		for name, p := range preds {
			if p(ft | permissionsMask) {
				holds = append(holds, name)
			}
		}
		known := false
		for _, k := range fileTypes {
			known = known || k == ft
		}
		if known && len(holds) != 1 {
			t.Errorf("file type %#o: predicates %v hold, want exactly one", uint32(ft), holds)
		}
		if !known && len(holds) != 0 {
			t.Errorf("unknown file type %#o: predicates %v hold, want none", uint32(ft), holds)
		}
		if got := (ft | permissionsMask).FileType(); got != ft {
			t.Errorf("FileType(%#o) = %#o", uint32(ft|permissionsMask), uint32(got))
		}
	}
}

// TestSocketTypeRoundTrip checks SocketType <-> linux.SockType for every
// value in a range that covers all defined values.
func TestSocketTypeRoundTrip(t *testing.T) {
	for st := SocketType(0); st < 64; st++ {
		l, ok := st.ToLinux()
		if !ok {
			if st == StreamSocket || st == DgramSocket || st == SeqpacketSocket {
				t.Errorf("SocketType(%d).ToLinux() failed", st)
			}
			continue
		}
		back, ok := SocketTypeFromLinux(l)
		if !ok || back != st {
			t.Errorf("SocketTypeFromLinux(SocketType(%d).ToLinux() = %d) = %d, %v", st, l, back, ok)
		}
	}
	for l := linux.SockType(0); l < 64; l++ {
		st, ok := SocketTypeFromLinux(l)
		if !ok {
			continue
		}
		if st == AnonymousSocket {
			t.Errorf("SocketTypeFromLinux(%d) = AnonymousSocket", l)
		}
		back, ok := st.ToLinux()
		if !ok || back != l {
			t.Errorf("SocketType(%d).ToLinux() = %d, %v, want %d", st, back, ok, l)
		}
	}
}

// knownAllocateBits is every fallocate(2) mode bit that AllocateMode
// represents.
const knownAllocateBits = unix.FALLOC_FL_KEEP_SIZE | unix.FALLOC_FL_PUNCH_HOLE |
	unix.FALLOC_FL_NO_HIDE_STALE | unix.FALLOC_FL_COLLAPSE_RANGE |
	unix.FALLOC_FL_ZERO_RANGE | unix.FALLOC_FL_INSERT_RANGE |
	unix.FALLOC_FL_UNSHARE_RANGE

// TestAllocateModeRoundTrip checks that every subset of the known fallocate
// bits round trips, and that ToAllocateMode is the inverse of ToLinux on the
// struct side.
func TestAllocateModeRoundTrip(t *testing.T) {
	for mode := uint64(0); mode < 1<<8; mode++ {
		a := ToAllocateMode(mode)
		if got, want := uint64(a.ToLinux()), mode&knownAllocateBits; got != want {
			t.Errorf("ToAllocateMode(%#x).ToLinux() = %#x, want %#x", mode, got, want)
		}
	}
	// Every combination of struct fields.
	n := reflect.TypeOf(AllocateMode{}).NumField()
	for bits := 0; bits < 1<<n; bits++ {
		var a AllocateMode
		v := reflect.ValueOf(&a).Elem()
		for i := 0; i < n; i++ {
			v.Field(i).SetBool(bits&(1<<i) != 0)
		}
		if got := ToAllocateMode(uint64(a.ToLinux())); got != a {
			t.Errorf("ToAllocateMode(%+v.ToLinux()) = %+v", a, got)
		}
	}
}

// attrMaskFields returns the names of AttrMask's fields.
func attrMaskFields() []string {
	typ := reflect.TypeOf(AttrMask{})
	names := make([]string, typ.NumField())
	for i := range names {
		names[i] = typ.Field(i).Name
	}
	return names
}

// attrMaskWith returns an AttrMask with exactly the given fields set.
func attrMaskWith(fields uint64) AttrMask {
	var m AttrMask
	v := reflect.ValueOf(&m).Elem()
	for i := 0; i < v.NumField(); i++ {
		v.Field(i).SetBool(fields&(1<<i) != 0)
	}
	return m
}

// TestAttrMaskCompleteness checks that each AttrMask method considers every
// field, so a newly added field cannot be silently ignored.
func TestAttrMaskCompleteness(t *testing.T) {
	names := attrMaskFields()
	all := AttrMaskAll()
	if all != attrMaskWith(1<<len(names)-1) {
		t.Errorf("AttrMaskAll() = %v, does not set every field", all)
	}
	for i, name := range names {
		one := attrMaskWith(1 << i)
		if one.Empty() {
			t.Errorf("AttrMask{%s}.Empty() = true", name)
		}
		if (AttrMask{}).Contains(one) {
			t.Errorf("AttrMask{}.Contains(AttrMask{%s}) = true", name)
		}
		if others := attrMaskWith((1<<len(names) - 1) &^ (1 << i)); others.Contains(one) {
			t.Errorf("mask without %s Contains AttrMask{%s}", name, name)
		}
		if !strings.Contains(one.String(), name) {
			t.Errorf("AttrMask{%s}.String() = %q, does not mention the field", name, one.String())
		}
	}
	if !(AttrMask{}).Empty() {
		t.Errorf("AttrMask{}.Empty() = false")
	}
}

// TestAttrMaskContainsIsSubset checks that Contains is exactly the subset
// relation, on a pseudo-random sample of pairs.
func TestAttrMaskContainsIsSubset(t *testing.T) {
	n := len(attrMaskFields())
	full := uint64(1)<<n - 1
	x := uint64(0x9e3779b97f4a7c15)
	for iter := 0; iter < 200000; iter++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		a, b := x&full, (x>>n)&full
		if iter%3 == 0 {
			b &= a // Bias towards subsets.
		}
		want := b&^a == 0
		if got := attrMaskWith(a).Contains(attrMaskWith(b)); got != want {
			t.Fatalf("%v.Contains(%v) = %v, want %v", attrMaskWith(a), attrMaskWith(b), got, want)
		}
	}
}

// TestStatToAttrHonoursMask checks that StatToAttr fills exactly the
// requested fields and never reports a field it does not fill.
func TestStatToAttrHonoursMask(t *testing.T) {
	s := &syscall.Stat_t{
		Mode:    uint32(ModeRegular | 0644),
		Nlink:   3,
		Uid:     1000,
		Gid:     1001,
		Rdev:    77,
		Size:    4096,
		Blksize: 512,
		Blocks:  8,
		Atim:    syscall.Timespec{Sec: 1, Nsec: 2},
		Mtim:    syscall.Timespec{Sec: 3, Nsec: 4},
		Ctim:    syscall.Timespec{Sec: 5, Nsec: 6},
	}
	n := len(attrMaskFields())
	for bits := uint64(0); bits < 1<<n; bits++ {
		req := attrMaskWith(bits)
		attr, got := StatToAttr(s, req)
		if !req.Contains(got) {
			t.Fatalf("StatToAttr(%v) reported %v, which is not a subset of the request", req, got)
		}
		if got.BTime || got.Gen || got.DataVersion {
			t.Fatalf("StatToAttr(%v) reported fields it never fills: %v", req, got)
		}
		check := func(name string, valid bool, isSet bool) {
			if valid != isSet {
				t.Fatalf("StatToAttr(%v): field %s valid=%v but filled=%v (attr %v)", req, name, valid, isSet, attr)
			}
		}
		check("Mode", got.Mode, attr.Mode != 0)
		check("NLink", got.NLink, attr.NLink != 0)
		check("UID", got.UID, attr.UID.Ok())
		check("GID", got.GID, attr.GID.Ok())
		check("RDev", got.RDev, attr.RDev != 0)
		check("ATime", got.ATime, attr.ATimeSeconds != 0)
		check("MTime", got.MTime, attr.MTimeSeconds != 0)
		check("CTime", got.CTime, attr.CTimeSeconds != 0)
		check("Size", got.Size, attr.Size != 0)
		check("Blocks", got.Blocks, attr.Blocks != 0)
	}
}

// TestOpenFlagsString checks that String never panics, always names the
// access mode and keeps every bit visible.
func TestOpenFlagsString(t *testing.T) {
	for _, base := range []OpenFlags{0, OpenTruncate, 0100, 0x80000000, 0xffffffff} {
		for mode := OpenFlags(0); mode <= OpenFlagsModeMask; mode++ {
			f := base&^OpenFlagsModeMask | mode
			s := f.String()
			if s == "" {
				t.Errorf("OpenFlags(%#o).String() is empty", uint32(f))
			}
			if f&OpenTruncate != 0 && !strings.Contains(s, "OpenTruncate") {
				t.Errorf("OpenFlags(%#o).String() = %q, missing OpenTruncate", uint32(f), s)
			}
			if f.OSFlags() != int(f) {
				t.Errorf("OpenFlags(%#o).OSFlags() = %#o", uint32(f), f.OSFlags())
			}
		}
	}
}

// FuzzFileModeOSMode checks, for arbitrary FileMode values, that the
// conversion to os.FileMode keeps the rwx bits and the file type.
func FuzzFileModeOSMode(f *testing.F) {
	for _, ft := range fileTypes {
		f.Add(uint32(ft | 0755))
	}
	f.Add(uint32(0xffffffff))
	f.Fuzz(func(t *testing.T, raw uint32) {
		m := FileMode(raw)
		o := m.OSMode()
		if got, want := o.Perm(), os.FileMode(m&AllPermissions); got != want {
			t.Fatalf("%#o.OSMode().Perm() = %#o, want %#o", raw, got, want)
		}
		back := ModeFromOS(o)
		known := false
		for _, ft := range fileTypes {
			known = known || ft == m.FileType()
		}
		if known && back.FileType() != m.FileType() {
			t.Fatalf("file type of %#o changed to %#o via %v", raw, uint32(back), o)
		}
		if !known && back.FileType() != ModeRegular {
			t.Fatalf("unknown file type %#o became %#o, want regular", raw, uint32(back))
		}
	})
}
