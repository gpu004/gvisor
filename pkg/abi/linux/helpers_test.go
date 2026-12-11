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

package linux

import (
	"encoding/binary"
	"math"
	"testing"
	"time"
)

func TestTimespecValid(t *testing.T) {
	for _, tc := range []struct {
		ts   Timespec
		want bool
	}{
		{Timespec{Sec: 0, Nsec: 0}, true},
		{Timespec{Sec: 1, Nsec: 999999999}, true},
		{Timespec{Sec: 1, Nsec: 1000000000}, false},
		{Timespec{Sec: -1, Nsec: 0}, false},
		{Timespec{Sec: 0, Nsec: -1}, false},
		{Timespec{Sec: math.MaxInt64, Nsec: 0}, true},
	} {
		if got := tc.ts.Valid(); got != tc.want {
			t.Errorf("%+v.Valid() = %t, want %t", tc.ts, got, tc.want)
		}
	}
}

// TestToNsecCapped checks that conversions to nanoseconds saturate instead of
// overflowing, like Linux's timespec64_to_ktime().
func TestToNsecCapped(t *testing.T) {
	const maxSec = math.MaxInt64 / int64(time.Second)
	for _, tc := range []struct {
		sec, nsec int64
		want      int64
	}{
		{0, 0, 0},
		{1, 5, 1e9 + 5},
		{maxSec - 1, 999999999, (maxSec-1)*1e9 + 999999999},
		{maxSec, 0, math.MaxInt64},
		{maxSec, 999999999, math.MaxInt64},
		{maxSec + 1, 0, math.MaxInt64},
		{math.MaxInt64, 999999999, math.MaxInt64},
	} {
		ts := Timespec{Sec: tc.sec, Nsec: tc.nsec}
		if got := ts.ToNsecCapped(); got != tc.want {
			t.Errorf("%+v.ToNsecCapped() = %d, want %d", ts, got, tc.want)
		}
		if got := ts.ToDuration(); got != time.Duration(tc.want) {
			t.Errorf("%+v.ToDuration() = %d, want %d", ts, got, tc.want)
		}
		tv := Timeval{Sec: tc.sec, Usec: tc.nsec / 1000}
		wantTV := tc.want
		if wantTV != math.MaxInt64 {
			wantTV -= tc.nsec % 1000
		}
		if got := tv.ToNsecCapped(); got != wantTV {
			t.Errorf("%+v.ToNsecCapped() = %d, want %d", tv, got, wantTV)
		}
		sx := StatxTimestamp{Sec: tc.sec, Nsec: uint32(tc.nsec)}
		if got := sx.ToNsecCapped(); got != tc.want {
			t.Errorf("%+v.ToNsecCapped() = %d, want %d", sx, got, tc.want)
		}
	}
	if got := NsecToTimeval(1); got != (Timeval{Sec: 0, Usec: 1}) {
		t.Errorf("NsecToTimeval(1) = %+v, want {0 1}", got)
	}
	if got := NsecToTimeval(2e9 + 1000); got != (Timeval{Sec: 2, Usec: 1}) {
		t.Errorf("NsecToTimeval(2e9+1000) = %+v, want {2 1}", got)
	}
	if got := NsecToTimespec(3e9 + 7); got != (Timespec{Sec: 3, Nsec: 7}) {
		t.Errorf("NsecToTimespec(3e9+7) = %+v", got)
	}
}

func TestDeviceID(t *testing.T) {
	for _, tc := range []struct {
		major uint16
		minor uint32
		rdev  uint32
	}{
		{0, 0, 0},
		{1, 3, 0x103},
		{0xfff, 0xff, 0xfffff},
		{0, 0x100, 0x100000},
		{0x123, 0xfffff, 0xfff123ff},
	} {
		if got := MakeDeviceID(tc.major, tc.minor); got != tc.rdev {
			t.Errorf("MakeDeviceID(%#x, %#x) = %#x, want %#x", tc.major, tc.minor, got, tc.rdev)
		}
		if major, minor := DecodeDeviceID(tc.rdev); major != tc.major || minor != tc.minor {
			t.Errorf("DecodeDeviceID(%#x) = %#x, %#x; want %#x, %#x", tc.rdev, major, minor, tc.major, tc.minor)
		}
	}
}

func TestSignalHelpers(t *testing.T) {
	for _, tc := range []struct {
		s              Signal
		valid, std, rt bool
	}{
		{0, false, true, false},
		{1, true, true, false},
		{LastStdSignal, true, true, false},
		{FirstRTSignal, true, false, true},
		{SignalMaximum, true, false, true},
		{SignalMaximum + 1, false, false, true},
		{-1, false, true, false},
	} {
		if got := tc.s.IsValid(); got != tc.valid {
			t.Errorf("Signal(%d).IsValid() = %t", tc.s, got)
		}
		if got := tc.s.IsStandard(); got != tc.std {
			t.Errorf("Signal(%d).IsStandard() = %t", tc.s, got)
		}
		if got := tc.s.IsRealtime(); got != tc.rt {
			t.Errorf("Signal(%d).IsRealtime() = %t", tc.s, got)
		}
	}
	if SIGHUP.Index() != 0 || Signal(SignalMaximum).Index() != 63 {
		t.Errorf("Index() of first/last signal = %d/%d", SIGHUP.Index(), Signal(SignalMaximum).Index())
	}
	set := MakeSignalSet(SIGHUP, SIGKILL, Signal(SignalMaximum))
	if set != SignalSetOf(SIGHUP)|SignalSetOf(SIGKILL)|SignalSetOf(Signal(SignalMaximum)) || set != 1|1<<8|1<<63 {
		t.Errorf("MakeSignalSet = %#x", set)
	}
	var got []Signal
	ForEachSignal(set, func(s Signal) { got = append(got, s) })
	if len(got) != 3 || got[0] != SIGHUP || got[1] != SIGKILL || got[2] != Signal(SignalMaximum) {
		t.Errorf("ForEachSignal = %v", got)
	}
}

// TestSignalInfoLayout checks the accessors against the Linux siginfo_t union
// layout on 64-bit architectures (offsets relative to the union).
func TestSignalInfoLayout(t *testing.T) {
	type field struct {
		off, size int
		set       func(*SignalInfo, uint64)
		get       func(*SignalInfo) uint64
	}
	for name, f := range map[string]field{
		"pid":       {0, 4, func(s *SignalInfo, v uint64) { s.SetPID(int32(v)) }, func(s *SignalInfo) uint64 { return uint64(uint32(s.PID())) }},
		"uid":       {4, 4, func(s *SignalInfo, v uint64) { s.SetUID(int32(v)) }, func(s *SignalInfo) uint64 { return uint64(uint32(s.UID())) }},
		"sigval":    {8, 8, func(s *SignalInfo, v uint64) { s.SetSigval(v) }, func(s *SignalInfo) uint64 { return s.Sigval() }},
		"timerid":   {0, 4, func(s *SignalInfo, v uint64) { s.SetTimerID(TimerID(v)) }, func(s *SignalInfo) uint64 { return uint64(uint32(s.TimerID())) }},
		"overrun":   {4, 4, func(s *SignalInfo, v uint64) { s.SetOverrun(int32(v)) }, func(s *SignalInfo) uint64 { return uint64(uint32(s.Overrun())) }},
		"addr":      {0, 8, func(s *SignalInfo, v uint64) { s.SetAddr(v) }, func(s *SignalInfo) uint64 { return s.Addr() }},
		"status":    {8, 4, func(s *SignalInfo, v uint64) { s.SetStatus(int32(v)) }, func(s *SignalInfo) uint64 { return uint64(uint32(s.Status())) }},
		"call_addr": {0, 8, func(s *SignalInfo, v uint64) { s.SetCallAddr(v) }, func(s *SignalInfo) uint64 { return s.CallAddr() }},
		"syscall":   {8, 4, func(s *SignalInfo, v uint64) { s.SetSyscall(int32(v)) }, func(s *SignalInfo) uint64 { return uint64(uint32(s.Syscall())) }},
		"arch":      {12, 4, func(s *SignalInfo, v uint64) { s.SetArch(uint32(v)) }, func(s *SignalInfo) uint64 { return uint64(s.Arch()) }},
		"band":      {0, 8, func(s *SignalInfo, v uint64) { s.SetBand(int64(v)) }, func(s *SignalInfo) uint64 { return uint64(s.Band()) }},
		"fd":        {8, 4, func(s *SignalInfo, v uint64) { s.SetFD(uint32(v)) }, func(s *SignalInfo) uint64 { return uint64(s.FD()) }},
	} {
		var s SignalInfo
		v := uint64(0x8877665544332211) >> (64 - 8*f.size)
		f.set(&s, v)
		var want [len(s.Fields)]byte
		switch f.size {
		case 4:
			binary.LittleEndian.PutUint32(want[f.off:], uint32(v))
		case 8:
			binary.LittleEndian.PutUint64(want[f.off:], v)
		}
		if s.Fields != want {
			t.Errorf("Set %s wrote %x, want %x", name, s.Fields[:16], want[:16])
		}
		if got := f.get(&s); got != v {
			t.Errorf("%s = %#x, want %#x", name, got, v)
		}
	}
	si := SignalInfo{Code: 0x12345678}
	si.FixSignalCodeForUser()
	if si.Code != 0x5678 {
		t.Errorf("FixSignalCodeForUser(0x12345678) = %#x, want 0x5678", si.Code)
	}
	si = SignalInfo{Code: -6}
	si.FixSignalCodeForUser()
	if si.Code != -6 {
		t.Errorf("FixSignalCodeForUser(-6) = %d, want -6", si.Code)
	}
}
