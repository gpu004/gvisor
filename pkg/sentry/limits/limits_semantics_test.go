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

package limits

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
)

func TestGetDefaultAndCapped(t *testing.T) {
	ls := NewLimitSet()
	if got := ls.Get(CPU); got != (Limit{Cur: Infinity, Max: Infinity}) {
		t.Errorf("Get of unset limit = %+v, want infinite", got)
	}
	if got := ls.GetCapped(CPU, 100); got != 100 {
		t.Errorf("GetCapped(unset, 100) = %d, want 100", got)
	}
	ls.SetUnchecked(CPU, Limit{Cur: 50, Max: 70})
	for _, tc := range []struct{ max, want uint64 }{{100, 50}, {50, 50}, {49, 49}, {0, 0}} {
		if got := ls.GetCapped(CPU, tc.max); got != tc.want {
			t.Errorf("GetCapped(Cur=50, %d) = %d, want %d", tc.max, got, tc.want)
		}
	}
}

func TestSetSemantics(t *testing.T) {
	ls := NewLimitSet()
	ls.SetUnchecked(NumberOfFiles, Limit{Cur: 10, Max: 20})
	for _, tc := range []struct {
		name       string
		v          Limit
		privileged bool
		want       error
	}{
		{"raise max unprivileged", Limit{Cur: 10, Max: 21}, false, unix.EPERM},
		{"cur above max", Limit{Cur: 21, Max: 20}, false, unix.EINVAL},
		{"cur above max privileged", Limit{Cur: 31, Max: 30}, true, unix.EINVAL},
		{"same max", Limit{Cur: 20, Max: 20}, false, nil},
		{"lower max", Limit{Cur: 5, Max: 15}, false, nil},
		{"raise max back unprivileged", Limit{Cur: 5, Max: 20}, false, unix.EPERM},
		{"raise max privileged", Limit{Cur: 5, Max: 30}, true, nil},
	} {
		before := ls.Get(NumberOfFiles)
		old, err := ls.Set(NumberOfFiles, tc.v, tc.privileged)
		if err != tc.want {
			t.Fatalf("%s: Set(%+v, %t) = %v, want %v", tc.name, tc.v, tc.privileged, err, tc.want)
		}
		after := ls.Get(NumberOfFiles)
		if err != nil {
			if after != before {
				t.Errorf("%s: failed Set changed the limit from %+v to %+v", tc.name, before, after)
			}
			continue
		}
		if old != before {
			t.Errorf("%s: Set returned old limit %+v, want %+v", tc.name, old, before)
		}
		if after != tc.v {
			t.Errorf("%s: limit after Set = %+v, want %+v", tc.name, after, tc.v)
		}
	}
}

// TestSetRejectsCurAboveMaxWhenUnset checks that the soft limit may not exceed
// the hard limit even for a limit that has not been set before, as in Linux's
// do_prlimit().
func TestSetRejectsCurAboveMaxWhenUnset(t *testing.T) {
	ls := NewLimitSet()
	if _, err := ls.Set(Stack, Limit{Cur: 11, Max: 10}, false); err != unix.EINVAL {
		t.Errorf("Set(unset, Cur > Max) = %v, want EINVAL", err)
	}
	if got := ls.Get(Stack); got != (Limit{Cur: Infinity, Max: Infinity}) {
		t.Errorf("limit after rejected Set = %+v, want infinite", got)
	}
}

func TestGetCopyIsIndependent(t *testing.T) {
	ls := NewLimitSet()
	ls.SetUnchecked(AS, Limit{Cur: 1, Max: 2})
	cp := ls.GetCopy()
	cp.SetUnchecked(AS, Limit{Cur: 3, Max: 4})
	if got := ls.Get(AS); got != (Limit{Cur: 1, Max: 2}) {
		t.Errorf("original changed through copy: %+v", got)
	}
	if got := ls.GetCopy().Get(AS); got != (Limit{Cur: 1, Max: 2}) {
		t.Errorf("copy = %+v, want {1 2}", got)
	}
}

func TestLinuxConversion(t *testing.T) {
	if FromLinux(linux.RLimInfinity) != Infinity || ToLinux(Infinity) != linux.RLimInfinity {
		t.Errorf("infinity does not round-trip")
	}
	for _, v := range []uint64{0, 1, 1 << 40} {
		if FromLinux(v) != v || ToLinux(v) != v {
			t.Errorf("finite value %d changed by conversion", v)
		}
	}
	ls, err := NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	for rlt, rl := range linux.InitRLimits {
		want := Limit{Cur: FromLinux(rl.Cur), Max: FromLinux(rl.Max)}
		if got := ls.Get(FromLinuxResource[rlt]); got != want {
			t.Errorf("NewLinuxLimitSet()[%d] = %+v, want %+v", rlt, got, want)
		}
	}
	ds, err := NewLinuxDistroLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxDistroLimitSet: %v", err)
	}
	if got := ds.Get(ProcessCount).Cur; got != 1<<20 {
		t.Errorf("distro ProcessCount.Cur = %d, want %d", got, 1<<20)
	}
}

func TestNamesAndUnits(t *testing.T) {
	names := make(map[string]bool)
	for _, lt := range AllLimitTypes {
		n := lt.Name()
		if n == "unknown" || names[n] {
			t.Errorf("%d.Name() = %q is unknown or duplicated", lt, n)
		}
		names[n] = true
	}
	if got := LimitType(len(AllLimitTypes)).Name(); got != "unknown" {
		t.Errorf("out-of-range Name() = %q", got)
	}
	for lt, want := range map[LimitType]string{CPU: "seconds", FileSize: "bytes", NumberOfFiles: "files", Nice: "", Rttime: "us", ProcessCount: "processes"} {
		if got := lt.Unit(); got != want {
			t.Errorf("%d.Unit() = %q, want %q", lt, got, want)
		}
	}
}
