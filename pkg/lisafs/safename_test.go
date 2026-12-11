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

package lisafs

import (
	"strings"
	"testing"
)

// safeNameSpec is the reference definition of a safe name: one non-empty path
// component that is not "." or "..", with no NUL byte.
func safeNameSpec(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' || name[i] == 0 {
			return false
		}
	}
	return true
}

// TestCheckSafeNameExhaustive compares checkSafeName with safeNameSpec on
// every string of up to 5 bytes over an alphabet containing each byte the
// check treats specially.
func TestCheckSafeNameExhaustive(t *testing.T) {
	alphabet := []byte{'a', '.', '/', 0, 0xff}
	var gen func(prefix []byte, depth int)
	gen = func(prefix []byte, depth int) {
		name := string(prefix)
		if got, want := checkSafeName(name) == nil, safeNameSpec(name); got != want {
			t.Errorf("checkSafeName(%q) accepted=%v, want %v", name, got, want)
		}
		if depth == 0 {
			return
		}
		for _, b := range alphabet {
			gen(append(prefix, b), depth-1)
		}
	}
	gen(nil, 5)
}

// TestCheckSafeNameExamples covers names that are traversal attempts or that
// a host C-string interface would truncate.
func TestCheckSafeNameExamples(t *testing.T) {
	for _, name := range []string{
		"", ".", "..", "/", "a/b", "../x", "x/..", "\x00", "sock\x00ignored",
		"..\x00", ".\x00", "a\x00/../b", strings.Repeat("a", 300) + "\x00",
	} {
		if checkSafeName(name) == nil {
			t.Errorf("checkSafeName(%q) = nil, want error", name)
		}
	}
	for _, name := range []string{"a", "...", ".a", "a.", "..a", " ", "\xff", strings.Repeat("a", 300)} {
		if err := checkSafeName(name); err != nil {
			t.Errorf("checkSafeName(%q) = %v, want nil", name, err)
		}
	}
}

// FuzzCheckSafeName compares checkSafeName with safeNameSpec on arbitrary
// input.
func FuzzCheckSafeName(f *testing.F) {
	for _, s := range []string{"", ".", "..", "a/b", "a\x00b", "..."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if got, want := checkSafeName(name) == nil, safeNameSpec(name); got != want {
			t.Fatalf("checkSafeName(%q) accepted=%v, want %v", name, got, want)
		}
	})
}
