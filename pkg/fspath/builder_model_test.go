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

package fspath

import (
	"strings"
	"testing"
)

// TestBuilderModel builds paths whose lengths cross the Builder's buffer
// growth boundaries and compares them to strings built directly.
func TestBuilderModel(t *testing.T) {
	for n := 0; n < 40; n++ {
		for _, clen := range []int{0, 1, 2, 7, 31, 63, 64, 65, 200} {
			var b Builder
			var comps []string
			for i := 0; i < n; i++ {
				c := strings.Repeat(string(rune('a'+i%26)), clen)
				b.PrependComponent(c)
				comps = append([]string{c}, comps...)
			}
			want := strings.Join(comps, "/")
			if got := b.String(); got != want {
				t.Fatalf("n=%d clen=%d: String() = %q, want %q", n, clen, got, want)
			}
			if got := b.Len(); got != len(want) {
				t.Fatalf("n=%d clen=%d: Len() = %d, want %d", n, clen, got, len(want))
			}
			// Single bytes at every buffer position.
			for i := 0; i < 70; i++ {
				b.PrependByte('/')
				want = "/" + want
			}
			b.AppendString("/tail")
			want += "/tail"
			if got := b.String(); got != want {
				t.Fatalf("n=%d clen=%d: after PrependByte/AppendString: String() = %q, want %q", n, clen, got, want)
			}
			if got := b.Len(); got != len(want) {
				t.Fatalf("n=%d clen=%d: Len() = %d, want %d", n, clen, got, len(want))
			}
			b.Reset()
			if b.Len() != 0 || b.String() != "" {
				t.Fatalf("after Reset: Len() = %d, String() = %q", b.Len(), b.String())
			}
			b.PrependComponent("x")
			if got := b.String(); got != "x" {
				t.Fatalf("after Reset and PrependComponent: String() = %q, want \"x\"", got)
			}
		}
	}
	// AppendString on an empty Builder grows it.
	for _, n := range []int{1, 63, 64, 65, 500} {
		var b Builder
		s := strings.Repeat("z", n)
		b.AppendString(s)
		b.AppendString(s)
		if got := b.String(); got != s+s {
			t.Fatalf("AppendString x2 of %d bytes = %q", n, got)
		}
	}
}
