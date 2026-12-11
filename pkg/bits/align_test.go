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

package bits

import "testing"

// TestAlign compares AlignUp and AlignDown against their definitions for
// small lengths and every power-of-two alignment up to 64.
func TestAlign(t *testing.T) {
	for align := uint(1); align <= 64; align *= 2 {
		for length := 0; length <= 200; length++ {
			down := length - length%int(align)
			up := down
			if up < length {
				up += int(align)
			}
			if got := AlignDown(length, align); got != down {
				t.Errorf("AlignDown(%d, %d) = %d, want %d", length, align, got, down)
			}
			if got := AlignUp(length, align); got != up {
				t.Errorf("AlignUp(%d, %d) = %d, want %d", length, align, got, up)
			}
		}
	}
}
