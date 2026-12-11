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

// Package g3 is a test-only instantiation of the segment set template, used
// for model-based testing.
package g3

// Value is the segment value type. A value describes a run of "pages" from
// object ID starting at offset Off, similar to a vma's (mappable, offset). ID
// 0 is reserved for cleared values.
type Value struct {
	ID  uint8
	Off uint64
}

// domainMax is the value returned by setFunctions.MaxKey. Tests may change it
// while no Set exists.
var domainMax uint64 = 64

type setFunctions struct{}

// MinKey implements segment.Functions.MinKey.
func (setFunctions) MinKey() uint64 {
	return 0
}

// MaxKey implements segment.Functions.MaxKey.
func (setFunctions) MaxKey() uint64 {
	return domainMax
}

// ClearValue implements segment.Functions.ClearValue.
func (setFunctions) ClearValue(v *Value) {
	*v = Value{}
}

// Merge implements segment.Functions.Merge. Two values merge iff they refer to
// the same object at contiguous offsets.
func (setFunctions) Merge(r1 Range, v1 Value, r2 Range, v2 Value) (Value, bool) {
	if v1.ID != v2.ID || v1.Off+r1.Length() != v2.Off {
		return Value{}, false
	}
	return v1, true
}

// Split implements segment.Functions.Split.
func (setFunctions) Split(r Range, v Value, split uint64) (Value, Value) {
	return v, Value{ID: v.ID, Off: v.Off + (split - r.Start)}
}
