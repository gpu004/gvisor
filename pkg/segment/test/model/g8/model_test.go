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

package g8

// This file checks the segment set template against a naive reference model
// (a sorted slice of segments) and against the structural invariants of the
// augmented B-tree. It is shared verbatim by every instantiation under
// pkg/segment/test/model; see gen.sh.

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
)

var (
	seeds      = flag.Int("model_seeds", 30, "number of random seeds")
	steps      = flag.Int("model_steps", 200, "operations per random seed")
	exhDomain  = flag.Uint64("model_exh_domain", 4, "domain size for exhaustive exploration")
	exhDepth   = flag.Int("model_exh_depth", 3, "maximum depth for exhaustive exploration")
	exhStates  = flag.Int("model_exh_states", 300000, "maximum states for exhaustive exploration")
	allowEmpty = flag.Bool("model_empty_ranges", false, "include empty ranges in range-taking operations")
)

// mseg is a segment in the reference model.
type mseg struct {
	start, end uint64
	val        Value
}

func (m mseg) rng() Range { return Range{m.start, m.end} }

// model is the reference model: a sorted slice of non-overlapping segments.
type model struct {
	segs []mseg
}

func (m *model) clone() *model {
	return &model{segs: append([]mseg(nil), m.segs...)}
}

// segAt returns the index of the segment containing k, or -1.
func (m *model) segAt(k uint64) int {
	for i, s := range m.segs {
		if s.start <= k && k < s.end {
			return i
		}
	}
	return -1
}

// gapAt returns the index of the gap containing k, assuming no segment does.
// Gap i lies between segs[i-1] and segs[i].
func (m *model) gapAt(k uint64) int {
	g := 0
	for _, s := range m.segs {
		if s.end <= k {
			g++
		}
	}
	return g
}

func (m *model) gapRange(i int) Range {
	r := Range{0, domainMax}
	if i > 0 {
		r.Start = m.segs[i-1].end
	}
	if i < len(m.segs) {
		r.End = m.segs[i].start
	}
	return r
}

func (m *model) overlaps(r Range) bool {
	for _, s := range m.segs {
		if s.start < r.End && r.Start < s.end {
			return true
		}
	}
	return false
}

func (m *model) insertAt(i int, s mseg) {
	m.segs = append(m.segs, mseg{})
	copy(m.segs[i+1:], m.segs[i:])
	m.segs[i] = s
}

func (m *model) removeAt(i int) {
	m.segs = append(m.segs[:i], m.segs[i+1:]...)
}

// split splits segs[i] at k if k is strictly inside it. It returns true if a
// split occurred.
func (m *model) split(i int, k uint64) bool {
	s := m.segs[i]
	if !(s.start < k && k < s.end) {
		return false
	}
	v1, v2 := setFunctions{}.Split(s.rng(), s.val, k)
	m.segs[i] = mseg{s.start, k, v1}
	m.insertAt(i+1, mseg{k, s.end, v2})
	return true
}

// mergeNext merges segs[i] with segs[i+1] if they are adjacent and mergeable.
func (m *model) mergeNext(i int) bool {
	if i < 0 || i+1 >= len(m.segs) {
		return false
	}
	a, b := m.segs[i], m.segs[i+1]
	if a.end != b.start {
		return false
	}
	v, ok := setFunctions{}.Merge(a.rng(), a.val, b.rng(), b.val)
	if !ok {
		return false
	}
	m.segs[i] = mseg{a.start, b.end, v}
	m.removeAt(i + 1)
	return true
}

// insert returns the index of the segment containing the inserted range.
func (m *model) insert(r Range, v Value, merge bool) int {
	i := m.gapAt(r.Start)
	m.insertAt(i, mseg{r.Start, r.End, v})
	if !merge {
		return i
	}
	if i > 0 && m.segs[i-1].end == r.Start {
		if mv, ok := (setFunctions{}).Merge(m.segs[i-1].rng(), m.segs[i-1].val, r, v); ok {
			m.segs[i-1].end = r.End
			m.segs[i-1].val = mv
			m.removeAt(i)
			m.mergeNext(i - 1)
			return i - 1
		}
	}
	m.mergeNext(i)
	return i
}

// removeRange removes all keys in r, per the documented semantics.
func (m *model) removeRange(r Range) {
	if r.Length() == 0 {
		return
	}
	for i := 0; i < len(m.segs); i++ {
		if m.segs[i].end <= r.Start {
			continue
		}
		if m.segs[i].start >= r.End {
			break
		}
		if m.split(i, r.Start) {
			continue
		}
		m.split(i, r.End)
		m.removeAt(i)
		i--
	}
}

// units is the abstraction function: the value of every unit key, with
// ID 0 meaning "not covered".
type unit struct {
	id  uint8
	off uint64
}

func (m *model) units() []unit {
	u := make([]unit, domainMax)
	for _, s := range m.segs {
		for k := s.start; k < s.end; k++ {
			u[k] = unit{s.val.ID, s.val.Off + (k - s.start)}
		}
	}
	return u
}

// Op kinds.
const (
	opInsert = iota
	opInsertNoMerge
	opTryInsert
	opTryInsertNoMerge
	opInsertGap
	opRemoveRange
	opRemoveRangeWith
	opRemoveFullRange
	opRemoveSeg
	opSplit
	opSplitBefore
	opSplitAfter
	opIsolate
	opLBSplitBefore
	opUBSplitAfter
	opMergeAll
	opMergeInside
	opMergeOutside
	opMergePrev
	opMergeNext
	opUnisolate
	opMergeWithNext
	opMutateRange
	opMutateFullRange
	opSetValue
	opRemoveAll
	opMoveFrom
	opExportImport
	numOps
)

var opNames = [...]string{
	"InsertRange", "InsertWithoutMergingRange", "TryInsertRange",
	"TryInsertWithoutMergingRange", "Insert(FindGap)", "RemoveRange",
	"RemoveRangeWith", "RemoveFullRange", "Remove(FindSegment)", "Split",
	"SplitBefore", "SplitAfter", "Isolate", "LowerBoundSegmentSplitBefore",
	"UpperBoundSegmentSplitAfter", "MergeAll", "MergeInsideRange",
	"MergeOutsideRange", "MergePrev", "MergeNext", "Unisolate",
	"Merge(seg,next)", "MutateRange", "MutateFullRange", "SetValue",
	"RemoveAll", "MoveFrom", "ExportSlice/ImportSlice",
}

// op is one operation. a and b form a range [a, b) or a key a; id and off
// form a value; n is an op-specific count.
type op struct {
	kind   int
	a, b   uint64
	id     uint8
	offAdj uint64
	n      int
}

func (o op) String() string {
	return fmt.Sprintf("%s(a=%d b=%d id=%d offAdj=%d n=%d)", opNames[o.kind], o.a, o.b, o.id, o.offAdj, o.n)
}

func (o op) rng() Range { return Range{o.a, o.b} }

// val returns the value inserted by an insertion op: an "identity" mapping
// of object id (offset == key) shifted by offAdj, so that adjacent values with
// equal ids and offAdj merge.
func (o op) val() Value { return Value{ID: o.id, Off: o.a + o.offAdj} }

// mutVal is the value assigned by MutateRange-like ops to segment seg.
func mutVal(id uint8, start uint64) Value { return Value{ID: id, Off: start} }

// result records what an op did, for comparison with the model.
type result struct {
	panicked bool
	// Ranges of returned iterators; terminal iterators are recorded as nil.
	rets []*Range
	// Ranges observed by callbacks.
	visited []Range
	// bad describes an invalid returned iterator.
	bad string
}

// badIterator is panicked by vsegRet and vgapRet.
type badIterator string

// vsegRet is segRet for an iterator returned by a mutating operation; it
// checks that the iterator is valid, i.e. identical to the canonical iterator
// for the same segment.
func vsegRet(s *Set, seg Iterator) *Range {
	if seg.Ok() {
		if seg.index < 0 || seg.index >= seg.node.nrSegments || s.FindSegment(seg.Start()) != seg {
			panic(badIterator(fmt.Sprintf("returned segment iterator %+v (range %v) is not valid", seg, seg.Range())))
		}
	}
	return segRet(seg)
}

// vgapRet is gapRet for an iterator returned by a mutating operation; it
// checks that the iterator is valid.
func vgapRet(s *Set, gap GapIterator) *Range {
	if gap.Ok() {
		n := gap.node
		for n.parent != nil {
			n = n.parent
		}
		var want GapIterator
		if ns := gap.NextSegment(); ns.Ok() {
			want = ns.PrevGap()
		} else {
			want = s.LastGap()
		}
		if n != &s.root || gap.index < 0 || gap.index > gap.node.nrSegments || gap != want {
			panic(badIterator(fmt.Sprintf("returned gap iterator %+v is not valid", gap)))
		}
	}
	return gapRet(gap)
}

func (r result) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "panicked=%v rets=[", r.panicked)
	for _, x := range r.rets {
		if x == nil {
			b.WriteString("nil ")
		} else {
			fmt.Fprintf(&b, "%v ", *x)
		}
	}
	fmt.Fprintf(&b, "] visited=%v", r.visited)
	if r.bad != "" {
		fmt.Fprintf(&b, " BAD: %s", r.bad)
	}
	return b.String()
}

func segRet(seg Iterator) *Range {
	if !seg.Ok() {
		return nil
	}
	r := seg.Range()
	return &r
}

func gapRet(gap GapIterator) *Range {
	if !gap.Ok() {
		return nil
	}
	if gap.node.hasChildren {
		// All gap iterators handed out by the Set are expected to refer to
		// leaf nodes ("gaps are always in leaf nodes").
		panic(fmt.Sprintf("gap iterator %v refers to an internal node", gap.Range()))
	}
	r := gap.Range()
	return &r
}

func mRet(m *model, i int) *Range {
	if i < 0 || i >= len(m.segs) {
		return nil
	}
	r := m.segs[i].rng()
	return &r
}

func mGapRet(m *model, i int) *Range {
	r := m.gapRange(i)
	return &r
}

// applySet applies o to s. A Set is replaced (for MoveFrom/ImportSlice), so
// the possibly-new Set is returned.
func applySet(s *Set, o op) (ns *Set, res result) {
	ns = s
	defer func() {
		if r := recover(); r != nil {
			if b, ok := r.(badIterator); ok {
				res.bad = string(b)
				return
			}
			res.panicked = true
		}
	}()
	r := o.rng()
	switch o.kind {
	case opInsert:
		res.rets = append(res.rets, vsegRet(s, s.InsertRange(r, o.val())))
	case opInsertNoMerge:
		res.rets = append(res.rets, vsegRet(s, s.InsertWithoutMergingRange(r, o.val())))
	case opTryInsert:
		res.rets = append(res.rets, vsegRet(s, s.TryInsertRange(r, o.val())))
	case opTryInsertNoMerge:
		res.rets = append(res.rets, vsegRet(s, s.TryInsertWithoutMergingRange(r, o.val())))
	case opInsertGap:
		res.rets = append(res.rets, vsegRet(s, s.Insert(s.FindGap(o.a), r, o.val())))
	case opRemoveRange:
		res.rets = append(res.rets, vgapRet(s, s.RemoveRange(r)))
	case opRemoveRangeWith:
		res.rets = append(res.rets, vgapRet(s, s.RemoveRangeWith(r, func(seg Iterator) {
			res.visited = append(res.visited, seg.Range())
		})))
	case opRemoveFullRange:
		res.rets = append(res.rets, vgapRet(s, s.RemoveFullRangeWith(r, func(seg Iterator) {
			res.visited = append(res.visited, seg.Range())
		})))
	case opRemoveSeg:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vgapRet(s, s.Remove(seg)))
		}
	case opSplit:
		if seg := s.FindSegment(o.a); seg.Ok() {
			a, b := s.Split(seg, o.a)
			res.rets = append(res.rets, vsegRet(s, a), vsegRet(s, b))
		}
	case opSplitBefore:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vsegRet(s, s.SplitBefore(seg, o.a)))
		}
	case opSplitAfter:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vsegRet(s, s.SplitAfter(seg, o.a+1)))
		}
	case opIsolate:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vsegRet(s, s.Isolate(seg, Range{o.a, o.b})))
		}
	case opLBSplitBefore:
		res.rets = append(res.rets, vsegRet(s, s.LowerBoundSegmentSplitBefore(o.a)))
	case opUBSplitAfter:
		res.rets = append(res.rets, vsegRet(s, s.UpperBoundSegmentSplitAfter(o.a)))
	case opMergeAll:
		s.MergeAll()
	case opMergeInside:
		s.MergeInsideRange(r)
	case opMergeOutside:
		s.MergeOutsideRange(r)
	case opMergePrev:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vsegRet(s, s.MergePrev(seg)))
		}
	case opMergeNext:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vsegRet(s, s.MergeNext(seg)))
		}
	case opUnisolate:
		if seg := s.FindSegment(o.a); seg.Ok() {
			res.rets = append(res.rets, vsegRet(s, s.Unisolate(seg)))
		}
	case opMergeWithNext:
		if seg := s.FindSegment(o.a); seg.Ok() {
			if next := seg.NextSegment(); next.Ok() {
				res.rets = append(res.rets, vsegRet(s, s.Merge(seg, next)))
			}
		}
	case opMutateRange:
		calls := 0
		s.MutateRange(r, func(seg Iterator) bool {
			res.visited = append(res.visited, seg.Range())
			seg.SetValue(mutVal(o.id, seg.Start()))
			calls++
			return o.n == 0 || calls < o.n
		})
	case opMutateFullRange:
		calls := 0
		s.MutateFullRange(r, func(seg Iterator) bool {
			res.visited = append(res.visited, seg.Range())
			seg.SetValue(mutVal(o.id, seg.Start()))
			calls++
			return o.n == 0 || calls < o.n
		})
	case opSetValue:
		if seg := s.FindSegment(o.a); seg.Ok() {
			seg.SetValue(mutVal(o.id, seg.Start()))
		}
	case opRemoveAll:
		s.RemoveAll()
	case opMoveFrom:
		ns = &Set{}
		ns.MoveFrom(s)
		if !s.IsEmpty() {
			panic("MoveFrom left source non-empty")
		}
	case opExportImport:
		fs := s.ExportSlice()
		ns = &Set{}
		if err := ns.ImportSlice(fs); err != nil {
			panic(err)
		}
	}
	return
}

// applyModel applies o to m, returning the expected result. It mirrors the
// documented semantics of each operation.
func applyModel(m *model, o op) (res result) {
	r := o.rng()
	switch o.kind {
	case opInsert, opInsertNoMerge, opInsertGap:
		if r.Length() == 0 || m.overlaps(r) || (o.kind == opInsertGap && m.segAt(o.a) >= 0) {
			res.panicked = true
			return
		}
		res.rets = append(res.rets, mRet(m, m.insert(r, o.val(), o.kind != opInsertNoMerge)))
	case opTryInsert, opTryInsertNoMerge:
		if r.Length() == 0 {
			res.panicked = true
			return
		}
		if m.overlaps(r) {
			res.rets = append(res.rets, nil)
			return
		}
		res.rets = append(res.rets, mRet(m, m.insert(r, o.val(), o.kind == opTryInsert)))
	case opRemoveRange, opRemoveRangeWith:
		if o.kind == opRemoveRangeWith {
			for _, s := range m.segs {
				if s.start < r.End && r.Start < s.end {
					res.visited = append(res.visited, s.rng().Intersect(r))
				}
			}
		}
		m.removeRange(r)
		res.rets = append(res.rets, mGapRet(m, m.gapAt(r.Start)))
	case opRemoveFullRange:
		for k := r.Start; k < r.End; k++ {
			if m.segAt(k) < 0 {
				res.panicked = true
				return
			}
		}
		if r.Length() == 0 {
			res.panicked = true
			return
		}
		for _, s := range m.segs {
			if s.start < r.End && r.Start < s.end {
				res.visited = append(res.visited, s.rng().Intersect(r))
			}
		}
		m.removeRange(r)
		res.rets = append(res.rets, mGapRet(m, m.gapAt(r.Start)))
	case opRemoveSeg:
		if i := m.segAt(o.a); i >= 0 {
			m.removeAt(i)
			res.rets = append(res.rets, mGapRet(m, i))
		}
	case opSplit:
		if i := m.segAt(o.a); i >= 0 {
			if !m.split(i, o.a) {
				res.panicked = true
				return
			}
			res.rets = append(res.rets, mRet(m, i), mRet(m, i+1))
		}
	case opSplitBefore:
		if i := m.segAt(o.a); i >= 0 {
			if m.split(i, o.a) {
				i++
			}
			res.rets = append(res.rets, mRet(m, i))
		}
	case opSplitAfter:
		if i := m.segAt(o.a); i >= 0 {
			m.split(i, o.a+1)
			res.rets = append(res.rets, mRet(m, i))
		}
	case opIsolate:
		if i := m.segAt(o.a); i >= 0 {
			if m.split(i, r.Start) {
				i++
			}
			m.split(i, r.End)
			res.rets = append(res.rets, mRet(m, i))
		}
	case opLBSplitBefore:
		if i := m.segAt(o.a); i >= 0 {
			if m.split(i, o.a) {
				i++
			}
			res.rets = append(res.rets, mRet(m, i))
		} else {
			res.rets = append(res.rets, mRet(m, m.gapAt(o.a)))
		}
	case opUBSplitAfter:
		if i := m.segAt(o.a); i >= 0 {
			m.split(i, o.a)
			res.rets = append(res.rets, mRet(m, i))
		} else {
			res.rets = append(res.rets, mRet(m, m.gapAt(o.a)-1))
		}
	case opMergeAll:
		for i := 0; i+1 < len(m.segs); {
			if !m.mergeNext(i) {
				i++
			}
		}
	case opMergeInside:
		i := m.segAt(r.Start)
		if i < 0 {
			i = m.gapAt(r.Start)
		}
		for i+1 < len(m.segs) && m.segs[i+1].start < r.End {
			if !m.mergeNext(i) {
				i++
			}
		}
	case opMergeOutside:
		if i := m.segAt(r.Start); i >= 0 {
			m.mergeNext(i - 1)
		}
		if i := m.segAt(r.End - 1); i >= 0 {
			m.mergeNext(i)
		}
	case opMergePrev, opMergeNext, opUnisolate:
		if i := m.segAt(o.a); i >= 0 {
			if o.kind != opMergeNext && m.mergeNext(i-1) {
				i--
			}
			if o.kind != opMergePrev {
				m.mergeNext(i)
			}
			res.rets = append(res.rets, mRet(m, i))
		}
	case opMergeWithNext:
		if i := m.segAt(o.a); i >= 0 && i+1 < len(m.segs) {
			if m.mergeNext(i) {
				res.rets = append(res.rets, mRet(m, i))
			} else {
				res.rets = append(res.rets, nil)
			}
		}
	case opMutateRange:
		// LowerBoundSegmentSplitBefore.
		i := m.segAt(r.Start)
		if i >= 0 {
			if m.split(i, r.Start) {
				i++
			}
		} else {
			i = m.gapAt(r.Start)
		}
		calls := 0
		for i < len(m.segs) && m.segs[i].start < r.End {
			m.split(i, r.End)
			res.visited = append(res.visited, m.segs[i].rng())
			m.segs[i].val = mutVal(o.id, m.segs[i].start)
			calls++
			cont := o.n == 0 || calls < o.n
			if m.mergeNext(i - 1) {
				i--
			}
			if !cont {
				m.mergeNext(i)
				return
			}
			i++
		}
		if i < len(m.segs) {
			m.mergeNext(i - 1)
		}
	case opMutateFullRange:
		i := m.segAt(r.Start)
		if i < 0 {
			res.panicked = true
			return
		}
		if m.split(i, r.Start) {
			i++
		}
		calls := 0
		for {
			m.split(i, r.End)
			res.visited = append(res.visited, m.segs[i].rng())
			m.segs[i].val = mutVal(o.id, m.segs[i].start)
			calls++
			cont := o.n == 0 || calls < o.n
			end := m.segs[i].end
			if m.mergeNext(i - 1) {
				i--
			}
			if !cont || r.End <= end {
				m.mergeNext(i)
				return
			}
			i++
			if i >= len(m.segs) || m.segs[i].start != end {
				res.panicked = true
				return
			}
		}
	case opSetValue:
		if i := m.segAt(o.a); i >= 0 {
			m.segs[i].val = mutVal(o.id, m.segs[i].start)
		}
	case opRemoveAll:
		m.segs = nil
	case opMoveFrom, opExportImport:
	}
	return
}

// checkUnits checks the abstraction-level (per-key) specification of o,
// independently of the mirrored model: representation-only operations must
// not change the per-key mapping.
func checkUnits(o op, res result, before, after []unit) error {
	r := o.rng()
	inserted := len(res.rets) == 1 && res.rets[0] != nil
	for k := uint64(0); k < domainMax; k++ {
		in := r.Start <= k && k < r.End
		b, a := before[k], after[k]
		var want unit
		switch o.kind {
		case opInsert, opInsertNoMerge, opTryInsert, opTryInsertNoMerge, opInsertGap:
			want = b
			if in && inserted {
				want = unit{o.id, k - o.a + o.val().Off}
			}
		case opRemoveRange, opRemoveRangeWith, opRemoveFullRange:
			want = b
			if in {
				want = unit{}
			}
		case opRemoveSeg, opSetValue, opMutateRange, opMutateFullRange, opRemoveAll:
			// Checked by the mirrored model only.
			continue
		default:
			want = b
		}
		if a != want {
			return fmt.Errorf("key %d: per-key value %+v, want %+v (before %+v)", k, a, want, b)
		}
	}
	return nil
}

// checkInvariants checks the B-tree and maxGap invariants of s.
func checkInvariants(s *Set) error {
	if s.root.parent != nil {
		return fmt.Errorf("root has parent")
	}
	leafDepth := -1
	var prevEnd uint64
	havePrev := false
	var walk func(n *node, depth int) error
	walk = func(n *node, depth int) error {
		if n != &s.root {
			if n.nrSegments < minDegree-1 || n.nrSegments > maxDegree-1 {
				return fmt.Errorf("node at depth %d has %d segments", depth, n.nrSegments)
			}
		} else if n.hasChildren && n.nrSegments < 1 {
			return fmt.Errorf("internal root has %d segments", n.nrSegments)
		}
		for i := n.nrSegments; i < maxDegree-1; i++ {
			if n.values[i] != (Value{}) {
				return fmt.Errorf("stale value %+v at unused index %d of node at depth %d", n.values[i], i, depth)
			}
		}
		for i := 0; i < maxDegree; i++ {
			c := n.children[i]
			want := n.hasChildren && i <= n.nrSegments
			if (c != nil) != want {
				return fmt.Errorf("node at depth %d: children[%d] = %p, hasChildren=%v nrSegments=%d", depth, i, c, n.hasChildren, n.nrSegments)
			}
			if c != nil && (c.parent != n || c.parentIndex != i) {
				return fmt.Errorf("node at depth %d: children[%d] has parent %p/%d, want %p/%d", depth, i, c.parent, c.parentIndex, n, i)
			}
		}
		if !n.hasChildren {
			if leafDepth < 0 {
				leafDepth = depth
			} else if leafDepth != depth {
				return fmt.Errorf("leaves at depths %d and %d", leafDepth, depth)
			}
		}
		for i := 0; i <= n.nrSegments; i++ {
			if n.hasChildren {
				if err := walk(n.children[i], depth+1); err != nil {
					return err
				}
			}
			if i == n.nrSegments {
				break
			}
			k := n.keys[i]
			if k.Start >= k.End || k.End > domainMax {
				return fmt.Errorf("invalid key %v", k)
			}
			if havePrev && k.Start < prevEnd {
				return fmt.Errorf("key %v overlaps or precedes previous end %d", k, prevEnd)
			}
			if n.values[i].ID == 0 {
				return fmt.Errorf("segment %v has cleared value", k)
			}
			prevEnd, havePrev = k.End, true
		}
		if trackGaps != 0 {
			var want uint64
			if n.hasChildren {
				want = n.calculateMaxGapInternal()
			} else {
				for i := 0; i <= n.nrSegments; i++ {
					if l := (GapIterator{n, i}).Range().Length(); l > want {
						want = l
					}
				}
			}
			// The zero-value Set has root maxGap 0 although its single gap
			// spans the whole key space; InsertWithoutMergingUnchecked
			// recomputes maxGap when inserting into an empty node.
			if got := n.maxGap.Get(); got != want && !(n == &s.root && n.nrSegments == 0 && got == 0) {
				return fmt.Errorf("node at depth %d (first key %v): maxGap %d, want %d", depth, n.keys[0], got, want)
			}
		}
		return nil
	}
	return walk(&s.root, 0)
}

// checkEqual checks that s refines m: same segments and same answers to
// every query. If full is false, large-enough-gap queries are sampled.
func checkEqual(s *Set, m *model, full bool, rng *rand.Rand) error {
	// Segments, forwards.
	i := 0
	for seg := s.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		if i >= len(m.segs) {
			return fmt.Errorf("extra segment %v => %+v", seg.Range(), seg.Value())
		}
		if seg.Range() != m.segs[i].rng() || seg.Value() != m.segs[i].val {
			return fmt.Errorf("segment %d: got %v => %+v, want %v => %+v", i, seg.Range(), seg.Value(), m.segs[i].rng(), m.segs[i].val)
		}
		if *seg.ValuePtr() != seg.Value() {
			return fmt.Errorf("ValuePtr mismatch")
		}
		i++
	}
	if i != len(m.segs) {
		return fmt.Errorf("got %d segments, want %d", i, len(m.segs))
	}
	if s.IsEmpty() != (len(m.segs) == 0) {
		return fmt.Errorf("IsEmpty = %v with %d segments", s.IsEmpty(), len(m.segs))
	}
	// Segments, backwards.
	i = len(m.segs) - 1
	for seg := s.LastSegment(); seg.Ok(); seg = seg.PrevSegment() {
		if i < 0 || seg.Range() != m.segs[i].rng() {
			return fmt.Errorf("backward iteration mismatch at %d", i)
		}
		i--
	}
	if i != -1 {
		return fmt.Errorf("backward iteration ended at %d", i)
	}
	// Gaps, forwards and backwards.
	i = 0
	for gap := s.FirstGap(); gap.Ok(); gap = gap.NextGap() {
		if i > len(m.segs) || gap.Range() != m.gapRange(i) {
			return fmt.Errorf("gap %d: got %v, want %v", i, gap.Range(), m.gapRange(i))
		}
		if gap.IsEmpty() != (m.gapRange(i).Length() == 0) {
			return fmt.Errorf("gap %d IsEmpty mismatch", i)
		}
		i++
	}
	if i != len(m.segs)+1 {
		return fmt.Errorf("got %d gaps, want %d", i, len(m.segs)+1)
	}
	i = len(m.segs)
	for gap := s.LastGap(); gap.Ok(); gap = gap.PrevGap() {
		if i < 0 || gap.Range() != m.gapRange(i) {
			return fmt.Errorf("backward gap %d mismatch", i)
		}
		i--
	}
	// NextNonEmpty / PrevNonEmpty.
	for j := range m.segs {
		seg := s.FindSegment(m.segs[j].start)
		ns, ng := seg.NextNonEmpty()
		if j+1 < len(m.segs) && m.segs[j+1].start == m.segs[j].end {
			if !ns.Ok() || ng.Ok() || ns.Range() != m.segs[j+1].rng() {
				return fmt.Errorf("NextNonEmpty of %v: want segment", m.segs[j].rng())
			}
		} else if ns.Ok() || !ng.Ok() || ng.Range() != m.gapRange(j+1) {
			return fmt.Errorf("NextNonEmpty of %v: want gap %v", m.segs[j].rng(), m.gapRange(j+1))
		}
		ps, pg := seg.PrevNonEmpty()
		if j > 0 && m.segs[j-1].end == m.segs[j].start {
			if !ps.Ok() || pg.Ok() || ps.Range() != m.segs[j-1].rng() {
				return fmt.Errorf("PrevNonEmpty of %v: want segment", m.segs[j].rng())
			}
		} else if ps.Ok() || !pg.Ok() || pg.Range() != m.gapRange(j) {
			return fmt.Errorf("PrevNonEmpty of %v: want gap %v", m.segs[j].rng(), m.gapRange(j))
		}
	}
	// Point queries.
	var span uint64
	for _, x := range m.segs {
		span += x.end - x.start
	}
	if s.Span() != span {
		return fmt.Errorf("Span %d, want %d", s.Span(), span)
	}
	for k := uint64(0); k <= domainMax; k++ {
		seg, gap := s.Find(k)
		si := -1
		if k < domainMax {
			si = m.segAt(k)
		}
		if si >= 0 {
			if !seg.Ok() || gap.Ok() || seg.Range() != m.segs[si].rng() {
				return fmt.Errorf("Find(%d): want segment %v", k, m.segs[si].rng())
			}
		} else {
			gi := m.gapAt(k)
			if seg.Ok() || !gap.Ok() || gap.Range() != m.gapRange(gi) {
				return fmt.Errorf("Find(%d): got (%v, %v), want gap %v", k, segRet(seg), gapRet(gap), m.gapRange(gi))
			}
		}
		// LowerBound/UpperBound segment and gap.
		var lbs, ubs *Range
		for j := range m.segs {
			if m.segs[j].end > k && lbs == nil {
				lbs = mRet(m, j)
			}
			if m.segs[j].start <= k {
				ubs = mRet(m, j)
			}
		}
		if got := segRet(s.LowerBoundSegment(k)); !eqR(got, lbs) {
			return fmt.Errorf("LowerBoundSegment(%d) = %v, want %v", k, got, lbs)
		}
		if got := segRet(s.UpperBoundSegment(k)); !eqR(got, ubs) {
			return fmt.Errorf("UpperBoundSegment(%d) = %v, want %v", k, got, ubs)
		}
		var lbg, ubg *Range
		if si >= 0 {
			lbg, ubg = mGapRet(m, si+1), mGapRet(m, si)
		} else {
			lbg = mGapRet(m, m.gapAt(k))
			ubg = lbg
		}
		if got := gapRet(s.LowerBoundGap(k)); !eqR(got, lbg) {
			return fmt.Errorf("LowerBoundGap(%d) = %v, want %v", k, got, lbg)
		}
		if got := gapRet(s.UpperBoundGap(k)); !eqR(got, ubg) {
			return fmt.Errorf("UpperBoundGap(%d) = %v, want %v", k, got, ubg)
		}
		if k < domainMax {
			for _, e := range []uint64{k, k + 1, k + 3} {
				if e > domainMax {
					continue
				}
				r := Range{k, e}
				var sr uint64
				for _, x := range m.segs {
					sr += x.rng().Intersect(r).Length()
				}
				if got := s.SpanRange(r); got != sr {
					return fmt.Errorf("SpanRange(%v) = %d, want %d", r, got, sr)
				}
				if got := s.IsEmptyRange(r); got != (sr == 0) {
					return fmt.Errorf("IsEmptyRange(%v) = %v, want %v", r, got, sr == 0)
				}
			}
		}
	}
	if trackGaps == 0 {
		return nil
	}
	// Large-enough-gap queries.
	var sizes []uint64
	if full {
		for sz := uint64(0); sz <= domainMax+1; sz++ {
			sizes = append(sizes, sz)
		}
	} else {
		sizes = []uint64{0, 1, 2, domainMax, domainMax + 1}
		for j := 0; j < 4; j++ {
			sizes = append(sizes, uint64(rng.Int63n(int64(domainMax)+1)))
		}
	}
	ng := len(m.segs) + 1
	for _, sz := range sizes {
		first, last := -1, -1
		for g := 0; g < ng; g++ {
			if m.gapRange(g).Length() >= sz {
				if first < 0 {
					first = g
				}
				last = g
			}
		}
		if err := eqGap(m, "FirstLargeEnoughGap", sz, s.FirstLargeEnoughGap(sz), first); err != nil {
			return err
		}
		if err := eqGap(m, "LastLargeEnoughGap", sz, s.LastLargeEnoughGap(sz), last); err != nil {
			return err
		}
		g := 0
		for gap := s.FirstGap(); gap.Ok(); gap = gap.NextGap() {
			next, prev := -1, -1
			for h := g + 1; h < ng; h++ {
				if m.gapRange(h).Length() >= sz {
					next = h
					break
				}
			}
			for h := g - 1; h >= 0; h-- {
				if m.gapRange(h).Length() >= sz {
					prev = h
					break
				}
			}
			if err := eqGap(m, fmt.Sprintf("gap %v NextLargeEnoughGap", gap.Range()), sz, gap.NextLargeEnoughGap(sz), next); err != nil {
				return err
			}
			if err := eqGap(m, fmt.Sprintf("gap %v PrevLargeEnoughGap", gap.Range()), sz, gap.PrevLargeEnoughGap(sz), prev); err != nil {
				return err
			}
			g++
		}
		// Lower/UpperBoundLargeEnoughGap at sampled keys.
		for k := uint64(0); k <= domainMax; k++ {
			if !full && rng.Intn(8) != 0 {
				continue
			}
			lb, ub := -1, -1
			for h := 0; h < ng; h++ {
				gr := m.gapRange(h)
				if gr.Length() < sz {
					continue
				}
				// Per the documentation: the gap's range "contains a key
				// greater than or equal to min" / "less than or equal to
				// max". The implementation uses LowerBoundGap/UpperBoundGap,
				// whose semantics are compared directly below.
				if lb < 0 && h >= lowerGapIndex(m, k) {
					lb = h
				}
				if h <= upperGapIndex(m, k) {
					ub = h
				}
			}
			if err := eqGap(m, fmt.Sprintf("LowerBoundLargeEnoughGap(%d)", k), sz, s.LowerBoundLargeEnoughGap(k, sz), lb); err != nil {
				return err
			}
			if err := eqGap(m, fmt.Sprintf("UpperBoundLargeEnoughGap(%d)", k), sz, s.UpperBoundLargeEnoughGap(k, sz), ub); err != nil {
				return err
			}
		}
	}
	return nil
}

// lowerGapIndex returns the index of the gap returned by LowerBoundGap(k).
func lowerGapIndex(m *model, k uint64) int {
	if k < domainMax {
		if i := m.segAt(k); i >= 0 {
			return i + 1
		}
	}
	return m.gapAt(k)
}

// upperGapIndex returns the index of the gap returned by UpperBoundGap(k).
func upperGapIndex(m *model, k uint64) int {
	if k < domainMax {
		if i := m.segAt(k); i >= 0 {
			return i
		}
	}
	return m.gapAt(k)
}

func eqR(a, b *Range) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func eqGap(m *model, what string, sz uint64, got GapIterator, want int) error {
	var w *Range
	if want >= 0 {
		w = mGapRet(m, want)
	}
	if g := gapRet(got); !eqR(g, w) {
		return fmt.Errorf("%s(minSize=%d) = %v, want %v", what, sz, g, w)
	}
	return nil
}

func eqResult(a, b result) bool {
	if a.bad != "" || b.bad != "" {
		return false
	}
	if a.panicked != b.panicked {
		return false
	}
	if a.panicked {
		return true
	}
	if len(a.rets) != len(b.rets) || len(a.visited) != len(b.visited) {
		return false
	}
	for i := range a.rets {
		if !eqR(a.rets[i], b.rets[i]) {
			return false
		}
	}
	for i := range a.visited {
		if a.visited[i] != b.visited[i] {
			return false
		}
	}
	return true
}

// cloneSet returns a deep copy of s.
func cloneSet(s *Set) *Set {
	ns := &Set{}
	var cp func(dst, src *node)
	cp = func(dst, src *node) {
		parent, parentIndex := dst.parent, dst.parentIndex
		*dst = *src
		dst.parent, dst.parentIndex = parent, parentIndex
		for i := range dst.children {
			if src.children[i] != nil {
				c := &node{parent: dst, parentIndex: i}
				cp(c, src.children[i])
				dst.children[i] = c
			}
		}
	}
	cp(&ns.root, &s.root)
	return ns
}

// randOp returns a random op over the current domain, biased towards keys
// near existing segment boundaries.
func randOp(rng *rand.Rand, m *model) op {
	key := func() uint64 {
		if len(m.segs) > 0 && rng.Intn(2) == 0 {
			s := m.segs[rng.Intn(len(m.segs))]
			k := s.start
			switch rng.Intn(4) {
			case 0:
				k = s.end
			case 1:
				k = s.start + uint64(rng.Int63n(int64(s.end-s.start)))
			case 2:
				if k > 0 {
					k--
				}
			}
			if k > domainMax {
				k = domainMax
			}
			return k
		}
		return uint64(rng.Int63n(int64(domainMax) + 1))
	}
	o := op{
		kind:   rng.Intn(numOps),
		id:     uint8(1 + rng.Intn(2)),
		offAdj: uint64(rng.Intn(4) / 3),
		n:      rng.Intn(3),
	}
	// Bias towards insertions so that trees grow tall, and away from
	// RemoveAll which resets everything.
	switch rng.Intn(4) {
	case 0, 1:
		o.kind = opInsert + rng.Intn(5)
	}
	if o.kind == opRemoveAll && rng.Intn(20) != 0 {
		o.kind = opInsert
	}
	o.a = key()
	if o.a >= domainMax {
		o.a = domainMax - 1
	}
	o.b = o.a + 1 + uint64(rng.Intn(4))
	if rng.Intn(4) == 0 {
		o.b = key()
	}
	if !*allowEmpty && o.b <= o.a {
		o.b = o.a + 1
	}
	if o.b < o.a {
		o.b = o.a
	}
	if o.b > domainMax {
		o.b = domainMax
	}
	return o
}

// step applies o to both s and m and checks the results. It returns the
// possibly-new set.
func step(s *Set, m *model, o op, full bool, rng *rand.Rand) (*Set, error) {
	before := m.units()
	want := applyModel(m, o)
	ns, got := applySet(s, o)
	if !eqResult(got, want) {
		return ns, fmt.Errorf("%v: got %v, want %v", o, got, want)
	}
	if got.panicked {
		// The set may have been partially modified before panicking; resync
		// both sides.
		ns = &Set{}
		fs := make([]FlatSegment, 0, len(m.segs))
		for _, x := range m.segs {
			fs = append(fs, FlatSegment{x.start, x.end, x.val})
		}
		if err := ns.ImportSlice(fs); err != nil {
			return ns, err
		}
	}
	if err := checkUnits(o, want, before, m.units()); err != nil && !got.panicked {
		return ns, fmt.Errorf("%v: model violates per-key spec: %v", o, err)
	}
	if err := checkInvariants(ns); err != nil {
		return ns, fmt.Errorf("%v: invariant violated: %v\n%v", o, err, ns)
	}
	if err := checkEqual(ns, m, full, rng); err != nil {
		return ns, fmt.Errorf("%v: refinement violated: %v\n%v", o, err, ns)
	}
	return ns, nil
}

// shrink returns a minimal failing subsequence of ops (greedy deletion).
func shrink(ops []op, fails func([]op) bool) []op {
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(ops); i++ {
			cand := append(append([]op(nil), ops[:i]...), ops[i+1:]...)
			if fails(cand) {
				ops, changed = cand, true
				i--
			}
		}
	}
	return ops
}

func runOps(ops []op, full bool) (int, error) {
	s, m := &Set{}, &model{}
	rng := rand.New(rand.NewSource(1))
	for i, o := range ops {
		var err error
		if s, err = step(s, m, o, full, rng); err != nil {
			return i, err
		}
	}
	return -1, nil
}

func withDomain(t *testing.T, d uint64) {
	old := domainMax
	domainMax = d
	t.Cleanup(func() { domainMax = old })
}

func reportFailure(t *testing.T, ops []op) {
	t.Helper()
	min := shrink(ops, func(c []op) bool {
		_, err := runOps(c, true)
		return err != nil
	})
	_, err := runOps(min, true)
	var b strings.Builder
	for _, o := range min {
		fmt.Fprintf(&b, "\n  %v", o)
	}
	t.Fatalf("divergence (domain %d), minimal sequence of %d ops:%s\nerror: %v", domainMax, len(min), b.String(), err)
}

// TestModelRandom applies random operation sequences to a Set and the model.
func TestModelRandom(t *testing.T) {
	for _, d := range []uint64{16, 64, 300} {
		t.Run(fmt.Sprintf("domain%d", d), func(t *testing.T) {
			withDomain(t, d)
			n := *seeds
			if d > 64 {
				n = n / 4
			}
			for seed := 0; seed < n; seed++ {
				rng := rand.New(rand.NewSource(int64(seed)))
				s, m := &Set{}, &model{}
				var ops []op
				for i := 0; i < *steps; i++ {
					o := randOp(rng, m)
					ops = append(ops, o)
					var err error
					if s, err = step(s, m, o, d <= 16, rng); err != nil {
						t.Logf("seed %d step %d: %v", seed, i, err)
						reportFailure(t, ops)
					}
				}
			}
		})
	}
}

// TestModelGrowShrink fills the set with unmergeable unit segments in a
// random order and then removes them in a random order, which exercises
// every rebalancing path, checking after each step.
func TestModelGrowShrink(t *testing.T) {
	withDomain(t, 200)
	for seed := 0; seed < *seeds/4; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		s, m := &Set{}, &model{}
		var ops []op
		width := uint64(1 + rng.Intn(3))
		perm := rng.Perm(int(domainMax / width))
		for _, p := range perm {
			// Alternate ids so that neighbours never merge.
			o := op{kind: opInsert, a: uint64(p) * width, b: uint64(p)*width + width, id: uint8(1 + p%2)}
			ops = append(ops, o)
			var err error
			if s, err = step(s, m, o, false, rng); err != nil {
				t.Log(err)
				reportFailure(t, ops)
			}
		}
		for _, p := range rng.Perm(len(perm)) {
			k := uint64(p)*width + uint64(rng.Intn(int(width)))
			o := op{kind: opRemoveSeg, a: k}
			if rng.Intn(2) == 0 {
				o = op{kind: opRemoveRange, a: uint64(p) * width, b: uint64(p)*width + width}
			}
			ops = append(ops, o)
			var err error
			if s, err = step(s, m, o, false, rng); err != nil {
				t.Log(err)
				reportFailure(t, ops)
			}
		}
	}
}

// allOps enumerates every op over the current (small) domain.
func allOps() []op {
	var ops []op
	for a := uint64(0); a < domainMax; a++ {
		for b := a; b <= domainMax; b++ {
			if b == a && !*allowEmpty {
				continue
			}
			for _, id := range []uint8{1, 2} {
				ops = append(ops, op{kind: opInsert, a: a, b: b, id: id})
				ops = append(ops, op{kind: opMutateRange, a: a, b: b, id: id})
			}
			ops = append(ops, op{kind: opInsert, a: a, b: b, id: 1, offAdj: 1})
			ops = append(ops, op{kind: opInsertNoMerge, a: a, b: b, id: 1})
			ops = append(ops, op{kind: opRemoveRange, a: a, b: b})
			ops = append(ops, op{kind: opIsolate, a: a, b: b})
			ops = append(ops, op{kind: opMergeInside, a: a, b: b})
			ops = append(ops, op{kind: opMergeOutside, a: a, b: b})
		}
		for _, k := range []int{opRemoveSeg, opSplit, opSplitAfter, opUnisolate, opSetValue} {
			ops = append(ops, op{kind: k, a: a, id: 2})
		}
	}
	ops = append(ops, op{kind: opMergeAll})
	return ops
}

// TestModelExhaustive explores, breadth-first, every Set state reachable by
// sequences of up to model_exh_depth ops over a tiny domain, deduplicating
// states by their exact tree structure, and checks every transition.
func TestModelExhaustive(t *testing.T) {
	withDomain(t, *exhDomain)
	type state struct {
		s   *Set
		m   *model
		ops []op
	}
	alphabet := allOps()
	seen := map[string]bool{(&Set{}).String(): true}
	frontier := []state{{s: &Set{}, m: &model{}}}
	rng := rand.New(rand.NewSource(1))
	transitions := 0
	for depth := 0; depth < *exhDepth && len(frontier) > 0; depth++ {
		var next []state
		for _, st := range frontier {
			for _, o := range alphabet {
				s, m := cloneSet(st.s), st.m.clone()
				ops := append(append([]op(nil), st.ops...), o)
				s, err := step(s, m, o, true, rng)
				transitions++
				if err != nil {
					t.Log(err)
					reportFailure(t, ops)
				}
				key := s.String() + fmt.Sprint(s.ExportSlice())
				if seen[key] || len(seen) >= *exhStates {
					continue
				}
				seen[key] = true
				next = append(next, state{s, m, ops})
			}
		}
		t.Logf("depth %d: %d new states, %d total, %d transitions checked", depth+1, len(next), len(seen), transitions)
		frontier = next
	}
}

// TestModelExhaustiveStructural enumerates every tree reachable over a small
// domain by unit insertions and removals (both merging and non-merging),
// deduplicated by exact structure, and then checks every op of the full
// alphabet from every such tree. Unlike TestModelExhaustive, this reaches
// multi-level trees.
func TestModelExhaustiveStructural(t *testing.T) {
	withDomain(t, *exhDomain+3)
	var units []op
	for a := uint64(0); a < domainMax; a++ {
		units = append(units,
			op{kind: opInsertNoMerge, a: a, b: a + 1, id: uint8(1 + a%2)},
			op{kind: opInsert, a: a, b: a + 1, id: 1},
			op{kind: opRemoveSeg, a: a})
	}
	type state struct {
		s   *Set
		m   *model
		ops []op
	}
	rng := rand.New(rand.NewSource(1))
	seen := map[string]bool{}
	var all []state
	frontier := []state{{s: &Set{}, m: &model{}}}
	for len(frontier) > 0 && len(seen) < *exhStates {
		var next []state
		for _, st := range frontier {
			for _, o := range units {
				s, m := cloneSet(st.s), st.m.clone()
				ops := append(append([]op(nil), st.ops...), o)
				s, err := step(s, m, o, false, rng)
				if err != nil {
					t.Log(err)
					reportFailure(t, ops)
				}
				key := s.String() + fmt.Sprint(s.ExportSlice())
				if seen[key] || len(seen) >= *exhStates {
					continue
				}
				seen[key] = true
				next = append(next, state{s, m, ops})
			}
		}
		all = append(all, next...)
		frontier = next
	}
	maxDepth := 0
	for _, st := range all {
		d := 0
		for n := &st.s.root; n.hasChildren; n = n.children[0] {
			d++
		}
		if d > maxDepth {
			maxDepth = d
		}
	}
	t.Logf("%d distinct trees over domain %d (max height %d)", len(all), domainMax, maxDepth+1)
	alphabet := allOps()
	transitions := 0
	for _, st := range all {
		for _, o := range alphabet {
			s, m := cloneSet(st.s), st.m.clone()
			if _, err := step(s, m, o, false, rng); err != nil {
				t.Log(err)
				reportFailure(t, append(append([]op(nil), st.ops...), o))
			}
			transitions++
		}
	}
	t.Logf("%d transitions checked", transitions)
}

// TestModelDeepNeighbourhood builds random multi-level trees and, from each,
// checks every single op of the exhaustive alphabet. This covers rebalancing
// paths at depths that TestModelExhaustive cannot reach.
func TestModelDeepNeighbourhood(t *testing.T) {
	withDomain(t, 40)
	alphabet := allOps()
	n := *seeds / 10
	if n < 2 {
		n = 2
	}
	for seed := 0; seed < n; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		s, m := &Set{}, &model{}
		var ops []op
		// Unit segments, then random removals so that node occupancies
		// vary. On even seeds, neighbouring segments never merge; on odd
		// seeds, all segments are mergeable but inserted without merging, so
		// that later insertions into holes merge on both sides.
		for _, p := range rng.Perm(int(domainMax)) {
			o := op{kind: opInsert, a: uint64(p), b: uint64(p) + 1, id: uint8(1 + p%2), offAdj: uint64(p % 3)}
			if seed%2 == 1 {
				o = op{kind: opInsertNoMerge, a: uint64(p), b: uint64(p) + 1, id: 1}
			}
			ops = append(ops, o)
		}
		for i := 0; i < 1+rng.Intn(25); i++ {
			ops = append(ops, op{kind: opRemoveSeg, a: uint64(rng.Intn(int(domainMax)))})
		}
		for _, o := range ops {
			var err error
			if s, err = step(s, m, o, false, rng); err != nil {
				t.Log(err)
				reportFailure(t, ops)
			}
		}
		for _, o := range alphabet {
			s2, m2 := cloneSet(s), m.clone()
			if _, err := step(s2, m2, o, false, rng); err != nil {
				t.Log(err)
				reportFailure(t, append(append([]op(nil), ops...), o))
			}
		}
	}
}

// TestMain allows the domain-dependent tests to share flags.
func TestMain(m *testing.M) {
	flag.Parse()
	os.Exit(m.Run())
}
