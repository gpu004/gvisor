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

package bpf

import (
	"encoding/binary"
	"math/bits"
	"testing"
)

// execBoth runs p with Exec and InstrumentedExec and checks that they agree.
// It also checks that little-endian and native-endian executions fail
// identically and load the same bytes.
func execBoth(t *testing.T, p Program, in Input) (uint32, error) {
	t.Helper()
	ret, err := Exec[BigEndian](p, in)
	m, ierr := InstrumentedExec[BigEndian](p, in)
	if err != ierr || (err == nil && m.ReturnValue != ret) {
		t.Fatalf("Exec = (%d, %v), InstrumentedExec = (%d, %v)", ret, err, m.ReturnValue, ierr)
	}
	le, lerr := Exec[LittleEndian](p, in)
	ne, nerr := Exec[NativeEndian](p, in)
	if lerr != err || nerr != err {
		t.Fatalf("errors differ by endianness: big %v, little %v, native %v", err, lerr, nerr)
	}
	if err == nil {
		if le != bits.ReverseBytes32(ret) && le != uint32(bits.ReverseBytes16(uint16(ret))) && le != ret {
			t.Fatalf("little-endian result %#x is not a byte swap of %#x", le, ret)
		}
		want := ret
		if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
			want = le
		}
		if ne != want {
			t.Fatalf("native-endian result %#x, want %#x", ne, want)
		}
	}
	return ret, err
}

// TestLoadBounds checks every load size and addressing mode at and just past
// the end of the input.
func TestLoadBounds(t *testing.T) {
	in := Input{1, 2, 3, 4, 5, 6, 7, 8, 9}
	for _, tc := range []struct {
		name string
		size int
		ld   func(k uint32) []Instruction
	}{
		{"abs W", 4, func(k uint32) []Instruction { return []Instruction{Stmt(Ld|Abs|W, k)} }},
		{"abs H", 2, func(k uint32) []Instruction { return []Instruction{Stmt(Ld|Abs|H, k)} }},
		{"abs B", 1, func(k uint32) []Instruction { return []Instruction{Stmt(Ld|Abs|B, k)} }},
		{"ind W", 4, func(k uint32) []Instruction { return []Instruction{Stmt(Ldx|Imm|W, 1), Stmt(Ld|Ind|W, k-1)} }},
		{"ind H", 2, func(k uint32) []Instruction { return []Instruction{Stmt(Ldx|Imm|W, 1), Stmt(Ld|Ind|H, k-1)} }},
		{"ind B", 1, func(k uint32) []Instruction { return []Instruction{Stmt(Ldx|Imm|W, 1), Stmt(Ld|Ind|B, k-1)} }},
	} {
		for off := 0; off <= len(in)+1; off++ {
			p, err := Compile(append(tc.ld(uint32(off)), Stmt(Ret|A, 0)), false)
			if err != nil {
				t.Fatalf("%s: Compile: %v", tc.name, err)
			}
			ret, err := execBoth(t, p, in)
			if off+tc.size > len(in) {
				if err != (Error{InvalidLoad, len(tc.ld(0)) - 1}) {
					t.Errorf("%s at %d: got (%d, %v), want InvalidLoad", tc.name, off, ret, err)
				}
				continue
			}
			var want uint32
			switch tc.size {
			case 4:
				want = binary.BigEndian.Uint32(in[off:])
			case 2:
				want = uint32(binary.BigEndian.Uint16(in[off:]))
			case 1:
				want = uint32(in[off])
			}
			if err != nil || ret != want {
				t.Errorf("%s at %d: got (%d, %v), want %d", tc.name, off, ret, err, want)
			}
		}
		// Offsets near 2^32 must not wrap around to the start of the input.
		for _, off := range []uint32{0xffffffff, 0xfffffffe, 0xfffffffd, 0xfffffffc} {
			p, err := Compile(append(tc.ld(off), Stmt(Ret|A, 0)), false)
			if err != nil {
				t.Fatalf("%s: Compile: %v", tc.name, err)
			}
			if ret, err := execBoth(t, p, in); err != (Error{InvalidLoad, len(tc.ld(0)) - 1}) {
				t.Errorf("%s at %#x: got (%d, %v), want InvalidLoad", tc.name, off, ret, err)
			}
		}
	}
	// Ldx|Msh|B loads 4*(in[k]&0xf).
	for off := 0; off <= len(in); off++ {
		p, err := Compile([]Instruction{Stmt(Ldx|Msh|B, uint32(off)), Stmt(Misc|Txa, 0), Stmt(Ret|A, 0)}, false)
		if err != nil {
			t.Fatalf("msh: Compile: %v", err)
		}
		ret, err := execBoth(t, p, in)
		if off >= len(in) {
			if err != (Error{InvalidLoad, 0}) {
				t.Errorf("msh at %d: got (%d, %v), want InvalidLoad", off, ret, err)
			}
		} else if err != nil || ret != 4*uint32(in[off]&0xf) {
			t.Errorf("msh at %d: got (%d, %v), want %d", off, ret, err, 4*uint32(in[off]&0xf))
		}
	}
}

// TestCompileRejectsMalformed checks the validation of each instruction class.
func TestCompileRejectsMalformed(t *testing.T) {
	ret := Stmt(Ret|K, 0)
	for _, tc := range []struct {
		desc  string
		insns []Instruction
		want  error
	}{
		{"unused opcode bits", []Instruction{Stmt(0x100|Ld|Imm|W, 0), ret}, Error{InvalidOpcode, 0}},
		{"unused opcode bits on return", []Instruction{Stmt(0x100|Ret|K, 0)}, Error{InvalidEndOfProgram, 0}},
		{"ld W bad mode", []Instruction{Stmt(Ld|Msh|W, 0), ret}, Error{InvalidOpcode, 0}},
		{"ld H imm", []Instruction{Stmt(Ld|Imm|H, 0), ret}, Error{InvalidOpcode, 0}},
		{"ld B mem", []Instruction{Stmt(Ld|Mem|B, 0), ret}, Error{InvalidOpcode, 0}},
		{"ld bad size", []Instruction{Stmt(Ld|Abs|0x18, 0), ret}, Error{InvalidOpcode, 0}},
		{"ldx W abs", []Instruction{Stmt(Ldx|Abs|W, 0), ret}, Error{InvalidOpcode, 0}},
		{"ldx W mem register", []Instruction{Stmt(Ldx|Mem|W, ScratchMemRegisters), ret}, Error{InvalidRegister, 0}},
		{"ldx B abs", []Instruction{Stmt(Ldx|Abs|B, 0), ret}, Error{InvalidOpcode, 0}},
		{"ldx H", []Instruction{Stmt(Ldx|Msh|H, 0), ret}, Error{InvalidOpcode, 0}},
		{"st unused bits", []Instruction{Stmt(St|0x8, 0), ret}, Error{InvalidOpcode, 0}},
		{"stx register", []Instruction{Stmt(Stx, ScratchMemRegisters), ret}, Error{InvalidRegister, 0}},
		{"mod by zero", []Instruction{Stmt(Alu|Mod|K, 0), ret}, Error{DivisionByZero, 0}},
		{"neg with X", []Instruction{Stmt(Alu|Neg|X, 0), ret}, Error{InvalidOpcode, 0}},
		{"bad alu op", []Instruction{Stmt(Alu|0xf0, 0), ret}, Error{InvalidOpcode, 0}},
		{"ja with X", []Instruction{Stmt(Jmp|Ja|X, 0), ret}, Error{InvalidOpcode, 0}},
		{"ja huge", []Instruction{Jump(Jmp|Ja, 0xffffffff, 0, 0), ret}, Error{InvalidJumpTarget, 0}},
		{"bad jump op", []Instruction{Jump(Jmp|0x70, 0, 0, 0), ret}, Error{InvalidOpcode, 0}},
		{"jt one past end", []Instruction{Jump(Jmp|Jgt|K, 0, 2, 0), ret, ret}, Error{InvalidJumpTarget, 0}},
		{"jf one past end", []Instruction{Jump(Jmp|Jset|X, 0, 0, 2), ret, ret}, Error{InvalidJumpTarget, 0}},
		{"ret unused bits", []Instruction{Stmt(Ret|0x20, 0), ret}, Error{InvalidOpcode, 0}},
		{"ret X", []Instruction{Stmt(Ret|X, 0), ret}, Error{InvalidOpcode, 0}},
		{"bad misc", []Instruction{Stmt(Misc|0x10, 0), ret}, Error{InvalidOpcode, 0}},
	} {
		if _, err := Compile(tc.insns, false); err != tc.want {
			t.Errorf("%s: Compile = %v, want %v", tc.desc, err, tc.want)
		}
	}
	// The largest valid jumps and register numbers are accepted.
	for _, insns := range [][]Instruction{
		{Jump(Jmp|Ja, 1, 0, 0), ret, ret},
		{Jump(Jmp|Jge|K, 0, 1, 1), ret, ret},
		{Stmt(St, ScratchMemRegisters-1), Stmt(Ldx|Mem|W, ScratchMemRegisters-1), Stmt(Ld|Mem|W, ScratchMemRegisters-1), ret},
		{Stmt(Ret|A, 0)},
		make([]Instruction, MaxInstructions-1),
	} {
		if len(insns) == MaxInstructions-1 {
			insns = append(insns, ret)
		}
		if _, err := Compile(insns, false); err != nil {
			t.Errorf("Compile(%v) = %v, want success", insns[:min(len(insns), 3)], err)
		}
	}
}
