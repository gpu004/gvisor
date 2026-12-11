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

package flipcall

// This file contains a bounded, explicit-state model checker for the flipcall
// control protocol implemented by ctrl_futex.go and futex_linux.go.
//
// The model has two Endpoints (client and server) sharing one connection
// state word (the futex word) and one datagram length word. Each Endpoint has
// one "main" thread that runs a script of Endpoint method calls, and zero or
// more threads that may call Endpoint.Shutdown() at any point. Every
// instruction of the model is one atomic step of the implementation and is
// annotated with the source line it mirrors. FUTEX_WAIT and FUTEX_WAKE are
// modeled with Linux semantics: FUTEX_WAIT atomically compares the futex word
// and enqueues the caller; FUTEX_WAKE(n) dequeues any n waiters, chosen
// nondeterministically. Optionally, sleeping threads may wake spuriously
// (EINTR).
//
// The checker enumerates every interleaving and checks, in every reachable
// state:
//   - neither enterFutexWait nor exitFutexWait panics;
//   - mutual exclusion: at most one Endpoint owns the packet window, and
//     every data access is made by the owner;
//   - each received datagram is the peer's most recent one and is never
//     received twice;
//   - no Endpoint method returns an error unless Shutdown has been called;
//   - the connection state only moves along the abstract protocol's edges
//     (refinement: see checkAbstractStep);
//
// and, over the whole state graph, that from every reachable state all
// threads can finish without any further Shutdown call being started (no
// lost wakeup, no deadlock, no inescapable livelock).

import (
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

// Instruction kinds. Each mirrors one atomic step of the implementation.
type mKind uint8

const (
	kEnter       mKind = iota // ctrl_futex.go:150 ep.ctrl.state.Add(epsBlocked)
	kEnterFail                // ctrl_futex.go:154 ep.ctrl.state.Add(-epsBlocked); return ShutdownError
	kWriteData                // datagram write while active (ctrl_futex.go:57/109, flipcall.go:272/298)
	kReadData                 // datagram read after becoming active (ctrl_futex.go:72/95, flipcall.go:228/278)
	kCAS                      // futex_linux.go:44 connState CAS(activeState, inactiveState)
	kCASFailLoad              // futex_linux.go:47 connState.Load() after failed CAS
	kWake1                    // futex_linux.go:56/84 FUTEX_WAKE(1)
	kWaitLoad                 // futex_linux.go:64 connState.Load()
	kWaitChkSD                // futex_linux.go:68 ep.isShutdownLocally()
	kWaitSleep                // futex_linux.go:71/91 FUTEX_WAIT(inactiveState)
	kExit                     // ctrl_futex.go:164 ep.ctrl.state.Add(-epsBlocked)
	kSCSwap                   // ctrl_futex.go:202 connState.Swap(csShutdown)
	kSCWake1                  // ctrl_futex.go:204 FUTEX_WAKE(1)
	kIfErrEnd                 // Go control flow: if err != nil { return err }
	kSDSwapFlag               // flipcall.go:146 ep.shutdown.Swap(1)
	kSDAdd                    // ctrl_futex.go:178 ep.ctrl.state.Add(epsShutdown)
	kSDWakeAll                // ctrl_futex.go:185 FUTEX_WAKE(MaxInt32)
	kSDLoadCtrl               // ctrl_futex.go:189-190 yieldThread(); ep.ctrl.state.Load()
	kEnd                      // return from the Endpoint method

	// Only used by mutations.
	kWaitSleepCheck  // non-atomic FUTEX_WAIT, compare half
	kWaitSleepCommit // non-atomic FUTEX_WAIT, sleep half
	kStorePeerActive // connState.Store(inactiveState) instead of CAS
	kNop             // unconditional jump to j1
)

var kindSite = map[mKind]string{
	kEnter:       "ctrl_futex.go:150 enterFutexWait: ctrl.state.Add(epsBlocked)",
	kEnterFail:   "ctrl_futex.go:154 enterFutexWait: ctrl.state.Add(-epsBlocked); ShutdownError",
	kWriteData:   "write dataLen/datagram (ctrl_futex.go:57,109; flipcall.go:272,298)",
	kReadData:    "read dataLen/datagram (ctrl_futex.go:72,95; flipcall.go:228,278)",
	kCAS:         "futex_linux.go:44 futexSetPeerActive: connState CAS(active->inactive)",
	kCASFailLoad: "futex_linux.go:47 futexSetPeerActive: connState.Load()",
	kWake1:       "futex_linux.go:56 futexWakePeer: FUTEX_WAKE(1)",
	kWaitLoad:    "futex_linux.go:64 futexWaitUntilActive: connState.Load()",
	kWaitChkSD:   "futex_linux.go:68 futexWaitUntilActive: isShutdownLocally()",
	kWaitSleep:   "futex_linux.go:71 futexWaitUntilActive: FUTEX_WAIT(inactiveState)",
	kExit:        "ctrl_futex.go:164 exitFutexWait: ctrl.state.Add(-epsBlocked)",
	kSCSwap:      "ctrl_futex.go:202 shutdownConn: connState.Swap(csShutdown)",
	kSCWake1:     "ctrl_futex.go:204 shutdownConn: FUTEX_WAKE(1)",
	kIfErrEnd:    "if err != nil { return }",
	kSDSwapFlag:  "flipcall.go:146 Shutdown: ep.shutdown.Swap(1)",
	kSDAdd:       "ctrl_futex.go:178 ctrlShutdown: ctrl.state.Add(epsShutdown)",
	kSDWakeAll:   "ctrl_futex.go:185 ctrlShutdown: FUTEX_WAKE(MaxInt32)",
	kSDLoadCtrl:  "ctrl_futex.go:190 ctrlShutdown: yieldThread(); ctrl.state.Load()",
	kEnd:         "return",

	kWaitSleepCheck:  "MUTANT non-atomic FUTEX_WAIT: compare",
	kWaitSleepCommit: "MUTANT non-atomic FUTEX_WAIT: sleep",
	kStorePeerActive: "MUTANT connState.Store(inactiveState)",
	kNop:             "MUTANT (deleted statement)",
}

// An mInstr is one model instruction. j1, j2 and j3 are jump targets whose
// meaning depends on k; -1 means "next instruction".
type mInstr struct {
	k          mKind
	j1, j2, j3 int
}

// Mutations, used to show that the checker is not vacuous.
const (
	mutNone                 = iota
	mutNoLocalShutdownCheck // drop futex_linux.go:68
	mutShutdownConnNoWake   // drop ctrl_futex.go:204
	mutShutdownNoLoop       // ctrl_futex.go:182 loop runs once
	mutNonAtomicFutexWait   // FUTEX_WAIT compare and sleep are separate steps
	mutWriteAfterHandoff    // flipcall.go:272 store moved after ctrlRoundTrip's CAS
	mutStoreNotCAS          // futex_linux.go:44 CAS replaced by Store
	mutWakeBeforeCAS        // ctrl_futex.go:130/133 swapped
	numMutations
)

var mutationName = []string{
	"none",
	"NoLocalShutdownCheck (drop futex_linux.go:68)",
	"ShutdownConnNoWake (drop ctrl_futex.go:204)",
	"ShutdownNoLoop (ctrl_futex.go:182 loop runs once)",
	"NonAtomicFutexWait (FUTEX_WAIT compare/sleep split)",
	"WriteAfterHandoff (flipcall.go:272 after CAS)",
	"StoreNotCAS (futex_linux.go:44 CAS -> Store)",
	"WakeBeforeCAS (ctrl_futex.go:130/133 swapped)",
}

// progBuilder assembles a model program with symbolic labels.
type progBuilder struct {
	instrs []mInstr
	labels map[string]int
	fixups []struct {
		at, slot int
		label    string
	}
}

func newProgBuilder() *progBuilder {
	return &progBuilder{labels: make(map[string]int)}
}

func (b *progBuilder) label(name string) {
	b.labels[name] = len(b.instrs)
}

// emit appends an instruction; targets are label names, "" for next.
func (b *progBuilder) emit(k mKind, targets ...string) {
	in := mInstr{k: k, j1: -1, j2: -1, j3: -1}
	at := len(b.instrs)
	b.instrs = append(b.instrs, in)
	for i, t := range targets {
		if t == "" {
			continue
		}
		b.fixups = append(b.fixups, struct {
			at, slot int
			label    string
		}{at, i, t})
	}
}

func (b *progBuilder) build() []mInstr {
	for _, f := range b.fixups {
		pc, ok := b.labels[f.label]
		if !ok {
			panic("unknown label " + f.label)
		}
		switch f.slot {
		case 0:
			b.instrs[f.at].j1 = pc
		case 1:
			b.instrs[f.at].j2 = pc
		case 2:
			b.instrs[f.at].j3 = pc
		}
	}
	for i := range b.instrs {
		for _, j := range []*int{&b.instrs[i].j1, &b.instrs[i].j2, &b.instrs[i].j3} {
			if *j == -1 {
				*j = i + 1
			}
		}
	}
	return b.instrs
}

// waitUntilActive emits futex_linux.go:62-281. On success it continues at
// ok; on error at errl.
func (b *progBuilder) waitUntilActive(prefix, ok, errl string, mut int) {
	b.label(prefix + "load")
	// j1: activeState, j2: inactiveState, j3: error.
	b.emit(kWaitLoad, ok, prefix+"chk", errl)
	b.label(prefix + "chk")
	// j1: not shut down, j2: shut down (error).
	b.emit(kWaitChkSD, prefix+"sleep", errl)
	b.label(prefix + "sleep")
	if mut == mutNonAtomicFutexWait {
		// j1: value differs (EAGAIN), j2: value equal.
		b.emit(kWaitSleepCheck, prefix+"load", prefix+"commit")
		b.label(prefix + "commit")
		b.emit(kWaitSleepCommit, prefix+"load")
	} else {
		// j1: return (EAGAIN or woken).
		b.emit(kWaitSleep, prefix+"load")
	}
}

// setPeerActiveAndWake emits ctrl_futex.go:130-135 (and equivalents).
func (b *progBuilder) setPeerActiveAndWake(prefix, errl string, mut int, roundTrip bool) {
	if mut == mutWakeBeforeCAS && roundTrip {
		b.emit(kWake1)
	}
	if mut == mutStoreNotCAS {
		b.emit(kStorePeerActive)
	} else {
		// j1: success, j2: failure.
		b.emit(kCAS, prefix+"casok", prefix+"casfail")
		b.label(prefix + "casfail")
		b.emit(kCASFailLoad, errl)
		b.label(prefix + "casok")
	}
	if !(mut == mutWakeBeforeCAS && roundTrip) {
		b.emit(kWake1)
	}
}

// exitAndShutdownConn emits ctrl_futex.go:163-174 and 201-215, continuing at
// post.
func (b *progBuilder) exitAndShutdownConn(prefix, post string, mut int) {
	b.label(prefix + "exit")
	// j1: eps == 0, j2: eps == epsShutdown.
	b.emit(kExit, post, prefix+"swap")
	b.label(prefix + "swap")
	b.shutdownConn(prefix, post, mut)
}

func (b *progBuilder) shutdownConn(prefix, post string, mut int) {
	// j1: old == activeState (wake), j2: otherwise.
	b.emit(kSCSwap, prefix+"scwake", post)
	b.label(prefix + "scwake")
	if mut == mutShutdownConnNoWake {
		b.emit(kNop, post)
	} else {
		b.emit(kSCWake1, post)
	}
}

// Endpoint method programs.
const (
	opConnect = iota
	opRecvFirst
	opSendRecv
	opSendLast
)

var opName = []string{"Connect", "RecvFirst", "SendRecv", "SendLast"}

func buildOp(op, mut int) []mInstr {
	b := newProgBuilder()
	switch op {
	case opConnect: // ctrl_futex.go:46-81
		b.emit(kEnter, "", "enterfail")
		b.emit(kWriteData) // :53-57
		b.setPeerActiveAndWake("", "exit", mut, false)
		b.waitUntilActive("w", "read", "exit", mut)
		b.label("read")
		b.emit(kReadData) // :72-79
		b.exitAndShutdownConn("", "end", mut)
		b.label("enterfail")
		b.emit(kEnterFail, "end")
		b.label("end")
		b.emit(kEnd)
	case opRecvFirst: // flipcall.go:223-233, ctrl_futex.go:83-122
		b.emit(kEnter, "", "enterfail")
		b.waitUntilActive("w1", "readreq", "exit", mut)
		b.label("readreq")
		b.emit(kReadData)  // :95-102
		b.emit(kWriteData) // :105-109
		b.setPeerActiveAndWake("", "exit", mut, false)
		b.waitUntilActive("w2", "exit", "exit", mut)
		b.exitAndShutdownConn("", "post", mut)
		b.label("post")
		b.emit(kIfErrEnd, "end")
		b.emit(kReadData, "end") // flipcall.go:228
		b.label("enterfail")
		b.emit(kEnterFail, "end")
		b.label("end")
		b.emit(kEnd)
	case opSendRecv: // flipcall.go:263-283, ctrl_futex.go:124-140
		if mut != mutWriteAfterHandoff {
			b.emit(kWriteData) // flipcall.go:272
		}
		b.emit(kEnter, "", "enterfail")
		if mut == mutWriteAfterHandoff {
			b.setPeerActiveAndWake("", "exit", mutNone, true)
			b.emit(kWriteData)
		} else {
			b.setPeerActiveAndWake("", "exit", mut, true)
		}
		b.waitUntilActive("w", "exit", "exit", mut)
		b.exitAndShutdownConn("", "post", mut)
		b.label("post")
		b.emit(kIfErrEnd, "end")
		b.emit(kReadData, "end") // flipcall.go:278
		b.label("enterfail")
		b.emit(kEnterFail, "end")
		b.label("end")
		b.emit(kEnd)
	case opSendLast: // flipcall.go:294-304, ctrl_futex.go:142-147
		b.emit(kWriteData) // flipcall.go:298
		b.setPeerActiveAndWake("", "end", mut, false)
		b.label("end")
		b.emit(kEnd)
	}
	return b.build()
}

// buildShutdown emits flipcall.go:145-151 and ctrl_futex.go:176-199.
func buildShutdown(mut int) []mInstr {
	b := newProgBuilder()
	b.emit(kSDSwapFlag, "", "end") // j2: already shut down
	b.emit(kSDAdd, "", "sc")       // j1: blocked, j2: not blocked
	b.label("loop")
	b.emit(kSDWakeAll)
	if mut == mutShutdownNoLoop {
		b.emit(kNop, "end")
	} else {
		b.emit(kSDLoadCtrl, "loop", "end") // j1: still blocked, j2: done
	}
	b.label("sc")
	b.shutdownConn("", "end", mut)
	b.label("end")
	b.emit(kEnd)
	return b.build()
}

const (
	maxThreads = 6
	maxOps     = 8
)

const (
	errNone uint8 = iota
	errShutdown
	errUnexpected
)

// mThread is the state of one model thread.
type mThread struct {
	op       uint8 // index into the thread's script; == len(script) when done
	pc       uint8
	err      uint8
	sleeping bool
}

// mState is a state of the whole model. It must be comparable.
type mState struct {
	connState uint32 // shared packet header word 0 (futex word)
	dataLen   uint32 // shared packet header word 1; holds a message ID
	nextID    uint32

	shutdown [2]uint32 // Endpoint.shutdown
	ctrl     [2]int32  // Endpoint.ctrl.state

	thr [maxThreads]mThread

	// Ghost state.
	holds     [2]bool   // Endpoint owns the packet window
	lastWrite [2]uint32 // ID of the last datagram written by each Endpoint
	lastRead  [2]uint32 // ID of the last datagram read by each Endpoint
	scDone    [2]bool   // shutdownConn has run on behalf of the Endpoint
}

// mConfig describes one model-checking run.
type mConfig struct {
	name          string
	clientScript  []int
	serverScript  []int
	shutdownCalls [2]int // number of threads that may call Shutdown, per Endpoint
	spurious      bool   // allow spurious FUTEX_WAIT returns
	mutation      int
	maxStates     int

	// If livenessWithShutdown is true, the liveness check may start new
	// Shutdown calls to reach completion (proving that Shutdown releases
	// every blocked call); otherwise completion must be reachable without
	// any new Shutdown call (proving that the protocol itself makes
	// progress). Spurious wakeups are never used to reach completion.
	livenessWithShutdown bool

	// If chaosServer > 0, the server Endpoint is replaced by a malicious
	// peer that performs up to chaosServer arbitrary actions on the shared
	// connection state word (stores of any value, FUTEX_WAKE). Only the
	// client's local guarantees are then checked: no panic, and the
	// client's own Shutdown always releases its blocked calls, whatever
	// the peer does or stops doing.
	chaosServer int

	// chaosClient is like chaosServer, but replaces the client instead.
	chaosClient int
}

type mThreadInfo struct {
	ep       int // 0 client, 1 server
	shutdown bool
	chaos    bool
	script   []int
}

type modelChecker struct {
	cfg      mConfig
	threads  []mThreadInfo
	opProgs  [4][]mInstr
	sdProg   []mInstr
	active   [2]uint32
	inactive [2]uint32

	states  []mState
	index   map[mState]int32
	parent  []int32
	pstep   []uint16 // tid<<8 | pc of the step that reached the state
	edges   [][2]int32
	exclude []bool // per edge: not usable by the liveness check
}

type mViolation struct {
	msg   string
	state int32
	tid   int
	pc    int
}

func (v *mViolation) Error() string { return v.msg }

func newModelChecker(cfg mConfig) *modelChecker {
	mc := &modelChecker{cfg: cfg}
	mc.active = [2]uint32{csClientActive, csServerActive}
	mc.inactive = [2]uint32{csServerActive, csClientActive}
	for op := range mc.opProgs {
		mc.opProgs[op] = buildOp(op, cfg.mutation)
	}
	mc.sdProg = buildShutdown(cfg.mutation)
	if cfg.chaosClient > 0 {
		mc.threads = append(mc.threads, mThreadInfo{ep: 0, chaos: true, script: make([]int, cfg.chaosClient)})
	} else {
		mc.threads = append(mc.threads, mThreadInfo{ep: 0, script: cfg.clientScript})
	}
	if cfg.chaosServer > 0 {
		mc.threads = append(mc.threads, mThreadInfo{ep: 1, chaos: true, script: make([]int, cfg.chaosServer)})
	} else {
		mc.threads = append(mc.threads, mThreadInfo{ep: 1, script: cfg.serverScript})
	}
	for ep := 0; ep < 2; ep++ {
		for i := 0; i < cfg.shutdownCalls[ep]; i++ {
			mc.threads = append(mc.threads, mThreadInfo{ep: ep, shutdown: true, script: []int{-1}})
		}
	}
	if len(mc.threads) > maxThreads {
		panic("too many threads")
	}
	return mc
}

func (mc *modelChecker) prog(tid int, t *mThread) []mInstr {
	ti := &mc.threads[tid]
	if ti.shutdown {
		return mc.sdProg
	}
	return mc.opProgs[ti.script[t.op]]
}

func (mc *modelChecker) threadDone(tid int, t *mThread) bool {
	return int(t.op) >= len(mc.threads[tid].script)
}

// isDone returns true if every thread has finished or never started (for
// Shutdown threads).
func (mc *modelChecker) isDone(s *mState) bool {
	for tid := range mc.threads {
		t := &s.thr[tid]
		if mc.threads[tid].chaos {
			continue
		}
		if mc.threads[tid].shutdown {
			if t.pc != 0 && !mc.threadDone(tid, t) {
				return false
			}
			continue
		}
		if !mc.threadDone(tid, t) {
			return false
		}
	}
	return true
}

// shutdownCalled returns true if Shutdown has been called on either
// Endpoint (a ShutdownError is then permitted).
func (s *mState) shutdownCalled() bool {
	return s.shutdown[0] != 0 || s.shutdown[1] != 0
}

// wake implements FUTEX_WAKE(n) by tid: returns successor states for each
// choice of woken waiters.
func (mc *modelChecker) wake(s mState, n int) []mState {
	var sleepers []int
	for tid := range mc.threads {
		if s.thr[tid].sleeping {
			sleepers = append(sleepers, tid)
		}
	}
	if len(sleepers) <= n {
		for _, tid := range sleepers {
			s.thr[tid].sleeping = false
		}
		return []mState{s}
	}
	// n == 1 (the only other value used is MaxInt32): choose one.
	var out []mState
	for _, tid := range sleepers {
		ns := s
		ns.thr[tid].sleeping = false
		out = append(out, ns)
	}
	return out
}

func jumpTo(t *mThread, pc int) { t.pc = uint8(pc) }

// step executes one instruction of thread tid in state s, returning the
// successor states.
func (mc *modelChecker) step(s mState, tid int) ([]mState, error) {
	t := &s.thr[tid]
	ti := &mc.threads[tid]
	if ti.chaos {
		t.op++
		var out []mState
		for v := uint32(0); v <= 3; v++ {
			ns := s
			ns.connState = v
			out = append(out, ns)
		}
		out = append(out, mc.wake(s, 1)...)
		out = append(out, mc.wake(s, math.MaxInt32)...)
		return out, nil
	}
	honest := mc.cfg.chaosServer == 0 && mc.cfg.chaosClient == 0
	ep := ti.ep
	peer := 1 - ep
	prog := mc.prog(tid, t)
	in := prog[t.pc]
	A, I := mc.active[ep], mc.inactive[ep]
	switch in.k {
	case kEnter:
		s.ctrl[ep] += epsBlocked
		switch s.ctrl[ep] {
		case epsBlocked:
			jumpTo(t, in.j1)
		case epsBlocked | epsShutdown:
			jumpTo(t, in.j2)
		default:
			return nil, fmt.Errorf("PANIC in enterFutexWait: ctrl.state=%d", s.ctrl[ep])
		}
	case kEnterFail:
		s.ctrl[ep] -= epsBlocked
		t.err = errShutdown
		jumpTo(t, in.j1)
	case kWriteData:
		if honest && !s.holds[ep] {
			return nil, fmt.Errorf("data write by endpoint %d which does not own the packet window", ep)
		}
		if honest && s.holds[peer] {
			return nil, fmt.Errorf("data write by endpoint %d while peer owns the packet window", ep)
		}
		s.nextID++
		s.dataLen = s.nextID
		s.lastWrite[ep] = s.nextID
		jumpTo(t, in.j1)
	case kReadData:
		if honest && !s.holds[ep] {
			return nil, fmt.Errorf("data read by endpoint %d which does not own the packet window", ep)
		}
		if honest && s.holds[peer] {
			return nil, fmt.Errorf("data read by endpoint %d while peer owns the packet window", ep)
		}
		if honest && (s.dataLen != s.lastWrite[peer] || s.dataLen == 0) {
			return nil, fmt.Errorf("endpoint %d read datagram %d, but peer's latest datagram is %d (lost or stale message)", ep, s.dataLen, s.lastWrite[peer])
		}
		if honest && s.dataLen == s.lastRead[ep] {
			return nil, fmt.Errorf("endpoint %d received datagram %d twice", ep, s.dataLen)
		}
		s.lastRead[ep] = s.dataLen
		jumpTo(t, in.j1)
	case kCAS:
		if s.connState == A {
			s.connState = I
			s.holds[ep] = false
			jumpTo(t, in.j1)
		} else {
			jumpTo(t, in.j2)
		}
	case kStorePeerActive:
		s.connState = I
		s.holds[ep] = false
		jumpTo(t, in.j1)
	case kCASFailLoad:
		if s.connState == csShutdown {
			t.err = errShutdown
		} else {
			t.err = errUnexpected
		}
		jumpTo(t, in.j1)
	case kWake1, kSCWake1:
		out := mc.wake(s, 1)
		for i := range out {
			jumpTo(&out[i].thr[tid], in.j1)
		}
		return out, nil
	case kSDWakeAll:
		out := mc.wake(s, math.MaxInt32)
		for i := range out {
			jumpTo(&out[i].thr[tid], in.j1)
		}
		return out, nil
	case kWaitLoad:
		switch s.connState {
		case A:
			if honest && s.holds[peer] {
				return nil, fmt.Errorf("endpoint %d became active while peer owns the packet window", ep)
			}
			s.holds[ep] = true
			jumpTo(t, in.j1)
		case I:
			jumpTo(t, in.j2)
		case csShutdown:
			t.err = errShutdown
			jumpTo(t, in.j3)
		default:
			t.err = errUnexpected
			jumpTo(t, in.j3)
		}
	case kWaitChkSD:
		if s.shutdown[ep] != 0 && mc.cfg.mutation != mutNoLocalShutdownCheck {
			t.err = errShutdown
			jumpTo(t, in.j2)
		} else {
			jumpTo(t, in.j1)
		}
	case kWaitSleep:
		jumpTo(t, in.j1)
		if s.connState == I {
			t.sleeping = true
		}
	case kWaitSleepCheck:
		if s.connState == I {
			jumpTo(t, in.j2)
		} else {
			jumpTo(t, in.j1)
		}
	case kWaitSleepCommit:
		jumpTo(t, in.j1)
		t.sleeping = true
	case kExit:
		s.ctrl[ep] -= epsBlocked
		switch s.ctrl[ep] {
		case 0:
			jumpTo(t, in.j1)
		case epsShutdown:
			jumpTo(t, in.j2)
		default:
			return nil, fmt.Errorf("PANIC in exitFutexWait: ctrl.state=%d", s.ctrl[ep])
		}
	case kSCSwap:
		old := s.connState
		s.connState = csShutdown
		s.scDone[ep] = true
		switch old {
		case A:
			jumpTo(t, in.j1)
		case I, csShutdown:
			jumpTo(t, in.j2)
		default:
			if honest {
				return nil, fmt.Errorf("shutdownConn saw unexpected connection state %d", old)
			}
			jumpTo(t, in.j2)
		}
	case kIfErrEnd:
		if t.err != errNone {
			jumpTo(t, in.j1)
		} else {
			jumpTo(t, int(t.pc)+1)
		}
	case kNop:
		jumpTo(t, in.j1)
	case kSDSwapFlag:
		old := s.shutdown[ep]
		s.shutdown[ep] = 1
		if old != 0 {
			jumpTo(t, in.j2)
		} else {
			jumpTo(t, in.j1)
		}
	case kSDAdd:
		s.ctrl[ep] += epsShutdown
		if s.ctrl[ep]&epsBlocked != 0 {
			jumpTo(t, in.j1)
		} else {
			jumpTo(t, in.j2)
		}
	case kSDLoadCtrl:
		if s.ctrl[ep]&epsBlocked != 0 {
			jumpTo(t, in.j1)
		} else {
			jumpTo(t, in.j2)
		}
	case kEnd:
		if ti.shutdown {
			t.op++
			t.pc = 0
			break
		}
		op := ti.script[t.op]
		if honest && t.err == errUnexpected {
			return nil, fmt.Errorf("endpoint %d %s returned a non-shutdown error", ep, opName[op])
		}
		if honest && t.err == errShutdown && !s.shutdownCalled() {
			return nil, fmt.Errorf("endpoint %d %s returned ShutdownError but Shutdown was never called", ep, opName[op])
		}
		if t.err != errNone {
			// The caller abandons the packet window and makes no more calls.
			s.holds[ep] = false
			t.op = uint8(len(ti.script))
		} else {
			t.op++
		}
		t.pc = 0
		t.err = errNone
	default:
		return nil, fmt.Errorf("unknown instruction kind %d", in.k)
	}
	return []mState{s}, nil
}

// checkAbstractStep checks that the transition from s to ns, made by thread
// tid, is a step of the abstract protocol (or a stutter step): control (the
// connection state) moves only from an Endpoint's active state to its
// inactive state, by that Endpoint, and csShutdown is absorbing and only
// entered by an Endpoint on which Shutdown has been called.
func (mc *modelChecker) checkAbstractStep(s, ns *mState, tid int) error {
	if mc.cfg.chaosServer > 0 || mc.cfg.chaosClient > 0 || s.connState == ns.connState {
		return nil
	}
	ep := mc.threads[tid].ep
	switch {
	case s.connState == csShutdown:
		return fmt.Errorf("refinement: connection state left csShutdown (%d -> %d)", s.connState, ns.connState)
	case ns.connState == csShutdown:
		if s.shutdown[ep] == 0 {
			return fmt.Errorf("refinement: endpoint %d set csShutdown without Shutdown having been called", ep)
		}
	case s.connState == mc.active[ep] && ns.connState == mc.inactive[ep]:
	default:
		return fmt.Errorf("refinement: endpoint %d moved connection state %d -> %d", ep, s.connState, ns.connState)
	}
	return nil
}

func (mc *modelChecker) addState(s mState, parent int32, tid, pc int) (int32, bool) {
	if id, ok := mc.index[s]; ok {
		return id, false
	}
	id := int32(len(mc.states))
	mc.states = append(mc.states, s)
	mc.index[s] = id
	mc.parent = append(mc.parent, parent)
	mc.pstep = append(mc.pstep, uint16(tid<<8|pc))
	return id, true
}

type mResult struct {
	states, edges int
	violation     *mViolation
	stuck         int // states from which completion is unreachable
	stuckState    int32
}

// run explores the full state graph.
func (mc *modelChecker) run() mResult {
	mc.index = make(map[mState]int32)
	var init mState
	init.connState = csClientActive // packet window is zero-filled.
	init.holds[0] = true            // the client is initially active.
	mc.addState(init, -1, 0, 0)
	for cur := int32(0); int(cur) < len(mc.states); cur++ {
		if mc.cfg.maxStates > 0 && len(mc.states) > mc.cfg.maxStates {
			return mResult{states: len(mc.states), violation: &mViolation{msg: "state bound exceeded", state: cur}}
		}
		s := mc.states[cur]
		if mc.cfg.chaosServer == 0 && mc.cfg.chaosClient == 0 && s.holds[0] && s.holds[1] {
			return mResult{states: len(mc.states), violation: &mViolation{msg: "both endpoints own the packet window", state: cur}}
		}
		for tid := range mc.threads {
			t := &s.thr[tid]
			if mc.threadDone(tid, t) {
				continue
			}
			if t.sleeping {
				if mc.cfg.spurious {
					ns := s
					ns.thr[tid].sleeping = false
					id, _ := mc.addState(ns, cur, tid, int(t.pc))
					mc.edges = append(mc.edges, [2]int32{cur, id})
					mc.exclude = append(mc.exclude, true)
				}
				continue
			}
			succ, err := mc.step(s, tid)
			if err != nil {
				return mResult{states: len(mc.states), violation: &mViolation{msg: err.Error(), state: cur, tid: tid, pc: int(t.pc)}}
			}
			excl := (mc.threads[tid].shutdown && t.pc == 0 && !mc.cfg.livenessWithShutdown) || mc.threads[tid].chaos
			for i := range succ {
				if err := mc.checkAbstractStep(&s, &succ[i], tid); err != nil {
					return mResult{states: len(mc.states), violation: &mViolation{msg: err.Error(), state: cur, tid: tid, pc: int(t.pc)}}
				}
				id, _ := mc.addState(succ[i], cur, tid, int(t.pc))
				mc.edges = append(mc.edges, [2]int32{cur, id})
				mc.exclude = append(mc.exclude, excl)
			}
		}
	}
	res := mResult{states: len(mc.states), edges: len(mc.edges), stuckState: -1}

	// Liveness: every reachable state must be able to reach a done state
	// without starting any new Shutdown call (and without spurious wakeups,
	// if the config excludes them).
	rev := make([][]int32, len(mc.states))
	for i, e := range mc.edges {
		if mc.exclude[i] {
			continue
		}
		rev[e[1]] = append(rev[e[1]], e[0])
	}
	canFinish := make([]bool, len(mc.states))
	var work []int32
	for i := range mc.states {
		if mc.isDone(&mc.states[i]) {
			canFinish[i] = true
			work = append(work, int32(i))
		}
	}
	for len(work) > 0 {
		n := work[len(work)-1]
		work = work[:len(work)-1]
		for _, p := range rev[n] {
			if !canFinish[p] {
				canFinish[p] = true
				work = append(work, p)
			}
		}
	}
	for i := range mc.states {
		if !canFinish[i] {
			if res.stuck == 0 || len(mc.trace(int32(i))) < len(mc.trace(res.stuckState)) {
				res.stuckState = int32(i)
			}
			res.stuck++
		}
	}
	return res
}

func (mc *modelChecker) describeThread(tid int) string {
	ti := mc.threads[tid]
	who := []string{"client", "server"}[ti.ep]
	if ti.shutdown {
		return who + ".Shutdown#" + fmt.Sprint(tid)
	}
	if ti.chaos {
		return who + ".MALICIOUS"
	}
	return who + ".main"
}

func (mc *modelChecker) instrAt(tid int, s *mState, pc int) string {
	t := s.thr[tid]
	ti := mc.threads[tid]
	if ti.shutdown {
		return "Shutdown: " + kindSite[mc.sdProg[pc].k]
	}
	if ti.chaos {
		return "arbitrary store to connState or FUTEX_WAKE"
	}
	if int(t.op) >= len(ti.script) {
		return "?"
	}
	op := ti.script[t.op]
	return opName[op] + ": " + kindSite[mc.opProgs[op][pc].k]
}

// trace returns the sequence of state IDs leading to id.
func (mc *modelChecker) trace(id int32) []int32 {
	var ids []int32
	for i := id; i >= 0; i = mc.parent[i] {
		ids = append(ids, i)
	}
	for i, j := 0, len(ids)-1; i < j; i, j = i+1, j-1 {
		ids[i], ids[j] = ids[j], ids[i]
	}
	return ids
}

func (mc *modelChecker) formatState(s *mState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "connState=%d dataLen=%d shutdown=%v ctrl=%v holds=%v |", s.connState, s.dataLen, s.shutdown, s.ctrl, s.holds)
	for tid := range mc.threads {
		t := s.thr[tid]
		st := "done"
		if !mc.threadDone(tid, &t) {
			st = fmt.Sprintf("op%d pc%d", t.op, t.pc)
			if t.sleeping {
				st += " SLEEPING"
			}
		}
		fmt.Fprintf(&b, " %s[%s]", mc.describeThread(tid), st)
	}
	return b.String()
}

func (mc *modelChecker) formatTrace(id int32, extra string) string {
	var b strings.Builder
	ids := mc.trace(id)
	for i, sid := range ids {
		if i > 0 {
			ps := mc.pstep[sid]
			tid, pc := int(ps>>8), int(ps&0xff)
			prev := &mc.states[ids[i-1]]
			fmt.Fprintf(&b, "  %3d. %-18s %s\n", i, mc.describeThread(tid), mc.instrAt(tid, prev, pc))
		}
	}
	fmt.Fprintf(&b, "  final: %s\n", mc.formatState(&mc.states[id]))
	if extra != "" {
		fmt.Fprintf(&b, "  then: %s\n", extra)
	}
	return b.String()
}

func modelConfigs() []mConfig {
	return modelConfigsN(3)
}

// bigModelConfigs returns larger configs, enabled by FLIPCALL_MODEL_BIG=1.
func bigModelConfigs() []mConfig {
	var out []mConfig
	for _, cfg := range modelConfigsN(6) {
		if strings.Contains(cfg.name, "2x2") || strings.Contains(cfg.name, "spurious") {
			cfg.name = "big/" + cfg.name
			out = append(out, cfg)
		}
	}
	client := []int{opConnect, opSendRecv, opSendRecv, opSendRecv, opSendRecv}
	server := []int{opRecvFirst, opSendRecv, opSendRecv, opSendRecv, opSendRecv}
	out = append(out,
		mConfig{name: "big/D/malicious-server-vs-client", clientScript: client, chaosServer: 10, shutdownCalls: [2]int{2, 0}, spurious: true, livenessWithShutdown: true},
		mConfig{name: "big/D/malicious-client-vs-server", serverScript: server, chaosClient: 10, shutdownCalls: [2]int{0, 2}, spurious: true, livenessWithShutdown: true},
	)
	return out
}

func modelConfigsN(n int) []mConfig {
	sr := func(k int) []int {
		var ops []int
		for i := 0; i < k; i++ {
			ops = append(ops, opSendRecv)
		}
		return ops
	}
	cat := func(parts ...[]int) []int {
		var out []int
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	// Script A: client sends last.
	clientA := cat([]int{opConnect}, sr(n), []int{opSendLast})
	serverA := cat([]int{opRecvFirst}, sr(n))
	// Script B: server sends last.
	clientB := cat([]int{opConnect}, sr(n))
	serverB := cat([]int{opRecvFirst}, sr(n-1), []int{opSendLast})
	// Script C: lisafs. The server loops in SendRecv forever (connection.go:
	// 181-199) and is only released by Shutdown.
	clientC := cat([]int{opConnect}, sr(n))
	serverC := cat([]int{opRecvFirst}, sr(n))
	return []mConfig{
		{name: "A/noshutdown", clientScript: clientA, serverScript: serverA},
		{name: "A/noshutdown/spurious", clientScript: clientA, serverScript: serverA, spurious: true},
		{name: "B/noshutdown", clientScript: clientB, serverScript: serverB},
		{name: "A/shutdown-both", clientScript: clientA, serverScript: serverA, shutdownCalls: [2]int{1, 1}},
		{name: "A/shutdown-both/spurious", clientScript: clientA, serverScript: serverA, shutdownCalls: [2]int{1, 1}, spurious: true},
		{name: "B/shutdown-both", clientScript: clientB, serverScript: serverB, shutdownCalls: [2]int{1, 1}},
		{name: "A/shutdown-2x2", clientScript: clientA, serverScript: serverA, shutdownCalls: [2]int{2, 2}},
		{name: "C/lisafs-server-shutdown", clientScript: clientC, serverScript: serverC, shutdownCalls: [2]int{0, 1}, livenessWithShutdown: true},
		{name: "D/malicious-server-vs-client", clientScript: clientC, chaosServer: 4, shutdownCalls: [2]int{1, 0}, spurious: true, livenessWithShutdown: true},
		{name: "D/malicious-client-vs-server", serverScript: serverC, chaosClient: 4, shutdownCalls: [2]int{0, 1}, spurious: true, livenessWithShutdown: true},
		{name: "C/lisafs-both-shutdown/spurious", clientScript: clientC, serverScript: serverC, shutdownCalls: [2]int{1, 1}, spurious: true, livenessWithShutdown: true},
	}
}

// checkModel runs one config and returns a description of any failure.
func checkModel(cfg mConfig) (mResult, string) {
	mc := newModelChecker(cfg)
	res := mc.run()
	if res.violation != nil {
		v := res.violation
		extra := ""
		if v.msg != "both endpoints own the packet window" {
			extra = fmt.Sprintf("%s executes %s -> %s", mc.describeThread(v.tid), mc.instrAt(v.tid, &mc.states[v.state], v.pc), v.msg)
		}
		return res, fmt.Sprintf("safety violation: %s\n%s", v.msg, mc.formatTrace(v.state, extra))
	}
	if res.stuck > 0 {
		how := "without starting a new Shutdown call"
		if cfg.livenessWithShutdown {
			how = "even with Shutdown calls"
		}
		return res, fmt.Sprintf("liveness violation: %d reachable states cannot complete %s; shortest:\n%s", res.stuck, how, mc.formatTrace(res.stuckState, ""))
	}
	return res, ""
}

func TestModelProtocol(t *testing.T) {
	total := 0
	cfgs := modelConfigs()
	if os.Getenv("FLIPCALL_MODEL_BIG") != "" {
		cfgs = append(cfgs, bigModelConfigs()...)
	}
	for _, cfg := range cfgs {
		if testing.Short() && cfg.name == "A/shutdown-2x2" {
			continue
		}
		res, fail := checkModel(cfg)
		total += res.states
		t.Logf("%-34s states=%8d edges=%9d", cfg.name, res.states, res.edges)
		if fail != "" {
			t.Errorf("%s: %s", cfg.name, fail)
		}
	}
	t.Logf("total states explored: %d", total)
}

// TestModelMutations checks that every mutation of the model is detected by
// at least one config (non-vacuity of the checker).
func TestModelMutations(t *testing.T) {
	verbose := os.Getenv("FLIPCALL_MODEL_TRACES") != ""
	for mut := mutNone + 1; mut < numMutations; mut++ {
		caught := false
		for _, cfg := range modelConfigs() {
			if testing.Short() && cfg.name == "A/shutdown-2x2" {
				continue
			}
			cfg.mutation = mut
			_, fail := checkModel(cfg)
			if fail != "" {
				caught = true
				first := strings.SplitN(fail, "\n", 2)[0]
				t.Logf("mutation %s caught by %s: %s", mutationName[mut], cfg.name, first)
				if verbose {
					t.Logf("%s", fail)
				}
				break
			}
		}
		if !caught {
			t.Errorf("mutation %s not detected by any config", mutationName[mut])
		}
	}
}
