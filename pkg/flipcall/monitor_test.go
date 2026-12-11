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

//go:build flipcall_trace
// +build flipcall_trace

package flipcall

// This file implements runtime monitoring of the control protocol against
// the model in model_test.go. With the flipcall_trace build tag, every step
// of the real implementation reports a trace event. The monitor replays each
// goroutine's events through the model program of the Endpoint method it is
// running: every event must be the next instruction of the model, and the
// value it observed selects the model's branch. Thus every real execution
// that the monitor accepts is, per thread, an execution of the model
// (refinement), and the monitor additionally checks cross-thread properties
// that do not depend on the order in which events are reported.
//
// Run with:
//   go test -tags flipcall_trace ./pkg/flipcall/

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"
)

var traceKind = map[traceEvent]mKind{
	traceEnter:       kEnter,
	traceEnterFail:   kEnterFail,
	traceWriteData:   kWriteData,
	traceReadData:    kReadData,
	traceCAS:         kCAS,
	traceCASFailLoad: kCASFailLoad,
	traceWake1:       kWake1,
	traceWaitLoad:    kWaitLoad,
	traceWaitChkSD:   kWaitChkSD,
	traceWaitSleep:   kWaitSleep,
	traceExit:        kExit,
	traceSCSwap:      kSCSwap,
	traceSCWake1:     kSCWake1,
	traceSDSwapFlag:  kSDSwapFlag,
	traceSDAdd:       kSDAdd,
	traceSDWakeAll:   kSDWakeAll,
	traceSDLoadCtrl:  kSDLoadCtrl,
}

type monThread struct {
	ep      *Endpoint
	prog    []mInstr
	op      int
	pc      int
	err     uint8
	lastErr uint8
	events  int
}

type monConn struct {
	ends      [2]*Endpoint
	lastWrite [2]uint32
	wrote     [2]bool
	casOK     [2]int
}

type monitor struct {
	mu         sync.Mutex
	mutation   int
	opProgs    [4][]mInstr
	sdProg     []mInstr
	threads    map[uint64]*monThread
	conns      map[*Endpoint]*monConn
	violations []string
	events     int
	maxEvents  [4]int // longest event sequence seen per op
	covered    map[[2]int]bool
}

func newMonitor() *monitor {
	m := &monitor{
		threads: make(map[uint64]*monThread),
		conns:   make(map[*Endpoint]*monConn),
		covered: make(map[[2]int]bool),
	}
	for op := range m.opProgs {
		m.opProgs[op] = buildOp(op, mutNone)
	}
	m.sdProg = buildShutdown(mutNone)
	return m
}

func goid() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	f := bytes.Fields(buf[:n])
	id, err := strconv.ParseUint(string(f[1]), 10, 64)
	if err != nil {
		panic(err)
	}
	return id
}

func sideOf(ep *Endpoint) int {
	if ep.activeState == csClientActive {
		return 0
	}
	return 1
}

func (m *monitor) register(client, server *Endpoint) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := &monConn{ends: [2]*Endpoint{client, server}}
	m.conns[client] = c
	m.conns[server] = c
}

func (m *monitor) violate(format string, args ...any) {
	if len(m.violations) < 50 {
		m.violations = append(m.violations, fmt.Sprintf(format, args...))
	}
}

// lastResult returns the error class that the model computed for the most
// recent Endpoint method completed on the calling goroutine.
func (m *monitor) lastResult() uint8 {
	id := goid()
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.threads[id]; t != nil {
		return t.lastErr
	}
	return 255
}

func (m *monitor) hook(ep *Endpoint, ev traceEvent, val uint32) {
	id := goid()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events++
	t := m.threads[id]
	if t == nil {
		t = &monThread{}
		m.threads[id] = t
	}
	if t.prog == nil {
		switch ev {
		case traceOpConnect, traceOpRecvFirst, traceOpSendRecv, traceOpSendLast:
			t.op = int(ev - traceOpConnect)
			t.prog = m.opProgs[t.op]
		case traceSDSwapFlag:
			t.op = -1
			t.prog = m.sdProg
		default:
			m.violate("goroutine %d: event %d outside any Endpoint method", id, ev)
			return
		}
		t.ep, t.pc, t.err, t.events = ep, 0, errNone, 0
		if ev != traceSDSwapFlag {
			return
		}
	}
	if t.ep != ep {
		m.violate("goroutine %d: event for a different Endpoint inside a method call", id)
		return
	}
	t.events++
	m.advanceAuto(t)
	in := t.prog[t.pc]
	k, ok := traceKind[ev]
	if !ok || k != in.k {
		m.violate("goroutine %d (%s, side %d): real event %v but model expects %s at pc %d", id, m.opString(t), sideOf(ep), kindSite[k], kindSite[in.k], t.pc)
		t.prog = nil
		return
	}
	m.covered[[2]int{t.op, t.pc}] = true
	side := sideOf(ep)
	A, I := ep.activeState, ep.inactiveState
	conn := m.conns[ep]
	next := in.j1
	switch k {
	case kEnter:
		switch val {
		case epsBlocked:
		case epsBlocked | epsShutdown:
			next = in.j2
		default:
			m.violate("enterFutexWait saw ctrl.state %d", val)
		}
	case kEnterFail:
		t.err = errShutdown
	case kWriteData:
		if conn != nil {
			conn.lastWrite[side] = val
			conn.wrote[side] = true
		}
	case kReadData:
		if conn != nil && (!conn.wrote[1-side] || conn.lastWrite[1-side] != val) {
			m.violate("side %d (%s) read datagram length %d, peer last wrote %d (wrote=%v)", side, m.opString(t), val, conn.lastWrite[1-side], conn.wrote[1-side])
		}
	case kCAS:
		if val == 1 {
			if conn != nil {
				conn.casOK[side]++
			}
		} else {
			next = in.j2
		}
	case kCASFailLoad:
		if val == csShutdown {
			t.err = errShutdown
		} else {
			t.err = errUnexpected
		}
	case kWaitLoad:
		switch val {
		case A:
		case I:
			next = in.j2
		case csShutdown:
			t.err = errShutdown
			next = in.j3
		default:
			t.err = errUnexpected
			next = in.j3
		}
	case kWaitChkSD:
		if val != 0 {
			t.err = errShutdown
			next = in.j2
		}
	case kExit:
		switch val {
		case 0:
		case epsShutdown:
			next = in.j2
		default:
			m.violate("exitFutexWait saw ctrl.state %d", val)
		}
	case kSCSwap:
		if !ep.isShutdownLocally() {
			m.violate("shutdownConn ran on side %d without Shutdown", side)
		}
		switch val {
		case A:
		case I, csShutdown:
			next = in.j2
		default:
			m.violate("shutdownConn saw connection state %d", val)
			next = in.j2
		}
	case kSDSwapFlag:
		if val != 0 {
			next = in.j2
		}
	case kSDAdd, kSDLoadCtrl:
		if val&epsBlocked == 0 {
			next = in.j2
		}
	}
	t.pc = next
	m.advanceAuto(t)
	if t.prog[t.pc].k == kEnd {
		if t.op >= 0 && t.events > m.maxEvents[t.op] {
			m.maxEvents[t.op] = t.events
		}
		if t.err == errUnexpected {
			m.violate("side %d %s: model reached a non-shutdown error", side, m.opString(t))
		}
		t.lastErr = t.err
		t.prog = nil
	}
}

func (m *monitor) opString(t *monThread) string {
	if t.op < 0 {
		return "Shutdown"
	}
	return opName[t.op]
}

// advanceAuto executes model instructions that have no trace event.
func (m *monitor) advanceAuto(t *monThread) {
	for {
		in := t.prog[t.pc]
		switch in.k {
		case kIfErrEnd:
			if t.err != errNone {
				t.pc = in.j1
			} else {
				t.pc++
			}
		case kNop:
			t.pc = in.j1
		default:
			return
		}
	}
}

// finish checks end-of-run properties and returns all violations.
func (m *monitor) finish() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := make(map[*monConn]bool)
	for _, c := range m.conns {
		if seen[c] {
			continue
		}
		seen[c] = true
		// Every successful CAS is an RMW on the connection state word, so the
		// CASes are totally ordered and must alternate client, server, ...
		if d := c.casOK[0] - c.casOK[1]; d != 0 && d != 1 {
			m.violate("connection made %d client and %d server handoffs", c.casOK[0], c.casOK[1])
		}
	}
	for id, t := range m.threads {
		if t.prog != nil {
			m.violate("goroutine %d still inside %s at pc %d at end of test", id, m.opString(t), t.pc)
		}
	}
	return m.violations
}

var theMonitor *monitor

func TestMain(m *testing.M) {
	theMonitor = newMonitor()
	traceHook = theMonitor.hook
	code := m.Run()
	traceHook = nil
	if v := theMonitor.finish(); len(v) != 0 {
		fmt.Fprintf(os.Stderr, "flipcall runtime monitor: %d violation(s):\n", len(v))
		for _, s := range v {
			fmt.Fprintf(os.Stderr, "  %s\n", s)
		}
		code = 1
	} else {
		total, hit := 0, 0
		var missed []string
		progs := map[int][]mInstr{-1: theMonitor.sdProg}
		for op, p := range theMonitor.opProgs {
			progs[op] = p
		}
		for op, p := range progs {
			for pc, in := range p {
				if _, ok := kindSite[in.k]; !ok || in.k == kEnd || in.k == kIfErrEnd || in.k == kNop {
					continue
				}
				total++
				if theMonitor.covered[[2]int{op, pc}] {
					hit++
				} else {
					name := "Shutdown"
					if op >= 0 {
						name = opName[op]
					}
					missed = append(missed, fmt.Sprintf("%s pc%d %s", name, pc, kindSite[in.k]))
				}
			}
		}
		sort.Strings(missed)
		fmt.Fprintf(os.Stderr, "flipcall runtime monitor: model instructions exercised by real execution: %d/%d\n", hit, total)
		for _, s := range missed {
			fmt.Fprintf(os.Stderr, "  not exercised: %s\n", s)
		}
		fmt.Fprintf(os.Stderr, "flipcall runtime monitor: %d events, %d goroutines, no violations (longest event sequences: Connect=%d RecvFirst=%d SendRecv=%d SendLast=%d)\n",
			theMonitor.events, len(theMonitor.threads), theMonitor.maxEvents[0], theMonitor.maxEvents[1], theMonitor.maxEvents[2], theMonitor.maxEvents[3])
	}
	os.Exit(code)
}

func errClass(err error) uint8 {
	switch err.(type) {
	case nil:
		return errNone
	case ShutdownError:
		return errShutdown
	default:
		return errUnexpected
	}
}

// TestMonitoredStress runs many connections with Shutdown injected from
// either side at random points, under the runtime monitor. It checks that
// every call returns (no hang), that every error is a ShutdownError and only
// after Shutdown, that each method's result matches the model's, and that
// each received length is the one the peer sent.
func TestMonitoredStress(t *testing.T) {
	iters := 2000
	if testing.Short() {
		iters = 50
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < iters; i++ {
		c := newTestConnection(t)
		theMonitor.register(&c.clientEP, &c.serverEP)
		rounds := 1 + rng.Intn(20)
		shutdownWho := rng.Intn(4) // 0: none, 1: client, 2: server, 3: both
		shutdownDelay := time.Duration(rng.Intn(100)) * time.Microsecond
		clientLast := rng.Intn(2) == 0

		var wg sync.WaitGroup
		var shutdownCalled sync.WaitGroup
		check := func(who string, err error) {
			if got, want := errClass(err), theMonitor.lastResult(); got != want {
				t.Errorf("iter %d: %s returned %v (class %d), model computed class %d", i, who, err, got, want)
			}
			if err != nil {
				if _, ok := err.(ShutdownError); !ok {
					t.Errorf("iter %d: %s returned non-shutdown error %v", i, who, err)
				}
				if !c.clientEP.isShutdownLocally() && !c.serverEP.isShutdownLocally() {
					t.Errorf("iter %d: %s returned %v without Shutdown", i, who, err)
				}
			}
		}
		wg.Add(2)
		go func() { // server
			defer wg.Done()
			n, err := c.serverEP.RecvFirst()
			check("RecvFirst", err)
			for err == nil {
				if clientLast && int(n) == rounds+1 {
					return
				}
				if !clientLast && int(n) == rounds {
					err = c.serverEP.SendLast(n + 1000)
					check("server SendLast", err)
					return
				}
				n, err = c.serverEP.SendRecv(n + 1000)
				check("server SendRecv", err)
				if err == nil && int(n) > rounds+1 {
					t.Errorf("iter %d: server got length %d", i, n)
				}
			}
		}()
		go func() { // client
			defer wg.Done()
			err := c.clientEP.Connect()
			check("Connect", err)
			for r := 1; err == nil && r <= rounds; r++ {
				var n uint32
				n, err = c.clientEP.SendRecv(uint32(r))
				check("client SendRecv", err)
				if err == nil && n != uint32(r)+1000 {
					t.Errorf("iter %d: client got length %d, want %d", i, n, r+1000)
				}
			}
			if err == nil && clientLast {
				check("client SendLast", c.clientEP.SendLast(uint32(rounds+1)))
			}
		}()
		shutdownCalled.Add(1)
		go func() {
			defer shutdownCalled.Done()
			if shutdownDelay < 20*time.Microsecond {
				for j := 0; j < int(shutdownDelay); j++ {
					runtime.Gosched()
				}
			} else {
				time.Sleep(shutdownDelay)
			}
			if shutdownWho&1 != 0 {
				c.clientEP.Shutdown()
			}
			if shutdownWho&2 != 0 {
				c.serverEP.Shutdown()
			}
		}()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("iter %d: Endpoint methods did not return (rounds=%d shutdown=%d)", i, rounds, shutdownWho)
		}
		shutdownCalled.Wait()
		c.clientEP.Shutdown()
		c.serverEP.Shutdown()
		c.destroy()
	}
}
