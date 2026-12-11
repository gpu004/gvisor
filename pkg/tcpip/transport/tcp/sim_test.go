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

package tcp

// This file contains a seeded, simulated-time harness that runs two netstack
// TCP stacks against each other through a faulty link. The link drops,
// duplicates, corrupts, delays and reorders packets based on a seeded PRNG,
// and all time is driven by a faketime.ManualClock. Each scenario checks
// safety (the byte stream is delivered exactly and in order, state
// transitions follow the TCP state diagram) and liveness (the scenario
// completes in bounded simulated time and every endpoint is eventually torn
// down).
//
// Packets are injected one at a time and the harness waits for the TCP
// processors to go idle after each injection, so a given seed replays the
// same packet schedule.

import (
	"bytes"
	"container/heap"
	"flag"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	simSeeds = flag.Int("sim.seeds", 40, "number of seeds per simulation scenario")
	simSeed  = flag.Int64("sim.seed", -1, "run only this seed")
	simOnly  = flag.String("sim.scenario", "", "run only scenarios whose name contains this string")
	simTrace = flag.Bool("sim.trace", false, "print the packet trace of every run")
)

const (
	simPort    = 8080
	simMTU     = 1500
	simTick    = 20 * time.Millisecond
	simIdleMax = 250 * time.Millisecond
)

var (
	simAddrA = tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	simAddrB = tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
)

// lockedRand is a seeded, goroutine-safe rand.Source and io.Reader.
type lockedRand struct {
	mu sync.Mutex
	r  *rand.Rand
}

func (l *lockedRand) Int63() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Int63()
}

func (l *lockedRand) Seed(int64) {}

func (l *lockedRand) Read(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Read(b)
}

// simFaults describes the link misbehaviour for a run.
type simFaults struct {
	drop, dup, corrupt float64
	minDelay, jitter   time.Duration
}

func (f simFaults) String() string {
	return fmt.Sprintf("drop=%.3f dup=%.3f corrupt=%.3f delay=%v+[0,%v)", f.drop, f.dup, f.corrupt, f.minDelay, f.jitter)
}

func randomFaults(r *rand.Rand) simFaults {
	return simFaults{
		drop:     r.Float64() * 0.1,
		dup:      r.Float64() * 0.05,
		corrupt:  r.Float64() * 0.02,
		minDelay: time.Duration(1+r.Intn(20)) * time.Millisecond,
		jitter:   time.Duration(r.Intn(30)) * time.Millisecond,
	}
}

type simHost struct {
	name  string
	s     *stack.Stack
	link  *channel.Endpoint
	addr  tcpip.Address
	proto *protocol
}

type simPacket struct {
	at   time.Time
	seq  uint64
	to   int
	data []byte
}

type simPacketHeap []*simPacket

func (h simPacketHeap) Len() int { return len(h) }
func (h simPacketHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}
func (h simPacketHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *simPacketHeap) Push(x any)   { *h = append(*h, x.(*simPacket)) }
func (h *simPacketHeap) Pop() any {
	old := *h
	p := old[len(old)-1]
	*h = old[:len(old)-1]
	return p
}

type simObserved struct {
	who   string
	state EndpointState
	rto   string
}

type sim struct {
	t         testing.TB
	name      string
	seed      int64
	rng       *rand.Rand
	clock     *faketime.ManualClock
	hosts     [2]*simHost
	faults    simFaults
	blackhole [2]bool // indexed by destination host.
	pq        simPacketHeap
	nseq      uint64
	trace     []string
	tracked   map[*Endpoint]*simObserved
	order     []*Endpoint // tracked endpoints in tracking order.
	// filter, if set, drops the packets for which it returns true.
	filter   func(from int, b []byte) bool
	failures []string
	stats    struct{ sent, dropped, duped, corrupted, delivered int }
}

func newSim(t testing.TB, name string, seed int64, faults simFaults) *sim {
	sm := &sim{
		t:       t,
		name:    name,
		seed:    seed,
		rng:     rand.New(rand.NewSource(seed)),
		clock:   faketime.NewManualClock(),
		faults:  faults,
		tracked: make(map[*Endpoint]*simObserved),
	}
	for i, addr := range []tcpip.Address{simAddrA, simAddrB} {
		lr := &lockedRand{r: rand.New(rand.NewSource(seed*2 + int64(i) + 1))}
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
			Clock:              sm.clock,
			RandSource:         lr,
			SecureRNG:          lr,
		})
		link := channel.New(4096, simMTU, "")
		if err := s.CreateNIC(1, link); err != nil {
			t.Fatalf("CreateNIC: %s", err)
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(addr, 24),
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress: %s", err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
		// Keep the simulated TIME_WAIT short enough to observe its end.
		tw := tcpip.TCPTimeWaitTimeoutOption(5 * time.Second)
		if err := s.SetTransportProtocolOption(ProtocolNumber, &tw); err != nil {
			t.Fatalf("SetTransportProtocolOption(TIME_WAIT): %s", err)
		}
		sack := tcpip.TCPSACKEnabled(seed%2 == 0)
		if err := s.SetTransportProtocolOption(ProtocolNumber, &sack); err != nil {
			t.Fatalf("SetTransportProtocolOption(SACK): %s", err)
		}
		sm.hosts[i] = &simHost{
			name:  string(rune('A' + i)),
			s:     s,
			link:  link,
			addr:  addr,
			proto: s.TransportProtocolInstance(ProtocolNumber).(*protocol),
		}
	}
	return sm
}

func (sm *sim) close() {
	for _, h := range sm.hosts {
		h.link.Close()
		h.s.Close()
		h.s.Wait()
	}
}

func (sm *sim) now() time.Duration {
	return sm.clock.Now().Sub(time.Unix(0, 0))
}

func (sm *sim) logf(format string, args ...any) {
	line := fmt.Sprintf("%10v ", sm.now()) + fmt.Sprintf(format, args...)
	sm.trace = append(sm.trace, line)
	if len(sm.trace) > 400 {
		sm.trace = sm.trace[len(sm.trace)-300:]
	}
}

func (sm *sim) failf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	sm.logf("FAIL: %s", msg)
	sm.failures = append(sm.failures, fmt.Sprintf("t=%v: %s", sm.now(), msg))
}

func describePacket(b []byte) string {
	ip := header.IPv4(b)
	if !ip.IsValid(len(b)) || ip.TransportProtocol() != header.TCPProtocolNumber {
		return fmt.Sprintf("non-tcp/garbled len=%d", len(b))
	}
	tcp := header.TCP(ip.Payload())
	if len(tcp) < header.TCPMinimumSize {
		return "short tcp"
	}
	ts := ""
	if tcp.Flags()&header.TCPFlagSyn != 0 {
		if o := header.ParseSynOptions(tcp.Options(), tcp.Flags()&header.TCPFlagAck != 0); o.TS {
			ts = fmt.Sprintf(" tsval=%d tsecr=%d", o.TSVal, o.TSEcr)
		}
	} else if o := header.ParseTCPOptions(tcp.Options()); o.TS {
		ts = fmt.Sprintf(" tsval=%d tsecr=%d", o.TSVal, o.TSEcr)
	}
	return fmt.Sprintf("%d>%d [%s] seq=%d ack=%d win=%d len=%d%s", tcp.SourcePort(), tcp.DestinationPort(),
		tcp.Flags(), tcp.SequenceNumber(), tcp.AckNumber(), tcp.WindowSize(), len(tcp)-int(tcp.DataOffset()), ts)
}

// endpointIdle reports whether no work is pending or running for ep.
func endpointIdle(ep *Endpoint) bool {
	if !ep.segmentQueue.empty() {
		return false
	}
	if !ep.TryLock() {
		return false
	}
	ep.mu.Unlock() // +checklocksforce: acquired by TryLock.
	return ep.segmentQueue.empty()
}

func (sm *sim) quiescent() bool {
	for _, h := range sm.hosts {
		for i := range h.proto.dispatcher.processors {
			if !h.proto.dispatcher.processors[i].epQ.empty() {
				return false
			}
		}
		for _, te := range h.s.RegisteredEndpoints() {
			if ep, ok := te.(*Endpoint); ok && !endpointIdle(ep) {
				return false
			}
		}
	}
	for ep := range sm.tracked {
		if !endpointIdle(ep) {
			return false
		}
	}
	return true
}

// settle waits until all TCP processing triggered so far has finished.
func (sm *sim) settle() {
	stable := 0
	for i := 0; stable < 3; i++ {
		sm.clock.RunImmediatelyScheduledJobs()
		if sm.quiescent() {
			stable++
		} else {
			stable = 0
		}
		runtime.Gosched()
		if i > 10000000 {
			panic("sim: TCP processing never went idle")
		}
	}
}

// pump moves packets written by the stacks onto the simulated wire.
func (sm *sim) pump() {
	for from, h := range sm.hosts {
		for {
			pkt := h.link.Read()
			if pkt == nil {
				break
			}
			b := pkt.ToView().ToSlice()
			pkt.DecRef()
			sm.schedule(from, b)
		}
	}
}

func (sm *sim) schedule(from int, b []byte) {
	to := 1 - from
	sm.stats.sent++
	desc := describePacket(b)
	if sm.blackhole[to] {
		sm.logf("%s->%s BLACKHOLE %s", sm.hosts[from].name, sm.hosts[to].name, desc)
		sm.stats.dropped++
		return
	}
	if sm.filter != nil && sm.filter(from, b) {
		sm.logf("%s->%s FILTERED %s", sm.hosts[from].name, sm.hosts[to].name, desc)
		sm.stats.dropped++
		return
	}
	if sm.rng.Float64() < sm.faults.drop {
		sm.logf("%s->%s DROP %s", sm.hosts[from].name, sm.hosts[to].name, desc)
		sm.stats.dropped++
		return
	}
	copies := 1
	if sm.rng.Float64() < sm.faults.dup {
		copies = 2
		sm.stats.duped++
	}
	for c := 0; c < copies; c++ {
		data := append([]byte(nil), b...)
		note := ""
		if sm.rng.Float64() < sm.faults.corrupt {
			idx := sm.rng.Intn(len(data))
			data[idx] ^= byte(1 << uint(sm.rng.Intn(8)))
			note = fmt.Sprintf(" CORRUPT@%d", idx)
			sm.stats.corrupted++
		}
		delay := sm.faults.minDelay
		if sm.faults.jitter > 0 {
			delay += time.Duration(sm.rng.Int63n(int64(sm.faults.jitter)))
		}
		sm.nseq++
		heap.Push(&sm.pq, &simPacket{at: sm.clock.Now().Add(delay), seq: sm.nseq, to: to, data: data})
		sm.logf("%s->%s send(+%v)%s %s", sm.hosts[from].name, sm.hosts[to].name, delay, note, desc)
	}
}

func (sm *sim) deliverDue() {
	now := sm.clock.Now()
	for sm.pq.Len() > 0 && !sm.pq[0].at.After(now) {
		p := heap.Pop(&sm.pq).(*simPacket)
		if sm.blackhole[p.to] {
			sm.logf("->%s BLACKHOLE(in flight) %s", sm.hosts[p.to].name, describePacket(p.data))
			continue
		}
		sm.stats.delivered++
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p.data)})
		sm.hosts[p.to].link.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
		sm.settle()
		sm.observe()
		sm.pump()
	}
}

// step advances simulated time by at most max, delivering packets and firing
// timers along the way.
func (sm *sim) step(max time.Duration) {
	sm.settle()
	sm.pump()
	sm.observe()
	d := max
	if sm.pq.Len() > 0 {
		if until := sm.pq[0].at.Sub(sm.clock.Now()); until < d {
			d = until
		}
	}
	if d < 0 {
		d = 0
	}
	sm.clock.Advance(d)
	sm.settle()
	sm.observe()
	sm.pump()
	sm.deliverDue()
}

// runUntil steps the simulation until cond returns true or the simulated
// deadline passes. It reports whether cond became true.
func (sm *sim) runUntil(limit time.Duration, apps []*simApp, cond func() bool) bool {
	deadline := sm.clock.Now().Add(limit)
	for {
		for _, a := range apps {
			a.io(sm)
		}
		sm.settle()
		sm.observe()
		sm.pump()
		if cond() {
			return true
		}
		if !sm.clock.Now().Before(deadline) {
			return false
		}
		max := simTick
		if sm.pq.Len() == 0 {
			max = simIdleMax
		}
		if rem := deadline.Sub(sm.clock.Now()); rem < max {
			max = rem
		}
		sm.step(max)
	}
}

// allowedTransitions is the TCP state diagram (RFC 9293 Figure 5) plus the
// netstack-specific states and the abort edges to CLOSED/error.
var allowedTransitions = map[EndpointState][]EndpointState{
	StateInitial:     {StateBound, StateConnecting, StateSynSent, StateListen, StateClose, StateError},
	StateBound:       {StateListen, StateConnecting, StateSynSent, StateClose, StateError},
	StateConnecting:  {StateSynSent, StateClose, StateError},
	StateListen:      {StateClose, StateError},
	StateSynSent:     {StateEstablished, StateSynRecv, StateClose, StateError},
	StateSynRecv:     {StateEstablished, StateFinWait1, StateClose, StateError},
	StateEstablished: {StateFinWait1, StateCloseWait, StateClose, StateError},
	StateFinWait1:    {StateFinWait2, StateClosing, StateTimeWait, StateClose, StateError},
	StateFinWait2:    {StateTimeWait, StateClose, StateError},
	StateClosing:     {StateTimeWait, StateClose, StateError},
	StateCloseWait:   {StateLastAck, StateClose, StateError},
	StateLastAck:     {StateClose, StateError},
	StateTimeWait:    {StateClose, StateError},
	StateError:       {StateClose},
	StateClose:       {},
}

func stateReachable(from, to EndpointState) bool {
	if from == to {
		return true
	}
	seen := map[EndpointState]bool{from: true}
	work := []EndpointState{from}
	for len(work) > 0 {
		s := work[0]
		work = work[1:]
		for _, n := range allowedTransitions[s] {
			if n == to {
				return true
			}
			if !seen[n] {
				seen[n] = true
				work = append(work, n)
			}
		}
	}
	return false
}

func (sm *sim) track(who string, ep *Endpoint) {
	sm.tracked[ep] = &simObserved{who: who, state: ep.EndpointState()}
	sm.order = append(sm.order, ep)
	sm.logf("%s state %v (tracked)", who, ep.EndpointState())
}

// observe checks every tracked endpoint's state change against the state
// diagram. States are sampled after every processed packet and timer batch,
// so intermediate states may be skipped; the check is reachability.
func (sm *sim) observe() {
	for _, ep := range sm.order {
		o, ok := sm.tracked[ep]
		if !ok {
			continue
		}
		if *simTrace && ep.TryLock() {
			if ep.snd != nil {
				ep.snd.rtt.Lock()
				r := fmt.Sprintf("srtt=%v rttvar=%v rto=%v", ep.snd.rtt.TCPRTTState.SRTT, ep.snd.rtt.TCPRTTState.RTTVar, ep.snd.RTO)
				ep.snd.rtt.Unlock()
				snd := ep.snd
				r += fmt.Sprintf(" una=%d nxt=%d wnd=%d out=%d writeNext=%v resend=%v probe=%v zwp=%v", snd.SndUna, snd.SndNxt, snd.SndWnd, snd.Outstanding, snd.writeNext != nil, snd.resendTimer.enabled(), snd.probeTimer.enabled(), snd.zeroWindowProbing)
				if r != o.rto {
					o.rto = r
					sm.logf("%s %s", o.who, r)
				}
			}
			ep.mu.Unlock() // +checklocksforce: acquired by TryLock.
		}
		st := ep.EndpointState()
		if st == o.state {
			continue
		}
		sm.logf("%s state %v -> %v", o.who, o.state, st)
		if !stateReachable(o.state, st) {
			sm.failf("%s: illegal state transition %v -> %v", o.who, o.state, st)
		}
		o.state = st
	}
}

// simApp is a non-blocking application driving one endpoint.
type simApp struct {
	name string
	ep   *Endpoint

	send          []byte
	sent          int
	shutdownWrite bool // shut down writes once all of send is written.
	didShutdown   bool

	expect   []byte // what the peer will send.
	recv     bytes.Buffer
	reading  bool
	eof      bool
	readErr  tcpip.Error
	writeErr tcpip.Error
	closed   bool
}

func (a *simApp) io(sm *sim) {
	if a.ep == nil || a.closed {
		return
	}
	for a.sent < len(a.send) && a.writeErr == nil {
		n, err := a.ep.Write(bytes.NewReader(a.send[a.sent:]), tcpip.WriteOptions{})
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				a.writeErr = err
				sm.logf("%s write error: %v", a.name, err)
			}
			break
		}
		a.sent += int(n)
	}
	if a.shutdownWrite && !a.didShutdown && a.sent == len(a.send) && a.writeErr == nil {
		a.didShutdown = true
		sm.logf("%s shutdown(write)", a.name)
		if err := a.ep.Shutdown(tcpip.ShutdownWrite); err != nil {
			sm.logf("%s shutdown error: %v", a.name, err)
		}
	}
	for a.reading && !a.eof && a.readErr == nil {
		before := a.recv.Len()
		_, err := a.ep.Read(&a.recv, tcpip.ReadOptions{})
		if err != nil {
			switch err.(type) {
			case *tcpip.ErrWouldBlock:
			case *tcpip.ErrClosedForReceive:
				a.eof = true
				sm.logf("%s read EOF after %d bytes", a.name, a.recv.Len())
			default:
				a.readErr = err
				sm.logf("%s read error: %v", a.name, err)
			}
			break
		}
		if a.recv.Len() == before {
			break
		}
		a.checkPrefix(sm)
	}
}

func (a *simApp) checkPrefix(sm *sim) {
	got := a.recv.Bytes()
	if len(got) > len(a.expect) {
		sm.failf("%s received %d bytes, more than the %d sent by the peer", a.name, len(got), len(a.expect))
		return
	}
	if !bytes.Equal(got, a.expect[:len(got)]) {
		i := 0
		for i < len(got) && got[i] == a.expect[i] {
			i++
		}
		sm.failf("%s received stream diverges from sent stream at offset %d", a.name, i)
	}
}

func (a *simApp) close(sm *sim) {
	if a.ep != nil && !a.closed {
		sm.logf("%s close()", a.name)
		a.ep.Close()
		a.closed = true
	}
}

func simPayload(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	r.Read(b)
	return b
}

// establish creates a listener on B and connects A to it. It returns the two
// apps, or nil if the handshake did not complete (which is only allowed when
// the client gave up).
func (sm *sim) establish(limit time.Duration, configure func(a, b *Endpoint)) (*simApp, *simApp, bool) {
	var wqL, wqC waiter.Queue
	lep, err := sm.hosts[1].s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wqL)
	if err != nil {
		sm.t.Fatalf("NewEndpoint: %s", err)
	}
	listener := lep.(*Endpoint)
	if err := listener.Bind(tcpip.FullAddress{Port: simPort}); err != nil {
		sm.t.Fatalf("Bind: %s", err)
	}
	if configure != nil {
		configure(nil, listener)
	}
	if err := listener.Listen(10); err != nil {
		sm.t.Fatalf("Listen: %s", err)
	}
	sm.track("B-listener", listener)

	cep, err := sm.hosts[0].s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wqC)
	if err != nil {
		sm.t.Fatalf("NewEndpoint: %s", err)
	}
	client := cep.(*Endpoint)
	sm.track("A", client)
	if configure != nil {
		configure(client, nil)
	}
	if err := client.Connect(tcpip.FullAddress{Addr: simAddrB, Port: simPort}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			sm.t.Fatalf("Connect: %s", err)
		}
	}
	a := &simApp{name: "A", ep: client}
	b := &simApp{name: "B"}
	var server *Endpoint
	var clientEstablished time.Time
	ok := sm.runUntil(limit, nil, func() bool {
		if server == nil {
			nep, _, err := listener.Accept(nil)
			if err == nil {
				server = nep.(*Endpoint)
				sm.track("B", server)
				if configure != nil {
					configure(nil, server)
				}
			}
		}
		st := client.EndpointState()
		if st == StateError || st == StateClose {
			return true
		}
		if st != StateEstablished {
			return false
		}
		if server != nil {
			return true
		}
		// The client can be established while the server gives up on its
		// SYN-RECEIVED connection because every final ACK and SYN-ACK
		// retransmission was lost. That half-open outcome is legal.
		if clientEstablished == (time.Time{}) {
			clientEstablished = sm.clock.Now()
		}
		return sm.clock.Now().Sub(clientEstablished) > 5*time.Minute
	})
	// The listener is no longer needed.
	listener.Close()
	delete(sm.tracked, listener)
	if !ok {
		sm.failf("handshake neither completed nor failed within %v (client state %v)", limit, client.EndpointState())
		return a, b, false
	}
	if server == nil {
		// The client gave up, or the server did (half-open); both are
		// legitimate outcomes under loss.
		sm.logf("handshake failed: client state %v, error %v", client.EndpointState(), client.LastError())
		return a, b, false
	}
	b.ep = server
	return a, b, true
}

// waitTornDown checks the liveness property that every endpoint eventually
// reaches CLOSED/error and the stacks release them.
func (sm *sim) waitTornDown(limit time.Duration, apps ...*simApp) {
	ok := sm.runUntil(limit, apps, func() bool {
		for ep := range sm.tracked {
			if st := ep.EndpointState(); st != StateClose && st != StateError {
				return false
			}
		}
		for _, h := range sm.hosts {
			if len(h.s.RegisteredEndpoints()) != 0 {
				return false
			}
		}
		return true
	})
	if !ok {
		var desc []string
		for ep, o := range sm.tracked {
			desc = append(desc, fmt.Sprintf("%s=%v", o.who, ep.EndpointState()))
		}
		for _, h := range sm.hosts {
			for _, te := range h.s.RegisteredEndpoints() {
				ep := te.(*Endpoint)
				desc = append(desc, fmt.Sprintf("%s-registered(%d->%d)=%v", h.name, ep.ID.Local.Port(), ep.ID.Remote.Port(), ep.EndpointState()))
			}
		}
		sm.failf("endpoints not torn down within %v: %s", limit, strings.Join(desc, " "))
	}
}

func isErr[T tcpip.Error](err tcpip.Error) bool {
	_, ok := err.(T)
	return ok
}

// simScenario runs one scenario against sm. Failures are recorded with
// sm.failf.
type simScenario struct {
	name string
	run  func(sm *sim)
	// faults picks the fault model for a seed; nil means randomFaults.
	faults func(r *rand.Rand) simFaults
}

// transfer runs a one- or two-way transfer followed by an orderly close.
func scenarioTransfer(bidir bool, simultaneousClose bool) func(sm *sim) {
	return func(sm *sim) {
		a, b, ok := sm.establish(10*time.Minute, nil)
		if !ok {
			return
		}
		na := 1 + sm.rng.Intn(256<<10)
		a.send = simPayload(sm.rng, na)
		b.expect = a.send
		if bidir {
			nb := 1 + sm.rng.Intn(256<<10)
			b.send = simPayload(sm.rng, nb)
			a.expect = b.send
		}
		a.reading, b.reading = true, true
		if simultaneousClose {
			// Both sides call Close() in the same instant once all data
			// has been received.
			if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool {
				return b.recv.Len() == len(b.expect) && a.recv.Len() == len(a.expect) && a.sent == len(a.send) && b.sent == len(b.send)
			}) {
				sm.failf("transfer did not complete: A sent %d/%d, B got %d; B sent %d/%d, A got %d",
					a.sent, len(a.send), b.recv.Len(), b.sent, len(b.send), a.recv.Len())
				return
			}
			a.close(sm)
			b.close(sm)
			sm.waitTornDown(10*time.Minute, a, b)
			return
		}
		a.shutdownWrite, b.shutdownWrite = true, true
		if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool {
			return (a.eof || a.readErr != nil) && (b.eof || b.readErr != nil)
		}) {
			sm.failf("transfer did not reach EOF on both sides: A sent %d/%d, B got %d eof=%v; B sent %d/%d, A got %d eof=%v",
				a.sent, len(a.send), b.recv.Len(), b.eof, b.sent, len(b.send), a.recv.Len(), a.eof)
			return
		}
		for _, x := range []*simApp{a, b} {
			if x.readErr != nil || x.writeErr != nil {
				sm.failf("%s saw an error on a clean transfer: read=%v write=%v", x.name, x.readErr, x.writeErr)
			}
			if x.recv.Len() != len(x.expect) {
				sm.failf("%s got EOF after %d bytes, want %d", x.name, x.recv.Len(), len(x.expect))
			}
		}
		a.close(sm)
		b.close(sm)
		sm.waitTornDown(10*time.Minute, a, b)
	}
}

// scenarioRST: A streams data, B aborts with SO_LINGER{on,0} after reading
// some of it. A must eventually observe an error rather than hang.
func scenarioRST(sm *sim) {
	a, b, ok := sm.establish(10*time.Minute, nil)
	if !ok {
		return
	}
	a.send = simPayload(sm.rng, 2<<20)
	b.expect = a.send
	a.reading, b.reading = true, true
	k := 1 + sm.rng.Intn(64<<10)
	if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool { return b.recv.Len() >= k }) {
		sm.failf("B never received %d bytes (got %d)", k, b.recv.Len())
		return
	}
	b.ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true, Timeout: 0})
	b.close(sm)
	if !sm.runUntil(2*time.Hour, []*simApp{a}, func() bool { return a.writeErr != nil || a.readErr != nil }) {
		sm.failf("A never observed the reset (state %v, sent %d)", a.ep.EndpointState(), a.sent)
		return
	}
	for _, err := range []tcpip.Error{a.writeErr, a.readErr} {
		if err != nil && !isErr[*tcpip.ErrConnectionReset](err) && !isErr[*tcpip.ErrTimeout](err) && !isErr[*tcpip.ErrConnectionAborted](err) {
			sm.failf("A got unexpected error after peer reset: %v", err)
		}
	}
	a.close(sm)
	sm.waitTornDown(10*time.Minute, a)
}

// scenarioZeroWindow: B has a small receive buffer and stops reading while A
// sends far more than fits; after a long pause B resumes. The transfer must
// complete even if window updates are lost (persist timer/window probes).
func scenarioZeroWindow(sm *sim) {
	a, b, ok := sm.establish(10*time.Minute, func(ca, cb *Endpoint) {
		if cb != nil {
			cb.SocketOptions().SetReceiveBufferSize(MinBufferSize, true)
		}
		if ca != nil {
			ca.SocketOptions().SetReceiveBufferSize(MinBufferSize, true)
		}
	})
	if !ok {
		return
	}
	a.send = simPayload(sm.rng, 64<<10+sm.rng.Intn(64<<10))
	b.expect = a.send
	a.shutdownWrite = true
	a.reading = true
	// Let A fill the window and the buffers.
	sm.runUntil(time.Duration(1+sm.rng.Intn(60))*time.Second, []*simApp{a, b}, func() bool { return false })
	b.reading = true
	if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool { return b.eof || b.readErr != nil }) {
		sm.failf("zero-window transfer stalled: A sent %d/%d, B got %d (A state %v)", a.sent, len(a.send), b.recv.Len(), a.ep.EndpointState())
		return
	}
	if b.recv.Len() != len(b.expect) || b.readErr != nil {
		sm.failf("B got %d/%d bytes, err %v", b.recv.Len(), len(b.expect), b.readErr)
	}
	b.close(sm)
	sm.runUntil(10*time.Minute, []*simApp{a, b}, func() bool { return a.eof || a.readErr != nil })
	a.close(sm)
	sm.waitTornDown(10*time.Minute, a, b)
}

// scenarioKeepalive: after establishment the network black-holes everything.
// A has keepalives enabled and must time out the connection.
func scenarioKeepalive(sm *sim) {
	const (
		idle     = 10 * time.Second
		interval = 2 * time.Second
		count    = 3
	)
	enable := func(ep *Endpoint) {
		i := tcpip.KeepaliveIdleOption(idle)
		ep.SetSockOpt(&i)
		iv := tcpip.KeepaliveIntervalOption(interval)
		ep.SetSockOpt(&iv)
		ep.SetSockOptInt(tcpip.KeepaliveCountOption, count)
		ep.SocketOptions().SetKeepAlive(true)
	}
	// Odd seeds enable keepalive before connect(), even seeds after the
	// connection is established.
	before := sm.seed%2 == 1
	sm.logf("keepalive enabled before connect: %v", before)
	a, b, ok := sm.establish(10*time.Minute, func(ca, _ *Endpoint) {
		if ca != nil && before {
			enable(ca)
		}
	})
	if !ok {
		return
	}
	if !before {
		enable(a.ep)
	}
	a.reading, b.reading = true, true
	// Drain whatever is in flight, then cut the wire.
	sm.runUntil(time.Second, []*simApp{a, b}, func() bool { return false })
	sm.blackhole = [2]bool{true, true}
	start := sm.clock.Now()
	if !sm.runUntil(10*time.Minute, []*simApp{a}, func() bool {
		return a.ep.EndpointState() == StateError || a.readErr != nil
	}) {
		sm.failf("keepalive never timed out the connection (state %v)", a.ep.EndpointState())
		return
	}
	took := sm.clock.Now().Sub(start)
	if bound := idle + count*interval + 2*time.Second; took > bound {
		sm.failf("keepalive timeout took %v, want <= %v", took, bound)
	}
	if err := a.ep.LastError(); a.readErr == nil && err != nil && !isErr[*tcpip.ErrTimeout](err) {
		sm.failf("keepalive failure reported %v, want timeout", err)
	}
	a.close(sm)
	// B never learns about it; abort it so the stacks can be checked.
	b.ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true, Timeout: 0})
	b.close(sm)
	sm.waitTornDown(10*time.Minute, a, b)
}

// scenarioBlackholeTransfer: the network disappears mid-transfer. The sender
// must give up eventually (bounded retransmissions), not retransmit forever.
func scenarioBlackholeTransfer(sm *sim) {
	a, b, ok := sm.establish(10*time.Minute, func(ca, _ *Endpoint) {
		if ca != nil {
			ut := tcpip.TCPUserTimeoutOption(30 * time.Second)
			if sm.rng.Intn(2) == 0 {
				ca.SetSockOpt(&ut)
			}
		}
	})
	if !ok {
		return
	}
	a.send = simPayload(sm.rng, 1<<20)
	b.expect = a.send
	a.reading, b.reading = true, true
	k := 1 + sm.rng.Intn(128<<10)
	if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool { return b.recv.Len() >= k }) {
		sm.failf("B never received %d bytes", k)
		return
	}
	sm.blackhole = [2]bool{true, true}
	sm.logf("network black-holed")
	if !sm.runUntil(60*time.Minute, []*simApp{a}, func() bool {
		return a.ep.EndpointState() == StateError || a.writeErr != nil || a.readErr != nil
	}) {
		sm.failf("sender kept retransmitting into a black hole for an hour (state %v)", a.ep.EndpointState())
		return
	}
	a.close(sm)
	b.ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true, Timeout: 0})
	b.close(sm)
	sm.waitTornDown(10*time.Minute, a, b)
}

// scenarioHalfClose: A sends and shuts down writes; B keeps sending for a
// long time after reading EOF, and A must still receive all of it.
func scenarioHalfClose(sm *sim) {
	a, b, ok := sm.establish(10*time.Minute, nil)
	if !ok {
		return
	}
	a.send = simPayload(sm.rng, 1+sm.rng.Intn(16<<10))
	b.expect = a.send
	a.shutdownWrite = true
	a.reading, b.reading = true, true
	if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool { return b.eof || b.readErr != nil }) {
		sm.failf("B never saw EOF (got %d/%d)", b.recv.Len(), len(b.expect))
		return
	}
	// Now B sends in the half-closed connection.
	b.send = simPayload(sm.rng, 1+sm.rng.Intn(256<<10))
	a.expect = b.send
	b.shutdownWrite = true
	if !sm.runUntil(2*time.Hour, []*simApp{a, b}, func() bool { return a.eof || a.readErr != nil }) {
		sm.failf("A never saw EOF in half-closed connection (got %d/%d, A state %v, B state %v)", a.recv.Len(), len(a.expect), a.ep.EndpointState(), b.ep.EndpointState())
		return
	}
	if a.recv.Len() != len(a.expect) || a.readErr != nil {
		sm.failf("A got %d/%d bytes, err %v", a.recv.Len(), len(a.expect), a.readErr)
	}
	a.close(sm)
	b.close(sm)
	sm.waitTornDown(10*time.Minute, a, b)
}

// scenarioHandshake: only a handshake under heavy loss. It must either
// complete or fail with a timeout in bounded time.
func scenarioHandshake(sm *sim) {
	a, b, ok := sm.establish(20*time.Minute, nil)
	if ok {
		a.close(sm)
		b.close(sm)
	} else if a.ep != nil {
		a.close(sm)
	}
	// Under heavy loss the FIN exchange can take up to the full
	// retransmission budget (TCPMaxRetries with backoff to MaxRTO).
	sm.waitTornDown(time.Hour, a, b)
}

func heavyLoss(r *rand.Rand) simFaults {
	f := randomFaults(r)
	f.drop = 0.3 + r.Float64()*0.5
	return f
}

var simScenarios = []simScenario{
	{name: "bulk", run: scenarioTransfer(false, false)},
	{name: "bidir", run: scenarioTransfer(true, false)},
	{name: "simclose", run: scenarioTransfer(true, true)},
	{name: "halfclose", run: scenarioHalfClose},
	{name: "rst", run: scenarioRST},
	{name: "zerowindow", run: scenarioZeroWindow},
	{name: "keepalive", run: scenarioKeepalive},
	{name: "blackhole", run: scenarioBlackholeTransfer},
	{name: "handshake-heavyloss", run: scenarioHandshake, faults: heavyLoss},
}

// runSim runs one scenario with one seed and returns the failures.
func runSim(t testing.TB, sc simScenario, seed int64, override *simFaults) (*sim, []string) {
	fr := rand.New(rand.NewSource(seed ^ 0x5eed))
	var faults simFaults
	switch {
	case override != nil:
		faults = *override
	case sc.faults != nil:
		faults = sc.faults(fr)
	default:
		faults = randomFaults(fr)
	}
	if os.Getenv("SIM_VERBOSE") != "" {
		fmt.Fprintf(os.Stderr, "sim: scenario=%s seed=%d %s\n", sc.name, seed, faults)
	}
	sm := newSim(t, sc.name, seed, faults)
	defer sm.close()
	sc.run(sm)
	return sm, sm.failures
}

// shrinkFaults tries to remove fault kinds while preserving the failure, to
// report the smallest fault model that reproduces it.
func shrinkFaults(t testing.TB, sc simScenario, seed int64, f simFaults) simFaults {
	try := func(c simFaults) bool {
		_, fails := runSim(t, sc, seed, &c)
		return len(fails) > 0
	}
	for _, mut := range []func(*simFaults){
		func(c *simFaults) { c.corrupt = 0 },
		func(c *simFaults) { c.dup = 0 },
		func(c *simFaults) { c.jitter = 0 },
		func(c *simFaults) { c.drop = 0 },
	} {
		c := f
		mut(&c)
		if c != f && try(c) {
			f = c
		}
	}
	return f
}

func TestSimulation(t *testing.T) {
	for _, sc := range simScenarios {
		if *simOnly != "" && !strings.Contains(sc.name, *simOnly) {
			continue
		}
		t.Run(sc.name, func(t *testing.T) {
			first, last := int64(1), int64(*simSeeds)
			if *simSeed >= 0 {
				first, last = *simSeed, *simSeed
			}
			failed := 0
			var tot struct{ sent, dropped, duped, corrupted, delivered int }
			var simTime time.Duration
			for seed := first; seed <= last; seed++ {
				sm, fails := runSim(t, sc, seed, nil)
				tot.sent += sm.stats.sent
				tot.dropped += sm.stats.dropped
				tot.duped += sm.stats.duped
				tot.corrupted += sm.stats.corrupted
				tot.delivered += sm.stats.delivered
				simTime += sm.now()
				if *simTrace {
					t.Logf("seed %d trace:\n%s", seed, strings.Join(sm.trace, "\n"))
				}
				if len(fails) == 0 {
					continue
				}
				failed++
				min := shrinkFaults(t, sc, seed, sm.faults)
				t.Errorf("scenario %s seed %d (%s) failed:\n  %s\nminimal fault model still failing: %s\nrepro: go test ./pkg/tcpip/transport/tcp -run 'TestSimulation/%s$' -sim.seed=%d -sim.trace\nlast trace lines:\n%s",
					sc.name, seed, sm.faults, strings.Join(fails, "\n  "), min, sc.name, seed, lastLines(sm.trace, 40))
				if failed >= 3 {
					t.Fatalf("stopping after %d failing seeds", failed)
				}
			}
			t.Logf("%s: seeds %d..%d, %d failing; packets sent=%d dropped=%d duplicated=%d corrupted=%d delivered=%d; simulated time %v",
				sc.name, first, last, failed, tot.sent, tot.dropped, tot.duped, tot.corrupted, tot.delivered, simTime)
		})
	}
}

func lastLines(lines []string, n int) string {
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func simSRTT(ep *Endpoint) (time.Duration, bool) {
	ep.LockUser()
	defer ep.UnlockUser()
	if ep.snd == nil {
		return 0, false
	}
	ep.snd.rtt.Lock()
	defer ep.snd.rtt.Unlock()
	return ep.snd.rtt.TCPRTTState.SRTT, ep.snd.rtt.TCPRTTState.SRTTInited
}

// TestSimHandshakeRetransmitRTT checks that a lost SYN or SYN-ACK does not
// leak the retransmission timeout into the first RTT sample (RFC 6298
// section 3, Karn's algorithm; with timestamps every transmission carries its
// own TSval, RFC 7323 section 4).
func TestSimHandshakeRetransmitRTT(t *testing.T) {
	const delay = 10 * time.Millisecond
	for _, tc := range []struct {
		name string
		// lose reports whether a packet from host from with the given
		// flags is the one to drop.
		lose func(from int, flags header.TCPFlags) bool
		// side selects the endpoint whose SRTT is checked: 0 = client,
		// 1 = server.
		side int
	}{
		{"lost-SYN", func(from int, f header.TCPFlags) bool { return from == 0 && f == header.TCPFlagSyn }, 0},
		{"lost-SYNACK", func(from int, f header.TCPFlags) bool { return from == 1 && f == header.TCPFlagSyn|header.TCPFlagAck }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm := newSim(t, tc.name, 1, simFaults{minDelay: delay})
			defer sm.close()
			dropped := false
			sm.filter = func(from int, b []byte) bool {
				if dropped {
					return false
				}
				tcp := header.TCP(header.IPv4(b).Payload())
				if tc.lose(from, tcp.Flags()) {
					dropped = true
					return true
				}
				return false
			}
			a, b, ok := sm.establish(time.Minute, nil)
			if !ok {
				t.Fatalf("handshake failed: %v", sm.failures)
			}
			// Let the final ACK reach the server.
			sm.runUntil(time.Second, nil, func() bool { return false })
			if !dropped {
				t.Fatalf("no packet was dropped")
			}
			ep := a.ep
			if tc.side == 1 {
				ep = b.ep
			}
			srtt, inited := simSRTT(ep)
			t.Logf("SRTT after handshake = %v (inited=%v), path RTT = %v\n%s", srtt, inited, 2*delay, strings.Join(sm.trace, "\n"))
			if inited && srtt > 10*2*delay {
				t.Errorf("SRTT after a retransmitted handshake = %v, want about the path RTT %v: the sample includes the handshake retransmission timeout", srtt, 2*delay)
			}
		})
	}
}

// TestSimShrunkWindowRetransmit loses a full-sized segment and then receives
// a duplicate ACK advertising a window smaller than that segment (a shrunk
// window, or a window update reordered behind an older, smaller one). The
// sender must keep retransmitting until the data is delivered (RFC 1122
// 4.2.2.16: a sender MUST be robust against window shrinking).
func TestSimShrunkWindowRetransmit(t *testing.T) {
	sm := newSim(t, "shrink", 1, simFaults{minDelay: 10 * time.Millisecond})
	defer sm.close()
	a, b, ok := sm.establish(time.Minute, nil)
	if !ok {
		t.Fatalf("handshake failed: %v", sm.failures)
	}
	b.reading = true
	var lastAckFromB []byte
	dropData, dropped := false, false
	sm.filter = func(from int, pkt []byte) bool {
		tcp := header.TCP(header.IPv4(pkt).Payload())
		if from == 1 {
			lastAckFromB = append(lastAckFromB[:0], pkt...)
			return false
		}
		if dropData && !dropped && len(tcp) > int(tcp.DataOffset()) {
			dropped = true
			return true
		}
		return false
	}
	payload := simPayload(sm.rng, 2*1400)
	a.send = payload[:1400]
	b.expect = payload
	sm.runUntil(time.Second, []*simApp{a, b}, func() bool { return b.recv.Len() == 1400 })
	if b.recv.Len() != 1400 {
		t.Fatalf("first segment not delivered")
	}
	// Let B's ACK reach A.
	sm.runUntil(time.Second, []*simApp{a, b}, func() bool { return false })
	dropData = true
	a.send = payload
	sm.runUntil(time.Second, []*simApp{a, b}, func() bool { return dropped })
	if !dropped || lastAckFromB == nil {
		t.Fatalf("second segment not dropped")
	}

	// Replay B's last ACK with a window smaller than one segment.
	forged := append([]byte(nil), lastAckFromB...)
	ip := header.IPv4(forged)
	tcp := header.TCP(ip.Payload())
	a.ep.LockUser()
	scale := a.ep.snd.SndWndScale
	a.ep.UnlockUser()
	tcp.SetWindowSize(uint16(640 >> scale))
	tcp.SetChecksum(0)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcp)))
	tcp.SetChecksum(^checksum.Checksum(tcp, xsum))
	sm.logf("B->A forged %s", describePacket(forged))
	sm.nseq++
	heap.Push(&sm.pq, &simPacket{at: sm.clock.Now(), seq: sm.nseq, to: 0, data: forged})

	ok = sm.runUntil(10*time.Minute, []*simApp{a, b}, func() bool { return b.recv.Len() == len(b.expect) })
	if *simTrace {
		t.Logf("trace:\n%s", strings.Join(sm.trace, "\n"))
	}
	if !ok {
		t.Errorf("lost segment never retransmitted after the peer shrank its window: B got %d/%d bytes\n%s", b.recv.Len(), len(b.expect), lastLines(sm.trace, 30))
	}
}
