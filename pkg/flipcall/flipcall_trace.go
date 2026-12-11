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

// traceEvent identifies a step of the control protocol reported to the trace
// hook (see flipcall_trace_on.go). Without the flipcall_trace build tag, the
// hook is an empty function and tracing has no cost.
type traceEvent uint8

const (
	traceOpConnect traceEvent = iota
	traceOpRecvFirst
	traceOpSendRecv
	traceOpSendLast
	traceEnter       // value: ctrl.state after Add(epsBlocked)
	traceWriteData   // value: datagram length written
	traceReadData    // value: datagram length read
	traceCAS         // value: 1 if the CAS succeeded
	traceCASFailLoad // value: connection state loaded
	traceWake1
	traceWaitLoad  // value: connection state loaded
	traceWaitChkSD // value: 1 if shut down locally
	traceWaitSleep // value: errno returned by FUTEX_WAIT
	traceExit      // value: ctrl.state after Add(-epsBlocked)
	traceSCSwap    // value: previous connection state
	traceSCWake1
	traceSDSwapFlag // value: previous ep.shutdown
	traceSDAdd      // value: ctrl.state after Add(epsShutdown)
	traceSDWakeAll
	traceSDLoadCtrl // value: ctrl.state loaded
	traceEnterFail
)

func boolToUint32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}
