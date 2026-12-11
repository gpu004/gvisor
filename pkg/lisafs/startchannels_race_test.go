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
	"fmt"
	"runtime"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/unet"
)

type raceControlFD struct {
	ControlFD
	ControlFDImpl
}

func (fd *raceControlFD) FD() *ControlFD { return &fd.ControlFD }
func (fd *raceControlFD) Close()         {}

type raceConnImpl struct{}

func (*raceConnImpl) Mount(c *Connection, mountNode *Node) (*ControlFD, Statx, int, error) {
	root := &raceControlFD{}
	mountNode.IncRef()
	root.Init(c, mountNode, linux.ModeDirectory, root)
	return root.FD(), Statx{Mode: uint16(linux.S_IFDIR)}, -1, nil
}

func (*raceConnImpl) SupportedMessages() []MID { return []MID{Mount, Channel} }
func (*raceConnImpl) MaxMessageSize() uint32   { return MaxMessageSize() }

// TestStartChannelsRacesWatchdog closes the client while StartChannels is
// running. Once Close has returned (the watchdog has shut down and destroyed
// all channels), no channel may be available for new RPCs.
func TestStartChannelsRacesWatchdog(t *testing.T) {
	destroyedAvail, liveAvail, undestroyed := 0, 0, 0
	rpcPanic := ""
	for i := 0; i < 1000; i++ {
		serverSock, clientSock, err := unet.SocketPair(false)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		s := NewServer()
		s.SetHandlers(handlers[:])
		conn, err := s.CreateConnection(serverSock, "/", ConnectionOpts{}, &raceConnImpl{})
		if err != nil {
			t.Fatalf("CreateConnection: %v", err)
		}
		s.StartConnection(conn)
		c, _, _, err := NewClient(clientSock)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		started := make(chan struct{})
		go func() {
			c.StartChannels()
			close(started)
		}()
		for j := 0; j < i%50; j++ {
			runtime.Gosched()
		}
		c.Close()
		<-started
		c.channelsMu.Lock()
		hasDestroyed := false
		for _, ch := range c.availableChannels {
			if ch.dead {
				hasDestroyed = true
				destroyedAvail++
			} else {
				liveAvail++
			}
		}
		for _, ch := range c.channels {
			if !ch.dead {
				undestroyed++
			}
		}
		c.channelsMu.Unlock()
		if hasDestroyed && rpcPanic == "" {
			// Make an RPC as the Sentry would after the watchdog fired.
			func() {
				defer func() {
					if r := recover(); r != nil {
						rpcPanic = fmt.Sprint(r)
					}
				}()
				c.createChannel()
			}()
		}
		s.Wait()
		s.Destroy()
	}
	if destroyedAvail+liveAvail+undestroyed != 0 {
		if rpcPanic != "" {
			t.Errorf("an RPC on a destroyed channel panicked: %s", rpcPanic)
		}
		t.Errorf("after Client.Close() returned and StartChannels finished: %d destroyed channel(s) still available, %d live channel(s) available, %d channel(s) never destroyed", destroyedAvail, liveAvail, undestroyed)
	}
}
