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
	"testing"

	"gvisor.dev/gvisor/pkg/flipcall"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/unet"
)

const smallWindowEchoMsgID = Channel + 1

// smallWindowChannelHandler is like ChannelHandler, but offers a packet
// window that is too small for the connection's maximum message size.
func smallWindowChannelHandler(c *Connection, comm Communicator, payloadLen uint32) (uint32, error) {
	saved := c.maxMessageSize
	c.maxMessageSize = hostarch.PageSize - flipcall.PacketHeaderBytes - chanHeaderLen
	defer func() { c.maxMessageSize = saved }()
	return ChannelHandler(c, comm, payloadLen)
}

func smallWindowEchoHandler(c *Connection, comm Communicator, payloadLen uint32) (uint32, error) {
	return 0, nil
}

type smallWindowConnImpl struct{ raceConnImpl }

func (*smallWindowConnImpl) SupportedMessages() []MID {
	return []MID{Mount, Channel, smallWindowEchoMsgID}
}

// TestChannelSmallerThanMaxMessageSize checks that a request of up to the
// maximum message size does not panic in the client when the server offers
// a channel whose packet window cannot hold it.
func TestChannelSmallerThanMaxMessageSize(t *testing.T) {
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	var h [smallWindowEchoMsgID + 1]RPCHandler
	copy(h[:], handlers[:])
	h[Channel] = smallWindowChannelHandler
	h[smallWindowEchoMsgID] = smallWindowEchoHandler
	s := NewServer()
	s.SetHandlers(h[:])
	conn, err := s.CreateConnection(serverSock, "/", ConnectionOpts{}, &smallWindowConnImpl{})
	if err != nil {
		t.Fatalf("CreateConnection: %v", err)
	}
	s.StartConnection(conn)
	c, _, _, err := NewClient(clientSock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() {
		c.Close()
		s.Wait()
		s.Destroy()
	}()
	c.StartChannels()
	payloadLen := uint32(2 * hostarch.PageSize)
	if payloadLen > c.maxMessageSize {
		t.Fatalf("test needs maxMessageSize >= %d, got %d", payloadLen, c.maxMessageSize)
	}
	var panicked string
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = fmt.Sprint(r)
			}
		}()
		c.SndRcvMessage(smallWindowEchoMsgID, payloadLen, func(b []byte) []byte { return b[len(b):] }, func(b []byte) ([]byte, bool) { return b, true }, nil, func() string { return "" }, func() string { return "" })
	}()
	if panicked != "" {
		t.Errorf("SndRcvMessage with payload %d <= maxMessageSize %d panicked: %s", payloadLen, c.maxMessageSize, panicked)
	}
}
