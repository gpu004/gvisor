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
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fdchannel"
	"gvisor.dev/gvisor/pkg/flipcall"
	"gvisor.dev/gvisor/pkg/unet"
)

// deadServerEPs keeps the server Endpoints created by dyingChannelHandler
// alive (and unserviced) for the duration of the test.
var deadServerEPs []*flipcall.Endpoint

// dyingChannelHandler behaves like ChannelHandler, but models a server that
// dies right after replying: the server Endpoint never calls RecvFirst and is
// never shut down (as after SIGKILL), and the main socket is then shut down.
func dyingChannelHandler(c *Connection, comm Communicator, payloadLen uint32) (uint32, error) {
	desc, err := c.channelAlloc.Allocate(flipcall.PacketHeaderBytes + int(chanHeaderLen+c.maxMessageSize))
	if err != nil {
		return 0, err
	}
	ep, err := flipcall.NewEndpoint(flipcall.ServerSide, desc)
	if err != nil {
		return 0, err
	}
	deadServerEPs = append(deadServerEPs, ep)
	fdSocks, err := fdchannel.NewConnectedSockets()
	if err != nil {
		return 0, err
	}
	unix.Close(fdSocks[0])
	clientDataFD, err := unix.Dup(desc.FD)
	if err != nil {
		return 0, err
	}
	comm.DonateFD(clientDataFD)
	comm.DonateFD(fdSocks[1])
	resp := ChannelResp{dataOffset: desc.Offset, dataLength: uint64(desc.Length)}
	respLen := uint32(resp.SizeBytes())
	resp.MarshalUnsafe(comm.PayloadBuf(respLen))
	go func() {
		time.Sleep(100 * time.Millisecond)
		c.sockComm.shutdown() // The client's watchdog sees POLLHUP.
	}()
	return respLen, nil
}

// TestStartChannelsServerDiesDuringConnect checks that Client.StartChannels
// returns when the server dies after answering the Channel RPC but before
// servicing the channel.
func TestStartChannelsServerDiesDuringConnect(t *testing.T) {
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	h := handlers
	h[Channel] = dyingChannelHandler
	s := NewServer()
	s.SetHandlers(h[:])
	conn, err := s.CreateConnection(serverSock, "/", ConnectionOpts{}, &raceConnImpl{})
	if err != nil {
		t.Fatalf("CreateConnection: %v", err)
	}
	s.StartConnection(conn)
	c, _, _, err := NewClient(clientSock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- c.StartChannels() }()
	select {
	case err := <-done:
		t.Logf("StartChannels returned %v", err)
	case <-time.After(10 * time.Second):
		t.Fatalf("StartChannels still blocked 10s after the server died (client watchdog has fired; flipcall.Endpoint.Connect has no timeout and is not shut down)")
	}
}
