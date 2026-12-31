/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2024 Russel Van Tuyl

Merlin is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
any later version.

Merlin is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin. If not, see <http://www.gnu.org/licenses/>.
*/

package rpc

import (
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/google/uuid"
	"testing"
	"time"
)

func routeAgent(t *testing.T, s *Server, protocol string) uuid.UUID {
	t.Helper()
	options, err := s.ls.DefaultOptions(protocol)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := s.ls.NewRestoredListener(options)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	a, err := agents.NewAgent(id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a.SetAuthenticated(true)
	a.UpdateBuild(agents.Build{TransferProtocol: jobs.TransferProtocol})
	if err = s.agentService.Add(a); err != nil {
		t.Fatal(err)
	}
	if err = s.agentService.UpdateListener(id, listener.ID()); err != nil {
		t.Fatal(err)
	}
	return id
}
func TestAdmissionBoundsActualListenerRoutes(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newServer()
	root := routeAgent(t, s, "HTTP")
	child := routeAgent(t, s, "TCP")
	leaf := routeAgent(t, s, "UDP")
	frame := jobs.Transfer{Protocol: jobs.TransferProtocol, TransferID: uuid.New(), Direction: jobs.Upload, Phase: jobs.TransferBegin, Source: "source", Destination: "destination", TotalSize: 1 << 30, ChunkSize: jobs.DefaultChunkSize}
	if err := s.checkTransferRoute(root, frame); err != nil {
		t.Fatal("default HTTP route rejected", err)
	}
	if err := s.checkTransferRoute(child, frame); err == nil {
		t.Fatal("unconnected peer admitted")
	}
	if err := s.agentService.Link(root, child); err != nil {
		t.Fatal(err)
	}
	if err := s.agentService.Link(child, leaf); err != nil {
		t.Fatal(err)
	}
	if err := s.checkTransferRoute(leaf, frame); err != nil {
		t.Fatal("nested default route rejected", err)
	}
	frame.ChunkSize = jobs.MaxChunkSize
	if err := s.checkTransferRoute(root, frame); err != nil {
		t.Fatal("maximum direct chunk rejected", err)
	}
	// All wrapping peers must advertise the bounded queue contract.
	if err := s.agentService.UpdateAgentInfo(child, messages.AgentInfo{}); err != nil {
		t.Fatal(err)
	}
	if err := s.checkTransferRoute(leaf, frame); err == nil {
		t.Fatal("old routing peer admitted")
	}
}
