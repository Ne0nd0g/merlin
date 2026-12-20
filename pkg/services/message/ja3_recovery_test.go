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
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin.  If not, see <http://www.gnu.org/licenses/>.
*/

package message

import (
	"reflect"
	"testing"
	"time"

	"github.com/Ne0nd0g/merlin-message"
	"github.com/google/uuid"

	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
)

func TestJA3RecoveryCheckinUpdatesOnlyAuthenticatedAgent(t *testing.T) {
	t.Chdir(t.TempDir())
	as := agent.NewAgentService()
	id := uuid.New()
	a, err := agents.NewAgent(id, []byte("test"), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Add(a); err != nil {
		t.Fatal(err)
	}
	before := agents.Comms{JA3: "771,49195,0-10-11,23,0", Proto: "https", Retry: 4, Wait: "3s", Skew: 200}
	if err := as.UpdateComms(id, before); err != nil {
		t.Fatal(err)
	}
	s := &Service{agentService: as, clientMsgRepo: withClientMessageMemoryRepository()}
	notices := len(s.clientMsgRepo.GetAll())
	recovery := messages.Base{ID: id, Type: messages.CHECKIN, Payload: messages.AgentInfo{}}
	if err := s.handleCheckinUpdate(id, recovery); err == nil {
		t.Fatal("accepted an unauthenticated recovery check-in")
	}
	if err := as.UpdateAuthenticated(id, true); err != nil {
		t.Fatal(err)
	}
	if err := s.handleCheckinUpdate(uuid.New(), recovery); err == nil {
		t.Fatal("accepted a recovery check-in for a foreign agent")
	}
	for _, bad := range []any{"reset", messages.AgentInfo{JA3: before.JA3}, messages.AgentInfo{MaxRetry: 0, Proto: "https"}} {
		recovery.Payload = bad
		if err := s.handleCheckinUpdate(id, recovery); err == nil {
			t.Errorf("accepted malformed recovery payload %T: %#v", bad, bad)
		}
	}
	if err := s.handleCheckinUpdate(id, messages.Base{ID: id, Type: messages.CHECKIN}); err != nil {
		t.Fatalf("rejected a legacy empty check-in: %v", err)
	}
	recovery.Payload = messages.AgentInfo{}
	if err := s.handleCheckinUpdate(id, recovery); err != nil {
		t.Fatal(err)
	}
	updated, err := as.Agent(id)
	if err != nil {
		t.Fatal(err)
	}
	want := before
	want.JA3 = ""
	if !reflect.DeepEqual(updated.Comms(), want) {
		t.Fatalf("recovery changed other comms settings: got %#v, want %#v", updated.Comms(), want)
	}
	if got := len(s.clientMsgRepo.GetAll()); got != notices+1 {
		t.Fatalf("got %d notices after recovery, want %d", got-notices, 1)
	}
	if err := s.handleCheckinUpdate(id, recovery); err != nil {
		t.Fatal(err)
	}
	if got := len(s.clientMsgRepo.GetAll()); got != notices+1 {
		t.Fatalf("duplicate recovery added another notice: got %d", got-notices)
	}
}
