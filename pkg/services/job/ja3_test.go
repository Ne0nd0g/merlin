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

package job

import (
	"reflect"
	"testing"
	"time"

	"github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
	"github.com/google/uuid"
)

func TestJA3JobPreservesRollbackCount(t *testing.T) {
	t.Chdir(t.TempDir())
	id := uuid.New()
	a, err := agents.NewAgent(id, []byte("test"), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.NewAgentService().Add(a); err != nil {
		t.Fatal(err)
	}
	s := NewJobService()
	if _, err := s.Add(id, "ja3", []string{"ja3", "771,49195,0-10-11,23,0", "2"}); err != nil {
		t.Fatal(err)
	}
	queued, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 {
		t.Fatalf("got %d jobs, want 1", len(queued))
	}
	cmd, ok := queued[0].Payload.(jobs.Command)
	if !ok {
		t.Fatalf("got payload %T, want jobs.Command", queued[0].Payload)
	}
	if cmd.Command != "ja3" || !reflect.DeepEqual(cmd.Args, []string{"771,49195,0-10-11,23,0", "2"}) {
		t.Fatalf("queued JA3 command %#v lost signature or count", cmd)
	}
}

func TestJA3InfoResultStillRequiresJobToken(t *testing.T) {
	t.Chdir(t.TempDir())
	id := uuid.New()
	a, err := agents.NewAgent(id, []byte("test"), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	as := agent.NewAgentService()
	if err := as.Add(a); err != nil {
		t.Fatal(err)
	}
	before := agents.Comms{JA3: "771,49195,0-10-11,23,0", Retry: 3}
	if err := as.UpdateComms(id, before); err != nil {
		t.Fatal(err)
	}
	s := NewJobService()
	tasked := &jobs.Job{Type: jobs.CONTROL, Payload: jobs.Command{Command: "ja3", Args: []string{""}}}
	if _, err := s.AddJobChannel(id, tasked, []string{"ja3", ""}); err != nil {
		t.Fatal(err)
	}
	wrong := jobs.Job{ID: tasked.ID, AgentID: id, Token: uuid.New(), Type: jobs.AGENTINFO, Payload: messages.AgentInfo{JA3: ""}}
	if err := s.Handler([]jobs.Job{wrong}); err == nil {
		t.Fatal("accepted a JA3 AgentInfo result with an invalid job token")
	}
	got, err := as.Agent(id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Comms(), before) {
		t.Fatalf("invalid job token changed AgentInfo: got %#v", got.Comms())
	}
}
