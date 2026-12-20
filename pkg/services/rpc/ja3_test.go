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

package rpc

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/google/uuid"

	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
)

func TestJA3RejectsMalformedCommandBeforeQueuing(t *testing.T) {
	t.Chdir(t.TempDir())
	previousService := service
	service = &Service{rpcServer: newServer()}
	t.Cleanup(func() { service = previousService })
	id := uuid.New()
	a, err := agents.NewAgent(id, []byte("test"), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := service.rpcServer.agentService.Add(a); err != nil {
		t.Fatal(err)
	}
	tests := [][]string{
		{"ja3", "not-a-ja3"},
		{"ja3", "771,49195,0-9999,23,0"},
		{"ja3", "771,49195,0-10-11,23,0", "-1"},
		{"ja3", "771,49195,0-10-11,23,0", "two"},
		{"ja3", "771,49195,0-10-11,23,0", "+1"},
		{"ja3", "771,49195,0-10-11,23,0", ""},
		{"ja3", "771,49195,0-10-11,23,0", "1", "extra"},
	}
	for _, args := range tests {
		before := len(service.rpcServer.jobService.GetAll())
		if _, err := service.rpcServer.JA3(context.Background(), &pb.AgentCMD{ID: id.String(), Arguments: args}); err == nil {
			t.Errorf("JA3 accepted malformed arguments %q", args)
		}
		if after := len(service.rpcServer.jobService.GetAll()); after != before {
			t.Errorf("JA3 queued malformed arguments %q", args)
		}
	}
	valid := []struct {
		args []string
		want []string
	}{
		{[]string{"771,49195,0-10-11,23,0"}, []string{"771,49195,0-10-11,23,0"}},
		{[]string{"ja3", "771,49195,0-10-11,23,0"}, []string{"771,49195,0-10-11,23,0"}},
		{[]string{"ja3", "771,49195,0-10-11,23,0", "0"}, []string{"771,49195,0-10-11,23,0", "0"}},
		{[]string{"ja3", "''"}, []string{""}},
	}
	for _, tc := range valid {
		if _, err := service.rpcServer.JA3(context.Background(), &pb.AgentCMD{ID: id.String(), Arguments: tc.args}); err != nil {
			t.Fatalf("JA3 rejected valid arguments %q: %v", tc.args, err)
		}
		queued, err := service.rpcServer.jobService.Get(id)
		if err != nil || len(queued) != 1 {
			t.Fatalf("JA3 queued %d jobs for %q: %v", len(queued), tc.args, err)
		}
		cmd, ok := queued[0].Payload.(jobs.Command)
		if !ok || cmd.Command != "ja3" || !reflect.DeepEqual(cmd.Args, tc.want) {
			t.Errorf("JA3 job for %q = %#v, want command ja3 and args %q", tc.args, queued[0].Payload, tc.want)
		}
	}
}
