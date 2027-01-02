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

package job

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	wire "github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	info "github.com/Ne0nd0g/merlin/v2/pkg/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
	"github.com/google/uuid"
)

// TestSecurityOrdinaryResultsRequireTokenOwnerAndOrigin verifies that invalid tokens and mismatched
// callbacks cannot publish or complete a job.
func TestSecurityOrdinaryResultsRequireTokenOwnerAndOrigin(t *testing.T) {
	t.Chdir(t.TempDir())
	s := NewJobService()
	as := agent.NewAgentService()
	ids := []uuid.UUID{uuid.New(), uuid.New()}
	for _, id := range ids {
		a, err := agents.NewAgent(id, nil, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err = as.Add(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ConfigureResults(filepath.Join(t.TempDir(), "results")); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"invalid-token", "wrong-owner", "wrong-origin", "canceled", "completed", "valid"} {
		t.Run(mode, func(t *testing.T) {
			task := &wire.Job{Type: wire.CONTROL, Payload: wire.Command{Command: "pwd"}}
			if _, err := s.AddJobChannel(ids[0], task, nil); err != nil {
				t.Fatal(err)
			}
			result := wire.Job{ID: task.ID, Token: task.Token, AgentID: ids[0], Type: wire.RESULT, Payload: wire.Results{Stdout: "verified fixture output"}}
			origin := ids[0]
			before, _ := s.jobRepo.GetInfo(task.ID)
			switch mode {
			case "invalid-token":
				result.Token = uuid.New()
			case "wrong-owner":
				result.AgentID = ids[1]
				origin = ids[1]
			case "wrong-origin":
				origin = ids[1]
			case "canceled":
				before.Cancel()
				if err := s.jobRepo.UpdateInfo(before); err != nil {
					t.Fatal(err)
				}
			case "completed":
				before.Complete()
				if err := s.jobRepo.UpdateInfo(before); err != nil {
					t.Fatal(err)
				}
			}
			notices := len(s.messageRepo.GetAll())
			paths := []string{filepath.Join("data", "agents", ids[0].String(), "log.txt"), filepath.Join("data", "agents", ids[1].String(), "log.txt")}
			logs := make([][]byte, len(paths))
			for i, p := range paths {
				logs[i], _ = os.ReadFile(p)
			}
			err := s.HandleAuthenticated(origin, []wire.Job{result})
			after, getErr := s.jobRepo.GetInfo(task.ID)
			if getErr != nil {
				t.Fatal(getErr)
			}
			if mode == "valid" {
				if err != nil || after.Status() != info.COMPLETE {
					t.Fatal("valid result rejected", err)
				}
				chunk, err := s.GetResult(task.ID, "stdout", 0, 0)
				if err != nil || string(chunk.Data) != "verified fixture output" {
					t.Fatal("valid output was not retained", err)
				}
				return
			}
			if err == nil {
				t.Error("unverified result accepted")
			}
			if after.Status() != before.Status() {
				t.Error("unverified result changed job state")
			}
			if len(s.messageRepo.GetAll()) != notices {
				t.Error("unverified output was published")
			}
			for i, p := range paths {
				got, _ := os.ReadFile(p)
				if string(got) != string(logs[i]) {
					t.Error("unverified output reached an Agent log")
				}
			}
		})
	}
}

// TestSecurityPaddingCommandsRejectUnsafeBounds verifies that invalid padding is rejected before a
// task is queued.
func TestSecurityPaddingCommandsRejectUnsafeBounds(t *testing.T) {
	t.Chdir(t.TempDir())
	s := NewJobService()
	id := uuid.New()
	a, err := agents.NewAgent(id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.agentService.Add(a); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"-1"}, {"1048577"}, {"2147483647"}, {"4096", "extra"}, {"not-a-number"}} {
		before := len(s.GetAll())
		if _, err := s.Add(id, "padding", args); err == nil {
			t.Error("unsafe padding command accepted")
		}
		if len(s.GetAll()) != before {
			t.Error("unsafe padding command queued")
		}
	}
	for _, value := range []string{"0", "4096", "1048576"} {
		if _, err := s.Add(id, "padding", []string{value}); err != nil {
			t.Error("valid padding command rejected", err)
		}
	}
}
