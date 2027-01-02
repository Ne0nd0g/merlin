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

package agent

import (
	"reflect"
	"testing"
	"time"

	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/google/uuid"
)

// TestSecurityAgentInfoRejectsUnsafePaddingBeforeMutation verifies that invalid padding leaves
// callback state unchanged.
func TestSecurityAgentInfoRejectsUnsafePaddingBeforeMutation(t *testing.T) {
	t.Chdir(t.TempDir())
	s := NewAgentService()
	id := uuid.New()
	a, err := agents.NewAgent(id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Add(a); err != nil {
		t.Fatal(err)
	}
	before, _ := s.Agent(id)
	for _, padding := range []int{-1, 1048577, 2147483647} {
		if err := s.UpdateAgentInfo(id, messages.AgentInfo{PaddingMax: padding, Build: "must-not-change"}); err == nil {
			t.Error("unsafe padding metadata accepted")
		}
		after, _ := s.Agent(id)
		if !reflect.DeepEqual(after.Comms(), before.Comms()) || !reflect.DeepEqual(after.Build(), before.Build()) {
			t.Error("rejected metadata partially mutated Agent state")
		}
	}
	for _, padding := range []int{0, 4096, 1048576} {
		if err := s.UpdateAgentInfo(id, messages.AgentInfo{PaddingMax: padding}); err != nil {
			t.Error("valid metadata rejected", err)
		}
	}
}
