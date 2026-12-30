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

package memory

import (
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/google/uuid"
	"sync"
	"testing"
	"time"
)

// TestConcurrentAgentLookups covers RPC reads overlapping ordinary check-in
// updates to the same repository. It starts no listener or Agent process.
func TestConcurrentAgentLookups(t *testing.T) {
	t.Chdir(t.TempDir())
	id := uuid.New()
	agent, err := agents.NewAgent(id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	repo := &Repository{agents: map[uuid.UUID]agents.Agent{id: agent}}
	start := make(chan struct{})
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		<-start
		for i := 0; i < 10000; i++ {
			if err := repo.UpdateAlive(id, i%2 == 0); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer workers.Done()
		<-start
		for i := 0; i < 10000; i++ {
			if _, err := repo.Get(id); err != nil {
				t.Error(err)
				return
			}
			if !repo.Exists(id) {
				t.Error("Agent disappeared")
				return
			}
		}
	}()
	close(start)
	workers.Wait()
}
