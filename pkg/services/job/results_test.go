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
	"strings"
	"testing"

	info "github.com/Ne0nd0g/merlin/v2/pkg/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/jobs/memory"
	"github.com/google/uuid"
)

// TestJobResultChunksAndStates verifies bounded output chunks and pending, complete, and missing
// result states.
func TestJobResultChunksAndStates(t *testing.T) {
	repository := memory.NewRepository()
	s := &Service{jobRepo: repository}
	if err := s.ConfigureResults(filepath.Join(t.TempDir(), "results")); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	job := info.NewInfo(id, "Command", "pwd")
	repository.Track(job)
	pending, err := s.GetResult(job.ID(), "stdout", 0, 0)
	if err != nil || pending.State != "pending" || pending.AgentID != id.String() {
		t.Fatalf("pending result: %+v, %v", pending, err)
	}
	large := strings.Repeat("x", 300<<10)
	s.retainResult(job.ID(), large, "stderr", "")
	job.Complete()
	if err := repository.UpdateInfo(job); err != nil {
		t.Fatal(err)
	}
	first, err := s.GetResult(job.ID(), "stdout", 0, 0)
	if err != nil || first.State != "complete" || first.Finished || len(first.Data) != 256<<10 || first.ReceivedUnix == 0 {
		t.Fatalf("first chunk: state=%s length=%d finished=%v error=%v", first.State, len(first.Data), first.Finished, err)
	}
	second, err := s.GetResult(job.ID(), "stdout", first.NextOffset, 0)
	if err != nil || !second.Finished || string(append(first.Data, second.Data...)) != large {
		t.Fatalf("second chunk failed: %+v, %v", second, err)
	}
	stderr, err := s.GetResult(job.ID(), "stderr", 0, 0)
	if err != nil || string(stderr.Data) != "stderr" || !stderr.Finished {
		t.Fatalf("stderr result: %+v, %v", stderr, err)
	}
	missing, err := s.GetResult("nonexistent-job", "stdout", 0, 0)
	if err != nil || missing.State != "missing" {
		t.Fatalf("missing result: %+v, %v", missing, err)
	}
}

// TestJobResultStorageFailureIsExplicit verifies that a spool write failure remains visible as an
// unavailable result.
func TestJobResultStorageFailureIsExplicit(t *testing.T) {
	repository := memory.NewRepository()
	s := &Service{jobRepo: repository}
	root := filepath.Join(t.TempDir(), "results")
	if err := s.ConfigureResults(root); err != nil {
		t.Fatal(err)
	}
	job := info.NewInfo(uuid.New(), "Command", "pwd")
	repository.Track(job)
	job.Complete()
	if err := repository.UpdateInfo(job); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	s.retainResult(job.ID(), "output", "", "")
	result, err := s.GetResult(job.ID(), "stdout", 0, 0)
	if err != nil || result.State != "unavailable" || result.UnavailableReason == "" {
		t.Fatalf("disk failure was not explicit: %+v, %v", result, err)
	}
}
