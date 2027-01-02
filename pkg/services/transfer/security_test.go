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

package transfer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	wire "github.com/Ne0nd0g/merlin-message/jobs"
	engine "github.com/Ne0nd0g/merlin-message/transfer"
	info "github.com/Ne0nd0g/merlin/v2/pkg/jobs"
	"github.com/google/uuid"
)

// TestSecurityGeneratedArtifactCannotReplaceCallbackLog verifies that a generated log.txt transfer
// preserves the callback log inode, contents, and future appends.
func TestSecurityGeneratedArtifactCannotReplaceCallbackLog(t *testing.T) {
	s, id := fixtureService(t)
	original := info.NewInfo(id, wire.MODULE.String(), "minidump benign-test-producer")
	s.repo.Track(original)
	path := filepath.Join(s.root, "data", "agents", id.String(), "log.txt")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("generated fixture bytes")
	sourcePath := filepath.Join(s.root, "fixture-output")
	if err = os.WriteFile(sourcePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	frame := wire.Transfer{Protocol: wire.TransferProtocol, TransferID: uuid.New(), Direction: wire.Download, Phase: wire.TransferBegin, Source: `C:\temp\log.txt`, TotalSize: int64(len(data)), ChunkSize: 1024}
	job := wire.Job{AgentID: id, ID: original.ID(), Token: original.Token(), Type: wire.TRANSFER, Payload: frame}
	if err = s.Handle(id, job); err != nil {
		t.Fatal(err)
	}
	state, err := s.Get(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(state.Destination) == filepath.Clean(path) {
		t.Error("callback selected the audit-log destination")
	}
	grant, err := s.Outbound(id)
	if err != nil || len(grant) != 1 {
		t.Fatal("missing grant", err)
	}
	source, _, err := engine.OpenSource(context.Background(), sourcePath, s.root)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := engine.NewSender(grant[0].Payload.(wire.Transfer), source)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		next, err := sender.Next()
		if err != nil {
			t.Fatal(err)
		}
		job.Payload = next
		if err = s.Handle(id, job); err != nil {
			t.Fatal(err)
		}
		replies, err := s.Outbound(id)
		if err != nil || len(replies) != 1 {
			t.Fatal("missing transfer reply", err)
		}
		reply := replies[0].Payload.(wire.Transfer)
		if err = sender.Handle(reply); err != nil {
			t.Fatal(err)
		}
		if reply.State == "Complete" {
			break
		}
	}
	state, err = s.Get(job.ID)
	if err != nil || state.State != "Complete" {
		t.Fatal("legitimate generated transfer failed", err)
	}
	got, err := os.ReadFile(state.Destination)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("generated output differs", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) {
		t.Error("generated transfer replaced the visible log")
	}
	afterStat, err := os.Stat(path)
	if err != nil || !os.SameFile(stat, afterStat) {
		t.Error("audit-log inode was replaced")
	}
	if err = s.agents.Log(id, "audit continuation fixture"); err != nil {
		t.Fatal(err)
	}
	after, err = os.ReadFile(path)
	if err != nil || !bytes.Contains(after, []byte("audit continuation fixture")) {
		t.Error("subsequent logging is missing from the visible path")
	}
}
