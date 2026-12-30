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
	"crypto/sha256"
	"fmt"
	messages "github.com/Ne0nd0g/merlin-message"
	wire "github.com/Ne0nd0g/merlin-message/jobs"
	engine "github.com/Ne0nd0g/merlin-message/transfer"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	jobInfo "github.com/Ne0nd0g/merlin/v2/pkg/jobs"
	memory "github.com/Ne0nd0g/merlin/v2/pkg/jobs/memory"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixtureService(t *testing.T) (*Service, uuid.UUID) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	s := &Service{entries: map[string]*entry{}, active: map[uuid.UUID]*entry{}, repo: memory.NewRepository(), agents: agent.NewAgentService(), root: dir}
	return s, fixtureAgent(t, s)
}
func fixtureAgent(t *testing.T, s *Service) uuid.UUID {
	t.Helper()
	id := uuid.New()
	a, err := agents.NewAgent(id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a.SetAuthenticated(true)
	a.UpdateBuild(agents.Build{TransferProtocol: wire.TransferProtocol})
	if err = s.agents.Add(a); err != nil {
		t.Fatal(err)
	}
	return id
}

func stageBytes(t *testing.T, s *Service, id string, data []byte) {
	t.Helper()
	offset := 0
	finished := false
	announced := false
	_, err := s.Stage(context.Background(), id, func() (*pb.TransferContent, error) {
		if !announced {
			announced = true
			return &pb.TransferContent{JobId: id, Begin: true, TotalSize: int64(len(data))}, nil
		}
		if offset < len(data) {
			end := offset + 1024
			if end > len(data) {
				end = len(data)
			}
			f := &pb.TransferContent{JobId: id, Offset: int64(offset), Data: data[offset:end]}
			offset = end
			return f, nil
		}
		if finished {
			return nil, io.EOF
		}
		finished = true
		digest := sha256.Sum256(data)
		return &pb.TransferContent{JobId: id, Offset: int64(offset), Finish: true, Digest: digest[:]}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStagingDeliveryAndReplay(t *testing.T) {
	s, id := fixtureService(t)
	data := bytes.Repeat([]byte{0, 255, 3, 10}, 1800)
	destination := filepath.Join(s.root, "agent-destination")
	_ = os.WriteFile(destination, []byte("sentinel"), 0640)
	admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: destination, TotalSize: int64(len(data)), ChunkSize: 1024}, wire.Upload, wire.DefaultChunkSize, 1)
	if err != nil {
		t.Fatal(err)
	}
	stageBytes(t, s, admitted.JobId, data)
	var receiver *engine.Receiver
	for i := 0; i < 20; i++ {
		jobs, err := s.Outbound(id)
		if err != nil || len(jobs) != 1 {
			t.Fatal("missing phase", err)
		}
		job := jobs[0]
		f := job.Payload.(wire.Transfer)
		if receiver == nil {
			dest, err := engine.NewFileDestination(destination)
			if err != nil {
				t.Fatal(err)
			}
			receiver, err = engine.NewReceiver(f, dest)
			if err != nil {
				t.Fatal(err)
			}
		}
		response, err := receiver.Handle(f)
		if err != nil {
			t.Fatal(err)
		}
		duplicate, err := receiver.Handle(f)
		if err != nil || duplicate.Offset != response.Offset {
			t.Fatal("replay changed", err)
		}
		job.Payload = response
		wrong := job
		wrong.Token = uuid.New()
		if err = s.Handle(id, wrong); err == nil {
			t.Fatal("wrong token accepted")
		}
		if err = s.Handle(uuid.New(), job); err == nil {
			t.Fatal("wrong outer Agent accepted")
		}
		if err = s.Handle(id, job); err != nil {
			t.Fatal(err)
		}
		progress, _ := s.Get(job.ID)
		if progress.ConfirmedBytes > int64(len(data)) {
			t.Fatal("progress exceeded total")
		}
		if progress.State == "Complete" {
			break
		}
	}
	final, _ := s.Get(admitted.JobId)
	if final.State != "Complete" {
		t.Fatal("did not complete", final.State, final.Error)
	}
	got, _ := os.ReadFile(destination)
	if !bytes.Equal(got, data) {
		t.Fatal("wrong destination")
	}
	spool, _ := os.ReadDir(filepath.Join(s.root, "data", "temp", "file-transfers"))
	if len(spool) != 0 {
		t.Fatal("spool leaked")
	}
	canceled, _ := s.Cancel(admitted.JobId)
	if canceled.State != "Complete" {
		t.Fatal("late cancel changed result")
	}
}

func TestDownloadActualDestination(t *testing.T) {
	s, id := fixtureService(t)
	data := bytes.Repeat([]byte{0, 255, 1}, 900)
	sourcePath := filepath.Join(s.root, "source.bin")
	_ = os.WriteFile(sourcePath, data, 0600)
	admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: sourcePath, ChunkSize: 1024}, wire.Download, wire.DefaultChunkSize, 1)
	if err != nil {
		t.Fatal(err)
	}
	requests, _ := s.Outbound(id)
	job := requests[0]
	begin := job.Payload.(wire.Transfer)
	begin.TotalSize = int64(len(data))
	source, size, err := engine.OpenSource(context.Background(), sourcePath, s.root)
	if err != nil || size != int64(len(data)) {
		t.Fatal(err)
	}
	sender, err := engine.NewSender(begin, source)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		f, err := sender.Next()
		if err != nil {
			t.Fatal(err)
		}
		job.Payload = f
		if err = s.Handle(id, job); err != nil {
			t.Fatal(err)
		}
		replies, err := s.Outbound(id)
		if err != nil || len(replies) != 1 {
			t.Fatal("missing receiver reply", err)
		}
		response := replies[0].Payload.(wire.Transfer)
		// A negative-wait child must receive the same acknowledgement on the
		// parent's next normal exchange if the previous downstream reply was lost.
		replayed, _ := s.Outbound(id)
		if len(replayed) != 1 || replayed[0].Payload.(wire.Transfer).Offset != response.Offset {
			t.Fatal("lost reply was not replayed at ordinary collection")
		}
		if err = sender.Handle(response); err != nil {
			t.Fatal(err)
		}
		if response.State == "Complete" {
			job.Payload = response
			if err = s.Handle(id, job); err != nil {
				t.Fatal(err)
			}
			if again, _ := s.Outbound(id); len(again) != 0 {
				t.Fatal("acknowledged terminal receipt kept waking child")
			}
			break
		}
	}
	result, _ := s.Get(admitted.JobId)
	if result.State != "Complete" {
		t.Fatal(result.State, result.Error)
	}
	got, _ := os.ReadFile(result.Destination)
	if !bytes.Equal(got, data) {
		t.Fatal("server destination differs")
	}
}

func TestAdmissionAndQueuedCancellation(t *testing.T) {
	s, id := fixtureService(t)
	var all []*pb.TransferStatus
	for i := 0; i < 8; i++ {
		if i != 0 {
			id = fixtureAgent(t, s)
		}
		got, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: "destination", TotalSize: 1}, wire.Upload, 1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, got)
		if !got.StagingGranted {
			t.Fatal("active slot not granted")
		}
	}
	for i := 0; i < 32; i++ {
		got, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: "destination", TotalSize: 1}, wire.Upload, 1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, got)
		if got.StagingGranted {
			t.Fatal("queued upload was granted")
		}
	}
	if _, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: "destination", TotalSize: 1}, wire.Upload, 1024, 1); status.Code(err) != codes.ResourceExhausted {
		t.Fatal("admission overflow accepted", err)
	}
	if _, err := s.Cancel(all[7].JobId); err != nil {
		t.Fatal(err)
	}
	promoted, _ := s.Get(all[8].JobId)
	if !promoted.StagingGranted {
		t.Fatal("slot was not released fairly")
	}
	s.Disconnect(1)
	for _, admitted := range all {
		got, _ := s.Get(admitted.JobId)
		if got.State != "Failed" && got.State != "Canceled" {
			t.Fatal("disconnected staging survived", got.State)
		}
	}
	if len(s.active) != 0 || len(s.queue) != 0 {
		t.Fatal("admission slots leaked")
	}
}

func TestCapabilityRejectionPrecedesStaging(t *testing.T) {
	s, id := fixtureService(t)
	if err := s.agents.UpdateAgentInfo(id, messages.AgentInfo{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: "destination", TotalSize: 1}, wire.Upload, 1024, 1); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("unsupported Agent accepted", err)
	}
	if len(s.entries) != 0 {
		t.Fatal("incompatible admission retained state")
	}
}

func TestGeneratedAdmissionNegotiatesDefaultBeforeDestinationIO(t *testing.T) {
	s, id := fixtureService(t)
	s.SetDefault(1024)
	original := jobInfo.NewInfo(id, wire.MODULE.String(), "minidump benign-test-producer")
	s.repo.Track(original)
	data := bytes.Repeat([]byte{0, 255, 9}, 900)
	sourcePath := filepath.Join(s.root, "generated-fixture")
	_ = os.WriteFile(sourcePath, data, 0600)
	begin := wire.Transfer{Protocol: wire.TransferProtocol, TransferID: uuid.New(), Direction: wire.Download, Phase: wire.TransferBegin, Source: "fixture.bin", TotalSize: int64(len(data)), ChunkSize: wire.DefaultChunkSize}
	job := wire.Job{AgentID: id, ID: original.ID(), Token: original.Token(), Type: wire.TRANSFER, Payload: begin}
	wrong := job
	wrong.Token = uuid.New()
	if err := s.Handle(id, wrong); err == nil {
		t.Fatal("unbound producer accepted")
	}
	if err := s.Handle(id, job); err != nil {
		t.Fatal(err)
	}
	admitted, _ := s.Get(job.ID)
	if admitted.ChunkSize != 1024 {
		t.Fatal("server default not selected")
	}
	if _, err := os.Stat(admitted.Destination); !os.IsNotExist(err) {
		t.Fatal("destination opened before grant")
	}
	grant, err := s.Outbound(id)
	if err != nil || len(grant) != 1 {
		t.Fatal("grant missing", err)
	}
	negotiated := grant[0].Payload.(wire.Transfer)
	if negotiated.ChunkSize != 1024 || negotiated.Phase != wire.TransferBegin {
		t.Fatal("invalid grant")
	}
	source, _, err := engine.OpenSource(context.Background(), sourcePath, s.root)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := engine.NewSender(negotiated, source)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		f, err := sender.Next()
		if err != nil {
			t.Fatal(err)
		}
		job.Payload = f
		if err = s.Handle(id, job); err != nil {
			t.Fatal(err)
		}
		replies, err := s.Outbound(id)
		if err != nil || len(replies) != 1 {
			t.Fatal("missing producer reply", err)
		}
		response := replies[0].Payload.(wire.Transfer)
		if err = sender.Handle(response); err != nil {
			t.Fatal(err)
		}
		if response.State == "Complete" {
			break
		}
	}
	result, _ := s.Get(job.ID)
	if result.State != "Complete" {
		t.Fatal("producer delivery failed", result.State, result.Error)
	}
	got, _ := os.ReadFile(result.Destination)
	if !bytes.Equal(got, data) {
		t.Fatal("producer bytes differ")
	}
}

func TestMalformedBoundPhaseReturnsFailureAndReleasesResources(t *testing.T) {
	s, id := fixtureService(t)
	admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: filepath.Join(s.root, "target"), TotalSize: 1}, wire.Upload, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	stageBytes(t, s, admitted.JobId, []byte{1})
	outbound, _ := s.Outbound(id)
	job := outbound[0]
	f := job.Payload.(wire.Transfer)
	f.Source = ""
	f.Destination = ""
	f.Phase = wire.TransferAck
	f.Offset = 2
	job.Payload = f
	if err = s.Handle(id, job); err != nil {
		t.Fatal(err)
	}
	replies, _ := s.Outbound(id)
	if len(replies) != 1 || replies[0].Payload.(wire.Transfer).State != "Failed" {
		t.Fatal("failure receipt missing")
	}
	if len(s.active) != 0 {
		t.Fatal("failed slot retained")
	}
	entries, _ := os.ReadDir(filepath.Join(s.root, "data", "temp", "file-transfers"))
	if len(entries) != 0 {
		t.Fatal("failed spool retained")
	}
}

func TestShutdownRemovesSpoolAndRefusesNewAdmission(t *testing.T) {
	s, id := fixtureService(t)
	admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: "destination", TotalSize: 1}, wire.Upload, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	stageBytes(t, s, admitted.JobId, []byte{1})
	_, _ = s.Outbound(id)
	if err = s.Shutdown(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(s.root, "data", "temp", "file-transfers"))
	if len(entries) != 0 {
		t.Fatal("shutdown leaked spool")
	}
	result, _ := s.Get(admitted.JobId)
	if result.State != "Failed" || result.Error != "server shutdown; remote cleanup unconfirmed" {
		t.Fatal("shutdown invented remote cleanup", result.State, result.Error)
	}
	if _, err = s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "source", Destination: "destination", TotalSize: 1}, wire.Upload, 1024, 1); status.Code(err) != codes.Unavailable {
		t.Fatal("shutdown accepted transfer", err)
	}
}

func TestCancellationAfterSourceSizeBeforeAnnouncement(t *testing.T) {
	s, id := fixtureService(t)
	admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "fixture"}, wire.Download, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	pending, _ := s.Outbound(id)
	job := pending[0]
	f := job.Payload.(wire.Transfer)
	_, _ = s.Cancel(admitted.JobId)
	f.Source = ""
	f.Destination = ""
	f.TotalSize = 4096
	f.Phase = wire.TransferResult
	f.State = "Canceled"
	job.Payload = f
	if err = s.Handle(id, job); err != nil {
		t.Fatal(err)
	}
	result, _ := s.Get(admitted.JobId)
	if result.State != "Canceled" || result.TotalBytes != 4096 {
		t.Fatal("source-open cancellation was not confirmed", result.State, result.Error)
	}
	if _, err = os.Stat(result.Destination); !os.IsNotExist(err) {
		t.Fatal("canceled begin opened a destination")
	}
}

// TestDownloadRejectsPrematureCompletion sends an authenticated, correctly bound
// result before any receiver exists. Remote status alone cannot create success.
func TestDownloadRejectsPrematureCompletion(t *testing.T) {
	s, id := fixtureService(t)
	admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: "fixture.bin", ChunkSize: 1024}, wire.Download, wire.DefaultChunkSize, 1)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := s.Outbound(id)
	if err != nil || len(requests) != 1 {
		t.Fatalf("initial request: %v", err)
	}
	job := requests[0]
	frame := job.Payload.(wire.Transfer)
	frame.Phase, frame.State, frame.TotalSize = wire.TransferResult, "Complete", 0
	frame.Source, frame.Destination = "", ""
	digest := sha256.Sum256(nil)
	frame.Digest = digest[:]
	job.Payload = frame
	if err = s.Handle(id, job); err == nil {
		got, _ := s.Get(admitted.JobId)
		if got.State == "Complete" {
			t.Fatal("remote assertion completed an unwritten download")
		}
	}
	if _, err = os.Stat(admitted.Destination); !os.IsNotExist(err) {
		t.Fatalf("destination created: %v", err)
	}
	_, _ = s.Cancel(admitted.JobId)
}

// TestDownloadCancelAfterAcceptedChunk preserves receiver-confirmed bytes when
// the sender confirms cleanup with an earlier offset after a lost acknowledgement.
func TestDownloadCancelAfterAcceptedChunk(t *testing.T) {
	for _, remoteOffset := range []int64{0, 1024} {
		t.Run(fmt.Sprint(remoteOffset), func(t *testing.T) {
			s, id := fixtureService(t)
			source := filepath.Join(s.root, "cancel-source.bin")
			data := bytes.Repeat([]byte{3, 7, 255, 0}, 512)
			if err := os.WriteFile(source, data, 0600); err != nil {
				t.Fatal(err)
			}
			admitted, err := s.Begin(&pb.TransferRequest{AgentId: id.String(), Source: source, ChunkSize: 1024}, wire.Download, 1024, 1)
			if err != nil {
				t.Fatal(err)
			}
			original := []byte("preserved original")
			if err = os.WriteFile(admitted.Destination, original, 0640); err != nil {
				t.Fatal(err)
			}
			pending, err := s.Outbound(id)
			if err != nil || len(pending) != 1 {
				t.Fatal("missing begin", err)
			}
			job := pending[0]
			frame := job.Payload.(wire.Transfer)
			frame.TotalSize = int64(len(data))
			job.Payload = frame
			if err = s.Handle(id, job); err != nil {
				t.Fatal(err)
			}
			frame.Source, frame.Destination = "", ""
			frame.Phase = wire.TransferData
			frame.Data = data[:1024]
			job.Payload = frame
			if err = s.Handle(id, job); err != nil {
				t.Fatal(err)
			}
			if _, err = s.Cancel(admitted.JobId); err != nil {
				t.Fatal(err)
			}
			// An already-in-flight data phase reaches the canceled receiver before the
			// sender's terminal cleanup receipt, matching the recorded live sequence.
			if err = s.Handle(id, job); err != nil {
				t.Fatal(err)
			}
			frame.Phase = wire.TransferResult
			frame.State = "Canceled"
			frame.Data = nil
			frame.Offset = remoteOffset
			job.Payload = frame
			if err = s.Handle(id, job); err != nil {
				t.Fatal(err)
			}
			result, err := s.Get(admitted.JobId)
			if err != nil {
				t.Fatal(err)
			}
			if result.State != "Canceled" || result.ConfirmedBytes != 1024 || result.Error != "" || result.CleanupError != "" {
				t.Fatalf("lost cancellation receipt: state=%s confirmed=%d error=%s cleanup=%s", result.State, result.ConfirmedBytes, result.Error, result.CleanupError)
			}
			got, err := os.ReadFile(admitted.Destination)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatal("original changed", err)
			}
			parts, _ := filepath.Glob(filepath.Join(filepath.Dir(admitted.Destination), ".merlin-*.partial"))
			if len(parts) != 0 {
				t.Fatal("partial leaked")
			}
			entry, _ := s.lookup(admitted.JobId)
			frame.CleanupError = "owned source cleanup refused"
			if _, err = entry.receiver.Handle(frame); err == nil {
				t.Fatal("remote cleanup failure was silently confirmed")
			}
			job.Token = uuid.New()
			if err = s.Handle(id, job); err == nil {
				t.Fatal("terminal receipt bypassed job binding")
			}
		})
	}
}
