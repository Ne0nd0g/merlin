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

// Package transfer owns admitted standalone file jobs and their disk resources.
// It schedules at most one active transfer per Agent through ordinary exchanges.
package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/Ne0nd0g/merlin-message/acceptance"
	wire "github.com/Ne0nd0g/merlin-message/jobs"
	engine "github.com/Ne0nd0g/merlin-message/transfer"
	info "github.com/Ne0nd0g/merlin/v2/pkg/jobs"
	memory "github.com/Ne0nd0g/merlin/v2/pkg/jobs/memory"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Service holds small descriptors and eight active/staging resource owners.
// Terminal metadata is retained alongside ordinary jobs for authenticated replay.
type Service struct {
	cursor       map[uuid.UUID]string
	fit          func(uuid.UUID, wire.Transfer) error
	closing      bool
	defaultChunk int64
	mu           sync.Mutex
	entries      map[string]*entry
	queue        []*entry
	active       map[uuid.UUID]*entry
	repo         *memory.Repository
	agents       *agent.Service
	root         string
}

type entry struct {
	commitGate   engine.CommitGate
	generated    bool
	mu           sync.Mutex
	job          wire.Job
	begin        wire.Transfer
	status       pb.TransferStatus
	owner        uint64
	grant        chan struct{}
	grantOnce    sync.Once
	staging      bool
	stageCancel  context.CancelFunc
	spool        *os.File
	spoolPath    string
	spoolInfo    os.FileInfo
	stageHash    hash.Hash
	sender       *engine.Sender
	receiver     *engine.Receiver
	pending      *wire.Transfer
	replyNeeded  bool
	awaitReceipt bool
	sent         bool
	terminal     bool
}

var singleton struct {
	sync.Once
	service *Service
}

// NewService returns the process-local transfer owner; it has no recovery state.
func NewService() *Service {
	singleton.Do(func() {
		root, _ := os.Getwd()
		singleton.service = &Service{entries: map[string]*entry{}, active: map[uuid.UUID]*entry{}, repo: memory.NewRepository(), agents: agent.NewAgentService(), root: root, fit: func(uuid.UUID, wire.Transfer) error {
			return fmt.Errorf("file transfer route configuration unavailable")
		}}
	})
	return singleton.service
}

func (s *Service) lookup(id string) (*entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.entries[id]
	if !ok {
		return nil, status.Error(codes.NotFound, "transfer job not found")
	}
	return t, nil
}

// Begin validates capability and geometry before taking a slot or opening data.
func (s *Service) Begin(request *pb.TransferRequest, direction wire.TransferDirection, defaultSize int64, owner uint64) (*pb.TransferStatus, error) {
	id, err := uuid.Parse(request.AgentId)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid Agent ID")
	}
	a, err := s.agents.Agent(id)
	if err != nil {
		return nil, err
	}
	if !a.Authenticated() || a.Build().TransferProtocol != wire.TransferProtocol {
		return nil, status.Error(codes.FailedPrecondition, "file transfer upgrade required: Agent does not advertise the bounded protocol")
	}
	chunk := request.ChunkSize
	if chunk == 0 {
		chunk = defaultSize
	}
	if err = wire.ValidateChunkSize(chunk); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if request.Source == "" || len(request.Source) > 32768 || len(request.Destination) > 32768 {
		return nil, status.Error(codes.InvalidArgument, "invalid transfer path")
	}
	if direction == wire.Upload && (request.TotalSize < -1 || request.Destination == "") {
		return nil, status.Error(codes.InvalidArgument, "upload requires a valid size and destination")
	}
	total := request.TotalSize
	destination := request.Destination
	if direction == wire.Download {
		total = -1
		name := filepath.Base(strings.ReplaceAll(request.Source, "\\", "/"))
		if name == "." || name == "/" || name == "" {
			return nil, status.Error(codes.InvalidArgument, "invalid download filename")
		}
		destination = filepath.Join(s.root, "data", "agents", id.String(), name)
	}
	if direction == wire.Upload {
		if err = engine.CheckSpace(s.root, total); err != nil {
			return nil, status.Error(codes.ResourceExhausted, err.Error())
		}
	}
	jobInfo := info.NewInfo(id, "Transfer", fmt.Sprintf("%s %s %s", direction, request.Source, destination))
	begin := wire.Transfer{Protocol: wire.TransferProtocol, TransferID: uuid.New(), Direction: direction, Phase: wire.TransferBegin, Source: request.Source, Destination: destination, TotalSize: total, ChunkSize: chunk}
	if err = begin.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if s.fit != nil {
		if err = s.fit(id, begin); err != nil {
			return nil, status.Error(codes.ResourceExhausted, err.Error())
		}
	}
	t := &entry{job: wire.Job{AgentID: id, ID: jobInfo.ID(), Token: jobInfo.Token(), Type: wire.TRANSFER}, begin: begin, owner: owner, grant: make(chan struct{})}
	t.status = pb.TransferStatus{JobId: t.job.ID, TransferId: begin.TransferID.String(), AgentId: id.String(), Direction: string(direction), Source: request.Source, Destination: destination, State: "Queued", ChunkSize: chunk, TotalBytes: total}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil, status.Error(codes.Unavailable, "server is shutting down")
	}
	if len(s.active) >= 8 || s.active[id] != nil {
		if len(s.queue) >= 32 {
			s.mu.Unlock()
			return nil, status.Error(codes.ResourceExhausted, "file transfer admission is full (eight active, 32 queued)")
		}
		s.queue = append(s.queue, t)
	} else {
		s.active[id] = t
		t.activate()
	}
	s.entries[t.job.ID] = t
	s.repo.Track(jobInfo)
	s.mu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	s.updateJob(t)
	return snapshot(t), nil
}

func (t *entry) activate() {
	t.status.State = "Ready"
	if t.begin.Direction == wire.Upload {
		t.status.State = "Staging"
		t.status.StagingGranted = true
	}
	t.grantOnce.Do(func() { close(t.grant) })
}

func snapshot(t *entry) *pb.TransferStatus {
	// Copy fields individually: generated protobuf structs contain internal locks.
	v := &pb.TransferStatus{JobId: t.status.JobId, TransferId: t.status.TransferId, AgentId: t.status.AgentId, Direction: t.status.Direction, Source: t.status.Source, Destination: t.status.Destination, State: t.status.State, ChunkSize: t.status.ChunkSize, TotalBytes: t.status.TotalBytes, ConfirmedBytes: t.status.ConfirmedBytes, LastConfirmation: t.status.LastConfirmation, Error: t.status.Error, CleanupError: t.status.CleanupError, StagedBytes: t.status.StagedBytes, StagingGranted: t.status.StagingGranted}
	v.TotalChunks, _ = wire.ChunkCount(v.TotalBytes, v.ChunkSize)
	v.ConfirmedChunks = v.ConfirmedBytes / v.ChunkSize
	if v.TotalBytes > 0 && v.ConfirmedBytes == v.TotalBytes && v.ConfirmedBytes%v.ChunkSize != 0 {
		v.ConfirmedChunks++
	}
	return v
}

func (s *Service) updateJob(t *entry) {
	j, err := s.repo.GetInfo(t.job.ID)
	if err == nil {
		j.SetTransferState(t.status.State)
		_ = s.repo.UpdateInfo(j)
	}
}

// Get reads progress without causing an Agent check-in.
func (s *Service) Get(id string) (*pb.TransferStatus, error) {
	t, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return snapshot(t), nil
}

// List returns current/terminal transfer metadata, optionally scoped to one Agent.
func (s *Service) List(agentID string) (*pb.TransferList, error) {
	if agentID != "" {
		if _, err := uuid.Parse(agentID); err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid Agent ID")
		}
	}
	s.mu.Lock()
	entries := make([]*entry, 0, len(s.entries))
	for _, t := range s.entries {
		entries = append(entries, t)
	}
	s.mu.Unlock()
	result := &pb.TransferList{}
	for _, t := range entries {
		t.mu.Lock()
		if agentID == "" || t.status.AgentId == agentID {
			result.Transfers = append(result.Transfers, snapshot(t))
		}
		t.mu.Unlock()
	}
	sort.Slice(result.Transfers, func(i, j int) bool { return result.Transfers[i].JobId < result.Transfers[j].JobId })
	return result, nil
}

// release gives an active slot to the earliest eligible queued Agent. No disk
// I/O or channel backpressure runs while the admission/repository locks are held.
func (s *Service) release(t *entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[t.job.AgentID] == t {
		delete(s.active, t.job.AgentID)
	}
	queue := s.queue[:0]
	for _, candidate := range s.queue {
		if candidate != t {
			queue = append(queue, candidate)
		}
	}
	s.queue = queue
	for i := 0; i < len(s.queue) && len(s.active) < 8; {
		next := s.queue[i]
		if s.active[next.job.AgentID] != nil {
			i++
			continue
		}
		s.queue = append(s.queue[:i], s.queue[i+1:]...)
		next.mu.Lock()
		if !next.terminal {
			s.active[next.job.AgentID] = next
			next.activate()
			s.updateJob(next)
		}
		next.mu.Unlock()
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	v := err.Error()
	if len(v) > 4096 {
		v = v[:4096]
	}
	return v
}
func mergeText(old string, err error) string {
	if err == nil {
		return old
	}
	if old != "" {
		return errorText(fmt.Errorf("%s; %w", old, err))
	}
	return errorText(err)
}

func (t *entry) cleanup() error {
	var result error
	if t.stageCancel != nil {
		t.stageCancel()
		t.stageCancel = nil
	}
	if t.spool != nil {
		result = t.spool.Close()
		t.spool = nil
	}
	if t.sender != nil {
		result = errors.Join(result, t.sender.Cancel())
	}
	if t.spoolPath != "" {
		named, err := os.Lstat(t.spoolPath)
		if err == nil && (t.spoolInfo == nil || !os.SameFile(named, t.spoolInfo)) {
			err = fmt.Errorf("spool path substituted; cleanup unconfirmed")
		}
		if err == nil {
			err = os.Remove(t.spoolPath)
		}
		if !os.IsNotExist(err) {
			result = errors.Join(result, err)
		}
		t.spoolPath = ""
	}
	t.stageHash = nil
	return result
}

func (s *Service) terminal(t *entry, frame wire.Transfer) {
	t.terminal = true
	t.status.State = frame.State
	t.status.Error = frame.Error
	t.status.CleanupError = frame.CleanupError
	t.status.ConfirmedBytes = frame.Offset
	t.status.CleanupError = mergeText(t.status.CleanupError, t.cleanup())
	t.grantOnce.Do(func() { close(t.grant) })
	s.updateJob(t)
}

func (s *Service) fail(t *entry, err error) {
	f := wire.Transfer{State: "Failed", Offset: t.status.ConfirmedBytes, Error: errorText(err)}
	if t.receiver != nil {
		r := t.receiver.Cancel()
		f.CleanupError = r.CleanupError
		if r.State == "Complete" {
			f = r
		}
	}
	s.terminal(t, f)
	response := t.begin
	response.Source, response.Destination = "", ""
	response.Phase = wire.TransferResult
	response.State, response.Error, response.CleanupError = t.status.State, t.status.Error, t.status.CleanupError
	response.Offset = t.status.ConfirmedBytes
	if t.sent {
		t.pending, t.replyNeeded, t.awaitReceipt = &response, true, true
	}
}

// Cancel stops further scheduling immediately. Sent jobs remain Cancel requested
// until the remote peer reports cleanup on an ordinary communication opportunity.
func (s *Service) Cancel(id string) (*pb.TransferStatus, error) {
	t, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	t.commitGate.Cancel()
	t.mu.Lock()
	if !t.terminal {
		if t.stageCancel != nil {
			t.stageCancel()
		}
		if !t.sent {
			s.terminal(t, wire.Transfer{State: "Canceled", Offset: t.status.ConfirmedBytes})
		} else {
			t.status.State = "Cancel requested"
			s.updateJob(t)
		}
	}
	terminal := t.terminal
	result := snapshot(t)
	t.mu.Unlock()
	if terminal {
		s.release(t)
	}
	return result, nil
}

// ClearQueued integrates the existing clear/clear-all job actions with ownership.
func (s *Service) ClearQueued(agentID uuid.UUID) {
	s.mu.Lock()
	entries := make([]*entry, 0, len(s.entries))
	for _, t := range s.entries {
		if agentID == uuid.Nil || t.job.AgentID == agentID {
			entries = append(entries, t)
		}
	}
	s.mu.Unlock()
	for _, t := range entries {
		t.mu.Lock()
		clear := !t.sent && !t.terminal
		t.mu.Unlock()
		if clear {
			_, _ = s.Cancel(t.job.ID)
		}
	}
}

// Disconnect fails only incomplete uploads owned by a lost CLI connection. Fully
// staged uploads and downloads remain server-owned after CLI disconnection.
func (s *Service) Disconnect(owner uint64) {
	if owner == 0 {
		return
	}
	s.mu.Lock()
	entries := make([]*entry, 0, len(s.entries))
	for _, t := range s.entries {
		if t.owner == owner {
			entries = append(entries, t)
		}
	}
	s.mu.Unlock()
	for _, t := range entries {
		t.mu.Lock()
		fail := !t.terminal && t.begin.Direction == wire.Upload && (t.status.State == "Queued" || t.status.State == "Staging")
		if fail {
			s.fail(t, fmt.Errorf("CLI disconnected during incomplete upload staging"))
		}
		t.mu.Unlock()
		if fail {
			s.release(t)
		}
	}
}

// Stage receives one admitted upload. The header is metadata only; content is
// read only after a staging grant. Each received frame is bounded before writing.
func (s *Service) Stage(ctx context.Context, id string, recv func() (*pb.TransferContent, error)) (*pb.TransferStatus, error) {
	t, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.begin.Direction != wire.Upload || t.staging || t.terminal || t.status.State == "Ready" {
		t.mu.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "upload staging is not available")
	}
	ctx, cancel := context.WithCancel(ctx)
	t.stageCancel = cancel
	t.staging = true
	t.mu.Unlock()
	defer cancel()
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-t.grant:
	}
	if err == nil {
		t.mu.Lock()
		if t.terminal {
			err = fmt.Errorf("upload staging canceled")
		} else {
			dir := filepath.Join(s.root, "data", "temp", "file-transfers")
			if err = os.MkdirAll(dir, 0700); err == nil {
				t.spool, err = os.CreateTemp(dir, ".merlin-upload-*.partial")
			}
			if err == nil {
				t.spoolPath = t.spool.Name()
				t.spoolInfo, err = t.spool.Stat()
				t.stageHash = sha256.New()
			}
		}
		t.mu.Unlock()
	}
	announced := false
	for err == nil {
		type received struct {
			frame *pb.TransferContent
			err   error
		}
		ch := make(chan received, 1)
		go func() { f, e := recv(); ch <- received{f, e} }()
		var f *pb.TransferContent
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case result := <-ch:
			f, err = result.frame, result.err
		}
		if err != nil {
			break
		}
		t.mu.Lock()
		if t.terminal {
			err = fmt.Errorf("upload staging canceled")
		} else if f.JobId != id || f.Offset != t.status.StagedBytes || len(f.Data) > int(t.begin.ChunkSize) {
			err = fmt.Errorf("invalid upload staging frame")
		} else if f.Begin {
			if announced || f.Finish || f.Offset != 0 || len(f.Data) != 0 || len(f.Digest) != 0 || f.TotalSize < 0 || (t.begin.TotalSize >= 0 && t.begin.TotalSize != f.TotalSize) {
				err = fmt.Errorf("invalid upload size announcement")
			} else {
				err = engine.CheckSpace(filepath.Dir(t.spoolPath), f.TotalSize)
				t.begin.TotalSize = f.TotalSize
				t.status.TotalBytes = f.TotalSize
				announced = true
			}
		} else if !announced {
			err = fmt.Errorf("upload source size was not announced")
		} else if f.Finish {
			if len(f.Data) != 0 || len(f.Digest) != sha256.Size || f.Offset != t.begin.TotalSize || !bytes.Equal(f.Digest, t.stageHash.Sum(nil)) {
				err = fmt.Errorf("upload staging size or SHA-256 mismatch")
			} else {
				err = t.spool.Sync()
				closeErr := t.spool.Close()
				t.spool = nil
				if err == nil {
					err = closeErr
				}
				if err == nil {
					var source *engine.FileSource
					source, _, err = engine.OpenSource(context.Background(), t.spoolPath, filepath.Dir(t.spoolPath))
					if err == nil {
						t.sender, err = engine.NewSender(t.begin, source)
						if err != nil {
							_ = source.Close()
						}
					}
				}
				if err == nil {
					t.status.State = "Ready"
					t.stageHash = nil
					t.stageCancel = nil
					s.updateJob(t)
					result := snapshot(t)
					t.mu.Unlock()
					return result, nil
				}
			}
		} else if len(f.Data) == 0 || len(f.Digest) != 0 || int64(len(f.Data)) > t.begin.TotalSize-t.status.StagedBytes {
			err = fmt.Errorf("invalid upload staging chunk")
		} else {
			n, writeErr := t.spool.Write(f.Data)
			err = writeErr
			if err == nil && n != len(f.Data) {
				err = io.ErrShortWrite
			}
			if err == nil {
				_, _ = t.stageHash.Write(f.Data)
				t.status.StagedBytes += int64(n)
			}
		}
		t.mu.Unlock()
		if err == nil && len(f.Data) > 0 {
			err = acceptance.Barrier("stage-write")
		}
	}
	t.mu.Lock()
	if !t.terminal {
		s.fail(t, fmt.Errorf("upload staging failed: %w", err))
	}
	result := snapshot(t)
	t.mu.Unlock()
	s.release(t)
	return result, status.Error(codes.Canceled, errorText(err))
}

// Outbound produces one active transfer phase plus any required terminal receipt.
// It never drains a file, changes timing, or retains more than the sender's chunk.
func (s *Service) Outbound(agentID uuid.UUID) ([]wire.Job, error) {
	s.mu.Lock()
	active := s.active[agentID]
	entries := make([]*entry, 0)
	for _, t := range s.entries {
		if t.job.AgentID == agentID {
			entries = append(entries, t)
		}
	}
	cursor := s.cursor[agentID]
	s.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].job.ID < entries[j].job.ID })
	start := sort.Search(len(entries), func(i int) bool { return entries[i].job.ID > cursor })
	var result []wire.Job
	for i := 0; i < len(entries); i++ {
		t := entries[(start+i)%len(entries)]
		t.mu.Lock()
		var frame *wire.Transfer
		if !t.terminal && t.status.State == "Cancel requested" {
			f := t.begin
			f.Source = ""
			f.Destination = ""
			f.Phase = wire.TransferCancel
			f.Offset = t.status.ConfirmedBytes
			frame = &f
		} else if t.pending != nil && (t.replyNeeded || !t.terminal || t.awaitReceipt) {
			f := *t.pending
			frame = &f
			t.replyNeeded = false
		} else if t == active && !t.terminal && t.status.State != "Staging" {
			f := t.begin
			f.Source = ""
			f.Destination = ""
			f.Data = nil
			if t.status.State == "Cancel requested" {
				f.Phase = wire.TransferCancel
				f.Offset = t.status.ConfirmedBytes
				frame = &f
			} else if t.sender != nil {
				var next wire.Transfer
				var err error
				if s.fit != nil {
					err = s.fit(t.job.AgentID, t.begin)
				}
				if err == nil {
					next, err = t.sender.Next()
				}
				if err != nil {
					s.fail(t, err)
				} else {
					frame = &next
				}
			} else if t.receiver == nil {
				f = t.begin
				frame = &f
			}
		}
		if frame != nil {
			t.sent = true
			if !t.terminal && t.status.State != "Cancel requested" {
				t.status.State = "Transferring"
				s.updateJob(t)
			}
			j := t.job
			j.Payload = *frame
			result = append(result, j)
		}
		terminal := t.terminal
		t.mu.Unlock()
		if terminal {
			s.release(t)
		}
		if frame != nil {
			s.mu.Lock()
			if s.cursor == nil {
				s.cursor = make(map[uuid.UUID]string)
			}
			s.cursor[agentID] = t.job.ID
			s.mu.Unlock()
			break
		}
	}
	return result, nil
}

// Handle authenticates the complete originating-Agent/job/transfer binding before
// processing either a live phase or a cached terminal receipt.
func (s *Service) Handle(origin uuid.UUID, job wire.Job) error {
	frame, ok := job.Payload.(wire.Transfer)
	if !ok || job.Type != wire.TRANSFER {
		return fmt.Errorf("invalid transfer payload type")
	}
	t, err := s.lookup(job.ID)
	if err != nil {
		_, err = s.adoptGenerated(origin, job, frame)
		if err != nil {
			return err
		}
		return nil
	}
	s.mu.Lock()
	active := s.active[origin] == t
	s.mu.Unlock()
	t.mu.Lock()
	negotiating := t.generated && t.receiver == nil && frame.Phase == wire.TransferBegin
	if origin != t.job.AgentID || job.AgentID != origin || job.Token != t.job.Token || frame.TransferID != t.begin.TransferID || frame.Direction != t.begin.Direction || (frame.ChunkSize != t.begin.ChunkSize && !negotiating) {
		t.mu.Unlock()
		return fmt.Errorf("invalid authenticated transfer binding")
	}
	if !active && !t.terminal && t.status.State != "Cancel requested" {
		t.mu.Unlock()
		return nil
	}
	if negotiating && frame.ChunkSize != t.begin.ChunkSize {
		t.mu.Unlock()
		return nil // Repeat the selected geometry before accepting any source bytes.
	}
	if err = frame.Validate(); err != nil {
		if !t.terminal {
			s.fail(t, err)
		}
		t.mu.Unlock()
		s.release(t)
		return nil
	}
	if t.begin.Direction == wire.Download && t.begin.TotalSize == -1 && frame.Phase == wire.TransferResult && frame.State != "Complete" && frame.TotalSize >= 0 {
		// Cancellation may win after the source acquired its size but before the
		// initial announcement reached this receiver. No destination was opened.
		t.begin.TotalSize = frame.TotalSize
		t.status.TotalBytes = frame.TotalSize
	}
	if t.terminal && frame.TotalSize != t.begin.TotalSize {
		t.mu.Unlock()
		return fmt.Errorf("terminal transfer geometry changed")
	}
	if t.terminal {
		if t.pending != nil {
			if frame.Phase == wire.TransferResult && ((frame.State != "Complete" && t.pending.State != "Complete") || (frame.State == "Complete" && t.pending.State == "Complete" && frame.Offset == t.pending.Offset && bytes.Equal(frame.Digest, t.pending.Digest))) {
				t.awaitReceipt = false
			} else {
				t.replyNeeded = true
			}
		}
		t.mu.Unlock()
		return nil
	}
	if frame.Phase == wire.TransferBegin && t.begin.Direction == wire.Download && t.receiver == nil && !t.terminal {
		if frame.TotalSize < 0 || frame.Source != t.begin.Source || frame.Destination != t.begin.Destination {
			t.mu.Unlock()
			return fmt.Errorf("invalid download begin")
		}
		t.begin = frame
		t.status.TotalBytes = frame.TotalSize
		var dest *engine.FileDestination
		var createErr error
		if t.generated {
			// Generated artifacts use a server-owned job directory, separate from
			// callback logs. Create it only after admission and source negotiation.
			createErr = os.MkdirAll(filepath.Dir(t.status.Destination), 0700)
		}
		if createErr == nil {
			createErr = engine.CheckSpace(filepath.Dir(t.status.Destination), frame.TotalSize)
		}
		if createErr == nil {
			dest, createErr = engine.NewFileDestination(t.status.Destination)
		}
		if createErr != nil {
			s.fail(t, createErr)
		} else {
			t.receiver, err = engine.NewReceiverWithGate(frame, dest, &t.commitGate)
			if err != nil {
				_ = dest.Abort()
				s.fail(t, err)
			}
		}
	}
	if frame.TotalSize != t.begin.TotalSize {
		t.mu.Unlock()
		return fmt.Errorf("transfer geometry changed")
	}
	if frame.Phase == wire.TransferResult && frame.State == "Complete" && t.begin.Direction == wire.Download && t.receiver == nil {
		s.fail(t, fmt.Errorf("download completion requires a committed receiver"))
		t.mu.Unlock()
		s.release(t)
		return nil
	}
	if t.receiver != nil {
		response, handleErr := t.receiver.Handle(frame)
		err = handleErr
		if err == nil {
			t.pending = &response
			t.replyNeeded = true
			t.status.ConfirmedBytes = response.Offset
			t.status.LastConfirmation = time.Now().UTC().Format(time.RFC3339Nano)
			if response.Phase == wire.TransferResult {
				t.awaitReceipt = true
				if response.State == "Canceled" && frame.Phase != wire.TransferResult {
					t.status.State = "Cancel requested"
				} else {
					s.terminal(t, response)
				}
			}
		}
	} else if t.sender != nil {
		err = t.sender.Handle(frame)
		if err == nil {
			t.status.ConfirmedBytes = t.sender.Confirmed()
			t.status.LastConfirmation = time.Now().UTC().Format(time.RFC3339Nano)
		}
		if frame.Phase == wire.TransferResult && err == nil {
			terminal, _ := t.sender.Receipt()
			s.terminal(t, terminal)
		}
	} else if frame.Phase == wire.TransferResult && !t.terminal {
		s.terminal(t, frame)
	}
	if err != nil && !t.terminal {
		s.fail(t, err)
	}
	if t.terminal && t.pending == nil && t.status.State != "Complete" {
		f := t.begin
		f.Source = ""
		f.Destination = ""
		f.Phase = wire.TransferResult
		f.State = t.status.State
		f.Error = t.status.Error
		f.CleanupError = t.status.CleanupError
		f.Offset = t.status.ConfirmedBytes
		t.pending = &f
		t.replyNeeded = true
	}
	terminal := t.terminal
	t.mu.Unlock()
	if terminal {
		s.release(t)
		return nil
	}
	return err
}

// adoptGenerated admits output only for the authenticated existing producer job.
// It never accepts an unsolicited arbitrary file or a transfer UUID as authority.
func (s *Service) adoptGenerated(origin uuid.UUID, job wire.Job, frame wire.Transfer) (*entry, error) {
	if err := frame.Validate(); err != nil {
		return nil, err
	}
	original, err := s.repo.GetInfo(job.ID)
	if err != nil {
		return nil, err
	}
	command := strings.Fields(strings.ToLower(original.Command()))
	if origin != job.AgentID || original.AgentID() != origin || job.Token != original.Token() || original.Type() != wire.MODULE.String() || len(command) == 0 || command[0] != "minidump" || original.Status() == info.COMPLETE || original.Status() == info.CANCELED || frame.Direction != wire.Download || frame.Phase != wire.TransferBegin || frame.TotalSize < 0 || frame.Destination != "" {
		return nil, fmt.Errorf("generated transfer binding rejected")
	}
	name := filepath.Base(strings.ReplaceAll(frame.Source, "\\", "/"))
	if name == "." || name == ".." || name == "/" || name == "" {
		return nil, fmt.Errorf("invalid generated filename")
	}
	t := &entry{job: job, begin: frame, grant: make(chan struct{}), sent: true, generated: true}
	t.job.Payload = nil
	t.status = pb.TransferStatus{JobId: job.ID, TransferId: frame.TransferID.String(), AgentId: origin.String(), Direction: string(wire.Download), Source: frame.Source, Destination: filepath.Join(s.root, "data", "agents", origin.String(), "artifacts", original.ID(), name), State: "Queued", ChunkSize: frame.ChunkSize, TotalBytes: frame.TotalSize}
	s.mu.Lock()
	selected := s.defaultChunk
	s.mu.Unlock()
	if selected == 0 {
		selected = wire.DefaultChunkSize
	}
	t.begin.ChunkSize = selected
	t.status.ChunkSize = selected
	var routeErr error
	if s.fit != nil {
		routeErr = s.fit(origin, t.begin)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, fmt.Errorf("server is shutting down")
	}
	if existing := s.entries[job.ID]; existing != nil {
		return existing, nil
	}
	if routeErr != nil {
		t.terminal = true
		t.status.State = "Failed"
		t.status.Error = errorText(routeErr)
		f := t.begin
		f.Phase = wire.TransferResult
		f.Source = ""
		f.Destination = ""
		f.State = "Failed"
		f.Error = t.status.Error
		t.pending = &f
		t.replyNeeded = true
		t.awaitReceipt = true
		s.entries[job.ID] = t
		s.updateJob(t)
		return t, nil
	}
	if len(s.active) >= 8 || s.active[origin] != nil {
		if len(s.queue) >= 32 {
			t.terminal = true
			t.status.State = "Failed"
			t.status.Error = "generated transfer admission is full"
			f := t.begin
			f.Source = ""
			f.Destination = ""
			f.Phase = wire.TransferResult
			f.State = "Failed"
			f.Error = t.status.Error
			t.pending = &f
			t.replyNeeded = true
			t.awaitReceipt = true
			s.entries[job.ID] = t
			s.updateJob(t)
			return t, nil
		}
		s.queue = append(s.queue, t)
	} else {
		s.active[origin] = t
		t.activate()
	}
	s.entries[job.ID] = t
	s.updateJob(t)
	return t, nil
}

// SetDefault sets the launch default used when an existing producer hands over a
// generated file. Explicit upload/download geometry is selected at their admission.
func (s *Service) SetDefault(size int64) { s.mu.Lock(); s.defaultChunk = size; s.mu.Unlock() }

// Shutdown stops admission and attempts cleanup of all owned local files. Sent
// jobs cannot claim remote cleanup while the other peer is unreachable.
func (s *Service) Shutdown() error {
	s.mu.Lock()
	s.closing = true
	entries := make([]*entry, 0, len(s.entries))
	for _, t := range s.entries {
		entries = append(entries, t)
	}
	s.mu.Unlock()
	var result error
	for _, t := range entries {
		t.mu.Lock()
		if !t.terminal {
			reason := "server shutdown"
			if t.sent {
				reason += "; remote cleanup unconfirmed"
			}
			s.fail(t, errors.New(reason))
		}
		if t.status.CleanupError != "" {
			result = errors.Join(result, errors.New(t.status.CleanupError))
		}
		t.mu.Unlock()
	}
	return result
}

// SetRouteCheck installs the launch-time route budget check. Listener resolution
// stays outside this package to avoid a cycle through the HTTP message handler.
func (s *Service) SetRouteCheck(check func(uuid.UUID, wire.Transfer) error) { s.fit = check }
