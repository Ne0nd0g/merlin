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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	infoJobs "github.com/Ne0nd0g/merlin/v2/pkg/jobs"
	transfers "github.com/Ne0nd0g/merlin/v2/pkg/services/transfer"
)

const (
	resultStoreCap = int64(1 << 30)
	resultChunkMax = uint32(256 << 10)
)

// ResultChunk is one bounded portion of a job's verified output.
type ResultChunk struct {
	JobID             string
	AgentID           string
	Kind              string
	State             string
	Channel           string
	Data              []byte
	TotalBytes        uint64
	NextOffset        uint64
	Finished          bool
	UnavailableReason string
	ReceivedUnix      int64
}

type storedResult struct {
	files        map[string]string
	sizes        map[string]int64
	reason       string
	receivedUnix int64
}

// resultStore keeps job-indexed output separate from the legacy broadcast queue.
// It is cleared on server start because the corresponding job index is in memory.
type resultStore struct {
	mu      sync.Mutex
	root    string
	used    int64
	records map[string]storedResult
}

// ConfigureResults initializes a private server-lifetime output spool.
func (s *Service) ConfigureResults(root string) error {
	if err := os.MkdirAll(root, 0700); err != nil {
		return fmt.Errorf("create job result directory: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("job result directory must be private")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("read job result directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected entry in job result directory")
		}
		if err := os.Remove(filepath.Join(root, entry.Name())); err != nil {
			return fmt.Errorf("clear previous job result: %w", err)
		}
	}
	s.results = &resultStore{root: root, records: make(map[string]storedResult)}
	return nil
}

// resultFileBase hashes a job ID into a fixed-length spool filename without interpreting the ID as a
// path.
func resultFileBase(jobID string) string {
	hash := sha256.Sum256([]byte(jobID))
	return hex.EncodeToString(hash[:])
}

// ResultAgentID returns the callback owning a retained job without reading
// result data. Unknown jobs have no owner.
func (s *Service) ResultAgentID(jobID string) (string, bool) {
	info, err := s.jobRepo.GetInfo(jobID)
	if err != nil {
		return "", false
	}
	return info.AgentID().String(), true
}

// retainResult records output only after the caller has verified the Agent's
// job ID, task token and callback association. Failure remains queryable.
func (s *Service) retainResult(jobID string, stdout, stderr, summary string) {
	if s.results == nil {
		return
	}
	store := s.results
	store.mu.Lock()
	defer store.mu.Unlock()
	if previous, exists := store.records[jobID]; exists {
		for _, size := range previous.sizes {
			store.used -= size
		}
		for _, path := range previous.files {
			_ = os.Remove(path)
		}
	}
	channels := map[string]string{"stdout": stdout, "stderr": stderr, "summary": summary}
	total := int64(len(stdout)) + int64(len(stderr)) + int64(len(summary))
	if total > resultStoreCap-store.used {
		store.records[jobID] = storedResult{reason: "job result store capacity exceeded"}
		return
	}
	entry := storedResult{files: make(map[string]string), sizes: make(map[string]int64), receivedUnix: time.Now().UTC().Unix()}
	base := resultFileBase(jobID)
	for channel, value := range channels {
		path := filepath.Join(store.root, base+"."+channel)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			for _, written := range entry.files {
				_ = os.Remove(written)
			}
			store.records[jobID] = storedResult{reason: "job result storage failed"}
			return
		}
		entry.files[channel] = path
		entry.sizes[channel] = int64(len(value))
	}
	store.used += total
	store.records[jobID] = entry
}

// ValidateResultChannel checks request syntax without consulting job identity
// or ownership, so missing and forbidden jobs have identical error behavior.
func ValidateResultChannel(channel string) error {
	if channel != "stdout" && channel != "stderr" && channel != "summary" {
		return fmt.Errorf("result channel must be stdout, stderr or summary")
	}
	return nil
}

// GetResult returns a read-only view of the retained job's specified output
// channel. It never polls, changes or submits an Agent job.
func (s *Service) GetResult(jobID, channel string, offset uint64, maximum uint32) (ResultChunk, error) {
	chunk := ResultChunk{JobID: jobID, Channel: channel}
	if err := ValidateResultChannel(channel); err != nil {
		return chunk, err
	}
	info, err := s.jobRepo.GetInfo(jobID)
	if err != nil {
		chunk.State = "missing"
		return chunk, nil
	}
	chunk.AgentID = info.AgentID().String()
	chunk.Kind = info.Type()
	if info.Type() == "Transfer" {
		transfer, err := transfers.NewService().Get(jobID)
		if err != nil {
			chunk.State = "unavailable"
			chunk.UnavailableReason = "transfer status is unavailable"
			return chunk, nil
		}
		chunk.State = "pending"
		if transfer.LastConfirmation != "" {
			if received, err := time.Parse(time.RFC3339Nano, transfer.LastConfirmation); err == nil {
				chunk.ReceivedUnix = received.Unix()
			}
		}
		if transfer.State == "Complete" {
			chunk.State = "complete"
		}
		if transfer.State == "Canceled" || transfer.State == "Failed" {
			chunk.State = "unavailable"
			chunk.UnavailableReason = transfer.State
		}
		if channel == "summary" {
			data, _ := json.Marshal(map[string]any{"kind": "transfer", "state": transfer.State, "direction": transfer.Direction, "confirmed_bytes": transfer.ConfirmedBytes, "total_bytes": transfer.TotalBytes, "error": transfer.Error})
			chunk.TotalBytes = uint64(len(data))
			if offset > uint64(len(data)) {
				return chunk, fmt.Errorf("result offset is beyond the end")
			}
			if maximum == 0 || maximum > resultChunkMax {
				maximum = resultChunkMax
			}
			end := offset + uint64(maximum)
			if end > uint64(len(data)) {
				end = uint64(len(data))
			}
			chunk.Data = data[offset:end]
			chunk.NextOffset = end
			chunk.Finished = end == uint64(len(data))
		} else {
			chunk.Finished = true
		}
		return chunk, nil
	}
	if info.Status() != infoJobs.COMPLETE && info.Status() != infoJobs.CANCELED {
		chunk.State = "pending"
		return chunk, nil
	}
	if info.Status() == infoJobs.CANCELED {
		chunk.State = "unavailable"
		chunk.UnavailableReason = "job was canceled"
		return chunk, nil
	}
	if s.results == nil {
		chunk.State = "unavailable"
		chunk.UnavailableReason = "job result store is unavailable"
		return chunk, nil
	}
	store := s.results
	store.mu.Lock()
	entry, exists := store.records[jobID]
	if !exists || entry.reason != "" {
		store.mu.Unlock()
		chunk.State = "unavailable"
		if exists {
			chunk.UnavailableReason = entry.reason
		} else {
			chunk.UnavailableReason = "job result was not retained"
		}
		return chunk, nil
	}
	path := entry.files[channel]
	size := entry.sizes[channel]
	chunk.ReceivedUnix = entry.receivedUnix
	store.mu.Unlock()
	chunk.State = "complete"
	chunk.TotalBytes = uint64(size)
	if offset > uint64(size) {
		return chunk, fmt.Errorf("result offset is beyond the end")
	}
	if maximum == 0 || maximum > resultChunkMax {
		maximum = resultChunkMax
	}
	remaining := uint64(size) - offset
	length := uint64(maximum)
	if remaining < length {
		length = remaining
	}
	file, err := os.Open(path) // #nosec G304 -- file name is a hash of a verified job ID inside the private result spool
	if err != nil {
		chunk.State = "unavailable"
		chunk.UnavailableReason = "job result file is unavailable"
		return chunk, nil
	}
	defer func() { _ = file.Close() }()
	chunk.Data = make([]byte, length)
	if length > 0 {
		if _, err := file.ReadAt(chunk.Data, int64(offset)); err != nil && err != io.EOF {
			chunk.State = "unavailable"
			chunk.Data = nil
			chunk.UnavailableReason = "job result read failed"
			return chunk, nil
		}
	}
	chunk.NextOffset = offset + length
	chunk.Finished = chunk.NextOffset == uint64(size)
	return chunk, nil
}
