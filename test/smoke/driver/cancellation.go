/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2023 Russel Van Tuyl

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

package main

import (
	"bytes"
	"context"
	"fmt"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// holdBoundary arms only the owned test build's exact I/O boundary. Every path
// releases it, and the product-side instrumentation has a fixed 30 second bound.
func holdBoundary(binary, name string) (string, func(), error) {
	base := filepath.Join(workdir, "control", binary+"-"+name)
	_ = os.Remove(base + ".held")
	if err := os.WriteFile(base+".hold", nil, 0600); err != nil {
		return "", nil, err
	}
	release := func() { _ = os.Remove(base + ".hold") }
	return base + ".held", release, nil
}
func waitHeld(ctx context.Context, path string) error {
	return waitCondition(ctx, func() (bool, error) {
		_, err := os.Stat(path)
		if os.IsNotExist(err) {
			return false, nil
		}
		return err == nil, err
	})
}
func prepareSentinel(direction, label, agentID string) (string, string, error) {
	dest := filepath.Join(workdir, label+"-destination.bin")
	if direction == "download" {
		dest = filepath.Join(workdir, "data", "agents", agentID, label+"-source.bin")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return "", "", err
	}
	reference := filepath.Join(workdir, label+"-sentinel.bin")
	data := bytes.Repeat([]byte{0xa5}, 32)
	if err := os.WriteFile(reference, data, 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(dest, data, 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
		return "", "", err
	}
	return dest, reference, nil
}
func noOwnedPartials() error {
	return filepath.WalkDir(workdir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasPrefix(d.Name(), ".merlin-") && strings.HasSuffix(d.Name(), ".partial") {
			return fmt.Errorf("owned partial remains after terminal cleanup")
		}
		return nil
	})
}
func verifyPreserved(row *transferCase, reference string, final *pb.TransferStatus) error {
	if final.State != "Canceled" || final.CleanupError != "" {
		return fmt.Errorf("cancellation was not confirmed with successful cleanup: %s; error=%s; cleanup=%s", final.State, final.Error, final.CleanupError)
	}
	if err := verifyFixture(reference, row.Destination); err != nil {
		return err
	}
	info, err := os.Stat(row.Destination)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0640 {
		return fmt.Errorf("cancellation changed original permissions")
	}
	row.Source = reference
	row.Size = 32
	_, row.Digest, err = fixtureHash(reference)
	if err != nil {
		return err
	}
	row.ActualSize, row.ActualDigest, err = fixtureHash(row.Destination)
	return err
}
func cancelFromCLI(s *cliSession, id string) error {
	reply, err := s.exchange("transfer cancel " + id)
	// An asynchronous canceled staging error may share this TUI prompt; the
	// independently checked terminal state proves the issued cancel's effect.
	if !reply.Issued {
		return fmt.Errorf("cancel command was not issued: %v", err)
	}
	return nil
}
func runCancellationCase(ctx context.Context, s *cliSession, agentID, direction, phase string) (err error) {
	label := "cancel-" + direction + "-" + phase
	_, reference, err := prepareSentinel(direction, label, agentID)
	if err != nil {
		return err
	}
	receiver := "merlinAgent"
	if direction == "download" {
		receiver = "merlinServer"
	}
	var held string
	release := func() {}
	switch phase {
	case "before", "after":
		held, release, err = holdBoundary(receiver, "commit-"+phase)
	case "staging":
		held, release, err = holdBoundary("merlinServer", "stage-write")
	}
	if err != nil {
		return err
	}
	defer release()
	row, e := startBehaviorTransfer(s, direction, label, agentID, 4<<20)
	err = e
	defer func() { err = finishBehaviorRow(&row, err) }()
	if err != nil {
		return err
	}
	if held != "" {
		if err = waitHeld(ctx, held); err != nil {
			return err
		}
	} else {
		err = waitCondition(ctx, func() (bool, error) {
			status, e := currentTransfer(ctx, row.Job)
			if e != nil {
				return false, e
			}
			if status.State == "Complete" || status.State == "Failed" {
				return false, fmt.Errorf("receiver-write cancel condition was not reached")
			}
			return status.ConfirmedBytes > 0 && status.ConfirmedBytes < 4<<20, nil
		})
		if err != nil {
			return err
		}
	}
	if phase == "before" || phase == "after" {
		if phase == "after" {
			if err = verifyFixture(row.Source, row.Destination); err != nil {
				return fmt.Errorf("replacement had not won: %w", err)
			}
		}
		mark, e := markEvents(receiver)
		if e != nil {
			return e
		}
		done := make(chan error, 1)
		go func() { done <- cancelFromCLI(s, row.Job) }()
		// The independent commit gate observes cancellation before waiting for a
		// blocked worker lock. This also makes the server-side ordering deterministic.
		err = waitCondition(ctx, func() (bool, error) {
			rows, e := sinceEvents(receiver, mark)
			if e != nil {
				return false, e
			}
			for _, r := range rows {
				if r.Kind == "cancel" {
					want := int64(1)
					if phase == "after" {
						want = 0
					}
					if r.A != want {
						return false, fmt.Errorf("wrong cancel/replace winner")
					}
					return true, nil
				}
			}
			return false, nil
		})
		release()
		select {
		case e := <-done:
			if err == nil {
				err = e
			}
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err != nil {
			return err
		}
	} else {
		if err = cancelFromCLI(s, row.Job); err != nil {
			return err
		}
		release()
	}
	final, err := terminalTransfer(ctx, row.Job)
	if err != nil {
		return err
	}
	if phase == "after" {
		if err = verifyDelivery(&row, final); err != nil {
			return err
		}
		if err = cancelFromCLI(s, row.Job); err != nil {
			return err
		}
		again, e := currentTransfer(ctx, row.Job)
		if e != nil || again.State != "Complete" {
			return fmt.Errorf("late cancel changed committed result")
		}
	} else {
		if err = verifyPreserved(&row, reference, final); err != nil {
			return err
		}
	}
	return noOwnedPartials()
}
func runQueuedCancel(ctx context.Context, s *cliSession, agentID string) (err error) {
	held, release, err := holdBoundary("merlinServer", "stage-write")
	if err != nil {
		return err
	}
	defer release()
	blocker, err := startBehaviorTransfer(s, "upload", "queue-blocker", agentID, 4<<20)
	if err != nil {
		return err
	}
	defer func() {
		release()
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_, _ = client.CancelTransfer(cleanup, &pb.ID{Id: blocker.Job})
	}()
	if err = waitHeld(ctx, held); err != nil {
		return err
	}
	_, reference, err := prepareSentinel("upload", "cancel-upload-queued", agentID)
	if err != nil {
		return err
	}
	row, e := startBehaviorTransfer(s, "upload", "cancel-upload-queued", agentID, 4<<20)
	err = e
	defer func() { err = finishBehaviorRow(&row, err) }()
	if err != nil {
		return err
	}
	status, err := currentTransfer(ctx, row.Job)
	if err != nil {
		return err
	}
	if status.State != "Queued" || status.StagedBytes != 0 || status.StagingGranted {
		return fmt.Errorf("queued transfer acquired data resources")
	}
	if err = cancelFromCLI(s, row.Job); err != nil {
		return err
	}
	final, err := terminalTransfer(ctx, row.Job)
	if err != nil {
		return err
	}
	if err = verifyPreserved(&row, reference, final); err != nil {
		return err
	}
	if err = cancelFromCLI(s, blocker.Job); err != nil {
		return err
	}
	release()
	final, err = terminalTransfer(ctx, blocker.Job)
	if err != nil {
		return err
	}
	if final.State != "Canceled" || final.CleanupError != "" {
		return fmt.Errorf("queue blocker cleanup was not confirmed")
	}
	return noOwnedPartials()
}
func runCancellation(ctx context.Context, t transport, agentID, addr string) error {
	s, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.exchange("interact " + agentID); err != nil {
		return err
	}
	if err = runCancellationCase(ctx, s, agentID, "upload", "staging"); err != nil {
		return err
	}
	if err = runQueuedCancel(ctx, s, agentID); err != nil {
		return err
	}
	for _, phase := range []string{"write", "before", "after"} {
		for _, direction := range []string{"upload", "download"} {
			if err = runCancellationCase(ctx, s, agentID, direction, phase); err != nil {
				return err
			}
		}
	}
	return nil
}
