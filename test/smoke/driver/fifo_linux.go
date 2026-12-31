//go:build linux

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
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
)

// produceFIFO writes the known fixture once. In the cancellation case it keeps
// the producer open after the first successful write until the CLI cancels.
func produceFIFO(pipe, reference string, hold bool) (<-chan struct{}, <-chan error, func()) {
	written := make(chan struct{})
	done := make(chan error, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	go func() {
		f, err := os.OpenFile(pipe, os.O_WRONLY, 0600) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = f.Close() }()
		source, err := os.Open(reference) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = source.Close() }()
		if hold {
			block := make([]byte, 64<<10)
			if _, err = io.ReadFull(source, block); err != nil {
				done <- err
				return
			}
			if _, err = f.Write(block); err != nil {
				done <- err
				return
			}
			close(written)
			<-release
		} else {
			close(written)
		}
		_, err = io.CopyBuffer(f, source, make([]byte, 64<<10))
		done <- err
	}()
	return written, done, unblock
}

func runFIFOCase(ctx context.Context, s *cliSession, agentID, direction, phase string) (err error) {
	label := "fifo-" + direction + "-" + phase
	pipe := filepath.Join(workdir, label+"-source.pipe")
	if err = syscall.Mkfifo(pipe, 0600); err != nil {
		return err
	}
	reference := filepath.Join(workdir, label+"-reference.bin")
	if err = writeFixture(reference, 4<<20); err != nil {
		return err
	}
	destination := filepath.Join(workdir, label+"-destination.bin")
	if direction == "download" {
		destination = filepath.Join(workdir, "data", "agents", agentID, filepath.Base(pipe))
	}
	if err = os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return err
	}
	row := transferCase{ID: label, Protocol: "HTTP", Agent: agentID, Source: reference, Destination: destination, Size: 4 << 20, Outcome: "NOT RUN"}
	defer func() { err = finishBehaviorRow(&row, err) }()
	_, row.Digest, err = fixtureHash(reference)
	if err != nil {
		return err
	}
	sentinel := ""
	if phase == "cancel" {
		sentinel = filepath.Join(workdir, label+"-sentinel.bin")
		if err = os.WriteFile(sentinel, bytes.Repeat([]byte{0xa5}, 32), 0600); err != nil {
			return err
		}
		if err = os.WriteFile(destination, bytes.Repeat([]byte{0xa5}, 32), 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
			return err
		}
	}
	written, done, release := produceFIFO(pipe, reference, phase == "cancel")
	defer release()
	command := direction + " --chunk-size 524288 -- " + strconv.Quote(pipe)
	if direction == "upload" {
		command += " " + strconv.Quote(destination)
	}
	reply, issueErr := s.exchange(command)
	row.Issued, row.Job = reply.Issued, reply.Job
	if issueErr != nil && row.Job == "" {
		return issueErr
	}
	if row.Job == "" {
		return fmt.Errorf("CLI did not create FIFO transfer")
	}
	if phase == "cancel" {
		select {
		case <-written:
		case e := <-done:
			return fmt.Errorf("producer stopped before cancellation: %v", e)
		case <-ctx.Done():
			return ctx.Err()
		}
		if err = cancelFromCLI(s, row.Job); err != nil {
			return err
		}
		release()
	}
	final, e := terminalTransfer(ctx, row.Job)
	if e != nil {
		return e
	}
	select {
	case e := <-done:
		if phase == "complete" && e != nil {
			return e
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	if phase == "cancel" {
		if err = verifyPreserved(&row, sentinel, final); err != nil {
			return err
		}
	} else {
		if err = verifyDelivery(&row, final); err != nil {
			return err
		}
	}
	return noOwnedPartials()
}

func runFIFO(ctx context.Context, agentID, addr string) error {
	s, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.exchange("interact " + agentID); err != nil {
		return err
	}
	for _, phase := range []string{"complete", "cancel"} {
		for _, direction := range []string{"upload", "download"} {
			if err = runFIFOCase(ctx, s, agentID, direction, phase); err != nil {
				return err
			}
		}
	}
	return nil
}
