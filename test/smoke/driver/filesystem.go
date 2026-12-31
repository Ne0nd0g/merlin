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
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// filesystemFixture creates an existing destination and independent sentinel
// reference. The actual transfer source is kept separate from the checker input.
func filesystemFixture(direction, label, agentID string) (source, destination, reference string, err error) {
	source = filepath.Join(workdir, label+"-source.bin")
	if err = writeFixture(source, 4<<20); err != nil {
		return
	}
	if direction == "upload" {
		destination = filepath.Join(workdir, label+"-directory", label+"-destination.bin")
	} else {
		destination = filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))
	}
	if err = os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return
	}
	reference = filepath.Join(workdir, label+"-sentinel.bin")
	sentinel := bytes.Repeat([]byte{0xa5}, 32)
	if err = os.WriteFile(reference, sentinel, 0600); err != nil {
		return
	}
	if err = os.WriteFile(destination, sentinel, 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
		return
	}
	return
}

func filesystemCommand(s *cliSession, direction, source, destination string) (ptyReply, error) {
	command := direction + " --chunk-size 524288 -- " + strconv.Quote(source)
	if direction == "upload" {
		command += " " + strconv.Quote(destination)
	}
	return s.exchange(command)
}

// runFilesystemFailure exercises a real destination error through the CLI,
// server and Agent, then checks the original and each hard-link alias on disk.
func runFilesystemFailure(ctx context.Context, s *cliSession, agentID, direction, kind string) (err error) {
	label := "filesystem-" + direction + "-" + kind
	source, destination, reference, err := filesystemFixture(direction, label, agentID)
	if err != nil {
		return err
	}
	row := transferCase{ID: label, Protocol: "HTTP", Agent: agentID, Source: reference, Destination: destination, Size: 32, Outcome: "NOT RUN"}
	defer func() { err = finishBehaviorRow(&row, err) }()
	_, row.Digest, err = fixtureHash(reference)
	if err != nil {
		return err
	}
	var alias string
	if kind == "hardlink" {
		alias = filepath.Join(workdir, label+"-alias.bin")
		if err = os.Link(destination, alias); err != nil {
			return err
		}
	}
	parent := filepath.Dir(destination)
	if kind == "permission" {
		if err = os.Chmod(parent, 0500); err != nil { // #nosec G302 -- permission test intentionally sets directory mode or copies an executable fixture
			return err
		}
		defer func() {
			if e := os.Chmod(parent, 0700); e != nil && err == nil { // #nosec G302 -- permission test intentionally sets directory mode or copies an executable fixture
				err = e
			}
		}()
	}
	reply, issueErr := filesystemCommand(s, direction, source, destination)
	row.Issued, row.Job = reply.Issued, reply.Job
	if issueErr != nil && row.Job == "" {
		return issueErr
	}
	if row.Job == "" {
		return fmt.Errorf("CLI did not create transfer")
	}
	final, e := terminalTransfer(ctx, row.Job)
	if e != nil {
		return e
	}
	if kind == "permission" {
		if err = os.Chmod(parent, 0700); err != nil { // #nosec G302 -- permission test intentionally sets directory mode or copies an executable fixture
			return err
		}
	}
	if final.State != "Failed" || final.Error == "" {
		return fmt.Errorf("filesystem rejection missing: state=%s error=%s", final.State, final.Error)
	}
	if kind == "hardlink" && !strings.Contains(strings.ToLower(final.Error), "hard") {
		return fmt.Errorf("hard-link rejection unclear: %s", final.Error)
	}
	if err = verifyFixture(reference, destination); err != nil {
		return err
	}
	if alias != "" {
		if err = verifyFixture(reference, alias); err != nil {
			return err
		}
	}
	info, e := os.Stat(destination)
	if e != nil {
		return e
	}
	if info.Mode().Perm() != 0640 {
		return fmt.Errorf("original permission bits changed")
	}
	if err = noOwnedPartials(); err != nil {
		return err
	}
	row.ActualSize, row.ActualDigest, err = fixtureHash(destination)
	return err
}

func runFilesystem(ctx context.Context, agentID, addr string) error {
	s, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.exchange("interact " + agentID); err != nil {
		return err
	}
	for _, kind := range []string{"hardlink", "permission"} {
		for _, direction := range []string{"upload", "download"} {
			if err = runFilesystemFailure(ctx, s, agentID, direction, kind); err != nil {
				return err
			}
		}
	}
	for _, direction := range []string{"upload", "download"} {
		if err = runReplacementFailure(ctx, s, agentID, direction); err != nil {
			return err
		}
	}
	return nil
}

// runReplacementFailure revokes directory replacement rights only after the
// production receiver has validated and synced its owned partial file.
func runReplacementFailure(ctx context.Context, s *cliSession, agentID, direction string) (err error) {
	label := "filesystem-" + direction + "-replace"
	source, destination, reference, err := filesystemFixture(direction, label, agentID)
	if err != nil {
		return err
	}
	row := transferCase{ID: label, Protocol: "HTTP", Agent: agentID, Source: reference, Destination: destination, Size: 32, Outcome: "NOT RUN"}
	defer func() { err = finishBehaviorRow(&row, err) }()
	_, row.Digest, err = fixtureHash(reference)
	if err != nil {
		return err
	}
	receiver := "merlinAgent"
	if direction == "download" {
		receiver = "merlinServer"
	}
	held, release, e := holdBoundary(receiver, "commit-before")
	if e != nil {
		return e
	}
	defer release()
	reply, issueErr := filesystemCommand(s, direction, source, destination)
	row.Issued, row.Job = reply.Issued, reply.Job
	if issueErr != nil && row.Job == "" {
		return issueErr
	}
	if row.Job == "" {
		return fmt.Errorf("CLI did not create transfer")
	}
	if err = waitHeld(ctx, held); err != nil {
		return err
	}
	parent := filepath.Dir(destination)
	if err = os.Chmod(parent, 0500); err != nil { // #nosec G302 -- permission test intentionally sets directory mode or copies an executable fixture
		return err
	}
	defer func() {
		if e := os.Chmod(parent, 0700); e != nil && err == nil { // #nosec G302 -- permission test intentionally sets directory mode or copies an executable fixture
			err = e
		}
	}()
	release()
	final, e := terminalTransfer(ctx, row.Job)
	if e != nil {
		return e
	}
	if err = os.Chmod(parent, 0700); err != nil { // #nosec G302 -- permission test intentionally sets directory mode or copies an executable fixture
		return err
	}
	if final.State != "Failed" || final.Error == "" {
		return fmt.Errorf("replacement error was not reported: state=%s error=%s", final.State, final.Error)
	}
	if err = verifyFixture(reference, destination); err != nil {
		return err
	}
	info, e := os.Stat(destination)
	if e != nil {
		return e
	}
	if info.Mode().Perm() != 0640 {
		return fmt.Errorf("replacement error changed original permissions")
	}
	partials, e := filepath.Glob(filepath.Join(parent, ".merlin-*.partial"))
	if e != nil {
		return e
	}
	if len(partials) > 0 && final.CleanupError == "" {
		return fmt.Errorf("incomplete data remains without visible cleanup error")
	}
	row.ActualSize, row.ActualDigest, err = fixtureHash(destination)
	return err
}
