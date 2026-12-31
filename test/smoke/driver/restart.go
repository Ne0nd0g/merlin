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
	"encoding/json"
	"fmt"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"os"
	"path/filepath"
	"strconv"
)

// runAgentRestart stops only its recorded Agent while a validated partial is
// held before replacement, then starts a fresh Agent for a new invocation.
func runAgentRestart(ctx context.Context, t transport, oldAgent string, stopOld func(), addr string) (err error) {
	row := transferCase{ID: "restart-agent", Protocol: t.name, Agent: oldAgent, Outcome: "NOT RUN"}
	defer func() { err = finishBehaviorRow(&row, err) }()
	s, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.exchange("interact " + oldAgent); err != nil {
		return err
	}
	destination := filepath.Join(workdir, "restart-agent-destination.bin")
	sentinel := filepath.Join(workdir, "restart-agent-sentinel.bin")
	original := bytes.Repeat([]byte{0xa5}, 32)
	if err = os.WriteFile(destination, original, 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
		return err
	}
	if err = os.WriteFile(sentinel, original, 0600); err != nil {
		return err
	}
	held, release, err := holdBoundary("merlinAgent", "commit-before")
	if err != nil {
		return err
	}
	defer release()
	oldSource := filepath.Join(workdir, "restart-agent-old-source.bin")
	if err = writeFixture(oldSource, 4<<20); err != nil {
		return err
	}
	issue := func(session *cliSession, source string) (ptyReply, error) {
		return session.exchange("upload --chunk-size 524288 -- " + strconv.Quote(source) + " " + strconv.Quote(destination))
	}
	oldReply, e := issue(s, oldSource)
	row.Issued, row.Job = oldReply.Issued, oldReply.Job
	if e != nil && oldReply.Job == "" {
		return e
	}
	if oldReply.Job == "" {
		return fmt.Errorf("old Agent transfer was not admitted")
	}
	if err = waitHeld(ctx, held); err != nil {
		return err
	}
	if err = verifyFixture(sentinel, destination); err != nil {
		return fmt.Errorf("pre-replacement original changed: %w", err)
	}
	before, e := filepath.Glob(filepath.Join(workdir, ".merlin-*.partial"))
	if e != nil {
		return e
	}
	if len(before) != 1 {
		return fmt.Errorf("expected one validated old partial, found %d", len(before))
	}
	stopOld()
	release()
	oldState, e := currentTransfer(ctx, oldReply.Job)
	if e != nil {
		return e
	}
	if oldState.State == "Complete" {
		return fmt.Errorf("stopped Agent transfer was marked complete")
	}
	if err = cancelFromCLI(s, oldReply.Job); err != nil {
		return err
	}
	oldState, e = currentTransfer(ctx, oldReply.Job)
	if e != nil {
		return e
	}
	if oldState.State != "Cancel requested" || oldState.CleanupError != "" {
		return fmt.Errorf("lost Agent cleanup was falsely confirmed: %s", oldState.State)
	}
	if err = verifyFixture(sentinel, destination); err != nil {
		return err
	}
	newAgent, stopNew, e := launchAgent(ctx, t, "/two")
	if e != nil {
		return e
	}
	defer stopNew()
	if e = runJob(ctx, "fresh Agent capability check", newAgent, func() (*pb.Message, error) { return client.CheckIn(ctx, &pb.ID{Id: newAgent}) }); e != nil {
		return e
	}
	if e = runJob(ctx, "fresh Agent ordinary PWD", newAgent, func() (*pb.Message, error) { return client.PWD(ctx, &pb.ID{Id: newAgent}) }); e != nil {
		return e
	}
	fresh, e := startCLI(ctx, addr)
	if e != nil {
		return e
	}
	defer fresh.Close()
	if _, e = fresh.exchange("interact " + newAgent); e != nil {
		return e
	}
	newSource := filepath.Join(workdir, "restart-agent-new-source.bin")
	if err = writeFixture(newSource, 4<<20); err != nil {
		return err
	}
	f, e := os.OpenFile(newSource, os.O_RDWR, 0600) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if e != nil {
		return e
	}
	if _, e = f.WriteAt([]byte{0x42}, 0); e != nil {
		_ = f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		_ = f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	newReply, e := issue(fresh, newSource)
	if e != nil && newReply.Job == "" {
		return e
	}
	if newReply.Job == "" {
		return fmt.Errorf("fresh Agent transfer was not admitted")
	}
	final, e := terminalTransfer(ctx, newReply.Job)
	if e != nil {
		return e
	}
	row.Source, row.Destination, row.Size = newSource, destination, 4<<20
	_, row.Digest, err = fixtureHash(newSource)
	if err != nil {
		return err
	}
	if err = verifyDelivery(&row, final); err != nil {
		return err
	}
	oldState, e = currentTransfer(ctx, oldReply.Job)
	if e != nil || oldState.State == "Complete" {
		return fmt.Errorf("old Agent transfer resumed after new invocation")
	}
	after, e := filepath.Glob(filepath.Join(workdir, ".merlin-*.partial"))
	if e != nil {
		return e
	}
	if len(after) != 1 || after[0] != before[0] {
		return fmt.Errorf("orphaned partial was reused or new partial leaked")
	}
	evidence := map[string]any{"old_state": oldState.State, "old_partial_count": len(before), "new_state": final.State, "new_agent_distinct": newAgent != oldAgent}
	data, e := json.MarshalIndent(evidence, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(filepath.Join(workdir, "restart-state.json"), append(data, '\n'), 0600)
}
