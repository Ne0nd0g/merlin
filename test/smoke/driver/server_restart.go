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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type processIdentity struct {
	PID   int    `json:"pid"`
	Start string `json:"start"`
	Exe   string `json:"exe"`
}

// stopRecordedServer kills only the server instance recorded for this owned
// evidence directory, after rechecking its PID, start tick and executable.
func stopRecordedServer() error {
	data, err := os.ReadFile(filepath.Join(workdir, "owned-processes.jsonl"))
	if err != nil {
		return err
	}
	expected := filepath.Join(workdir, "merlinServer")
	var target *processIdentity
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var row processIdentity
		if err = json.Unmarshal(line, &row); err != nil {
			return err
		}
		if row.Exe == expected {
			if target != nil {
				return fmt.Errorf("multiple owned server identities")
			}
			target = &row
		}
	}
	if target == nil {
		return fmt.Errorf("owned server identity missing")
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", target.PID))
	if err != nil {
		return err
	}
	end := strings.LastIndex(string(stat), ")")
	if end < 0 {
		return fmt.Errorf("invalid owned server stat")
	}
	fields := strings.Fields(string(stat)[end+1:])
	if len(fields) < 20 || fields[19] != target.Start {
		return fmt.Errorf("owned server PID start tick changed")
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", target.PID))
	if err != nil || exe != expected {
		return fmt.Errorf("owned server executable changed: %v", err)
	}
	return syscall.Kill(target.PID, syscall.SIGKILL)
}

func awaitFreeLoopback(ctx context.Context, addr string) error {
	return waitCondition(ctx, func() (bool, error) {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return false, nil
		}
		_ = listener.Close()
		return true, nil
	})
}

func startReplacementServer(ctx context.Context, addr string) (func(), error) {
	logfile, err := os.Create(filepath.Join(workdir, "server-restarted.log"))
	if err != nil {
		return nil, err
	}
	process := exec.Command(filepath.Join(workdir, "merlinServer"), "-addr", addr) // #nosec G204 -- owned loopback test launches its fixed local fixture binary
	process.Dir = workdir
	process.Stdout, process.Stderr = logfile, logfile
	if err = process.Start(); err != nil {
		_ = logfile.Close()
		return nil, err
	}
	if err = recordOwnedProcess(process.Process); err != nil {
		_ = process.Process.Kill()
		_, _ = process.Process.Wait()
		_ = logfile.Close()
		return nil, err
	}
	stop := func() { _ = process.Process.Kill(); _, _ = process.Process.Wait(); _ = logfile.Close() }
	err = waitCondition(ctx, func() (bool, error) {
		c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e != nil {
			return false, nil
		}
		_ = c.Close()
		_, e = client.GetListenerDefaultOptions(ctx, &pb.String{Data: "http"})
		return e == nil, nil
	})
	if err != nil {
		stop()
		return nil, err
	}
	return stop, nil
}

func addRestartListener(ctx context.Context) (func(), error) {
	defaults, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: "http"})
	if err != nil {
		return nil, err
	}
	opts := defaults.GetOptions()
	if opts == nil {
		opts = map[string]string{}
	}
	opts["Protocol"] = "HTTP"
	opts["Interface"] = lhost
	opts["Port"] = "18080"
	opts["PSK"] = psk
	opts["URLS"] = "/one,/two"
	before := idSet(listenerIDs(ctx))
	if _, err = client.CreateListener(ctx, &pb.Options{Options: opts}); err != nil {
		return nil, err
	}
	id := firstNew(listenerIDs(ctx), before)
	if id == "" {
		return nil, fmt.Errorf("restarted server listener was not created")
	}
	if _, err = client.StartListener(ctx, &pb.ID{Id: id}); err != nil {
		return nil, err
	}
	stop := func() {
		clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = client.StopListener(clean, &pb.ID{Id: id})
		_, _ = client.RemoveListener(clean, &pb.ID{Id: id})
	}
	return stop, nil
}

// runServerRestart stops only the recorded server during actual upload staging,
// then checks a new server does not resume that job or its orphan spool.
func runServerRestart(ctx context.Context, t transport, oldAgent, addr string, stopOld func()) (err error) {
	row := transferCase{ID: "restart-server", Protocol: t.name, Agent: oldAgent, Outcome: "NOT RUN"}
	defer func() { err = finishBehaviorRow(&row, err) }()
	oldCLI, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer oldCLI.Close()
	if _, err = oldCLI.exchange("interact " + oldAgent); err != nil {
		return err
	}
	destination := filepath.Join(workdir, "restart-server-destination.bin")
	sentinel := filepath.Join(workdir, "restart-server-sentinel.bin")
	original := bytes.Repeat([]byte{0xa5}, 32)
	if err = os.WriteFile(destination, original, 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
		return err
	}
	if err = os.WriteFile(sentinel, original, 0600); err != nil {
		return err
	}
	held, release, err := holdBoundary("merlinServer", "stage-write")
	if err != nil {
		return err
	}
	defer release()
	oldSource := filepath.Join(workdir, "restart-server-old-source.bin")
	if err = writeFixture(oldSource, 4<<20); err != nil {
		return err
	}
	command := func(source string) string {
		return "upload --chunk-size 524288 -- " + strconv.Quote(source) + " " + strconv.Quote(destination)
	}
	oldReply, e := oldCLI.exchange(command(oldSource))
	row.Issued, row.Job = oldReply.Issued, oldReply.Job
	if e != nil && oldReply.Job == "" {
		return e
	}
	if oldReply.Job == "" {
		return fmt.Errorf("old server transfer was not admitted")
	}
	if err = waitHeld(ctx, held); err != nil {
		return err
	}
	oldSpools, e := filepath.Glob(filepath.Join(workdir, "data", "temp", "file-transfers", ".merlin-upload-*.partial"))
	if e != nil {
		return e
	}
	if len(oldSpools) != 1 {
		return fmt.Errorf("old staging spool count differs: %d", len(oldSpools))
	}
	if err = verifyFixture(sentinel, destination); err != nil {
		return err
	}
	if err = stopRecordedServer(); err != nil {
		return err
	}
	stopOld()
	release()
	if err = awaitFreeLoopback(ctx, addr); err != nil {
		return err
	}
	stopServer, e := startReplacementServer(ctx, addr)
	if e != nil {
		return e
	}
	defer stopServer()
	if _, e = client.GetTransfer(ctx, &pb.ID{Id: oldReply.Job}); status.Code(e) != codes.NotFound {
		return fmt.Errorf("old transfer survived server restart: %v", e)
	}
	stopListener, e := addRestartListener(ctx)
	if e != nil {
		return e
	}
	defer stopListener()
	freshAgent, stopAgent, e := launchAgent(ctx, t, "/two")
	if e != nil {
		return e
	}
	defer stopAgent()
	if e = runJob(ctx, "fresh Agent capability check", freshAgent, func() (*pb.Message, error) { return client.CheckIn(ctx, &pb.ID{Id: freshAgent}) }); e != nil {
		return e
	}
	if e = runJob(ctx, "fresh Agent ordinary PWD", freshAgent, func() (*pb.Message, error) { return client.PWD(ctx, &pb.ID{Id: freshAgent}) }); e != nil {
		return e
	}
	freshCLI, e := startCLI(ctx, addr)
	if e != nil {
		return e
	}
	defer freshCLI.Close()
	if _, e = freshCLI.exchange("interact " + freshAgent); e != nil {
		return e
	}
	newSource := filepath.Join(workdir, "restart-server-new-source.bin")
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
	freshReply, e := freshCLI.exchange(command(newSource))
	if e != nil && freshReply.Job == "" {
		return e
	}
	if freshReply.Job == "" {
		return fmt.Errorf("fresh server transfer was not admitted")
	}
	final, e := terminalTransfer(ctx, freshReply.Job)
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
	if _, e = client.GetTransfer(ctx, &pb.ID{Id: oldReply.Job}); status.Code(e) != codes.NotFound {
		return fmt.Errorf("old transfer reappeared: %v", e)
	}
	remaining, e := filepath.Glob(filepath.Join(workdir, "data", "temp", "file-transfers", ".merlin-upload-*.partial"))
	if e != nil {
		return e
	}
	if len(remaining) != 1 || remaining[0] != oldSpools[0] {
		return fmt.Errorf("old spool was reused or fresh spool leaked")
	}
	evidence := map[string]any{"old_transfer_absent": true, "orphan_spool_count": len(remaining), "new_state": final.State, "new_agent_distinct": freshAgent != oldAgent}
	data, e := json.MarshalIndent(evidence, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(filepath.Join(workdir, "server-restart-state.json"), append(data, '\n'), 0600)
}
