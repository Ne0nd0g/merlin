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
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin. If not, see <http://www.gnu.org/licenses/>.
*/

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

// runWindowsTransport waits for the externally owned Windows Agent and checks
// the actual authenticated control and CLI file path. The shell coordinator
// owns the SSH tunnel, remote process and exact-identity cleanup.
func runWindowsTransport(ctx context.Context, t transport) error {
	if len(agentIDs(ctx)) != 0 {
		return fmt.Errorf("windows acceptance requires a fresh server with no Agent")
	}
	for _, name := range []string{"windows-upload-source.bin", "windows-download-source.bin"} {
		if err := writeFixture(filepath.Join(workdir, name), 4<<20); err != nil {
			return err
		}
	}
	agentID := waitFor(ctx, func() (string, bool) {
		ids := agentIDs(ctx)
		if len(ids) != 1 {
			return "", false
		}
		return ids[0], true
	})
	if agentID == "" {
		return fmt.Errorf("owned Windows Agent did not register through the tunnel")
	}
	if err := runJob(ctx, "Windows Agent pwd", agentID, func() (*pb.Message, error) {
		return client.PWD(ctx, &pb.ID{Id: agentID})
	}); err != nil {
		return err
	}
	if err := recordCase(transferCase{ID: "windows-controls", Protocol: t.name, Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
		return err
	}
	caps, err := client.TransferCapabilities(ctx, &emptypb.Empty{})
	if err != nil || caps.Protocol != "merlin-file-transfer/1" {
		return fmt.Errorf("windows transfer capability unavailable: %v", err)
	}
	session, err := startCLI(ctx, *fileTransferCLIAddress)
	if err != nil {
		return err
	}
	defer session.Close()
	if _, err = session.exchange("interact " + agentID); err != nil {
		return err
	}
	for _, direction := range []string{"upload", "download"} {
		if err = runWindowsDirection(ctx, session, t, agentID, direction); err != nil {
			return err
		}
	}
	if winSMBPipe != "" {
		return runWindowsSMB(ctx, agentID)
	}
	if err = runWindowsOverwrite(ctx, session, agentID); err != nil {
		return err
	}
	if err = runWindowsHardlink(ctx, session, agentID); err != nil {
		return err
	}
	return runWindowsCancel(ctx, session, agentID)
}

// runWindowsDirection verifies the real destination through a fresh read. For
// uploads SCP copies the Windows final file into the owned evidence directory;
// downloads reopen the final file in the server's Agent data directory.
func runWindowsDirection(ctx context.Context, session *cliSession, t transport, agentID, direction string) (err error) {
	row := transferCase{ID: "windows-" + direction, Protocol: t.name, Agent: agentID, Size: 4 << 20, Outcome: "NOT RUN"}
	started := time.Now()
	defer func() {
		row.ElapsedMillis = time.Since(started).Milliseconds()
		if err != nil {
			row.Error = err.Error()
			if row.Issued {
				row.Outcome = "FAIL"
			}
		} else {
			row.Outcome = "PASS"
		}
		if recordErr := recordCase(row); err == nil {
			err = recordErr
		}
	}()
	name := "windows-" + direction + "-source.bin"
	localSource := filepath.Join(workdir, name)
	if _, row.Digest, err = fixtureHash(localSource); err != nil {
		return err
	}
	row.Source = localSource
	remote := strings.TrimRight(winRemoteDir, "/") + "/"
	var command, localDestination string
	if direction == "upload" {
		remote += "upload-destination.bin"
		command = "upload -- " + localSource + " " + remote
		localDestination = filepath.Join(workdir, "windows-upload-readback.bin")
		row.Destination = remote
	} else {
		remote += "windows-download-source.bin"
		command = "download -- " + remote
		localDestination = filepath.Join(workdir, "data", "agents", agentID, "windows-download-source.bin")
		row.Source, row.Destination = remote, localDestination
	}
	reply, err := session.exchange(command)
	row.Issued, row.Job = reply.Issued, reply.Job
	if err != nil {
		return err
	}
	if reply.Job == "" {
		return fmt.Errorf("windows CLI did not return a transfer job")
	}
	if _, err = session.exchange("transfer " + reply.Job); err != nil {
		return err
	}
	final, err := waitTransfer(ctx, reply.Job)
	if err != nil {
		return err
	}
	if final.State != "Complete" || final.ConfirmedBytes != row.Size || final.TotalBytes != row.Size {
		return fmt.Errorf("windows transfer status/confirmed bytes differ")
	}
	if direction == "upload" {
		remoteSource := "merlinwin-transfer:" + remote
		copy := exec.CommandContext(ctx, "scp", "-q", "-F", winSSHConfig, remoteSource, localDestination) // #nosec G204 -- owned Windows fixture readback
		if output, copyErr := copy.CombinedOutput(); copyErr != nil {
			return fmt.Errorf("copy owned Windows destination: %w: %s", copyErr, output)
		}
	}
	row.ActualSize, row.ActualDigest, err = fixtureHash(localDestination)
	if err != nil {
		return err
	}
	if row.ActualSize != row.Size || row.ActualDigest != row.Digest {
		return fmt.Errorf("windows destination differs from independent source")
	}
	_, err = session.exchange("transfers")
	return err
}

// windowsState is read from the actual Windows destination after each fixture
// action. A status reply never substitutes for these filesystem observations.
type windowsState struct {
	Bytes    int64  `json:"bytes"`
	SHA      string `json:"sha256"`
	DACL     string `json:"dacl"`
	Partials int    `json:"partials"`
	Backups  int    `json:"backups"`
	AliasSHA string `json:"alias_sha256"`
}

// windowsAction invokes only the run-owned PowerShell fixture on the pinned VM.
func windowsAction(ctx context.Context, action, name string) (string, error) {
	script := strings.ReplaceAll(strings.TrimRight(winRemoteDir, "/")+"/windows_fixture.ps1", "/", "\\")
	command := exec.CommandContext(ctx, "ssh", "-F", winSSHConfig, "merlinwin-transfer", "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Action", action, "-Name", name) // #nosec G204 -- fixed owned Windows fixture script
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("windows fixture %s/%s: %w: %s", action, name, err, output)
	}
	return strings.TrimSpace(string(output)), nil
}

// windowsInspect reads bytes, digest, protected DACL and cleanup artifacts.
func windowsInspect(ctx context.Context, action, name string) (windowsState, error) {
	output, err := windowsAction(ctx, action, name)
	if err != nil {
		return windowsState{}, err
	}
	var state windowsState
	if err = json.Unmarshal([]byte(output), &state); err != nil {
		return state, fmt.Errorf("windows fixture state: %w: %s", err, output)
	}
	if state.DACL == "" || state.SHA == "" {
		return state, fmt.Errorf("windows fixture omitted ACL or digest")
	}
	return state, nil
}

// windowsRecord appends the case verdict without replacing a transfer error.
func windowsRecord(row *transferCase, start time.Time, err error) error {
	row.ElapsedMillis = time.Since(start).Milliseconds()
	if err != nil {
		row.Error = err.Error()
		if row.Issued {
			row.Outcome = "FAIL"
		}
	} else {
		row.Outcome = "PASS"
	}
	if recordErr := recordCase(*row); err == nil {
		return recordErr
	}
	return err
}

// windowsCopyBack independently hashes an actual Windows final destination.
func windowsCopyBack(ctx context.Context, name string) (int64, string, error) {
	local := filepath.Join(workdir, "windows-readback-"+name+".bin")
	remote := "merlinwin-transfer:" + strings.TrimRight(winRemoteDir, "/") + "/" + name
	copy := exec.CommandContext(ctx, "scp", "-q", "-F", winSSHConfig, remote, local) // #nosec G204 -- owned Windows destination readback
	if output, err := copy.CombinedOutput(); err != nil {
		return 0, "", fmt.Errorf("windows readback: %w: %s", err, output)
	}
	return fixtureHash(local)
}

// runWindowsOverwrite checks that replacement changes bytes while keeping the DACL.
func runWindowsOverwrite(ctx context.Context, session *cliSession, agentID string) (err error) {
	row := transferCase{ID: "windows-overwrite-acl", Protocol: "HTTPS", Agent: agentID, Size: 4 << 20, Outcome: "NOT RUN"}
	start := time.Now()
	defer func() { err = windowsRecord(&row, start, err) }()
	before, e := windowsInspect(ctx, "prepare", "overwrite")
	if e != nil {
		return e
	}
	source := filepath.Join(workdir, "windows-upload-source.bin")
	_, row.Digest, err = fixtureHash(source)
	if err != nil {
		return err
	}
	remote := strings.TrimRight(winRemoteDir, "/") + "/overwrite-destination.bin"
	row.Source, row.Destination = source, remote
	reply, e := session.exchange("upload -- " + source + " " + remote)
	row.Issued, row.Job = reply.Issued, reply.Job
	if e != nil {
		return e
	}
	if reply.Job == "" {
		return fmt.Errorf("windows overwrite job missing")
	}
	final, e := waitTransfer(ctx, reply.Job)
	if e != nil {
		return e
	}
	if final.ConfirmedBytes != row.Size {
		return fmt.Errorf("windows overwrite bytes unconfirmed")
	}
	after, e := windowsInspect(ctx, "inspect", "overwrite")
	if e != nil {
		return e
	}
	row.ActualSize, row.ActualDigest, err = windowsCopyBack(ctx, "overwrite-destination.bin")
	if err != nil {
		return err
	}
	if after.DACL != before.DACL || after.SHA != row.Digest || row.ActualDigest != row.Digest || row.ActualSize != row.Size || after.Partials != 0 || after.Backups != 0 {
		return fmt.Errorf("windows replacement changed ACL, bytes or owned-file cleanup")
	}
	return nil
}

// runWindowsHardlink checks both hard-link names survive rejection.
func runWindowsHardlink(ctx context.Context, session *cliSession, agentID string) (err error) {
	row := transferCase{ID: "windows-hardlink-rejection", Protocol: "HTTPS", Agent: agentID, Size: 32, Outcome: "NOT RUN"}
	start := time.Now()
	defer func() { err = windowsRecord(&row, start, err) }()
	before, e := windowsInspect(ctx, "prepare", "hardlink")
	if e != nil {
		return e
	}
	source := filepath.Join(workdir, "windows-upload-source.bin")
	remote := strings.TrimRight(winRemoteDir, "/") + "/hardlink-destination.bin"
	row.Source, row.Destination = source, remote
	row.Digest = before.SHA
	reply, e := session.exchange("upload -- " + source + " " + remote)
	row.Issued, row.Job = reply.Issued, reply.Job
	if e != nil && reply.Job == "" {
		return e
	}
	if reply.Job == "" {
		return fmt.Errorf("windows hard-link job missing")
	}
	final, e := terminalTransfer(ctx, reply.Job)
	if e != nil {
		return e
	}
	after, e := windowsInspect(ctx, "inspect", "hardlink")
	if e != nil {
		return e
	}
	row.ActualSize, row.ActualDigest = after.Bytes, after.SHA
	if final.State != "Failed" || !strings.Contains(strings.ToLower(final.Error), "hard") || after != before || after.AliasSHA != before.SHA || after.Partials != 0 || after.Backups != 0 {
		return fmt.Errorf("windows hard-link rejection or preservation failed: %s", final.Error)
	}
	return nil
}

// runWindowsCancel holds replacement until the real remote cancel wins.
func runWindowsCancel(ctx context.Context, session *cliSession, agentID string) (err error) {
	row := transferCase{ID: "windows-cancel-before-replace", Protocol: "HTTPS", Agent: agentID, Size: 32, Outcome: "NOT RUN"}
	start := time.Now()
	defer func() { err = windowsRecord(&row, start, err) }()
	before, e := windowsInspect(ctx, "prepare", "cancel")
	if e != nil {
		return e
	}
	if _, e = windowsAction(ctx, "arm", "cancel"); e != nil {
		return e
	}
	defer func() {
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer releaseCancel()
		_, _ = windowsAction(releaseCtx, "release", "cancel")
	}()
	source := filepath.Join(workdir, "windows-upload-source.bin")
	remote := strings.TrimRight(winRemoteDir, "/") + "/cancel-destination.bin"
	row.Source, row.Destination = source, remote
	row.Digest = before.SHA
	reply, e := session.exchange("upload -- " + source + " " + remote)
	row.Issued, row.Job = reply.Issued, reply.Job
	if e != nil {
		return e
	}
	if reply.Job == "" {
		return fmt.Errorf("windows cancellation job missing")
	}
	if err = waitCondition(ctx, func() (bool, error) { state, e := windowsAction(ctx, "held", "cancel"); return state == "True", e }); err != nil {
		return err
	}
	if err = cancelFromCLI(session, reply.Job); err != nil {
		return err
	}
	if err = waitCondition(ctx, func() (bool, error) {
		state, e := windowsAction(ctx, "cancel-won", "cancel")
		if e != nil {
			return false, e
		}
		if state == "lost" {
			return false, fmt.Errorf("windows replacement won before cancellation")
		}
		return state == "won", nil
	}); err != nil {
		return err
	}
	if _, err = windowsAction(ctx, "release", "cancel"); err != nil {
		return err
	}
	final, e := terminalTransfer(ctx, reply.Job)
	if e != nil {
		return e
	}
	after, e := windowsInspect(ctx, "inspect", "cancel")
	if e != nil {
		return e
	}
	row.ActualSize, row.ActualDigest = after.Bytes, after.SHA
	if final.State != "Canceled" || final.CleanupError != "" || after != before || after.Partials != 0 || after.Backups != 0 {
		return fmt.Errorf("windows cancel changed original or left partial: state=%s cleanup=%s", final.State, final.CleanupError)
	}
	return nil
}

// runWindowsSMB establishes a real Windows named-pipe child route through the
// parent Agent. The shell coordinator starts and stops the child by identity.
func runWindowsSMB(ctx context.Context, parentID string) error {
	options, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: "smb"})
	if err != nil {
		return err
	}
	configured := options.GetOptions()
	configured["Name"] = "Owned Windows SMB transfer peer"
	configured["Pipe"] = `\\.\pipe\` + winSMBPipe
	configured["PSK"] = psk
	beforeListeners := idSet(listenerIDs(ctx))
	response, err := client.CreateListener(ctx, &pb.Options{Options: configured})
	if err != nil || response.GetError() {
		return fmt.Errorf("create Windows SMB listener: %v", err)
	}
	listenerID := firstNew(listenerIDs(ctx), beforeListeners)
	if listenerID == "" {
		return fmt.Errorf("windows SMB listener has no ID")
	}
	defer func() {
		short, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = client.StopListener(short, &pb.ID{Id: listenerID})
		_, _ = client.RemoveListener(short, &pb.ID{Id: listenerID})
	}()
	response, err = client.StartListener(ctx, &pb.ID{Id: listenerID})
	if err != nil || response.GetError() {
		return fmt.Errorf("start Windows SMB listener: %v", err)
	}
	beforeAgents := idSet(agentIDs(ctx))
	if winSMBReverse {
		listenCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if err = runJob(listenCtx, "start Windows parent SMB reverse listener", parentID, func() (*pb.Message, error) {
			return client.Listener(listenCtx, &pb.AgentCMD{ID: parentID, Arguments: []string{"start", "smb", winSMBPipe}})
		}); err != nil {
			return err
		}
		defer func() {
			short, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = client.Listener(short, &pb.AgentCMD{ID: parentID, Arguments: []string{"stop", "smb", winSMBPipe}})
		}()
	}
	if err = os.WriteFile(filepath.Join(workdir, "windows-smb-listener-id"), []byte(listenerID), 0600); err != nil {
		return err
	}
	if err = waitCondition(ctx, func() (bool, error) {
		_, e := os.Stat(filepath.Join(workdir, "child-identity.json"))
		return e == nil, nil
	}); err != nil {
		return fmt.Errorf("owned Windows SMB child did not start: %w", err)
	}
	linkCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if !winSMBReverse {
		if err = runJob(linkCtx, "link Windows SMB peer", parentID, func() (*pb.Message, error) {
			return client.LinkAgent(linkCtx, &pb.AgentCMD{ID: parentID, Arguments: []string{"smb", ".", winSMBPipe}})
		}); err != nil {
			return err
		}
	}
	childID := waitFor(linkCtx, func() (string, bool) {
		id := firstNew(agentIDs(linkCtx), beforeAgents)
		return id, id != ""
	})
	if childID == "" {
		return fmt.Errorf("windows SMB child did not register through its parent")
	}
	if err = runJob(linkCtx, "pwd on Windows SMB peer", childID, func() (*pb.Message, error) {
		return client.PWD(linkCtx, &pb.ID{Id: childID})
	}); err != nil {
		return err
	}
	if err = recordCase(transferCase{ID: "windows-smb-controls", Protocol: windowsSMBProtocol(), Agent: childID, Issued: true, Outcome: "PASS"}); err != nil {
		return err
	}
	childSession, err := startCLI(ctx, *fileTransferCLIAddress)
	if err != nil {
		return err
	}
	defer childSession.Close()
	if _, err = childSession.exchange("interact " + childID); err != nil {
		return err
	}
	for _, direction := range []string{"upload", "download"} {
		if err = runWindowsSMBDirection(ctx, childSession, childID, direction); err != nil {
			return err
		}
	}
	return checkWindowsSMBMetrics(ctx, childID)
}

// windowsSMBProtocol records the peer connection mode separately from the
// upload/download file direction in each acceptance row.
func windowsSMBProtocol() string {
	if winSMBReverse {
		return "SMB-REVERSE"
	}
	return "SMB-BIND"
}

// runWindowsSMBDirection compares the actual child destination against the
// independent 4 MiB fixture after an authenticated CLI transfer.
func runWindowsSMBDirection(ctx context.Context, session *cliSession, childID, direction string) (err error) {
	row := transferCase{ID: "windows-smb-" + direction, Protocol: windowsSMBProtocol(), Agent: childID, Size: 4 << 20, Outcome: "NOT RUN"}
	start := time.Now()
	defer func() { err = windowsRecord(&row, start, err) }()
	remote := strings.TrimRight(winRemoteDir, "/") + "/"
	var localDestination, command string
	if direction == "upload" {
		row.Source = filepath.Join(workdir, "windows-upload-source.bin")
		remote += "windows-smb-upload-destination.bin"
		row.Destination = remote
		command = "upload -- " + row.Source + " " + remote
	} else {
		remote += "windows-smb-download-source.bin"
		row.Source = remote
		localDestination = filepath.Join(workdir, "data", "agents", childID, "windows-smb-download-source.bin")
		row.Destination = localDestination
		command = "download -- " + remote
	}
	_, row.Digest, err = fixtureHash(filepath.Join(workdir, "windows-upload-source.bin"))
	if err != nil {
		return err
	}
	reply, e := session.exchange(command)
	row.Issued, row.Job = reply.Issued, reply.Job
	if e != nil {
		return e
	}
	if reply.Job == "" {
		return fmt.Errorf("windows SMB CLI did not return a transfer job")
	}
	final, e := waitTransfer(ctx, reply.Job)
	if e != nil {
		return e
	}
	if final.State != "Complete" || final.ConfirmedBytes != row.Size || final.TotalBytes != row.Size {
		return fmt.Errorf("windows SMB transfer status/confirmed bytes differ")
	}
	if direction == "upload" {
		row.ActualSize, row.ActualDigest, err = windowsCopyBack(ctx, "windows-smb-upload-destination.bin")
	} else {
		row.ActualSize, row.ActualDigest, err = fixtureHash(localDestination)
	}
	if err != nil {
		return err
	}
	if row.ActualSize != row.Size || row.ActualDigest != row.Digest {
		return fmt.Errorf("windows SMB destination differs from independent source")
	}
	return nil
}

// checkWindowsSMBMetrics requires numeric bounds from the server and both
// Windows Agents, plus event-driven scheduling by the SMB child.
func checkWindowsSMBMetrics(ctx context.Context, childID string) (err error) {
	row := transferCase{ID: "windows-smb-bounds", Protocol: windowsSMBProtocol(), Agent: childID, Issued: true, Outcome: "NOT RUN"}
	start := time.Now()
	defer func() { err = windowsRecord(&row, start, err) }()
	for _, name := range []string{"merlinAgent-parent.exe", "merlinAgent-child.exe"} {
		remote := "merlinwin-transfer:" + strings.TrimRight(winRemoteDir, "/") + "/metrics/" + name + ".json"
		local := filepath.Join(workdir, "metrics", name+".json")
		copy := exec.CommandContext(ctx, "scp", "-q", "-F", winSSHConfig, remote, local) // #nosec G204 -- owned Windows numeric observation
		if output, e := copy.CombinedOutput(); e != nil {
			return fmt.Errorf("copy Windows SMB metric: %w: %s", e, output)
		}
	}
	values := make(map[string]map[string]int64)
	for _, name := range []string{"merlinServer", "merlinAgent-parent.exe", "merlinAgent-child.exe"} {
		data, e := os.ReadFile(filepath.Join(workdir, "metrics", name+".json")) // #nosec G304 -- owned acceptance receipt
		if e != nil {
			return e
		}
		var peaks map[string]int64
		if e = json.Unmarshal(data, &peaks); e != nil {
			return e
		}
		if peaks["encoded_input_message"] <= 0 || peaks["encoded_retained_per_hop"] <= 0 || peaks["encoded_input_message"] > 4<<20 || peaks["encoded_retained_per_hop"] > 8<<20 || peaks["raw_receiver_chunk"] > 1<<20 || peaks["raw_sender_chunk"] > 1<<20 {
			return fmt.Errorf("%s omitted or exceeded a per-hop transfer bound", name)
		}
		values[name] = peaks
	}
	remote := "merlinwin-transfer:" + strings.TrimRight(winRemoteDir, "/") + "/events/merlinAgent-child.exe-events.jsonl"
	local := filepath.Join(workdir, "windows-smb-child-events.jsonl")
	copy := exec.CommandContext(ctx, "scp", "-q", "-F", winSSHConfig, remote, local) // #nosec G204 -- owned Windows scheduling observation
	if output, e := copy.CombinedOutput(); e != nil {
		return fmt.Errorf("copy Windows SMB events: %w: %s", e, output)
	}
	file, e := os.Open(local) // #nosec G304 -- owned acceptance receipt
	if e != nil {
		return e
	}
	defer func() { _ = file.Close() }()
	checks := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event struct {
			Kind string `json:"kind"`
		}
		if e = json.Unmarshal(scanner.Bytes(), &event); e != nil {
			return e
		}
		if event.Kind == "check" {
			checks++
		}
		if event.Kind == "sleep" {
			return fmt.Errorf("windows SMB child used periodic sleep")
		}
	}
	if err = scanner.Err(); err != nil {
		return err
	}
	if checks == 0 {
		return fmt.Errorf("windows SMB child omitted negative-wait checks")
	}
	data, err := json.MarshalIndent(values, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(workdir, "windows-smb-metrics.json"), append(data, '\n'), 0600)
}
