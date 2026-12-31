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

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/protobuf/types/known/emptypb"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// transferCase records a real stimulus separately from its observed result. A
// missing implementation after an issued valid command is FAIL, never NOT RUN.
type transferCase struct {
	ID            string `json:"id"`
	Protocol      string `json:"protocol"`
	Issued        bool   `json:"issued"`
	Outcome       string `json:"outcome"`
	Error         string `json:"error,omitempty"`
	Size          int64  `json:"size,omitempty"`
	Digest        string `json:"sha256,omitempty"`
	Job           string `json:"job,omitempty"`
	ActualSize    int64  `json:"actual_bytes,omitempty"`
	ActualDigest  string `json:"actual_sha256,omitempty"`
	Source        string `json:"source,omitempty"`
	Destination   string `json:"destination,omitempty"`
	Agent         string `json:"agent,omitempty"`
	ElapsedMillis int64  `json:"elapsed_ms,omitempty"`
}

func recordCase(result transferCase) error {
	f, err := os.OpenFile(filepath.Join(workdir, "transfer-cases.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(f).Encode(result); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// recordOwnedProcess persists identity, not process-name patterns. The shell
// cleanup checks the executable and start tick before signaling this exact PID.
func recordOwnedProcess(process *os.Process) error {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", process.Pid))
	if err != nil {
		return err
	}
	end := strings.LastIndex(string(data), ")")
	if end < 0 {
		return fmt.Errorf("invalid process identity")
	}
	fields := strings.Fields(string(data)[end+1:])
	if len(fields) < 20 {
		return fmt.Errorf("missing process start tick")
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", process.Pid))
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(workdir, "owned-processes.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(f).Encode(map[string]any{"pid": process.Pid, "start": fields[19], "exe": exe}); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fixtureHash(path string) (int64, string, error) {
	f, err := os.Open(path) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = f.Close() }()
	digest := sha256.New()
	n, err := io.CopyBuffer(digest, f, make([]byte, 65536))
	return n, hex.EncodeToString(digest.Sum(nil)), err
}
func verifyFixture(source, destination string) error {
	size, digest, err := fixtureHash(source)
	if err != nil {
		return err
	}
	got, hash, err := fixtureHash(destination)
	if err != nil {
		return err
	}
	if got != size || hash != digest {
		return fmt.Errorf("actual destination size/digest differs")
	}
	return nil
}
func writeFixture(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	block := make([]byte, 65536)
	for i := range block {
		block[i] = byte((i*131 + 17) % 256)
	}
	for remaining := size; remaining > 0; {
		n := int64(len(block))
		if remaining < n {
			n = remaining
		}
		written, e := f.Write(block[:n])
		if e != nil {
			return e
		}
		if int64(written) != n {
			return io.ErrShortWrite
		}
		remaining -= n
	}
	return f.Sync()
}

// stageFixture is a supplementary direct-RPC control. Acceptance file cases
// below invoke the built CLI parser and its actual staging service through PTY.
func stageFixture(ctx context.Context, agentID, source, destination string, chunk int64) (*pb.TransferStatus, error) {
	file, err := os.Open(source) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	started, err := client.BeginUpload(ctx, &pb.TransferRequest{AgentId: agentID, Source: source, Destination: destination, TotalSize: info.Size(), ChunkSize: chunk})
	if err != nil {
		return nil, err
	}
	stream, err := client.UploadContent(ctx)
	if err != nil {
		return nil, err
	}
	if err = stream.Send(&pb.TransferContent{JobId: started.JobId}); err != nil {
		return nil, err
	}
	if !started.StagingGranted {
		return nil, fmt.Errorf("small control unexpectedly queued")
	}
	if err = stream.Send(&pb.TransferContent{JobId: started.JobId, Begin: true, TotalSize: info.Size()}); err != nil {
		return nil, err
	}
	hash := sha256.New()
	buffer := make([]byte, int(started.ChunkSize))
	offset := int64(0)
	for {
		n, e := file.Read(buffer)
		if n > 0 {
			hash.Write(buffer[:n])
			if err = stream.Send(&pb.TransferContent{JobId: started.JobId, Offset: offset, Data: buffer[:n]}); err != nil {
				return nil, err
			}
			offset += int64(n)
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
	}
	if err = stream.Send(&pb.TransferContent{JobId: started.JobId, Offset: offset, Finish: true, Digest: hash.Sum(nil)}); err != nil {
		return nil, err
	}
	return stream.CloseAndRecv()
}

func waitTransfer(ctx context.Context, id string) (*pb.TransferStatus, error) {
	timer := time.NewTicker(50 * time.Millisecond)
	defer timer.Stop()
	confirmed := int64(0)
	for {
		result, err := client.GetTransfer(ctx, &pb.ID{Id: id})
		if err != nil {
			return nil, err
		}
		if result.ConfirmedBytes < confirmed || result.TotalBytes >= 0 && result.ConfirmedBytes > result.TotalBytes {
			return nil, fmt.Errorf("invalid confirmed progress")
		}
		confirmed = result.ConfirmedBytes
		switch result.State {
		case "Complete":
			return result, nil
		case "Failed", "Canceled":
			return result, fmt.Errorf("transfer terminated: %s; %s; cleanup: %s", result.State, result.Error, result.CleanupError)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

type ptyReply struct {
	OK     bool   `json:"ok"`
	Issued bool   `json:"issued"`
	Job    string `json:"job"`
	Error  string `json:"error"`
	Text   string `json:"text"`
}
type cliSession struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	output *bufio.Reader
}

func startCLI(ctx context.Context, addr string) (*cliSession, error) {
	args := []string{ptyHelper, "--cli", cliBin, "--addr", addr, "--workdir", workdir}
	if memorySize > 0 {
		args = append(args, "--memory-samples")
	}
	if legacyCLI {
		args = append(args, "--legacy")
	}
	cmd := exec.CommandContext(ctx, "python3", args...) // #nosec G204 -- owned loopback test launches its fixed local fixture binary
	cmd.Dir = workdir
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	session := &cliSession{cmd: cmd, input: input, output: bufio.NewReader(output)}
	reply, err := session.exchange("")
	if err != nil || !reply.OK {
		session.Close()
		return nil, fmt.Errorf("CLI PTY startup failed: %v %s", err, reply.Error)
	}
	return session, nil
}
func (s *cliSession) exchange(command string) (ptyReply, error) {
	if err := json.NewEncoder(s.input).Encode(map[string]string{"command": command}); err != nil {
		return ptyReply{}, err
	}
	line, err := s.output.ReadBytes('\n')
	if err != nil {
		return ptyReply{}, err
	}
	var reply ptyReply
	err = json.Unmarshal(line, &reply)
	if err == nil && !reply.OK {
		err = fmt.Errorf("CLI: %s", reply.Error)
	}
	return reply, err
}
func (s *cliSession) Close() { _ = s.input.Close(); _ = s.cmd.Wait() }

// runTransferTransport preserves the original five-transport delivery matrix.
func runTransferTransport(ctx context.Context, t transport, agentID, addr string) error {
	caps, capErr := client.TransferCapabilities(ctx, &emptypb.Empty{})
	if capErr == nil && (caps.Protocol != "merlin-file-transfer/1" || caps.DefaultChunkSize != 524288) {
		capErr = fmt.Errorf("unexpected transfer capability")
	}
	session, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer session.Close()
	if _, err = session.exchange("interact " + agentID); err != nil {
		return err
	}
	for _, direction := range []string{"upload", "download"} {
		for _, chunk := range []int64{0, 65536, 1048576} {
			label := strings.ToLower(t.name) + "-" + direction + "-" + strconv.FormatInt(chunk, 10)
			if err = runCLITransfer(ctx, session, t, agentID, direction, label, 8<<20, chunk, capErr); err != nil {
				return err
			}
		}
	}
	return nil
}

// runMemoryTransfer keeps one CLI and one Agent alive through equal warm-up and
// measured transfers. The CLI helper takes final kernel VmHWM before teardown.
func runMemoryTransfer(ctx context.Context, t transport, agentID, addr string) error {
	caps, capErr := client.TransferCapabilities(ctx, &emptypb.Empty{})
	if capErr == nil && (caps.Protocol != "merlin-file-transfer/1" || caps.DefaultChunkSize != 524288) {
		capErr = fmt.Errorf("unexpected transfer capability")
	}
	session, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer session.Close()
	if _, err = session.exchange("interact " + agentID); err != nil {
		return err
	}
	if err = runCLITransfer(ctx, session, t, agentID, memoryDirection, "memory-"+memoryDirection+"-warmup", 8<<20, 524288, capErr); err != nil {
		return err
	}
	return runCLITransfer(ctx, session, t, agentID, memoryDirection, "memory-"+memoryDirection+"-measured", memorySize, 524288, capErr)
}

// runCLITransfer issues the existing interactive command and verifies its actual
// destination, effective geometry and progress. It contains no transfer engine.
func runCLITransfer(ctx context.Context, session *cliSession, t transport, agentID, direction, label string, size, chunk int64, capErr error) (err error) {
	result := transferCase{ID: label, Protocol: t.name, Size: size, Outcome: "NOT RUN"}
	started := time.Now()
	defer func() {
		result.ElapsedMillis = time.Since(started).Milliseconds()
		if err != nil {
			result.Error = err.Error()
			if result.Issued {
				result.Outcome = "FAIL"
			}
		} else {
			result.Outcome = "PASS"
		}
		if recordErr := recordCase(result); err == nil {
			err = recordErr
		}
	}()
	source := filepath.Join(workdir, label+"-source.bin")
	dest := filepath.Join(workdir, label+"-destination.bin")
	result.Source, result.Agent = source, agentID
	if err = writeFixture(source, size); err != nil {
		return err
	}
	if _, result.Digest, err = fixtureHash(source); err != nil {
		return err
	}
	command := direction
	if chunk != 0 {
		command += " --chunk-size " + strconv.FormatInt(chunk, 10)
	}
	command += " -- " + strconv.Quote(source)
	if direction == "upload" {
		command += " " + strconv.Quote(dest)
	}
	reply, err := session.exchange(command)
	result.Issued, result.Job = reply.Issued, reply.Job
	if err != nil {
		return err
	}
	if capErr != nil {
		return fmt.Errorf("transfer capability: %w", capErr)
	}
	if reply.Job == "" {
		return fmt.Errorf("CLI did not return a transfer job ID")
	}
	if _, err = session.exchange("transfer " + reply.Job); err != nil {
		return err
	}
	final, err := waitTransfer(ctx, reply.Job)
	if err != nil {
		return err
	}
	selected := chunk
	if selected == 0 {
		selected = 524288
	}
	if final.ChunkSize != selected || final.TotalBytes != size || final.ConfirmedBytes != size || final.TotalChunks != (size+selected-1)/selected {
		return fmt.Errorf("effective geometry or confirmed totals differ")
	}
	if direction == "download" {
		dest = filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))
	}
	result.Destination = dest
	if final.Destination != dest {
		return fmt.Errorf("reported destination differs from requested location")
	}
	result.ActualSize, result.ActualDigest, err = fixtureHash(dest)
	if err != nil {
		return err
	}
	if result.ActualSize != size || result.ActualDigest != result.Digest {
		return fmt.Errorf("actual destination size/digest differs")
	}
	_, err = session.exchange("transfers")
	return err
}

// runBaselineTransfer retains tiny legacy controls only in the explicit old-build
// check. The 8 MiB criterion uses the same actual new CLI and fixtures as smoke;
// absent support after passing controls is a recorded FAIL, never NOT RUN.
func runBaselineTransfer(ctx context.Context, t transport, agentID, addr string) error {
	small := []byte("baseline file control")
	source := filepath.Join(workdir, "baseline-control.bin")
	destination := filepath.Join(workdir, "baseline-control-upload.bin")
	if err := os.WriteFile(source, small, 0600); err != nil {
		return err
	}
	if err := runJob(ctx, "baseline small upload", agentID, func() (*pb.Message, error) {
		return client.Upload(ctx, &pb.AgentCMD{ID: agentID, Arguments: []string{base64.StdEncoding.EncodeToString(small), destination}})
	}); err != nil {
		return err
	}
	if err := verifyFixture(source, destination); err != nil {
		return err
	}
	if err := runJob(ctx, "baseline small download", agentID, func() (*pb.Message, error) {
		return client.Download(ctx, &pb.AgentCMD{ID: agentID, Arguments: []string{source}})
	}); err != nil {
		return err
	}
	if err := verifyFixture(source, filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))); err != nil {
		return err
	}
	if err := recordCase(transferCase{ID: "baseline-controls", Protocol: t.name, Issued: true, Outcome: "PASS"}); err != nil {
		return err
	}
	session, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer session.Close()
	if _, err = session.exchange("interact " + agentID); err != nil {
		return err
	}
	for _, direction := range []string{"upload", "download"} {
		path := filepath.Join(workdir, "baseline-"+direction+"-8MiB.bin")
		if err = writeFixture(path, 8<<20); err != nil {
			return err
		}
		_, digest, err := fixtureHash(path)
		if err != nil {
			return err
		}
		command := direction + " -- " + strconv.Quote(path)
		destination := filepath.Join(workdir, "baseline-large-destination.bin")
		if direction == "upload" {
			command += " " + strconv.Quote(destination)
		} else {
			destination = filepath.Join(workdir, "data", "agents", agentID, filepath.Base(path))
		}
		reply, callErr := session.exchange(command)
		result := transferCase{ID: "baseline-" + direction + "-8MiB", Protocol: t.name, Issued: reply.Issued, Outcome: "NOT RUN", Size: 8 << 20, Digest: digest}
		if reply.Issued {
			result.Outcome = "FAIL"
			result.Error = "baseline transfer criterion did not deliver the requested file"
			if callErr != nil && strings.Contains(strings.ToLower(reply.Error), "upgrade required") {
				result.Error = "expected baseline failure: capability is unsupported"
			}
		}
		if _, err = os.Stat(destination); !os.IsNotExist(err) {
			return fmt.Errorf("baseline rejection mutated a destination")
		}
		if err = recordCase(result); err != nil {
			return err
		}
		if !reply.Issued || !strings.Contains(result.Error, "expected baseline failure") {
			return fmt.Errorf("baseline did not reach the expected capability rejection")
		}
	}
	return fmt.Errorf("baseline large-file criterion FAIL after passing ordinary and small-file controls")
}
