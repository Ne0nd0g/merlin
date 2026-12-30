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
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// runOldAgentCompatibility verifies that an authenticated old Agent can still
// run ordinary commands while transfer admission rejects before staging.
func runOldAgentCompatibility(ctx context.Context, agentID string) error {
	capability, err := client.TransferCapabilities(ctx, &emptypb.Empty{})
	if err != nil || capability.GetProtocol() == "" {
		return fmt.Errorf("new server transfer capability unavailable: %v", err)
	}
	for _, size := range []int64{1024, 8 << 20} {
		label := "compat-old-agent-upload-small"
		if size > 1024 {
			label = "compat-old-agent-upload-large"
		}
		source := filepath.Join(workdir, label+"-source.bin")
		dest := filepath.Join(workdir, label+"-destination.bin")
		sentinel := filepath.Join(workdir, label+"-sentinel.bin")
		if err = writeFixture(source, size); err != nil {
			return err
		}
		if err = os.WriteFile(sentinel, []byte("old Agent destination sentinel"), 0600); err != nil {
			return err
		}
		if err = os.WriteFile(dest, []byte("old Agent destination sentinel"), 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
			return err
		}
		_, callErr := client.BeginUpload(ctx, &pb.TransferRequest{AgentId: agentID, Source: source, Destination: dest, TotalSize: size})
		row := transferCase{ID: label, Protocol: "HTTP", Agent: agentID, Issued: true, Outcome: "PASS", Size: size}
		if status.Code(callErr) != codes.FailedPrecondition || !strings.Contains(strings.ToLower(callErr.Error()), "upgrade required") {
			row.Outcome, row.Error = "FAIL", "old Agent upload was not rejected before staging"
		}
		if row.Outcome == "PASS" {
			if e := verifyFixture(sentinel, dest); e != nil {
				row.Outcome, row.Error = "FAIL", "old Agent upload changed original destination"
			}
		}
		if e := recordCase(row); e != nil {
			return e
		}
		if row.Outcome != "PASS" {
			return fmt.Errorf("%s", row.Error)
		}
	}
	source := filepath.Join(workdir, "compat-old-agent-download-source.bin")
	if err = writeFixture(source, 1024); err != nil {
		return err
	}
	dest := filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))
	_, callErr := client.StartDownload(ctx, &pb.TransferRequest{AgentId: agentID, Source: source, TotalSize: -1})
	row := transferCase{ID: "compat-old-agent-download", Protocol: "HTTP", Agent: agentID, Issued: true, Outcome: "PASS", Size: 1024}
	if status.Code(callErr) != codes.FailedPrecondition || !strings.Contains(strings.ToLower(callErr.Error()), "upgrade required") {
		row.Outcome, row.Error = "FAIL", "old Agent download was not rejected before tasking"
	}
	if _, e := os.Stat(dest); !os.IsNotExist(e) {
		row.Outcome, row.Error = "FAIL", "old Agent download created a destination"
	}
	if e := recordCase(row); e != nil {
		return e
	}
	if row.Outcome != "PASS" {
		return fmt.Errorf("%s", row.Error)
	}
	return noOwnedPartials()
}

// runOldServerAgentCompatibility tasks the old wire format through the pinned
// old server and observes the new Agent's upgrade guidance via the real RPC
// message stream, while verifying the old destinations are untouched.
func runOldServerAgentCompatibility(ctx context.Context, agentID string) error {
	id, err := client.Register(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	stream, err := client.Listen(ctx, id)
	if err != nil {
		return err
	}
	warnings := make(chan struct{}, 2)
	go func() {
		for {
			message, receiveErr := stream.Recv()
			if receiveErr != nil {
				return
			}
			if strings.Contains(strings.ToLower(message.GetMessage()), "file transfer upgrade required: legacy transfer rejected") {
				select {
				case warnings <- struct{}{}:
				default:
				}
			}
		}
	}()
	for _, direction := range []string{"upload", "download"} {
		label := "compat-old-server-agent-" + direction
		source := filepath.Join(workdir, label+"-source.bin")
		if err = writeFixture(source, 1024); err != nil {
			return err
		}
		dest := filepath.Join(workdir, label+"-destination.bin")
		var response *pb.Message
		if direction == "upload" {
			if err = os.WriteFile(dest, []byte("old server destination sentinel"), 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
				return err
			}
			bytes, e := os.ReadFile(source) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
			if e != nil {
				return e
			}
			response, err = client.Upload(ctx, &pb.AgentCMD{ID: agentID, Arguments: []string{base64.StdEncoding.EncodeToString(bytes), dest}})
		} else {
			dest = filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))
			response, err = client.Download(ctx, &pb.AgentCMD{ID: agentID, Arguments: []string{source}})
		}
		row := transferCase{ID: label, Protocol: "HTTP", Agent: agentID, Issued: true, Outcome: "PASS", Size: 1024}
		jobID := ""
		if err != nil || response.GetError() {
			row.Outcome, row.Error = "FAIL", "old server did not issue the legacy job"
		} else {
			jobID = parseJobID(response.GetMessage())
			if jobID == "" || waitFor(ctx, func() (string, bool) {
				if jobComplete(ctx, jobID) {
					return "complete", true
				}
				return "", false
			}) == "" {
				row.Outcome, row.Error = "FAIL", "legacy job did not return through the old server"
			}
		}
		if row.Outcome == "PASS" {
			select {
			case <-warnings:
			case <-ctx.Done():
				row.Outcome, row.Error = "FAIL", "old server did not relay the Agent upgrade guidance"
			case <-time.After(15 * time.Second):
				row.Outcome, row.Error = "FAIL", "old server did not relay the Agent upgrade guidance"
			}
		}
		if direction == "upload" {
			bytes, e := os.ReadFile(dest) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
			info, statErr := os.Stat(dest)
			if e != nil || statErr != nil || string(bytes) != "old server destination sentinel" || info.Mode().Perm() != 0640 {
				row.Outcome, row.Error = "FAIL", "legacy upload changed destination data or permission"
			}
		} else if _, e := os.Stat(dest); !os.IsNotExist(e) {
			row.Outcome, row.Error = "FAIL", "legacy download created a destination"
		}
		row.Job = jobID
		if e := recordCase(row); e != nil {
			return e
		}
		if row.Outcome != "PASS" {
			return fmt.Errorf("%s", row.Error)
		}
	}
	return noOwnedPartials()
}
