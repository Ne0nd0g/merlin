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
	"context"
	"fmt"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"os"
	"path/filepath"
	"time"
)

// runSaturation verifies eight registered Agents hold staging grants while
// 32 more descriptors wait, then observes rejection and both slot releases.
func runSaturation(ctx context.Context, t transport, firstAgent, addr string) (err error) {
	row := transferCase{ID: "saturation-slots", Protocol: t.name, Agent: firstAgent, Outcome: "NOT RUN"}
	defer func() { err = finishBehaviorRow(&row, err) }()
	agents := []string{firstAgent}
	var stops []func()
	defer func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	}()
	for i := 2; i <= 8; i++ {
		id, stop, e := launchAgent(ctx, t, fmt.Sprintf("/slot-%d", i))
		if e != nil {
			return e
		}
		agents = append(agents, id)
		stops = append(stops, stop)
		if e = runJob(ctx, "Agent capability check", id, func() (*pb.Message, error) {
			return client.CheckIn(ctx, &pb.ID{Id: id})
		}); e != nil {
			return e
		}
	}
	source := filepath.Join(workdir, "saturation-source.bin")
	if err = writeFixture(source, 4<<20); err != nil {
		return err
	}
	issue := func(agentID string, n int) (*pb.TransferStatus, error) {
		return client.BeginUpload(ctx, &pb.TransferRequest{AgentId: agentID, Source: source, Destination: filepath.Join(workdir, fmt.Sprintf("saturation-%02d-destination.bin", n)), TotalSize: 4 << 20, ChunkSize: 524288})
	}
	var all []string
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 20*time.Second)
		defer done()
		for _, id := range all {
			_, _ = client.CancelTransfer(cleanup, &pb.ID{Id: id})
		}
	}()
	for i, id := range agents {
		got, e := issue(id, i)
		if e != nil {
			return e
		}
		row.Issued = true
		all = append(all, got.JobId)
		if got.State != "Staging" || !got.StagingGranted || got.StagedBytes != 0 {
			return fmt.Errorf("active slot %d was not granted without data", i)
		}
	}
	firstQueued := ""
	for i := 0; i < 31; i++ {
		got, e := issue(firstAgent, i+8)
		if e != nil {
			return e
		}
		all = append(all, got.JobId)
		if firstQueued == "" {
			firstQueued = got.JobId
		}
		if got.State != "Queued" || got.StagingGranted || got.StagedBytes != 0 {
			return fmt.Errorf("queue descriptor %d staged data or received a grant", i)
		}
	}
	s, e := startCLI(ctx, addr)
	if e != nil {
		return e
	}
	defer s.Close()
	if _, e = s.exchange("interact " + firstAgent); e != nil {
		return e
	}
	selected, e := startBehaviorTransfer(s, "upload", "saturation-cli-queued", firstAgent, 4<<20)
	if e != nil {
		return e
	}
	if !selected.Issued || selected.Job == "" {
		return fmt.Errorf("selected CLI queued transfer was not admitted")
	}
	all = append(all, selected.Job)
	queued, e := currentTransfer(ctx, selected.Job)
	if e != nil {
		return e
	}
	if queued.State != "Queued" || queued.StagingGranted || queued.StagedBytes != 0 {
		return fmt.Errorf("selected CLI transfer staged while queued")
	}
	listed, e := client.ListTransfers(ctx, &pb.ID{})
	if e != nil {
		return e
	}
	if len(listed.Transfers) != 40 {
		return fmt.Errorf("saturation count differs: %d", len(listed.Transfers))
	}
	if _, e = issue(firstAgent, 40); status.Code(e) != codes.ResourceExhausted {
		return fmt.Errorf("41st descriptor was not rejected: %v", e)
	}
	listed, e = client.ListTransfers(ctx, &pb.ID{})
	if e != nil {
		return e
	}
	if len(listed.Transfers) != 40 {
		return fmt.Errorf("rejected descriptor entered transfer list")
	}
	if err = noOwnedPartials(); err != nil {
		return err
	}
	if e = cancelFromCLI(s, selected.Job); e != nil {
		return e
	}
	canceled, e := currentTransfer(ctx, selected.Job)
	if e != nil || canceled.State != "Canceled" || canceled.CleanupError != "" {
		return fmt.Errorf("queued cancellation did not release cleanly: %v", e)
	}
	replacement, e := issue(firstAgent, 41)
	if e != nil {
		return e
	}
	all = append(all, replacement.JobId)
	if replacement.State != "Queued" || replacement.StagingGranted {
		return fmt.Errorf("queued cancellation did not release descriptor slot")
	}
	if e = cancelFromCLI(s, all[0]); e != nil {
		return e
	}
	promoted, e := currentTransfer(ctx, firstQueued)
	if e != nil || promoted.State != "Staging" || !promoted.StagingGranted {
		return fmt.Errorf("active cancellation did not promote earliest queue entry: %v", e)
	}
	for _, id := range all {
		if _, e = client.CancelTransfer(ctx, &pb.ID{Id: id}); e != nil {
			return e
		}
		got, e := currentTransfer(ctx, id)
		if e != nil || got.State != "Canceled" || got.CleanupError != "" {
			return fmt.Errorf("admission slot cleanup failed: %v", e)
		}
	}
	if err = noOwnedPartials(); err != nil {
		return err
	}
	if _, e = os.Stat(selected.Destination); !os.IsNotExist(e) {
		return fmt.Errorf("queued CLI transfer wrote a destination")
	}
	return nil
}
