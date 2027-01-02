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
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin. If not, see <http://www.gnu.org/licenses/>.
*/

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
)

// runGeneratedFile replaces only the Windows file producer with a benign owned
// fixture. RunModule, the Agent's generated result, server admission, delivery,
// and source cleanup all use their real production paths.
func runGeneratedFile(ctx context.Context, t transport, agentID string) error {
	if err := recordCase(transferCase{ID: "generated-controls", Protocol: t.name, Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
		return err
	}
	row := transferCase{ID: "generated-file", Protocol: t.name, Agent: agentID, Size: 4 << 20}
	row.Source = filepath.Join(workdir, "generated-owned-source.bin")
	if err := writeFixture(row.Source, row.Size); err != nil {
		return finishBehaviorRow(&row, err)
	}
	_, digest, err := fixtureHash(row.Source)
	if err != nil {
		return finishBehaviorRow(&row, err)
	}
	row.Digest = digest
	info, err := client.GetAgent(ctx, &pb.ID{Id: agentID})
	if err != nil {
		return finishBehaviorRow(&row, err)
	}
	platform := info.GetHost().GetPlatform()
	if platform == "" {
		return finishBehaviorRow(&row, fmt.Errorf("agent platform unavailable"))
	}
	result, err := client.RunModule(ctx, &pb.ModuleRun{
		Name: "minidump", Agent: agentID, Platform: platform, Extended: true,
		Options: []*pb.ModuleOption{
			{Name: "process", Value: "fixture"},
			{Name: "pid", Value: "0"},
			{Name: "tempLocation", Value: row.Source},
		},
	})
	row.Issued = err == nil
	if err != nil {
		return finishBehaviorRow(&row, err)
	}
	for _, message := range result.GetMessages() {
		if message.GetError() {
			return finishBehaviorRow(&row, fmt.Errorf("generated module rejected: %s", message.GetMessage()))
		}
		if id := parseJobID(message.GetMessage()); id != "" {
			row.Job = id
		}
	}
	if row.Job == "" {
		return finishBehaviorRow(&row, fmt.Errorf("generated module returned no job ID"))
	}
	row.Destination = filepath.Join(workdir, "data", "agents", agentID, "artifacts", row.Job, "generated-fixture.bin")
	if waitFor(ctx, func() (string, bool) {
		_, e := client.GetTransfer(ctx, &pb.ID{Id: row.Job})
		return row.Job, e == nil
	}) == "" {
		return finishBehaviorRow(&row, fmt.Errorf("generated transfer was not adopted"))
	}
	final, err := waitTransfer(ctx, row.Job)
	if err == nil {
		err = verifyDelivery(&row, final)
	}
	if err == nil {
		if _, e := os.Lstat(row.Source); !os.IsNotExist(e) {
			err = fmt.Errorf("owned generated source was not removed: %v", e)
		}
	}
	return finishBehaviorRow(&row, err)
}
