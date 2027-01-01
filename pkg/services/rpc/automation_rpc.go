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

package rpc

import (
	"context"
	"sort"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/job"
	"google.golang.org/protobuf/types/known/emptypb"
)

// CreateAutomationToken issues a scoped bearer credential to a password caller.
func (s *Server) CreateAutomationToken(ctx context.Context, in *pb.TokenCreateRequest) (*pb.TokenCreated, error) {
	if !principalFromContext(ctx).full || s.automation == nil {
		return nil, automationDenied()
	}
	record, secret, err := s.automation.create(in.Label, in.Scopes, in.CallbackIds, in.ListenerIds, in.ExpiresUnix)
	if err != nil {
		return nil, err
	}
	return &pb.TokenCreated{Id: record.ID, Secret: secret, ExpiresUnix: record.ExpiresUnix}, nil
}

// ListAutomationTokens returns metadata without any token verifier or secret.
func (s *Server) ListAutomationTokens(ctx context.Context, _ *emptypb.Empty) (*pb.TokenList, error) {
	if !principalFromContext(ctx).full || s.automation == nil {
		return nil, automationDenied()
	}
	list := &pb.TokenList{}
	for _, record := range s.automation.list() {
		list.Tokens = append(list.Tokens, &pb.TokenMetadata{
			Id: record.ID, Label: record.Label, Scopes: record.Scopes,
			CallbackIds: record.CallbackIDs, ListenerIds: record.ListenerIDs,
			CreatedUnix: record.CreatedUnix, ExpiresUnix: record.ExpiresUnix, Revoked: record.Revoked,
		})
	}
	return list, nil
}

// RevokeAutomationToken immediately disables a previously issued credential.
func (s *Server) RevokeAutomationToken(ctx context.Context, id *pb.ID) (*emptypb.Empty, error) {
	if !principalFromContext(ctx).full || s.automation == nil {
		return nil, automationDenied()
	}
	if err := s.automation.revoke(id.Id); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ListJobs returns a stable page after applying the principal's callback bounds.
func (s *Server) ListJobs(ctx context.Context, in *pb.JobListRequest) (*pb.JobsPage, error) {
	p := principalFromContext(ctx)
	if !p.has("jobs.read") {
		return nil, automationDenied()
	}
	if in.AgentId != "" && !p.callback(in.AgentId) {
		return nil, automationDenied()
	}
	all := s.jobService.GetAll()
	sort.Slice(all, func(i, j int) bool {
		if all[i].Created().Equal(all[j].Created()) {
			return all[i].ID() < all[j].ID()
		}
		return all[i].Created().Before(all[j].Created())
	})
	filtered := make([]*pb.Job, 0, len(all))
	for _, info := range all {
		if !p.callback(info.AgentID().String()) || (in.AgentId != "" && info.AgentID().String() != in.AgentId) {
			continue
		}
		row := s.jobToJobInfo(info)
		if !p.full {
			row.Command = safeCommandSummary(row.Command)
		}
		filtered = append(filtered, row)
	}
	limit := in.Limit
	if limit == 0 || limit > 100 {
		limit = 50
	}
	page := &pb.JobsPage{}
	if uint64(in.Offset) >= uint64(len(filtered)) {
		return page, nil
	}
	end := uint64(in.Offset) + uint64(limit)
	if end > uint64(len(filtered)) {
		end = uint64(len(filtered))
	}
	page.Jobs = filtered[in.Offset:end]
	page.NextOffset = uint32(end)
	page.HasMore = end < uint64(len(filtered))
	return page, nil
}

// GetJobResult reads a bounded, job-correlated output chunk without tasking.
func (s *Server) GetJobResult(ctx context.Context, in *pb.JobResultRequest) (*pb.JobResultChunk, error) {
	p := principalFromContext(ctx)
	if !p.has("job_results.read") {
		return nil, automationDenied()
	}
	if err := job.ValidateResultChannel(in.Channel); err != nil {
		return nil, err
	}
	if owner, exists := s.jobService.ResultAgentID(in.JobId); exists && !p.callback(owner) {
		return &pb.JobResultChunk{JobId: in.JobId, Channel: in.Channel, State: "missing"}, nil
	}
	result, err := s.jobService.GetResult(in.JobId, in.Channel, in.Offset, in.MaxBytes)
	if err != nil {
		return nil, err
	}
	if result.State != "missing" && !p.callback(result.AgentID) {
		return &pb.JobResultChunk{JobId: in.JobId, Channel: in.Channel, State: "missing"}, nil
	}
	return &pb.JobResultChunk{
		JobId: result.JobID, AgentId: result.AgentID, Kind: result.Kind,
		State: result.State, Channel: result.Channel, Data: result.Data,
		TotalBytes: result.TotalBytes, NextOffset: result.NextOffset,
		Finished: result.Finished, UnavailableReason: result.UnavailableReason,
		ReceivedUnix: result.ReceivedUnix,
	}, nil
}
