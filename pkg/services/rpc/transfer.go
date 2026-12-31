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
	wire "github.com/Ne0nd0g/merlin-message/jobs"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	transfers "github.com/Ne0nd0g/merlin/v2/pkg/services/transfer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"sync/atomic"
)

type connectionOwnerKey struct{}
type transferConnections struct{ next atomic.Uint64 }

func (c *transferConnections) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return context.WithValue(ctx, connectionOwnerKey{}, c.next.Add(1))
}
func (c *transferConnections) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}
func (c *transferConnections) HandleRPC(context.Context, stats.RPCStats) {}
func (c *transferConnections) HandleConn(ctx context.Context, event stats.ConnStats) {
	if _, closed := event.(*stats.ConnEnd); closed {
		transfers.NewService().Disconnect(connectionOwner(ctx))
	}
}
func connectionOwner(ctx context.Context) uint64 {
	id, _ := ctx.Value(connectionOwnerKey{}).(uint64)
	return id
}
func (s *Server) transferDefault() int64 {
	if s.serverSettings.FileTransferChunkSize == 0 {
		return wire.DefaultChunkSize
	}
	return s.serverSettings.FileTransferChunkSize
}

// TransferCapabilities lets a new CLI reject an old server before staging.
func (s *Server) TransferCapabilities(context.Context, *emptypb.Empty) (*pb.TransferSupport, error) {
	return &pb.TransferSupport{Protocol: wire.TransferProtocol, DefaultChunkSize: s.transferDefault(), MinChunkSize: wire.MinChunkSize, MaxChunkSize: wire.MaxChunkSize}, nil
}

// BeginUpload admits metadata and returns a job ID before any source streaming.
func (s *Server) BeginUpload(ctx context.Context, in *pb.TransferRequest) (*pb.TransferStatus, error) {
	return transfers.NewService().Begin(in, wire.Upload, s.transferDefault(), connectionOwner(ctx))
}

// StartDownload creates one server-owned download job through the ordinary path.
func (s *Server) StartDownload(ctx context.Context, in *pb.TransferRequest) (*pb.TransferStatus, error) {
	return transfers.NewService().Begin(in, wire.Download, s.transferDefault(), connectionOwner(ctx))
}

// UploadContent owns a bounded staging stream, including cancellation on disconnect.
func (s *Server) UploadContent(stream grpc.ClientStreamingServer[pb.TransferContent, pb.TransferStatus]) error {
	header, err := stream.Recv()
	if err != nil {
		return err
	}
	if header.JobId == "" || header.Offset != 0 || len(header.Data) != 0 || header.Finish || header.Begin || len(header.Digest) != 0 {
		return status.Error(codes.InvalidArgument, "upload stream requires a metadata-only job header")
	}
	result, err := transfers.NewService().Stage(stream.Context(), header.JobId, stream.Recv)
	if err != nil {
		return err
	}
	return stream.SendAndClose(result)
}

// GetTransfer returns progress without changing Agent timing or communications.
func (s *Server) GetTransfer(_ context.Context, id *pb.ID) (*pb.TransferStatus, error) {
	return transfers.NewService().Get(id.Id)
}

// ListTransfers uses the existing shared-operator access rules.
func (s *Server) ListTransfers(_ context.Context, id *pb.ID) (*pb.TransferList, error) {
	return transfers.NewService().List(id.Id)
}

// CancelTransfer requests cleanup; sent jobs wait for the remote confirmation.
func (s *Server) CancelTransfer(_ context.Context, id *pb.ID) (*pb.TransferStatus, error) {
	return transfers.NewService().Cancel(id.Id)
}
