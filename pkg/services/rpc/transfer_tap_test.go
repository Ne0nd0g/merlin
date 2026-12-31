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
	"crypto/tls"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type legacyProbe struct {
	pb.UnimplementedMerlinServer
	calls atomic.Int64
}

func (s *legacyProbe) Upload(context.Context, *pb.AgentCMD) (*pb.Message, error) {
	s.calls.Add(1)
	return &pb.Message{}, nil
}
func (s *legacyProbe) Download(context.Context, *pb.AgentCMD) (*pb.Message, error) {
	s.calls.Add(1)
	return &pb.Message{}, nil
}
func (s *legacyProbe) GetAllJobs(context.Context, *emptypb.Empty) (*pb.Jobs, error) {
	return &pb.Jobs{}, nil
}

type decodeProbe struct{ calls *atomic.Int64 }

func (c decodeProbe) Name() string                  { return "proto" }
func (c decodeProbe) Marshal(v any) ([]byte, error) { return proto.Marshal(v.(proto.Message)) }
func (c decodeProbe) Unmarshal(b []byte, v any) error {
	c.calls.Add(1)
	return proto.Unmarshal(b, v.(proto.Message))
}

// TestLegacyTransferRejectsBeforeDecode uses the pinned gRPC transport over
// in-memory TLS, with the unchanged default receive limit. Oversized requests
// must reach the authenticated upgrade error without invoking a decoder/handler.
func TestLegacyTransferRejectsBeforeDecode(t *testing.T) {
	tlsConfig, err := getTLSConfig(false, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{password: uuid.NewString()}
	probe := &legacyProbe{}
	var decoded atomic.Int64
	transport := bufconn.Listen(64 << 10)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)), grpc.InTapHandle(svc.transferTap), grpc.UnaryInterceptor(svc.authentication), grpc.ForceServerCodec(decodeProbe{&decoded}))
	pb.RegisterMerlinServer(server, probe)
	go func() { _ = server.Serve(transport) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///transfer-fixture", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return transport.DialContext(ctx) }), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true}))) // test-only self-signed TLS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	for _, method := range []string{"/rpc.Merlin/Upload", "/rpc.Merlin/Download"} {
		for _, size := range []int{1024, 8 << 20} {
			for _, valid := range []bool{false, true} {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if valid {
					ctx = metadata.AppendToOutgoingContext(ctx, "authorization", svc.password)
				}
				err = conn.Invoke(ctx, method, &pb.AgentCMD{Arguments: []string{strings.Repeat("x", size)}}, &pb.Message{})
				cancel()
				want := codes.Unauthenticated
				if valid {
					want = codes.FailedPrecondition
				}
				if status.Code(err) != want {
					t.Fatalf("method=%s size=%d authenticated=%v: got %v", method, size, valid, err)
				}
				if decoded.Load() != 0 || probe.calls.Load() != 0 {
					t.Fatal("legacy payload was decoded or handled")
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "authorization", svc.password), 5*time.Second)
	defer cancel()
	if _, err = pb.NewMerlinClient(conn).GetAllJobs(ctx, &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	if decoded.Load() != 1 {
		t.Fatal("ordinary authenticated RPC did not survive")
	}
}
