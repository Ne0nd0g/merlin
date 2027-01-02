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
	"reflect"
	"slices"
	"testing"
	"time"

	wire "github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// TestSecurityListenerCreationHonorsResourceBounds verifies that listener-bound tokens cannot create
// an unbounded identity while permitted operations remain available.
func TestSecurityListenerCreationHonorsResourceBounds(t *testing.T) {
	id := uuid.NewString()
	s := &Server{}
	p := principalFromRecord(automationRecord{Scopes: []string{"listeners.write"}, ListenerIDs: []string{id}})
	for _, protocol := range []string{"HTTP", "HTTPS", "H2C", "HTTP2", "HTTP3", "TCP", "UDP", "SMB"} {
		input := &pb.Options{Options: map[string]string{"Protocol": protocol, "ID": id}}
		if err := s.authorizeRPC(p, "CreateListener", input); err == nil {
			t.Errorf("bounded token can create %s listener", protocol)
		}
		if err := s.authorizeRPC(automationPrincipal{full: true}, "CreateListener", input); err != nil {
			t.Errorf("password creation denied: %v", err)
		}
	}
	if err := s.authorizeRPC(principalFromRecord(automationRecord{Scopes: []string{"listeners.write"}}), "CreateListener", &pb.Options{}); err != nil {
		t.Fatal("unrestricted creation denied", err)
	}
	if err := s.authorizeRPC(p, "StartListener", &pb.ID{Id: id}); err != nil {
		t.Fatal("bounded existing-listener operation denied", err)
	}
}

// TestSecurityCallbackRelationshipsCheckBothIDs verifies authorization of both callbacks for link and
// unlink operations, including command aliases.
func TestSecurityCallbackRelationshipsCheckBothIDs(t *testing.T) {
	a, b := uuid.NewString(), uuid.NewString()
	s := &Server{}
	p := principalFromRecord(automationRecord{Scopes: []string{"tasks.submit", "tasks.arbitrary"}, CallbackIDs: []string{a}})
	for _, tc := range []struct {
		method string
		args   []string
	}{
		{"LinkAgent", []string{"add", b}}, {"LinkAgent", []string{"ADD", "{" + b + "}"}}, {"UnlinkAgent", []string{b}}, {"Any", []string{"unlink", b}}, {"CMD", []string{"unlink", b}},
		{"Any", []string{"unlink"}}, {"CMD", []string{"unlink"}},
		{"LinkAgent", []string{"add"}}, {"UnlinkAgent", nil},
	} {
		if err := s.authorizeRPC(p, tc.method, &pb.AgentCMD{ID: a, Arguments: tc.args}); err == nil {
			t.Errorf("accepted out-of-scope or malformed %s", tc.method)
		}
	}
	p.callbacks[b] = true
	for _, tc := range []struct {
		method string
		args   []string
	}{{"LinkAgent", []string{"add", b}}, {"UnlinkAgent", []string{b}}, {"Any", []string{"unlink", b}}, {"CMD", []string{"unlink", b}}} {
		if err := s.authorizeRPC(p, tc.method, &pb.AgentCMD{ID: a, Arguments: tc.args}); err != nil {
			t.Errorf("authorized relationship denied: %v", err)
		}
	}
}

// securityRPCFixture creates an isolated server with two callbacks for cross-callback policy checks.
func securityRPCFixture(t *testing.T) (*Server, []uuid.UUID) {
	t.Helper()
	t.Chdir(t.TempDir())
	s := newServer()
	ids := []uuid.UUID{uuid.New(), uuid.New()}
	for _, id := range ids {
		a, err := agents.NewAgent(id, nil, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err = s.agentService.Add(a); err != nil {
			t.Fatal(err)
		}
	}
	return s, ids
}

// TestSecurityResultLookupMasksHiddenJobsConsistently verifies equivalent hidden and missing job
// responses and errors through gRPC and MCP.
func TestSecurityResultLookupMasksHiddenJobsConsistently(t *testing.T) {
	s, ids := securityRPCFixture(t)
	task := &wire.Job{Type: wire.CONTROL, Payload: wire.Command{Command: "agentInfo"}}
	if _, err := s.jobService.AddJobChannel(ids[1], task, nil); err != nil {
		t.Fatal(err)
	}
	p := principalFromRecord(automationRecord{Scopes: []string{"job_results.read"}, CallbackIDs: []string{ids[0].String()}})
	ctx := context.WithValue(context.Background(), automationPrincipalKey{}, p)
	svc := &Service{rpcServer: s}
	for _, channel := range []string{"", "STDOUT", "stdout\x00", "summary/..", "stdout", "stderr", "summary"} {
		hidden := &pb.JobResultRequest{JobId: task.ID, Channel: channel}
		absent := &pb.JobResultRequest{JobId: "not-present", Channel: channel}
		a, ae := s.GetJobResult(ctx, hidden)
		b, be := s.GetJobResult(ctx, absent)
		if (ae == nil) != (be == nil) || (ae != nil && ae.Error() != be.Error()) {
			t.Errorf("channel %q exposes existence through errors", channel)
			continue
		}
		if ae == nil {
			a.JobId = ""
			b.JobId = ""
			if !proto.Equal(a, b) {
				t.Errorf("channel %q exposes existence through response fields", channel)
			}
		}
		ma, me := svc.mcpRead(context.Background(), p, "GetJobResult", hidden, func(ctx context.Context) (any, error) { return s.GetJobResult(ctx, hidden) })
		mb, ne := svc.mcpRead(context.Background(), p, "GetJobResult", absent, func(ctx context.Context) (any, error) { return s.GetJobResult(ctx, absent) })
		if (me == nil) != (ne == nil) || (me != nil && me.Error() != ne.Error()) {
			t.Errorf("MCP channel %q exposes existence", channel)
		}
		if me == nil {
			delete(ma, "job_id")
			delete(mb, "job_id")
			if !reflect.DeepEqual(ma, mb) {
				t.Errorf("MCP channel %q returns distinct fields", channel)
			}
		}
	}
	p.callbacks[ids[1].String()] = true
	result, err := s.GetJobResult(context.WithValue(context.Background(), automationPrincipalKey{}, p), &pb.JobResultRequest{JobId: task.ID, Channel: "stdout"})
	if err != nil || result.State != "pending" || result.AgentId != ids[1].String() {
		t.Fatal("legitimate result lookup failed", err)
	}
}

// TestSecurityAnyUsesTheFirstCommandArgument verifies command and argument preservation and safe
// rejection of absent commands.
func TestSecurityAnyUsesTheFirstCommandArgument(t *testing.T) {
	s, ids := securityRPCFixture(t)
	previous := service
	service = &Service{rpcServer: s}
	t.Cleanup(func() { service = previous })
	for _, args := range [][]string{{"pwd"}, {"ls", "/tmp"}} {
		func() {
			defer func() {
				if recover() != nil {
					t.Error("Any panicked for a valid command")
				}
			}()
			if _, err := s.Any(context.Background(), &pb.AgentCMD{ID: ids[0].String(), Arguments: args}); err != nil {
				t.Error("Any rejected a valid command", err)
				return
			}
			queued, err := s.jobService.Get(ids[0])
			if err != nil || len(queued) != 1 {
				t.Fatal("missing queued command", err)
			}
			command, ok := queued[0].Payload.(wire.Command)
			if !ok || command.Command != args[0] || !slices.Equal(command.Args, args[1:]) {
				t.Errorf("command or arguments were reinterpreted")
			}
		}()
	}
	for _, input := range []*pb.AgentCMD{nil, {ID: ids[0].String()}, {ID: ids[0].String(), Arguments: []string{""}}} {
		func() {
			defer func() {
				if recover() != nil {
					t.Error("Any panicked for malformed input")
				}
			}()
			if _, err := s.Any(context.Background(), input); err == nil {
				t.Error("Any accepted an absent command")
			}
		}()
	}
	func() {
		defer func() {
			if recover() != nil {
				t.Error("UnlinkAgent panicked for absent arguments")
			}
		}()
		if _, err := s.UnlinkAgent(context.Background(), &pb.AgentCMD{ID: ids[0].String()}); err == nil {
			t.Error("UnlinkAgent accepted absent arguments")
		}
	}()
}

type securityServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

// Context supplies the fixture metadata context without requiring a live transport.
func (s securityServerStream) Context() context.Context { return s.ctx }

// TestSecurityRPCContainsHandlerPanics verifies generic Internal errors for unary and streaming panics
// while preserving normal password responses.
func TestSecurityRPCContainsHandlerPanics(t *testing.T) {
	s := &Service{rpcServer: &Server{}, password: "test-password"}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "test-password"))
	func() {
		defer func() {
			if recover() != nil {
				t.Error("unary handler panic escaped")
			}
		}()
		response, err := s.authentication(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/rpc.Merlin/Any"}, func(context.Context, any) (any, error) { panic("fixture") })
		if response != nil || status.Code(err) != codes.Internal {
			t.Error("unary panic did not return a generic internal error")
		}
	}()
	func() {
		defer func() {
			if recover() != nil {
				t.Error("stream handler panic escaped")
			}
		}()
		err := s.authenticationStream(nil, securityServerStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: "/rpc.Merlin/DownloadContent"}, func(any, grpc.ServerStream) error { panic("fixture") })
		if status.Code(err) != codes.Internal {
			t.Error("stream panic did not return a generic internal error")
		}
	}()
	want := &pb.Message{Message: "fixture"}
	got, err := s.authentication(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/rpc.Merlin/Any"}, func(context.Context, any) (any, error) { return want, nil })
	if err != nil || got != want {
		t.Fatal("normal password response changed", err)
	}
}
