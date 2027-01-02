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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/emptypb"
)

type automationTestTransport struct {
	base   http.RoundTripper
	secret string
}

// RoundTrip adds the fixture bearer credential to a cloned request without mutating the caller's
// headers.
func (transport automationTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.Header.Set("Authorization", "Bearer "+transport.secret)
	return transport.base.RoundTrip(copy)
}

// TestAutomationPolicyCoversEveryRPC verifies that every protobuf method has an explicit token-policy
// classification.
func TestAutomationPolicyCoversEveryRPC(t *testing.T) {
	service := pb.File_pkg_rpc_rpc_proto.Services().ByName(protoreflect.Name("Merlin"))
	if service == nil {
		t.Fatal("Merlin service descriptor missing")
	}
	methods := service.Methods()
	for i := 0; i < methods.Len(); i++ {
		name := string(methods.Get(i).Name())
		if _, ok := rpcPermissions[name]; !ok {
			t.Errorf("RPC %s has no explicit token policy", name)
		}
	}
	if len(rpcPermissions) != methods.Len() {
		t.Errorf("policy has %d methods; proto has %d", len(rpcPermissions), methods.Len())
	}
	p := principalFromRecord(automationRecord{Scopes: []string{"jobs.read"}})
	s := &Server{}
	if err := s.authorizeRPC(p, "GetAllJobs", nil); err != nil {
		t.Fatalf("jobs.read denied listing: %v", err)
	}
	for _, method := range []string{"PWD", "GetJobResult", "NewFutureRPC", "CreateAutomationToken"} {
		if err := s.authorizeRPC(p, method, nil); err == nil {
			t.Errorf("jobs.read unexpectedly permitted %s", method)
		}
	}
}

// TestAutomationTokenStoreIssueAndRevoke verifies private verifier-only persistence, expiry checks,
// and token revocation.
func TestAutomationTokenStoreIssueAndRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	store, err := openAutomationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	callback := uuid.NewString()
	record, secret, err := store.create("read-only", []string{"jobs.read", "job_results.read"}, []string{callback}, nil, time.Now().Add(24*time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "mt_") {
		t.Fatal("token format is missing its prefix")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatal("bearer secret was stored on disk")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("token file permissions: %v %v", info, err)
	}
	loaded, err := openAutomationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.verify(secret); !ok {
		t.Fatal("persisted token did not verify")
	}
	if err := loaded.revoke(record.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.verify(secret); ok {
		t.Fatal("revoked token still verifies")
	}
	loaded.mu.Lock()
	expired := loaded.records[record.ID]
	expired.Revoked = false
	expired.ExpiresUnix = time.Now().Add(-time.Second).Unix()
	loaded.records[record.ID] = expired
	loaded.mu.Unlock()
	if _, ok := loaded.verify(secret); ok {
		t.Fatal("expired token still verifies")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := openAutomationStore(path); err == nil {
		t.Fatal("insecure token store was accepted")
	}
	if _, _, err := loaded.create("bad", []string{"tokens.manage"}, nil, nil, time.Now().Add(time.Hour).Unix()); err == nil {
		t.Fatal("token self-management grant accepted")
	}
}

// TestAutomationObjectFilterAndSecretProjection verifies job filtering, callback bounds, and
// listener-secret redaction.
func TestAutomationObjectFilterAndSecretProjection(t *testing.T) {
	allowed, other := uuid.NewString(), uuid.NewString()
	p := principalFromRecord(automationRecord{Scopes: []string{"callbacks.read", "listeners.read", "jobs.read"}, CallbackIDs: []string{allowed}, ListenerIDs: []string{allowed}})
	s := &Server{}
	jobs, err := s.filterRPCResponse(p, "GetAllJobs", &pb.Jobs{Jobs: []*pb.Job{
		{ID: "one", AgentID: allowed, Command: "pwd secret-argument"},
		{ID: "two", AgentID: other, Command: "ls /private"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	filtered := jobs.(*pb.Jobs).Jobs
	if len(filtered) != 1 || filtered[0].ID != "one" || filtered[0].Command != "pwd" {
		t.Fatalf("job filter returned %+v", filtered)
	}
	options, err := s.filterRPCResponse(p, "GetListenerOptions", &pb.Options{Options: map[string]string{"Name": "ok", "PSK": "hidden", "JWTKey": "hidden"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := options.(*pb.Options).Options; len(got) != 1 || got["Name"] != "ok" {
		t.Fatalf("listener option projection returned %+v", got)
	}
	if err := s.authorizeRPC(p, "GetAgent", &pb.ID{Id: other}); err == nil {
		t.Fatal("other callback detail was permitted")
	}
}

// TestAutomationMCPReadToolsUseTokenPolicy verifies the scoped HTTP tool catalog, invocation policy,
// origin rejection, and revocation.
func TestAutomationMCPReadToolsUseTokenPolicy(t *testing.T) {
	store, err := openAutomationStore(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	record, secret, err := store.create("mcp-read", []string{"jobs.read"}, nil, nil, time.Now().Add(24*time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{rpcServer: newServer()}
	service.rpcServer.automation = store
	server := httptest.NewServer(service.automationMCPHandler())
	defer server.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "merlin-test", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint: server.URL, DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: automationTestTransport{base: http.DefaultTransport, secret: secret}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 1 || tools.Tools[0].Name != "list_jobs" {
		t.Fatalf("read-only tool catalog: %+v", tools.Tools)
	}
	if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_jobs", Arguments: map[string]any{}}); err != nil {
		t.Fatalf("read-only tool invocation failed: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+secret)
	request.Header.Set("Origin", "http://untrusted.example")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin request status: %d", response.StatusCode)
	}
	if err := store.revoke(record.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ListTools(ctx, nil); err == nil {
		t.Fatal("revoked token still lists MCP tools")
	}
}

// TestAutomationGRPCPasswordAndReadToken verifies password compatibility and separates scoped listing,
// result reads, tasking, and token management over gRPC.
func TestAutomationGRPCPasswordAndReadToken(t *testing.T) {
	t.Chdir(t.TempDir())
	store, err := openAutomationStore(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{rpcServer: newServer(), password: "test-password"}
	s.rpcServer.automation = store
	allowed, other := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{allowed, other} {
		agent, err := agents.NewAgent(id, []byte("test"), nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		agent.UpdateAlive(true)
		if err := s.rpcServer.agentService.Add(agent); err != nil {
			t.Fatal(err)
		}
	}
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.UnaryInterceptor(s.authentication), grpc.StreamInterceptor(s.authenticationStream))
	pb.RegisterMerlinServer(server, s.rpcServer)
	go func() {
		if err := server.Serve(listener); err != nil {
			t.Error(err)
		}
	}()
	defer server.Stop()
	clientConn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientConn.Close() }()
	client := pb.NewMerlinClient(clientConn)
	password := metadata.AppendToOutgoingContext(context.Background(), "authorization", "test-password")
	created, err := client.CreateAutomationToken(password, &pb.TokenCreateRequest{
		Label: "read", Scopes: []string{"callbacks.read", "listeners.read", "jobs.read"},
		CallbackIds: []string{allowed.String()}, ExpiresUnix: time.Now().Add(time.Hour * 24).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Secret == "" {
		t.Fatal("token creation returned no one-time secret")
	}
	token := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+created.Secret)
	callbacks, err := client.GetAgents(token, &emptypb.Empty{})
	if err != nil || len(callbacks.Data) != 1 || callbacks.Data[0] != allowed.String() {
		t.Fatalf("scoped callback list: %+v, %v", callbacks, err)
	}
	if _, err := client.GetAgent(token, &pb.ID{Id: other.String()}); err == nil {
		t.Fatal("read token saw another callback")
	}
	if _, err := client.GetAllJobs(token, &emptypb.Empty{}); err != nil {
		t.Fatalf("jobs.read denied listing: %v", err)
	}
	resultsOnly, err := client.CreateAutomationToken(password, &pb.TokenCreateRequest{
		Label: "results-only", Scopes: []string{"job_results.read"},
		CallbackIds: []string{allowed.String()}, ExpiresUnix: time.Now().Add(time.Hour * 24).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	resultContext := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+resultsOnly.Secret)
	if _, err := client.GetAllJobs(resultContext, &emptypb.Empty{}); err == nil {
		t.Fatal("job_results.read allowed task listing")
	}
	if result, err := client.GetJobResult(resultContext, &pb.JobResultRequest{JobId: "unknown", Channel: "stdout"}); err != nil || result.State != "missing" {
		t.Fatalf("job_results.read did not permit a result lookup: %+v, %v", result, err)
	}
	for _, call := range []func() error{
		func() error { _, err := client.PWD(token, &pb.ID{Id: allowed.String()}); return err },
		func() error {
			_, err := client.GetJobResult(token, &pb.JobResultRequest{JobId: "unknown", Channel: "stdout"})
			return err
		},
		func() error { _, err := client.ListAutomationTokens(token, &emptypb.Empty{}); return err },
	} {
		if err := call(); err == nil {
			t.Fatal("read token gained a write, result or management operation")
		}
	}
	tokenOptions, err := client.GetListenerDefaultOptions(token, &pb.String{Data: "HTTP"})
	if err != nil {
		t.Fatal(err)
	}
	if tokenOptions.Options["PSK"] != "" || tokenOptions.Options["JWTKey"] != "" {
		t.Fatal("listener credential fields reached a read token")
	}
	passwordOptions, err := client.GetListenerDefaultOptions(password, &pb.String{Data: "HTTP"})
	if err != nil || passwordOptions.Options["PSK"] == "" {
		t.Fatalf("password option response changed: %+v, %v", passwordOptions, err)
	}
	metadataList, err := client.ListAutomationTokens(password, &emptypb.Empty{})
	if err != nil || len(metadataList.Tokens) != 2 {
		t.Fatalf("password token listing: %+v, %v", metadataList, err)
	}
	if _, err := client.RevokeAutomationToken(password, &pb.ID{Id: created.Id}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetAgents(token, &emptypb.Empty{}); err == nil {
		t.Fatal("revoked token retained gRPC access")
	}
}
