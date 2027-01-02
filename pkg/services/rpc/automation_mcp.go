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
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

type mcpEmptyInput struct{}
type mcpIDInput struct {
	ID string `json:"id" jsonschema:"Merlin object ID"`
}
type mcpJobsInput struct {
	AgentID string `json:"agent_id,omitempty" jsonschema:"Optional callback ID"`
	Offset  uint32 `json:"offset,omitempty" jsonschema:"Zero-based page offset"`
	Limit   uint32 `json:"limit,omitempty" jsonschema:"Page size, up to 100"`
}
type mcpResultInput struct {
	JobID    string `json:"job_id" jsonschema:"Job ID"`
	Channel  string `json:"channel" jsonschema:"stdout, stderr, or summary"`
	Offset   uint64 `json:"offset,omitempty" jsonschema:"Byte offset"`
	MaxBytes uint32 `json:"max_bytes,omitempty" jsonschema:"Maximum bytes, up to 262144"`
}

// protoOutput converts a protobuf response into structured MCP output while retaining protobuf field
// names.
func protoOutput(message proto.Message) (map[string]any, error) {
	encoded, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return nil, err
	}
	var output map[string]any
	if err := json.Unmarshal(encoded, &output); err != nil {
		return nil, err
	}
	return output, nil
}

// addReadTool registers a typed MCP read handler and returns its structured output through the SDK.
func addReadTool[In any](server *mcp.Server, name, description string, handler func(context.Context, In) (map[string]any, error)) {
	mcp.AddTool(server, &mcp.Tool{Name: name, Description: description},
		func(ctx context.Context, _ *mcp.CallToolRequest, input In) (*mcp.CallToolResult, map[string]any, error) {
			output, err := handler(ctx, input)
			return nil, output, err
		})
}

// mcpRead applies the shared RPC policy and response filtering to a read handler before exposing its
// protobuf result through MCP.
func (s *Service) mcpRead(ctx context.Context, principal automationPrincipal, method string, request any, call func(context.Context) (any, error)) (map[string]any, error) {
	if err := s.rpcServer.authorizeRPC(principal, method, request); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, automationPrincipalKey{}, principal)
	response, err := call(ctx)
	if err != nil {
		return nil, err
	}
	response, err = s.rpcServer.filterRPCResponse(principal, method, response)
	if err != nil {
		return nil, err
	}
	message, ok := response.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("MCP result is not a protobuf message")
	}
	output, err := protoOutput(message)
	if err != nil {
		return nil, err
	}
	if result, ok := response.(*pb.JobResultChunk); ok && utf8.Valid(result.Data) {
		delete(output, "data")
		output["data_text"] = string(result.Data)
	}
	return output, nil
}

// newAutomationMCPServer exposes only tools covered by this token's read grants.
// Every invocation also passes through the same policy used by gRPC.
func (s *Service) newAutomationMCPServer(principal automationPrincipal) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "merlin", Version: "1"}, nil)
	if principal.has("callbacks.read") {
		addReadTool(server, "list_callbacks", "List permitted callbacks and status", func(ctx context.Context, _ mcpEmptyInput) (map[string]any, error) {
			return s.mcpRead(ctx, principal, "GetAgentRows", &emptypb.Empty{}, func(ctx context.Context) (any, error) { return s.rpcServer.GetAgentRows(ctx, &emptypb.Empty{}) })
		})
		addReadTool(server, "get_callback", "Read one permitted callback", func(ctx context.Context, input mcpIDInput) (map[string]any, error) {
			request := &pb.ID{Id: input.ID}
			return s.mcpRead(ctx, principal, "GetAgent", request, func(ctx context.Context) (any, error) { return s.rpcServer.GetAgent(ctx, request) })
		})
	}
	if principal.has("listeners.read") {
		addReadTool(server, "list_listeners", "List permitted listeners and status", func(ctx context.Context, _ mcpEmptyInput) (map[string]any, error) {
			return s.mcpRead(ctx, principal, "GetListeners", &emptypb.Empty{}, func(ctx context.Context) (any, error) { return s.rpcServer.GetListeners(ctx, &emptypb.Empty{}) })
		})
		addReadTool(server, "get_listener_status", "Read one listener status", func(ctx context.Context, input mcpIDInput) (map[string]any, error) {
			request := &pb.ID{Id: input.ID}
			return s.mcpRead(ctx, principal, "GetListenerStatus", request, func(ctx context.Context) (any, error) { return s.rpcServer.GetListenerStatus(ctx, request) })
		})
		addReadTool(server, "get_listener_options", "Read sanitized listener options", func(ctx context.Context, input mcpIDInput) (map[string]any, error) {
			request := &pb.ID{Id: input.ID}
			return s.mcpRead(ctx, principal, "GetListenerOptions", request, func(ctx context.Context) (any, error) { return s.rpcServer.GetListenerOptions(ctx, request) })
		})
	}
	if principal.has("jobs.read") {
		addReadTool(server, "list_jobs", "List permitted Agent tasks and status", func(ctx context.Context, input mcpJobsInput) (map[string]any, error) {
			request := &pb.JobListRequest{AgentId: input.AgentID, Offset: input.Offset, Limit: input.Limit}
			return s.mcpRead(ctx, principal, "ListJobs", request, func(ctx context.Context) (any, error) { return s.rpcServer.ListJobs(ctx, request) })
		})
	}
	if principal.has("job_results.read") {
		addReadTool(server, "get_job_result", "Read one bounded chunk of a permitted task result", func(ctx context.Context, input mcpResultInput) (map[string]any, error) {
			request := &pb.JobResultRequest{JobId: input.JobID, Channel: input.Channel, Offset: input.Offset, MaxBytes: input.MaxBytes}
			return s.mcpRead(ctx, principal, "GetJobResult", request, func(ctx context.Context) (any, error) { return s.rpcServer.GetJobResult(ctx, request) })
		})
	}
	if principal.has("transfers.read") {
		addReadTool(server, "list_transfers", "List permitted file transfer status", func(ctx context.Context, input mcpJobsInput) (map[string]any, error) {
			request := &pb.ID{Id: input.AgentID}
			return s.mcpRead(ctx, principal, "ListTransfers", request, func(ctx context.Context) (any, error) { return s.rpcServer.ListTransfers(ctx, request) })
		})
		addReadTool(server, "get_transfer", "Read one file transfer status", func(ctx context.Context, input mcpIDInput) (map[string]any, error) {
			request := &pb.ID{Id: input.ID}
			return s.mcpRead(ctx, principal, "GetTransfer", request, func(ctx context.Context) (any, error) { return s.rpcServer.GetTransfer(ctx, request) })
		})
	}
	if principal.has("modules.read") {
		addReadTool(server, "list_modules", "List available modules", func(ctx context.Context, _ mcpEmptyInput) (map[string]any, error) {
			return s.mcpRead(ctx, principal, "GetModuleList", &emptypb.Empty{}, func(ctx context.Context) (any, error) { return s.rpcServer.GetModuleList(ctx, &emptypb.Empty{}) })
		})
	}
	return server
}

// automationMCPHandler authenticates every local HTTP request and rejects
// browser cross-origin requests before the stateless MCP transport sees them.
func (s *Service) automationMCPHandler() http.Handler {
	transport := mcp.NewStreamableHTTPHandler(func(request *http.Request) *mcp.Server {
		return s.newAutomationMCPServer(principalFromContext(request.Context()))
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if origin := request.Header.Get("Origin"); origin != "" {
			parsed, err := url.Parse(origin)
			if err != nil || parsed.Scheme != "http" || parsed.Host != request.Host {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		credential := request.Header.Get("Authorization")
		if !strings.HasPrefix(credential, "Bearer ") || s.rpcServer.automation == nil {
			http.Error(w, "access denied", http.StatusUnauthorized)
			return
		}
		principal, err := s.resolveAutomationPrincipal(credential)
		if err != nil || principal.full {
			http.Error(w, "access denied", http.StatusUnauthorized)
			return
		}
		transport.ServeHTTP(w, request.WithContext(context.WithValue(request.Context(), automationPrincipalKey{}, principal)))
	})
}

// startAutomationMCP binds the authenticated MCP handler to a literal loopback IP.
// It returns the HTTP server and listener for Run to serve and close.
func (s *Service) startAutomationMCP() (*http.Server, net.Listener, error) {
	host, _, err := net.SplitHostPort(s.mcpAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid MCP address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, nil, fmt.Errorf("MCP address must use a loopback IP")
	}
	listener, err := net.Listen("tcp", s.mcpAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen for local MCP: %w", err)
	}
	httpServer := &http.Server{Handler: s.automationMCPHandler(), ReadHeaderTimeout: 5_000_000_000, MaxHeaderBytes: 16 << 10}
	return httpServer, listener, nil
}
