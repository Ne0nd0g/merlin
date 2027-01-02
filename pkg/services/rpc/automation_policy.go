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
	"strings"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	transfers "github.com/Ne0nd0g/merlin/v2/pkg/services/transfer"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type automationPrincipalKey struct{}

// automationPrincipal is the authorization identity resolved from a password
// or an operator-issued token. Token grants never change during a request.
type automationPrincipal struct {
	full      bool
	id        string
	grants    map[string]bool
	callbacks map[string]bool
	listeners map[string]bool
}

// principalFromRecord snapshots a token record into grant and resource lookup sets for one request.
func principalFromRecord(record automationRecord) automationPrincipal {
	p := automationPrincipal{id: record.ID, grants: make(map[string]bool), callbacks: make(map[string]bool), listeners: make(map[string]bool)}
	for _, scope := range record.Scopes {
		p.grants[scope] = true
	}
	for _, id := range record.CallbackIDs {
		p.callbacks[id] = true
	}
	for _, id := range record.ListenerIDs {
		p.listeners[id] = true
	}
	return p
}

// principalFromContext returns the request identity, or an identity with no permissions when none is
// attached.
func principalFromContext(ctx context.Context) automationPrincipal {
	p, _ := ctx.Value(automationPrincipalKey{}).(automationPrincipal)
	return p
}

// has reports whether the principal has full password access or the named token grant.
func (p automationPrincipal) has(scope string) bool { return p.full || p.grants[scope] }

// permittedID treats empty bounds as unrestricted and otherwise requires a valid UUID present in the
// resource set.
func permittedID(bounds map[string]bool, id string) bool {
	if len(bounds) == 0 {
		return true
	}
	parsed, err := uuid.Parse(id)
	return err == nil && bounds[parsed.String()]
}

// callback reports whether the principal may access the supplied callback ID.
func (p automationPrincipal) callback(id string) bool { return p.full || permittedID(p.callbacks, id) }

// listener reports whether the principal may access the supplied listener ID.
func (p automationPrincipal) listener(id string) bool { return p.full || permittedID(p.listeners, id) }

// automationDenied returns a generic permission error without exposing resource or credential details.
func automationDenied() error { return status.Error(codes.PermissionDenied, "access denied") }

// rpcPermissions explicitly classifies every public RPC. A missing entry is
// inaccessible to tokens, even if a new method is added to the protobuf file.
var rpcPermissions = func() map[string][]string {
	permissions := make(map[string][]string)
	add := func(scope, names string) {
		for _, name := range strings.Fields(names) {
			permissions[name] = strings.Fields(scope)
		}
	}
	add("", "Reconnect Register Listen Upload Download CreateAutomationToken ListAutomationTokens RevokeAutomationToken")
	add("callbacks.read", "Groups GroupList GroupListAll GetAgent GetAgents GetAgentLinks GetAgentStatus GetAgentRows")
	add("callbacks.write", "GroupAdd GroupRemove Note")
	add("callbacks.remove", "Remove")
	add("jobs.read", "GetAllJobs GetAllActiveJobs GetAgentJobs GetAgentActiveJobs ListJobs")
	add("job_results.read", "GetJobResult")
	add("jobs.clear", "ClearJobs")
	add("jobs.clear.all", "ClearJobsCreated")
	add("listeners.read", "GetListenerIDs GetListeners GetListenerOptions GetListenerDefaultOptions GetListenerTypes GetListenerStatus Servers")
	add("listeners.write", "CreateListener RemoveListener RestartListener SetListenerOption StartListener StopListener")
	add("transfers.read", "TransferCapabilities GetTransfer ListTransfers")
	add("transfers.write", "BeginUpload UploadContent StartDownload CancelTransfer")
	add("modules.read", "GetModule GetModuleList")
	add("modules.run tasks.submit tasks.arbitrary", "RunModule")
	add("tasks.submit", "CheckIn ENV IFConfig ListAssemblies LS Netstat Nslookup Pipes PS PWD Uptime")
	add("tasks.submit tasks.arbitrary", "Any CD CMD Connect ExecuteAssembly ExecutePE ExecuteShellcode Exit InvokeAssembly JA3 KillDate KillProcess LinkAgent Listener LoadAssembly LoadCLR MaxRetry Memory MEMFD RM RunAs SecureDelete SharpGen Skew Sleep SSH Token Touch UnlinkAgent Padding Parrot")
	// Socks is classified by subcommand below.
	add("", "Socks")
	return permissions
}()

// methodName removes the Merlin service prefix from a fully qualified gRPC method name.
func methodName(fullMethod string) string {
	return strings.TrimPrefix(fullMethod, "/rpc.Merlin/")
}

// authorizeRPC checks an action before it reaches a server method. A full
// password principal deliberately retains the historical behavior.
func (s *Server) authorizeRPC(p automationPrincipal, method string, request any) error {
	if p.full {
		return nil
	}
	required, known := rpcPermissions[method]
	if !known || len(required) == 0 {
		if method != "Socks" {
			return automationDenied()
		}
	}
	if method == "Socks" {
		command, ok := request.(*pb.AgentCMD)
		if !ok || len(command.Arguments) == 0 {
			return automationDenied()
		}
		switch strings.ToLower(command.Arguments[0]) {
		case "list":
			required = []string{"tunnels.read"}
		case "start", "stop":
			required = []string{"tunnels.write"}
		default:
			return automationDenied()
		}
	}
	for _, grant := range required {
		if !p.has(grant) {
			return automationDenied()
		}
	}
	if method == "ClearJobsCreated" && len(p.callbacks) != 0 {
		return automationDenied()
	}
	// Creation assigns a new identity; an existing-listener bound cannot
	// authorize that identity before the mutation.
	if method == "CreateListener" && len(p.listeners) != 0 {
		return automationDenied()
	}
	if method == "CancelTransfer" {
		input, ok := request.(*pb.ID)
		if !ok {
			return automationDenied()
		}
		item, err := transfers.NewService().Get(input.Id)
		if err != nil || !p.callback(item.AgentId) {
			return automationDenied()
		}
	}
	switch input := request.(type) {
	case *pb.AgentCMD:
		if method == "SetListenerOption" {
			if !p.listener(input.ID) {
				return automationDenied()
			}
		} else if !p.callback(input.ID) {
			return automationDenied()
		}
		// Relationship mutations affect both callbacks, even though the RPC
		// carries the child identity in its command arguments.
		if method == "LinkAgent" && len(input.Arguments) > 0 && strings.EqualFold(input.Arguments[0], "add") {
			if len(input.Arguments) < 2 || !p.callback(input.Arguments[1]) {
				return automationDenied()
			}
		}
		if method == "UnlinkAgent" && (len(input.Arguments) == 0 || !p.callback(input.Arguments[0])) {
			return automationDenied()
		}
		// Any and CMD can queue the same server-side unlink operation. Check
		// its child before the task loses the requesting principal's identity.
		if (method == "Any" || method == "CMD") && len(input.Arguments) > 0 && strings.EqualFold(input.Arguments[0], "unlink") {
			if len(input.Arguments) < 2 || !p.callback(input.Arguments[1]) {
				return automationDenied()
			}
		}
	case *pb.Group:
		if !p.callback(input.AgentID) {
			return automationDenied()
		}
	case *pb.ModuleRun:
		if !p.callback(input.Agent) {
			return automationDenied()
		}
	case *pb.TransferRequest:
		if !p.callback(input.AgentId) {
			return automationDenied()
		}
	case *pb.JobListRequest:
		if input.AgentId != "" && !p.callback(input.AgentId) {
			return automationDenied()
		}
	case *pb.ID:
		switch method {
		case "GetAgent", "GetAgentLinks", "GetAgentStatus", "Remove", "GetAgentJobs", "GetAgentActiveJobs", "ClearJobs", "CheckIn", "Exit", "IFConfig", "ListAssemblies", "Pipes", "PS", "PWD", "Uptime":
			if !p.callback(input.Id) {
				return automationDenied()
			}
		case "GetListenerOptions", "GetListenerStatus", "RemoveListener", "RestartListener", "StartListener", "StopListener":
			if !p.listener(input.Id) {
				return automationDenied()
			}
		case "ListTransfers":
			if input.Id != "" && !p.callback(input.Id) {
				return automationDenied()
			}
		}
	}
	return nil
}

// filterRPCResponse applies object authorization and secret projection to
// global list responses after the underlying password-compatible handler ran.
func (s *Server) filterRPCResponse(p automationPrincipal, method string, response any) (any, error) {
	if p.full || response == nil {
		return response, nil
	}
	switch output := response.(type) {
	case *pb.AgentInfo:
		if output.Listener != "" && !p.listener(output.Listener) {
			output.Listener = ""
		}
		groups := output.Groups[:0]
		for _, group := range output.Groups {
			for _, member := range s.agentService.GroupMembers()[group] {
				if member.String() == output.ID {
					groups = append(groups, group)
					break
				}
			}
		}
		output.Groups = groups
		links := output.Links[:0]
		for _, id := range output.Links {
			if p.callback(id) {
				links = append(links, id)
			}
		}
		output.Links = links
	case *pb.Slice:
		switch method {
		case "GetAgents", "GetAgentLinks", "GroupList", "GetListenerIDs":
			items := output.Data[:0]
			for _, id := range output.Data {
				allowed := p.callback(id)
				if method == "GetListenerIDs" {
					allowed = p.listener(id)
				}
				if allowed {
					items = append(items, id)
				}
			}
			output.Data = items
		case "Groups":
			if len(p.callbacks) != 0 {
				groups := make(map[string]bool)
				for group, members := range s.agentService.GroupMembers() {
					for _, member := range members {
						if p.callback(member.String()) {
							groups[group] = true
						}
					}
				}
				items := output.Data[:0]
				for _, group := range output.Data {
					if groups[group] {
						items = append(items, group)
					}
				}
				output.Data = items
			}
		}
	case *pb.GroupMembers:
		groups := output.Members[:0]
		for _, group := range output.Members {
			members := group.Members[:0]
			for _, id := range group.Members {
				if p.callback(id) {
					members = append(members, id)
				}
			}
			if len(members) != 0 {
				group.Members = members
				groups = append(groups, group)
			}
		}
		output.Members = groups
	case *pb.TableData:
		if method == "GetAgentRows" || method == "GetListeners" {
			rows := output.Rows[:0]
			for _, row := range output.Rows {
				if len(row.Row) == 0 {
					continue
				}
				allowed := p.callback(row.Row[0])
				if method == "GetListeners" {
					allowed = p.listener(row.Row[0])
				}
				if allowed {
					rows = append(rows, row)
				}
			}
			output.Rows = rows
		}
	case *pb.Options:
		if !p.has("listeners.secrets.read") {
			safe := make(map[string]string)
			for key, value := range output.Options {
				lower := strings.ToLower(key)
				if strings.Contains(lower, "psk") || strings.Contains(lower, "jwtkey") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "x509key") {
					continue
				}
				safe[key] = value
			}
			output.Options = safe
		}
	case *pb.Jobs:
		jobs := output.Jobs[:0]
		for _, job := range output.Jobs {
			if p.callback(job.AgentID) {
				job.Command = safeCommandSummary(job.Command)
				jobs = append(jobs, job)
			}
		}
		output.Jobs = jobs
	case *pb.JobsPage:
		// ListJobs filters before pagination in its own handler.
	case *pb.TransferStatus:
		if !p.callback(output.AgentId) {
			return nil, automationDenied()
		}
	case *pb.TransferList:
		items := output.Transfers[:0]
		for _, transfer := range output.Transfers {
			if p.callback(transfer.AgentId) {
				items = append(items, transfer)
			}
		}
		output.Transfers = items
	}
	return response, nil
}

// safeCommandSummary returns only the command name so token-facing job metadata omits potentially
// sensitive arguments.
func safeCommandSummary(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}
