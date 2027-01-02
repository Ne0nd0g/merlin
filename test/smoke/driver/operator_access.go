// The operator-access acceptance case uses the real password CLI, TLS gRPC,
// loopback MCP endpoint and two local Agents. Secrets remain in this process.
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

var smokeTokenPattern = regexp.MustCompile(`mt_[0-9a-f-]{36}_[A-Za-z0-9_-]+`)

type smokeBearerTransport struct {
	secret string
}

// RoundTrip adds the scoped smoke credential to a cloned MCP request while keeping the secret out of
// command arguments.
func (t smokeBearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.Header.Set("Authorization", "Bearer "+t.secret)
	return http.DefaultTransport.RoundTrip(copy)
}

// runOperatorAccess checks password CLI compatibility, scoped gRPC and MCP reads, callback isolation,
// and token revocation against the local server.
func runOperatorAccess(ctx context.Context, allowed, listenerID string) error {
	other, stop, err := launchAgent(ctx, transports[0], "/two")
	if err != nil {
		return err
	}
	defer stop()
	jobs, err := client.GetAgentJobs(ctx, &pb.ID{Id: allowed})
	if err != nil {
		return fmt.Errorf("password GetAgentJobs: %w", err)
	}
	var jobID string
	for _, job := range jobs.Jobs {
		if strings.EqualFold(strings.TrimSpace(job.Command), "PWD") && job.Status == "Complete" {
			jobID = job.ID
		}
	}
	if jobID == "" {
		return fmt.Errorf("completed PWD job missing from password task history")
	}
	passwordResult, err := client.GetJobResult(ctx, &pb.JobResultRequest{JobId: jobID, Channel: "stdout"})
	if err != nil || passwordResult.State != "complete" || len(passwordResult.Data) == 0 {
		return fmt.Errorf("password correlated PWD result unavailable: %v", err)
	}
	cli, err := startCLI(ctx, *fileTransferCLIAddress)
	if err != nil {
		return err
	}
	defer cli.Close()
	cliJobs, err := cli.exchange("jobs all")
	if !strings.Contains(cliJobs.Text, jobID) {
		return fmt.Errorf("password CLI could not list completed Agent tasks: %v", err)
	}
	cliResult, err := cli.exchange("jobs result " + jobID)
	if !strings.Contains(cliResult.Text, strings.TrimSpace(string(passwordResult.Data))) {
		return fmt.Errorf("password CLI could not read correlated task output: %v", err)
	}
	command := fmt.Sprintf("tokens create smoke callbacks.read,listeners.read,jobs.read,job_results.read,transfers.read,modules.read --callbacks %s --listeners %s", allowed, listenerID)
	issued, err := cli.exchange(command)
	secret := smokeTokenPattern.FindString(issued.Text)
	if secret == "" {
		return fmt.Errorf("password CLI did not display the one-time secret: %v", err)
	}
	listed, err := cli.exchange("tokens list")
	if !strings.Contains(listed.Text, "smoke") || strings.Contains(listed.Text, secret) {
		return fmt.Errorf("password CLI token metadata listing failed or repeated secret: %v", err)
	}
	connection, err := grpc.NewClient(*fileTransferCLIAddress, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true}))) // #nosec G402 - owned loopback self-signed test server
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	scoped := pb.NewMerlinClient(connection)
	tokenCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+secret)
	rows, err := scoped.GetAgents(tokenCtx, &emptypb.Empty{})
	if err != nil || len(rows.Data) != 1 || rows.Data[0] != allowed {
		return fmt.Errorf("scoped callback list did not isolate the allowed callback: %v", err)
	}
	if _, err := scoped.GetAgent(tokenCtx, &pb.ID{Id: other}); err == nil {
		return fmt.Errorf("other callback detail was available to scoped token")
	}
	page, err := scoped.ListJobs(tokenCtx, &pb.JobListRequest{})
	if err != nil || len(page.Jobs) == 0 {
		return fmt.Errorf("scoped job list unavailable: %v", err)
	}
	for _, job := range page.Jobs {
		if job.AgentID != allowed || job.Kind == "" {
			return fmt.Errorf("scoped job list lacked kind or exposed another callback")
		}
	}
	result, err := scoped.GetJobResult(tokenCtx, &pb.JobResultRequest{JobId: jobID, Channel: "stdout"})
	if err != nil || result.State != "complete" || string(result.Data) != string(passwordResult.Data) {
		return fmt.Errorf("scoped result differs from password result: %v", err)
	}
	options, err := scoped.GetListenerOptions(tokenCtx, &pb.ID{Id: listenerID})
	if err != nil || options.Options["PSK"] != "" || options.Options["JWTKey"] != "" {
		return fmt.Errorf("listener credential appeared in scoped options: %v", err)
	}
	if response, err := scoped.GetJobResult(tokenCtx, &pb.JobResultRequest{JobId: "unknown", Channel: "stdout"}); err != nil || response.State != "missing" {
		return fmt.Errorf("unknown task result was not missing: %v", err)
	}
	if err := runJob(ctx, "other callback pwd", other, func() (*pb.Message, error) {
		return client.PWD(ctx, &pb.ID{Id: other})
	}); err != nil {
		return err
	}
	otherJobs, err := client.GetAgentJobs(ctx, &pb.ID{Id: other})
	if err != nil || len(otherJobs.Jobs) == 0 {
		return fmt.Errorf("other callback has no completed task: %v", err)
	}
	for _, otherJob := range otherJobs.Jobs {
		if !strings.EqualFold(strings.TrimSpace(otherJob.Command), "pwd") {
			continue
		}
		masked, maskErr := scoped.GetJobResult(tokenCtx, &pb.JobResultRequest{JobId: otherJob.ID, Channel: "stdout", Offset: 1 << 30})
		if maskErr != nil || masked.State != "missing" {
			return fmt.Errorf("cross-callback result lookup revealed another task: %v", maskErr)
		}
		break
	}
	passwordOptions, err := client.GetListenerOptions(ctx, &pb.ID{Id: listenerID})
	if err != nil || passwordOptions.Options["PSK"] == "" {
		return fmt.Errorf("password listener options lost the PSK: %v", err)
	}
	before, err := client.GetAllJobs(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	if _, err := scoped.PWD(tokenCtx, &pb.ID{Id: allowed}); err == nil {
		return fmt.Errorf("read token submitted a task")
	}
	after, err := client.GetAllJobs(ctx, &emptypb.Empty{})
	if err != nil || len(after.Jobs) != len(before.Jobs) {
		return fmt.Errorf("denied task altered the job count: %v", err)
	}
	if _, err := scoped.ListAutomationTokens(tokenCtx, &emptypb.Empty{}); err == nil {
		return fmt.Errorf("token managed token records")
	}
	stream, err := scoped.Listen(tokenCtx, &pb.ID{Id: allowed})
	if err == nil {
		_, err = stream.Recv()
	}
	if err == nil {
		return fmt.Errorf("scoped token reached shared Listen stream")
	}
	upload, err := scoped.UploadContent(tokenCtx)
	if err == nil {
		_, err = upload.CloseAndRecv()
	}
	if err == nil {
		return fmt.Errorf("read token reached upload stream")
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "merlin-smoke", Version: "1"}, nil)
	session, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: "http://127.0.0.1:50662", DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: smokeBearerTransport{secret: secret}},
	}, nil)
	if err != nil {
		return fmt.Errorf("local MCP connection: %w", err)
	}
	defer func() { _ = session.Close() }()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		return err
	}
	for _, tool := range tools.Tools {
		if tool.Name == "pwd" || tool.Name == "submit_task" || tool.Name == "create_automation_token" {
			return fmt.Errorf("write tool appeared in read-only MCP catalog")
		}
	}
	for _, call := range []*mcp.CallToolParams{
		{Name: "list_jobs", Arguments: map[string]any{}},
		{Name: "get_job_result", Arguments: map[string]any{"job_id": jobID, "channel": "stdout"}},
	} {
		response, callErr := session.CallTool(ctx, call)
		if callErr != nil || response.IsError {
			return fmt.Errorf("MCP %s failed: %v", call.Name, callErr)
		}
		if output, ok := response.StructuredContent.(map[string]any); !ok || (call.Name == "get_job_result" && (output["job_id"] != jobID || output["data_text"] != string(passwordResult.Data))) {
			return fmt.Errorf("MCP %s did not return the correlated result", call.Name)
		}
	}
	// A second token proves a scoped gRPC mutation without task submission.
	writeToken, err := client.CreateAutomationToken(ctx, &pb.TokenCreateRequest{
		Label: "smoke-write", Scopes: []string{"callbacks.write"}, CallbackIds: []string{allowed}, ExpiresUnix: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		return err
	}
	writeCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+writeToken.Secret)
	if _, err := scoped.Note(writeCtx, &pb.AgentCMD{ID: allowed, Arguments: []string{"scoped-write"}}); err != nil {
		return fmt.Errorf("scoped callback write: %w", err)
	}
	if _, err := scoped.Note(writeCtx, &pb.AgentCMD{ID: other, Arguments: []string{"denied"}}); err == nil {
		return fmt.Errorf("scoped write reached another callback")
	}
	if _, err := scoped.PWD(writeCtx, &pb.ID{Id: allowed}); err == nil {
		return fmt.Errorf("callback write token submitted a task")
	}
	if _, err := client.RevokeAutomationToken(ctx, &pb.ID{Id: writeToken.Id}); err != nil {
		return err
	}
	if reply, err := cli.exchange("tokens revoke " + strings.Split(secret, "_")[1]); !strings.Contains(reply.Text, "Automation token revoked") {
		return fmt.Errorf("password CLI revocation: %w", err)
	}
	if _, err := scoped.GetAgents(tokenCtx, &emptypb.Empty{}); err == nil {
		return fmt.Errorf("revoked token retained gRPC access")
	}
	if _, err := session.ListTools(ctx, nil); err == nil {
		return fmt.Errorf("revoked token retained MCP access")
	}
	step("password CLI, scoped gRPC read/write, MCP reads, result correlation and revocation passed")
	return nil
}
