// Command driver is the gRPC half of the Merlin end-to-end smoke test. The surrounding run.sh
// starts a Merlin server; this program then, for each supported HTTP transport, creates a
// listener, launches the agent against it, waits for the agent to register, and runs commands,
// asserting each job reaches status "Complete".
//
//   - transports exercised: HTTP, H2C (clear-text) and HTTPS, HTTP2, HTTP3 (TLS; self-signed
//     cert generated here, agent dials with -secure=false so it skips verification).
//   - on the clear-text HTTP transport it also checks two initial URL paths and a live URL
//     update, then checks upload and download: content for a compatible Agent, or
//     upgrade-required rejection for an older Agent.
//
// Exit code 0 means every transport passed; non-zero means at least one failed.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/buildinfo"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type transport struct {
	name       string // display name
	protocol   string // listener "Protocol" option
	agentProto string // agent -proto value
	scheme     string // URL scheme the agent dials
	port       string
	tls        bool
}

var transports = []transport{
	{"HTTP", "HTTP", "http", "http", "18080", false},
	{"H2C", "H2C", "h2c", "http", "18082", false},
	{"HTTPS", "HTTPS", "https", "https", "18443", true},
	{"HTTP2", "HTTP2", "h2", "https", "18444", true},
	{"HTTP3", "HTTP3", "http3", "https", "18445", true},
}

var fileTransferCLIAddress *string

var (
	client           pb.MerlinClient
	agentBin         string
	lhost            string
	psk              string
	workdir          string
	perTO            time.Duration
	fileTransfers    bool
	operatorAccess   bool
	baseline         bool
	cliBin           string
	ptyHelper        string
	memorySize       int64
	memoryDirection  string
	behavior         bool
	cancellation     bool
	filesystem       bool
	fifo             bool
	saturation       bool
	restart          bool
	serverRestart    bool
	legacyCLI        bool
	compatAgentMode  int
	peer             bool
	generated        bool
	windowsMode      bool
	winSSHConfig     string
	winRemoteDir     string
	winSMBPipe       string
	winSMBReverse    bool
	peerCase         string
	agentURLOverride string
)

func main() {
	addr := flag.String("addr", "127.0.0.1:50051", "Merlin server gRPC address")
	fileTransferCLIAddress = addr
	password := flag.String("password", "merlin", "RPC client password")
	flag.StringVar(&agentBin, "agent", "", "path to the compiled merlin agent binary")
	flag.StringVar(&lhost, "lhost", "127.0.0.1", "listener interface")
	flag.StringVar(&psk, "psk", "merlin", "listener/agent pre-shared key")
	flag.StringVar(&workdir, "workdir", "", "scratch dir for certs and upload/download files (default: temp)")
	flag.DurationVar(&perTO, "timeout", 60*time.Second, "per-transport timeout")
	flag.BoolVar(&baseline, "baseline", false, "old-binary control followed by expected large-transfer failure")
	flag.BoolVar(&fileTransfers, "file-transfers", false, "exercise the bounded transfer acceptance cases")
	flag.BoolVar(&operatorAccess, "operator-access", false, "exercise password CLI and scoped gRPC/MCP access")
	flag.StringVar(&cliBin, "cli", "", "path to the built interactive CLI")
	flag.StringVar(&ptyHelper, "pty-helper", "", "path to the owned CLI PTY controller")
	flag.Int64Var(&memorySize, "memory-size", 0, "frozen measured memory fixture size")
	flag.StringVar(&memoryDirection, "memory-direction", "", "frozen memory upload/download direction")
	flag.BoolVar(&behavior, "behavior", false, "frozen real scheduler and loss acceptance")
	flag.BoolVar(&cancellation, "cancellation", false, "frozen actual cancellation and replacement acceptance")
	flag.BoolVar(&filesystem, "filesystem", false, "frozen destination filesystem rejection acceptance")
	flag.BoolVar(&fifo, "fifo", false, "frozen read-to-EOF FIFO acceptance")
	flag.BoolVar(&saturation, "saturation", false, "frozen real Agent admission saturation acceptance")
	flag.BoolVar(&restart, "restart", false, "frozen owned Agent restart exclusion acceptance")
	flag.BoolVar(&serverRestart, "server-restart", false, "frozen owned server restart exclusion acceptance")
	flag.BoolVar(&legacyCLI, "legacy-cli", false, "frozen old CLI to new server rejection acceptance")
	flag.IntVar(&compatAgentMode, "compat-agent-mode", 0, "1: new server/old Agent; 2: old server/new Agent")
	flag.BoolVar(&peer, "peer", false, "real negative-wait TCP/UDP and nested peer transfer acceptance")
	flag.BoolVar(&generated, "generated", false, "real generated-file result ownership with tagged benign fixture")
	flag.BoolVar(&windowsMode, "windows-transfer", false, "real Windows Agent transfer acceptance")
	flag.StringVar(&winSSHConfig, "windows-ssh-config", "", "pinned SSH configuration for the owned Windows VM")
	flag.StringVar(&winRemoteDir, "windows-remote-dir", "", "run-owned C:/merlin destination directory")
	flag.StringVar(&winSMBPipe, "windows-smb-pipe", "", "run-owned Windows named pipe for SMB peer acceptance")
	flag.BoolVar(&winSMBReverse, "windows-smb-reverse", false, "child initiates connection to owned Windows parent SMB listener")
	flag.StringVar(&peerCase, "peer-case", "", "all, reverse, udp-pair, or udp-download")
	flag.Parse()
	if compatAgentMode < 0 || compatAgentMode > 2 || (compatAgentMode != 0 && (!fileTransfers || behavior || baseline)) {
		exit("Agent compatibility requires isolated file-transfer mode")
	}
	if peer && (!fileTransfers || behavior || baseline || compatAgentMode != 0 || (peerCase != "all" && peerCase != "reverse" && peerCase != "udp-pair" && peerCase != "udp-download")) {
		exit("peer mode requires isolated file-transfer builds")
	}
	if winSMBReverse && (!windowsMode || winSMBPipe == "") {
		exit("reverse SMB requires an isolated Windows SMB transfer fixture")
	}
	if legacyCLI && !behavior {
		exit("legacy CLI compatibility requires behavior mode")
	}
	if serverRestart && !behavior {
		exit("server restart requires behavior mode")
	}
	if restart && !behavior {
		exit("restart requires behavior mode")
	}
	if saturation && !behavior {
		exit("saturation requires behavior mode")
	}
	if fifo && !behavior {
		exit("FIFO requires behavior mode")
	}
	if filesystem && !behavior {
		exit("filesystem requires behavior mode")
	}
	if cancellation && !behavior {
		exit("cancellation requires behavior mode")
	}
	if behavior && (!fileTransfers || baseline || memorySize != 0) {
		exit("behavior mode requires matching file-transfer builds")
	}
	if windowsMode && (!fileTransfers || winSSHConfig == "" || winRemoteDir == "" || behavior || peer || baseline || strings.ContainsAny(winSMBPipe, `\/`)) {
		exit("Windows transfer mode requires an isolated file-transfer build, SSH config and owned remote directory")
	}
	if flag.NArg() != 0 {
		exit("unexpected positional arguments")
	}
	if memorySize != 0 || memoryDirection != "" {
		if baseline || !fileTransfers || (memorySize != 16<<20 && memorySize != 1<<30) || (memoryDirection != "upload" && memoryDirection != "download") {
			exit("memory case requires frozen size, direction and file-transfer mode")
		}
	}
	if fileTransfers && (cliBin == "" || ptyHelper == "") {
		exit("file transfers require -cli and -pty-helper")
	}

	if agentBin == "" {
		exit("the -agent flag (path to the agent binary) is required")
	}
	if workdir == "" {
		exit("-workdir is required and must name an owned disk directory")
	}

	// Mirror the CLI: always dial TLS (server serves a self-signed cert) and attach the password
	// as "authorization" metadata on every call.
	unary := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		return invoker(metadata.AppendToOutgoingContext(ctx, "authorization", *password), method, req, reply, cc, opts...)
	}
	conn, err := grpc.NewClient(*addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})), // #nosec G402 - local self-signed server
		grpc.WithUnaryInterceptor(unary),
		grpc.WithStreamInterceptor(func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
			return streamer(metadata.AppendToOutgoingContext(ctx, "authorization", *password), desc, cc, method, opts...)
		}),
	)
	if err != nil {
		exit("dial %s: %s", *addr, err)
	}
	defer func() { _ = conn.Close() }()
	client = pb.NewMerlinClient(conn)

	certPath, keyPath, err := genSelfSigned(workdir)
	if err != nil {
		exit("generate TLS cert: %s", err)
	}

	if windowsMode {
		transports = []transport{transports[2]}
	} else if baseline || memorySize > 0 || behavior || compatAgentMode != 0 || peer || generated || operatorAccess {
		transports = transports[:1]
	}
	fmt.Printf("Running %d transports (per-transport timeout %s)\n", len(transports), perTO)
	failures := 0
	for _, t := range transports {
		fmt.Printf("\n--- transport %s (listener=%s agent=-proto %s %s://) ---\n", t.name, t.protocol, t.agentProto, t.scheme)
		if err := runTransport(t, certPath, keyPath); err != nil {
			fmt.Printf("  FAIL %s: %s\n", t.name, err)
			failures++
			if errors.Is(err, syscall.ENOSPC) || strings.Contains(err.Error(), "no space left on device") {
				break
			}
		} else {
			fmt.Printf("  PASS %s\n", t.name)
		}
	}

	fmt.Printf("\n==== %d/%d transports passed ====\n", len(transports)-failures, len(transports))
	if failures > 0 {
		os.Exit(1)
	}
	fmt.Println("SMOKE TEST PASSED \u2714")
}

func runTransport(t transport, certPath, keyPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), perTO)
	defer cancel()

	// Build listener options from the server defaults, then override for this transport.
	def, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: "http"})
	if err != nil {
		return fmt.Errorf("GetListenerDefaultOptions: %w", err)
	}
	o := def.GetOptions()
	if o == nil {
		o = map[string]string{}
	}
	o["Protocol"] = t.protocol
	o["Interface"] = lhost
	o["Port"] = t.port
	o["PSK"] = psk
	o["URLS"] = "/one,/two"
	if saturation {
		for i := 2; i <= 8; i++ {
			o["URLS"] += fmt.Sprintf(",/slot-%d", i)
		}
	}
	path := "/one"
	if t.tls {
		o["X509Cert"] = certPath
		o["X509Key"] = keyPath
	}

	preL := idSet(listenerIDs(ctx))
	if _, err = client.CreateListener(ctx, &pb.Options{Options: o}); err != nil {
		return fmt.Errorf("CreateListener: %w", err)
	}
	lid := firstNew(listenerIDs(ctx), preL)
	if lid == "" {
		return fmt.Errorf("no new listener id after CreateListener")
	}
	if _, err = client.StartListener(ctx, &pb.ID{Id: lid}); err != nil {
		step("StartListener note: %s (continuing)", err)
	}
	defer func() {
		dctx, dc := context.WithTimeout(context.Background(), 5*time.Second)
		defer dc()
		_, _ = client.StopListener(dctx, &pb.ID{Id: lid})
		_, _ = client.RemoveListener(dctx, &pb.ID{Id: lid})
	}()

	listenerStatus, err := client.GetListenerStatus(ctx, &pb.ID{Id: lid})
	if err != nil || !strings.EqualFold(listenerStatus.GetMessage(), "running") {
		return fmt.Errorf("owned listener did not start: %v", err)
	}
	if windowsMode {
		return runWindowsTransport(ctx, t)
	}
	var proxy *faultProxy
	if behavior {
		proxy, err = startFaultProxy()
		if err != nil {
			return err
		}
		defer proxy.Close()
		agentURLOverride = "http://" + net.JoinHostPort(lhost, "18081")
		defer func() { agentURLOverride = "" }()
	}
	agentID, stopAgent, err := launchAgent(ctx, t, path)
	if err != nil {
		return err
	}
	defer stopAgent()

	// PWD on every transport.
	if err = runJob(ctx, "pwd", agentID, func() (*pb.Message, error) {
		return client.PWD(ctx, &pb.ID{Id: agentID})
	}); err != nil {
		return err
	}
	if operatorAccess && t.name == "HTTP" {
		if err = runOperatorAccess(ctx, agentID, lid); err != nil {
			return err
		}
	}
	// The pinned old server can crash during unrelated listener restarts. The
	// compatibility check reaches its real old-file controls on one Agent.
	if baseline {
		return runBaselineTransfer(ctx, t, agentID, *fileTransferCLIAddress)
	}
	if compatAgentMode != 0 {
		if err = recordCase(transferCase{ID: "compat-agent-controls", Protocol: t.name, Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
			return err
		}
		if compatAgentMode == 1 {
			return runOldAgentCompatibility(ctx, agentID)
		}
		return runOldServerAgentCompatibility(ctx, agentID)
	}
	if peer {
		return runPeerTransfers(ctx, t, agentID, *fileTransferCLIAddress)
	}
	if generated {
		return runGeneratedFile(ctx, t, agentID)
	}
	if behavior {
		if err = recordCase(transferCase{ID: "behavior-controls", Protocol: t.name, Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
			return err
		}
		if cancellation {
			return runCancellation(ctx, t, agentID, *fileTransferCLIAddress)
		}
		if filesystem {
			return runFilesystem(ctx, agentID, *fileTransferCLIAddress)
		}
		if fifo {
			return runFIFO(ctx, agentID, *fileTransferCLIAddress)
		}
		if saturation {
			return runSaturation(ctx, t, agentID, *fileTransferCLIAddress)
		}
		if restart {
			return runAgentRestart(ctx, t, agentID, stopAgent, *fileTransferCLIAddress)
		}
		if serverRestart {
			return runServerRestart(ctx, t, agentID, *fileTransferCLIAddress, stopAgent)
		}
		if legacyCLI {
			return runOldCLICompatibility(ctx, agentID, *fileTransferCLIAddress)
		}
		return runBehavior(ctx, t, agentID, *fileTransferCLIAddress, proxy)
	}
	if memorySize > 0 {
		if err = recordCase(transferCase{ID: "memory-controls", Protocol: t.name, Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
			return err
		}
		return runMemoryTransfer(ctx, t, agentID, *fileTransferCLIAddress)
	}
	if err = pwdOnPath(ctx, t, "/two"); err != nil {
		return err
	}
	before, err := client.GetListenerOptions(ctx, &pb.ID{Id: lid})
	if err != nil {
		return fmt.Errorf("GetListenerOptions before restart: %w", err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		resp, restartErr := client.RestartListener(ctx, &pb.ID{Id: lid})
		if restartErr != nil || resp.GetError() {
			return fmt.Errorf("RestartListener attempt %d: %v %v", attempt, restartErr, resp)
		}
		if !idSet(listenerIDs(ctx))[lid] {
			return fmt.Errorf("listener ID %s disappeared after restart %d", lid, attempt)
		}
		after, optionsErr := client.GetListenerOptions(ctx, &pb.ID{Id: lid})
		if optionsErr != nil || !reflect.DeepEqual(before.GetOptions(), after.GetOptions()) {
			return fmt.Errorf("listener options changed after restart %d: %v", attempt, optionsErr)
		}
		if err = runJob(ctx, fmt.Sprintf("original agent after restart %d", attempt), agentID, func() (*pb.Message, error) {
			return client.PWD(ctx, &pb.ID{Id: agentID})
		}); err != nil {
			return err
		}
		for _, route := range []string{"/one", "/two"} {
			if err = pwdOnPath(ctx, t, route); err != nil {
				return fmt.Errorf("restart %d route %s: %w", attempt, route, err)
			}
		}
	}
	step("two restarts retained listener ID, options, routes, and agent jobs")

	if fileTransfers {
		if err = recordCase(transferCase{ID: strings.ToLower(t.name) + "-controls", Protocol: t.name, Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
			return err
		}
		if err = runTransferTransport(ctx, t, agentID, *fileTransferCLIAddress); err != nil {
			return err
		}
	}
	// Keep the small direct-RPC controls in the ordinary smoke path.

	if t.name == "HTTP" {
		supportsTransfers, supportErr := agentSupportsTransfers(agentBin)
		if supportErr != nil {
			return supportErr
		}
		if supportsTransfers {
			if err = uploadTest(ctx, agentID); err != nil {
				return err
			}
			if err = downloadTest(ctx, agentID); err != nil {
				return err
			}
		} else if err = legacyAgentTransferTest(ctx, agentID); err != nil {
			return err
		}
		if err = pwdOnPath(ctx, t, "/two"); err != nil {
			return err
		}
		resp, err := client.SetListenerOption(ctx, &pb.AgentCMD{ID: lid, Arguments: []string{"URLS", "/two,/three"}})
		if err != nil || resp.GetError() {
			return fmt.Errorf("SetListenerOption live URL update: %v %v", err, resp)
		}
		options, err := client.GetListenerOptions(ctx, &pb.ID{Id: lid})
		if err != nil || options.GetOptions()["URLS"] != "/two,/three" {
			return fmt.Errorf("reported URLS after update: %v %v", err, options)
		}
		if err = pwdOnPath(ctx, t, "/three"); err != nil {
			return err
		}
		if _, err = client.SetListenerOption(ctx, &pb.AgentCMD{ID: lid, Arguments: []string{"URLS", "/two,,/three"}}); err == nil {
			return fmt.Errorf("empty URL entry was accepted by SetListenerOption")
		}
		options, err = client.GetListenerOptions(ctx, &pb.ID{Id: lid})
		if err != nil || options.GetOptions()["URLS"] != "/two,/three" {
			return fmt.Errorf("reported URLS changed after rejected update: %v %v", err, options)
		}
		step("live URL update and rejected update verified")
		if err = occupiedPortRestart(ctx, lid); err != nil {
			return err
		}
	}
	return nil
}

// occupiedPortRestart checks that a failed bind is reported by the RPC and status.
func occupiedPortRestart(ctx context.Context, lid string) error {
	bound, err := net.Listen("tcp", net.JoinHostPort(lhost, "0"))
	if err != nil {
		return fmt.Errorf("reserve occupied port: %w", err)
	}
	defer func() { _ = bound.Close() }()
	_, port, err := net.SplitHostPort(bound.Addr().String())
	if err != nil {
		return err
	}
	resp, err := client.SetListenerOption(ctx, &pb.AgentCMD{ID: lid, Arguments: []string{"Port", port}})
	if err != nil || resp.GetError() {
		return fmt.Errorf("configure occupied port: %v %v", err, resp)
	}
	resp, err = client.RestartListener(ctx, &pb.ID{Id: lid})
	if err == nil && !resp.GetError() {
		return fmt.Errorf("RestartListener acknowledged occupied TCP port %s", port)
	}
	message := fmt.Sprint(err, " ", resp.GetMessage())
	if !strings.Contains(strings.ToLower(message), "bind") && !strings.Contains(strings.ToLower(message), "address already in use") {
		return fmt.Errorf("RestartListener did not explain occupied port: %s", message)
	}
	status, statusErr := client.GetListenerStatus(ctx, &pb.ID{Id: lid})
	if statusErr != nil || strings.EqualFold(status.GetMessage(), "running") {
		return fmt.Errorf("failed restart reported running status: %v %v", statusErr, status)
	}
	step("occupied-port restart returned bind error and non-running status")
	return nil
}

// launchAgent starts a fresh agent on one route and waits for its registration.
// The caller owns the returned stop function and uses the agent ID for jobs.
func launchAgent(ctx context.Context, t transport, path string) (string, func(), error) {
	preA := idSet(agentIDs(ctx))
	url := fmt.Sprintf("%s://%s:%s%s", t.scheme, lhost, t.port, path)
	if agentURLOverride != "" {
		url = agentURLOverride + path
	}
	routeName := strings.Trim(path, "/")
	if routeName == "" {
		routeName = "root"
	}
	logPath := filepath.Join(workdir, "agent-"+strings.ToLower(t.name)+"-"+routeName+".log")
	alog, err := os.Create(logPath) // #nosec G304 - log path built under the test workdir
	if err != nil {
		return "", nil, fmt.Errorf("create agent log: %w", err)
	}
	step("launching agent -> %s (log: %s)", url, logPath)
	sleep := "1s"
	if fileTransfers && !peer {
		sleep = "0s"
	}
	skew := "0"
	if behavior {
		sleep = "1s"
		skew = "250"
	}
	args := []string{"-url", url, "-proto", t.agentProto, "-secure=false", "-sleep", sleep, "-skew", skew}
	if psk != "merlin" {
		args = append(args, "-psk", psk)
	}
	agent := exec.Command(agentBin, args...) // #nosec G204 - local test binary
	agent.Dir = workdir
	agent.Stdout, agent.Stderr = alog, alog
	if err := agent.Start(); err != nil {
		_ = alog.Close()
		return "", nil, fmt.Errorf("start agent: %w", err)
	}
	if err = recordOwnedProcess(agent.Process); err != nil {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
		return "", nil, err
	}
	stop := func() {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
		_ = alog.Close()
	}
	agentID := waitFor(ctx, func() (string, bool) {
		for _, id := range agentIDs(ctx) {
			if !preA[id] {
				return id, true
			}
		}
		return "", false
	})
	if agentID == "" {
		stop()
		return "", nil, fmt.Errorf("agent never registered on %s (see %s)", path, logPath)
	}
	step("agent registered on %s: %s", path, agentID)
	return agentID, stop, nil
}

// pwdOnPath proves that agent traffic on the route reaches the job handler.
func pwdOnPath(ctx context.Context, t transport, path string) error {
	agentID, stop, err := launchAgent(ctx, t, path)
	if err != nil {
		return err
	}
	defer stop()
	return runJob(ctx, "pwd on "+path, agentID, func() (*pb.Message, error) {
		return client.PWD(ctx, &pb.ID{Id: agentID})
	})
}

// agentSupportsTransfers reads the built Agent's pinned wire module so the
// ordinary smoke can check the expected result for either release generation.
// A newer module is not proof of support: its positive transfer still has to pass.
func agentSupportsTransfers(path string) (bool, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read Agent build metadata: %w", err)
	}
	for _, dependency := range info.Deps {
		if dependency.Path != "github.com/Ne0nd0g/merlin-message" {
			continue
		}
		version := strings.TrimPrefix(dependency.Version, "v")
		parts := strings.Split(version, ".")
		if len(parts) != 3 || strings.ContainsAny(parts[2], "-+") {
			return false, fmt.Errorf("unrecognized Agent message module version %q", dependency.Version)
		}
		major, majorErr := strconv.Atoi(parts[0])
		minor, minorErr := strconv.Atoi(parts[1])
		if majorErr != nil || minorErr != nil {
			return false, fmt.Errorf("unrecognized Agent message module version %q", dependency.Version)
		}
		return major > 1 || (major == 1 && minor >= 5), nil
	}
	return false, fmt.Errorf("agent build metadata has no merlin-message dependency")
}

// legacyAgentTransferTest requires the old Agent to be rejected before either
// transfer starts, while the surrounding smoke still checks ordinary jobs.
func legacyAgentTransferTest(ctx context.Context, agentID string) error {
	if err := uploadTest(ctx, agentID); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "upgrade required") {
		return fmt.Errorf("old Agent upload should require upgrade, got %v", err)
	}
	if err := downloadTest(ctx, agentID); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "upgrade required") {
		return fmt.Errorf("old Agent download should require upgrade, got %v", err)
	}
	for _, path := range []string{
		filepath.Join(workdir, "small-upload-destination.bin"),
		filepath.Join(workdir, "data", "agents", agentID, "small-download-source.bin"),
	} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("old Agent transfer created destination %q: %v", path, err)
		}
	}
	step("old Agent upload and download rejected before destination mutation")
	return nil
}

// uploadTest sends known content to a local destination path and verifies the agent wrote it.
func uploadTest(ctx context.Context, agentID string) error {
	source := filepath.Join(workdir, "small-upload-source.bin")
	dest := filepath.Join(workdir, "small-upload-destination.bin")
	if err := os.WriteFile(source, []byte("bounded upload control"), 0600); err != nil {
		return err
	}
	status, err := stageFixture(ctx, agentID, source, dest, 1024)
	if err != nil {
		return err
	}
	final, err := waitTransfer(ctx, status.JobId)
	if err != nil {
		return err
	}
	return verifyFixture(source, final.Destination)
}

func downloadTest(ctx context.Context, agentID string) error {
	source := filepath.Join(workdir, "small-download-source.bin")
	if err := os.WriteFile(source, []byte("bounded download control"), 0600); err != nil {
		return err
	}
	started, err := client.StartDownload(ctx, &pb.TransferRequest{AgentId: agentID, Source: source, ChunkSize: 1024, TotalSize: -1})
	if err != nil {
		return err
	}
	final, err := waitTransfer(ctx, started.JobId)
	if err != nil {
		return err
	}
	return verifyFixture(source, final.Destination)
}

// runJob issues an RPC that queues a job, parses the returned job ID, and waits for it to complete.
func runJob(ctx context.Context, label, agentID string, issue func() (*pb.Message, error)) error {
	resp, err := issue()
	if err != nil {
		return fmt.Errorf("%s rpc: %w", label, err)
	}
	if resp.GetError() {
		return fmt.Errorf("%s rejected: %s", label, resp.GetMessage())
	}
	jobID := parseJobID(resp.GetMessage())
	if jobID == "" {
		return fmt.Errorf("%s: cannot parse job id from %q", label, resp.GetMessage())
	}
	ok := waitFor(ctx, func() (string, bool) {
		if jobComplete(ctx, jobID) {
			return "ok", true
		}
		return "", false
	})
	if ok == "" {
		return fmt.Errorf("%s job %s did not complete within %s", label, jobID, perTO)
	}
	step("%s completed (job %s)", label, jobID)
	return nil
}

func jobComplete(ctx context.Context, jobID string) bool {
	jobs, err := client.GetAllJobs(ctx, &emptypb.Empty{})
	if err != nil {
		return false
	}
	for _, j := range jobs.GetJobs() {
		if j.GetID() != jobID {
			continue
		}
		st := j.GetStatus()
		return strings.EqualFold(st, "complete")
	}
	return false
}

// parseJobID extracts <id> from "Created job <id> for agent ...".
func parseJobID(msg string) string {
	if f := strings.Fields(msg); len(f) >= 3 && f[0] == "Created" && f[1] == "job" {
		return f[2]
	}
	return ""
}

func listenerIDs(ctx context.Context) []string {
	s, err := client.GetListenerIDs(ctx, &emptypb.Empty{})
	if err != nil {
		return nil
	}
	return s.GetData()
}

func agentIDs(ctx context.Context) []string {
	s, err := client.GetAgents(ctx, &emptypb.Empty{})
	if err != nil {
		return nil
	}
	return s.GetData()
}

func idSet(ids []string) map[string]bool {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func firstNew(after []string, before map[string]bool) string {
	for _, id := range after {
		if !before[id] {
			return id
		}
	}
	return ""
}

// waitFor polls fn every 500ms until it returns true or ctx expires.
func waitFor(ctx context.Context, fn func() (string, bool)) string {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		if v, ok := fn(); ok {
			return v
		}
		select {
		case <-ctx.Done():
			return ""
		case <-t.C:
		}
	}
}

// genSelfSigned writes a self-signed ECDSA cert + key (PEM) into dir and returns their paths.
func genSelfSigned(dir string) (certPath, keyPath string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "merlin-smoke"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	certPath = filepath.Join(dir, "smoke.crt")
	keyPath = filepath.Join(dir, "smoke.key")
	certOut, err := os.Create(certPath) // #nosec G304 - cert path built under the test temp dir
	if err != nil {
		return "", "", err
	}
	defer func() {
		if cerr := certOut.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if err = pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 - key path built under the test temp dir
	if err != nil {
		return "", "", err
	}
	defer func() {
		if cerr := keyOut.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if err = pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func step(format string, a ...any) { fmt.Printf("  \u2022 "+format+"\n", a...) }

func exit(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "SMOKE TEST ERROR: "+format+"\n", a...)
	os.Exit(1)
}
