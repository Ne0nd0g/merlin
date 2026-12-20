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
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin.  If not, see <http://www.gnu.org/licenses/>.
*/

// Command driver checks listener state across two independent server processes.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

func main() {
	mode := flag.String("mode", "create", "create or check")
	addr := flag.String("addr", "127.0.0.1:50651", "gRPC address")
	password := flag.String("password", "smoketest", "gRPC password")
	state := flag.String("state", "", "path for expected listener state")
	port := flag.String("port", "18181", "HTTP listener port")
	configPath := flag.String("config", "", "configuration file to inspect after mutations")
	cert := flag.String("cert", "", "TLS listener certificate")
	key := flag.String("key", "", "TLS listener key")
	agent := flag.String("agent", "", "agent binary for restored route check")
	workdir := flag.String("workdir", "", "test artifact directory")
	oldAddr := flag.String("old-addr", "", "address expected in saved file before first mutation")
	newAddr := flag.String("new-addr", "", "address expected after first mutation")
	flag.Parse()
	if *state == "" {
		fail("-state is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	unary := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		return invoker(metadata.AppendToOutgoingContext(ctx, "authorization", *password), method, req, reply, cc, opts...)
	}
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})), grpc.WithUnaryInterceptor(unary)) // #nosec G402 - local self-signed test server
	if err != nil {
		fail("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := pb.NewMerlinClient(conn)
	if *mode == "create" {
		defaults, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: "HTTP"})
		if err != nil {
			fail("defaults: %v", err)
		}
		_ = defaults
		var saved []listenerState
		protocols := []string{"HTTP", "H2C", "HTTPS", "HTTP2", "HTTP3"}
		for i, protocol := range protocols {
			def, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: protocol})
			if err != nil {
				fail("%s defaults: %v", protocol, err)
			}
			options := def.GetOptions()
			options["Protocol"] = protocol
			options["Interface"] = "127.0.0.1"
			options["Port"] = fmt.Sprint(mustPort(*port) + i)
			options["URLS"] = "/one,/two"
			if i >= 2 {
				options["X509Cert"], options["X509Key"] = *cert, *key
			}
			id := create(client, ctx, options)
			changed(*configPath, "create "+protocol)
			if i != 4 { // Keep one HTTP listener stopped across restart.
				response, err := client.StartListener(ctx, &pb.ID{Id: id})
				if err != nil || response.GetError() {
					fail("start %s: %v %v", protocol, err, response)
				}
				changed(*configPath, "start "+protocol)
			}
			saved = append(saved, readListener(client, ctx, id))
		}
		peer, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: "TCP"})
		if err != nil {
			fail("TCP defaults: %v", err)
		}
		peerID := create(client, ctx, peer.GetOptions())
		changed(*configPath, "create TCP")
		saved = append(saved, readListener(client, ctx, peerID))
		if *configPath != "" {
			response, err := client.SetListenerOption(ctx, &pb.AgentCMD{ID: saved[0].ID, Arguments: []string{"URLS", "/two,/three"}})
			if err != nil || response.GetError() {
				fail("edit URLS: %v %v", err, response)
			}
			changed(*configPath, "edit URLS")
			saved[0] = readListener(client, ctx, saved[0].ID)
		}
		payload, err := json.Marshal(saved)
		if err != nil {
			fail("marshal state: %v", err)
		}
		if err := os.WriteFile(*state, payload, 0600); err != nil {
			fail("write state: %v", err)
		}
		fmt.Printf("created %d listeners\n", len(saved))
		return
	}
	if *mode != "check" {
		fail("unknown mode %q", *mode)
	}
	data, err := os.ReadFile(*state) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	if err != nil {
		fail("read state: %v", err)
	}
	var saved []listenerState
	if err := json.Unmarshal(data, &saved); err != nil {
		fail("decode state: %v", err)
	}
	ids, err := client.GetListenerIDs(ctx, &emptypb.Empty{})
	if err != nil {
		fail("ids: %v", err)
	}
	for _, want := range saved {
		found := false
		for _, item := range ids.GetData() {
			found = found || item == want.ID
		}
		if !found {
			fail("listener %s absent after process restart", want.ID)
		}
		got := readListener(client, ctx, want.ID)
		if !reflect.DeepEqual(want, got) {
			fail("listener %s options or status changed after restart", want.ID)
		}
	}
	fmt.Printf("restored %d listeners with same IDs, options, and status\n", len(saved))
	if *configPath != "" {
		if *oldAddr != "" {
			checkConfigAddr(*configPath, *oldAddr)
		}
		if *agent != "" {
			transports := []struct{ name, scheme, agentProto string }{
				{"HTTP", "http", "http"}, {"H2C", "http", "h2c"},
				{"HTTPS", "https", "https"}, {"HTTP2", "https", "h2"},
				{"HTTP3", "https", "http3"},
			}
			for i, transport := range transports {
				if i == 4 {
					response, err := client.StartListener(ctx, &pb.ID{Id: saved[i].ID})
					if err != nil || response.GetError() {
						fail("start restored HTTP3: %v %v", err, response)
					}
					changed(*configPath, "start restored HTTP3")
				}
				routes := []string{"/one"}
				if i == 0 {
					routes = []string{"/two", "/three"}
				}
				for _, route := range routes {
					verifyAgent(client, ctx, *agent, *workdir, mustPort(*port)+i, route, transport.name, transport.scheme, transport.agentProto)
				}
			}
		}
		verifyMutations(client, ctx, *configPath, mustPort(*port)+20)
		if *newAddr != "" {
			checkConfigAddr(*configPath, *newAddr)
		}
	}
}

func checkConfigAddr(path, want string) {
	data, err := os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	if err != nil {
		fail("read configuration for addr check: %v", err)
	}
	var doc struct {
		Server struct {
			Addr string `json:"addr"`
		} `json:"server"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		fail("decode configuration for addr check: %v", err)
	}
	if doc.Server.Addr != want {
		fail("saved address mismatch")
	}
}

func verifyAgent(client pb.MerlinClient, ctx context.Context, binary, workdir string, port int, route, name, scheme, agentProto string) {
	before, err := client.GetAgents(ctx, &emptypb.Empty{})
	if err != nil {
		fail("list agents: %v", err)
	}
	known := map[string]bool{}
	for _, id := range before.GetData() {
		known[id] = true
	}
	logFile, err := os.Create(filepath.Join(workdir, "agent-"+name+"-"+strings.TrimPrefix(route, "/")+".log")) // #nosec G304 -- smoke driver creates a log inside its local test workspace
	if err != nil {
		fail("agent log: %v", err)
	}
	defer func() { _ = logFile.Close() }()
	cmd := exec.Command(binary, "-url", fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, port, route), "-psk", "merlin", "-proto", agentProto, "-secure", "false", "-sleep", "1s") // #nosec G204 - test binary built locally
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		fail("start agent: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	deadline := time.Now().Add(30 * time.Second)
	var id string
	for time.Now().Before(deadline) {
		agents, _ := client.GetAgents(ctx, &emptypb.Empty{})
		for _, item := range agents.GetData() {
			if !known[item] {
				id = item
				break
			}
		}
		if id != "" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if id == "" {
		fail("agent did not register on restored route %s", route)
	}
	response, err := client.PWD(ctx, &pb.ID{Id: id})
	if err != nil || response.GetError() {
		fail("PWD on %s: %v %v", route, err, response)
	}
	fields := strings.Fields(response.GetMessage())
	if len(fields) < 3 {
		fail("PWD did not return job ID on %s", route)
	}
	jobID := fields[2]
	for time.Now().Before(deadline) {
		jobs, _ := client.GetAllJobs(ctx, &emptypb.Empty{})
		for _, job := range jobs.GetJobs() {
			if job.GetID() == jobID && strings.EqualFold(job.GetStatus(), "Complete") {
				fmt.Printf("agent job completed on restored %s route %s\n", name, route)
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	fail("PWD job did not complete on restored route %s", route)
}

func verifyMutations(client pb.MerlinClient, ctx context.Context, path string, port int) {
	initial, err := os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	if err != nil {
		fail("read config: %v", err)
	}
	previous = initial
	def, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: "HTTP"})
	if err != nil {
		fail("defaults for mutations: %v", err)
	}
	opts := def.GetOptions()
	opts["Protocol"], opts["Interface"], opts["Port"] = "HTTP", "127.0.0.1", fmt.Sprint(port)
	id := create(client, ctx, opts)
	changed(path, "temporary create")
	response, err := client.StartListener(ctx, &pb.ID{Id: id})
	if err != nil || response.GetError() {
		fail("temporary start: %v %v", err, response)
	}
	changed(path, "temporary start")
	response, err = client.StopListener(ctx, &pb.ID{Id: id})
	if err != nil || response.GetError() {
		fail("temporary stop: %v %v", err, response)
	}
	changed(path, "temporary stop")
	before, _ := os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	response, err = client.SetListenerOption(ctx, &pb.AgentCMD{ID: id, Arguments: []string{"URLS", "/two,,/three"}})
	if err == nil && !response.GetError() {
		fail("invalid edit unexpectedly succeeded")
	}
	unchanged(path, before, "invalid edit")
	response, err = client.RemoveListener(ctx, &pb.ID{Id: id})
	if err != nil || response.GetError() {
		fail("temporary remove: %v %v", err, response)
	}
	changed(path, "temporary remove")

	occupied, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		fail("occupy port: %v", err)
	}
	defer func() { _ = occupied.Close() }()
	id = create(client, ctx, opts)
	changed(path, "occupied listener create")
	before, _ = os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	response, err = client.StartListener(ctx, &pb.ID{Id: id})
	if err == nil && !response.GetError() {
		fail("occupied port start unexpectedly succeeded")
	}
	unchanged(path, before, "occupied port start")
	response, err = client.RemoveListener(ctx, &pb.ID{Id: id})
	if err != nil || response.GetError() {
		fail("remove occupied listener: %v %v", err, response)
	}
	changed(path, "occupied listener remove")
	before, _ = os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		fail("stat config directory: %v", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0500); err != nil { // #nosec G302 -- this is a directory made unreadable to test failed saves
		fail("protect config directory: %v", err)
	}
	response, err = client.CreateListener(ctx, &pb.Options{Options: opts})
	_ = os.Chmod(filepath.Dir(path), info.Mode().Perm())
	if err == nil && !response.GetError() {
		fail("create succeeded with unwritable config directory")
	}
	unchanged(path, before, "save failure")
	fmt.Println("create, start, stop, delete saves; failed start and save preserved file")
}

func unchanged(path string, before []byte, step string) {
	after, err := os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	if err != nil || !reflect.DeepEqual(before, after) {
		fail("config changed after %s: %v", step, err)
	}
}

type listenerState struct {
	ID      string
	Options map[string]string
	Status  string
}

func readListener(client pb.MerlinClient, ctx context.Context, id string) listenerState {
	options, err := client.GetListenerOptions(ctx, &pb.ID{Id: id})
	if err != nil {
		fail("get listener options: %v", err)
	}
	status, err := client.GetListenerStatus(ctx, &pb.ID{Id: id})
	if err != nil {
		fail("get listener status: %v", err)
	}
	return listenerState{id, options.GetOptions(), status.GetMessage()}
}

func create(client pb.MerlinClient, ctx context.Context, options map[string]string) string {
	response, err := client.CreateListener(ctx, &pb.Options{Options: options})
	if err != nil || response.GetError() {
		fail("create %s: %v %v", options["Protocol"], err, response)
	}
	return response.GetMessage()
}

var previous []byte

func changed(path, step string) {
	if path == "" {
		return
	}
	data, err := os.ReadFile(path) // #nosec G304 -- smoke driver reads only its local test workspace and configuration fixture
	if err != nil {
		fail("read config after %s: %v", step, err)
	}
	if reflect.DeepEqual(data, previous) {
		fail("config unchanged after %s", step)
	}
	previous = data
}

func mustPort(value string) int {
	var port int
	if _, err := fmt.Sscan(value, &port); err != nil {
		fail("invalid port: %v", err)
	}
	return port
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
