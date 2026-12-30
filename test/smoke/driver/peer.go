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

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
)

// runPeerTransfers exercises the real negative-wait collector across TCP, UDP
// and a two-hop nested TCP delegate route, then checks numeric per-hop bounds.
func runPeerTransfers(ctx context.Context, t transport, parentID, addr string) error {
	if err := recordCase(transferCase{ID: "peer-controls", Protocol: t.name, Agent: parentID, Issued: true, Outcome: "PASS"}); err != nil {
		return err
	}
	if peerCase == "reverse" {
		return runReversePeerTransfers(ctx, parentID, addr)
	}
	udpID, stopUDP, err := launchPeer(ctx, parentID, "udp", "19002", "udp")
	if err != nil {
		return err
	}
	defer stopUDP()
	if err = peerDirections(ctx, addr, udpID, "udp"); err != nil {
		return err
	}
	if peerCase != "all" {
		return checkPeerMetrics()
	}
	tcpID, stopTCP, err := launchPeer(ctx, parentID, "tcp", "19001", "tcp")
	if err != nil {
		return err
	}
	defer stopTCP()
	if err = peerDirections(ctx, addr, tcpID, "tcp"); err != nil {
		return err
	}
	nestedID, stopNested, err := launchPeer(ctx, tcpID, "tcp", "19003", "nested")
	if err != nil {
		return err
	}
	defer stopNested()
	if err = peerDirections(ctx, addr, nestedID, "nested"); err != nil {
		return err
	}
	return checkPeerMetrics()
}

// runReversePeerTransfers verifies child-initiated TCP and UDP connections
// through the same transfer path used by bind peers.
func runReversePeerTransfers(ctx context.Context, parentID, addr string) error {
	for _, route := range []struct{ network, port string }{{"udp", "19002"}, {"tcp", "19001"}} {
		childID, stop, err := launchReversePeer(ctx, parentID, route.network, route.port)
		if err != nil {
			return err
		}
		defer stop()
		if err = peerDirections(ctx, addr, childID, route.network+"-reverse"); err != nil {
			return err
		}
	}
	return checkPeerMetrics()
}

// launchReversePeer starts a listener in the parent Agent, then owns the
// reverse child's process and server route until the returned stop call.
func launchReversePeer(ctx context.Context, parentID, network, port string) (string, func(), error) {
	options, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: network})
	if err != nil {
		return "", nil, err
	}
	configured := options.GetOptions()
	configured["Name"] = "Owned " + network + " reverse peer"
	configured["Interface"] = "127.0.0.1"
	configured["Port"] = port
	configured["PSK"] = psk
	beforeListeners := idSet(listenerIDs(ctx))
	response, err := client.CreateListener(ctx, &pb.Options{Options: configured})
	if err != nil || response.GetError() {
		return "", nil, fmt.Errorf("create %s reverse route: %v", network, err)
	}
	listenerID := firstNew(listenerIDs(ctx), beforeListeners)
	if listenerID == "" {
		return "", nil, fmt.Errorf("%s reverse route has no listener ID", network)
	}
	removeRoute := func() {
		short, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = client.StopListener(short, &pb.ID{Id: listenerID})
		_, _ = client.RemoveListener(short, &pb.ID{Id: listenerID})
	}
	response, err = client.StartListener(ctx, &pb.ID{Id: listenerID})
	if err != nil || response.GetError() {
		removeRoute()
		return "", nil, fmt.Errorf("start %s reverse route: %v", network, err)
	}
	endpoint := net.JoinHostPort("127.0.0.1", port)
	listenCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err = runJob(listenCtx, "start parent "+network+" peer listener", parentID, func() (*pb.Message, error) {
		return client.Listener(listenCtx, &pb.AgentCMD{ID: parentID, Arguments: []string{"start", network, endpoint}})
	}); err != nil {
		removeRoute()
		return "", nil, err
	}
	if waitFor(listenCtx, func() (string, bool) {
		return "bound", peerPortBound(network, endpoint)
	}) == "" {
		removeRoute()
		return "", nil, fmt.Errorf("parent did not bind %s reverse listener", network)
	}
	stopListener := func() {
		short, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = client.Listener(short, &pb.AgentCMD{ID: parentID, Arguments: []string{"stop", network, endpoint}})
	}
	label := network
	binary := filepath.Join(workdir, "merlinAgent-peer-"+label)
	if err = copyPeerBinary(agentBin, binary); err != nil {
		stopListener()
		removeRoute()
		return "", nil, err
	}
	log, err := os.Create(filepath.Join(workdir, "agent-peer-"+label+".log")) // #nosec G304 -- owned acceptance evidence
	if err != nil {
		stopListener()
		removeRoute()
		return "", nil, err
	}
	beforeAgents := idSet(agentIDs(ctx))
	process := exec.Command(binary, "-proto", network+"-reverse", "-addr", endpoint, "-listener", listenerID, "-sleep", "-1s", "-skew", "0", "-padding", "0") // #nosec G204 -- owned loopback binary
	process.Dir = workdir
	process.Env = append(os.Environ(), "MERLIN_TRANSFER_EVENTS_DIR="+filepath.Join(workdir, "events"))
	process.Stdout, process.Stderr = log, log
	if err = process.Start(); err != nil {
		_ = log.Close()
		stopListener()
		removeRoute()
		return "", nil, err
	}
	stop := func() {
		_ = process.Process.Kill()
		_, _ = process.Process.Wait()
		_ = log.Close()
		stopListener()
		removeRoute()
	}
	if err = recordOwnedProcess(process.Process); err != nil {
		stop()
		return "", nil, err
	}
	childID := waitFor(listenCtx, func() (string, bool) {
		id := firstNew(agentIDs(listenCtx), beforeAgents)
		return id, id != ""
	})
	if childID == "" {
		stop()
		return "", nil, fmt.Errorf("%s reverse child did not register", network)
	}
	if err = runJob(listenCtx, "pwd on "+network+" reverse child", childID, func() (*pb.Message, error) {
		return client.PWD(listenCtx, &pb.ID{Id: childID})
	}); err != nil {
		stop()
		return "", nil, err
	}
	return childID, stop, nil
}

// launchPeer owns both the server-side route and the exact child process. The
// child binds locally; only the upstream Agent initiates its real peer link.
func launchPeer(ctx context.Context, upstreamID, network, port, label string) (string, func(), error) {
	options, err := client.GetListenerDefaultOptions(ctx, &pb.String{Data: network})
	if err != nil {
		return "", nil, fmt.Errorf("peer listener defaults: %w", err)
	}
	configured := options.GetOptions()
	configured["Name"] = "Owned " + label + " peer"
	configured["Interface"] = "127.0.0.1"
	configured["Port"] = port
	configured["PSK"] = psk
	beforeListeners := idSet(listenerIDs(ctx))
	response, err := client.CreateListener(ctx, &pb.Options{Options: configured})
	if err != nil || response.GetError() {
		return "", nil, fmt.Errorf("create %s peer listener: %v", label, err)
	}
	listenerID := firstNew(listenerIDs(ctx), beforeListeners)
	if listenerID == "" {
		return "", nil, fmt.Errorf("%s peer listener has no ID", label)
	}
	removeListener := func() {
		short, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = client.StopListener(short, &pb.ID{Id: listenerID})
		_, _ = client.RemoveListener(short, &pb.ID{Id: listenerID})
	}
	response, err = client.StartListener(ctx, &pb.ID{Id: listenerID})
	if err != nil || response.GetError() {
		removeListener()
		return "", nil, fmt.Errorf("start %s peer listener: %v", label, err)
	}
	binary := filepath.Join(workdir, "merlinAgent-peer-"+label)
	if err = copyPeerBinary(agentBin, binary); err != nil {
		removeListener()
		return "", nil, err
	}
	log, err := os.Create(filepath.Join(workdir, "agent-peer-"+label+".log")) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if err != nil {
		removeListener()
		return "", nil, err
	}
	protocol := network + "-bind"
	endpoint := net.JoinHostPort("127.0.0.1", port)
	process := exec.Command(binary, "-proto", protocol, "-addr", endpoint, "-listener", listenerID, "-sleep", "-1s", "-skew", "0", "-padding", "0") // #nosec G204 - owned loopback test binary
	process.Dir = workdir
	process.Env = append(os.Environ(), "MERLIN_TRANSFER_EVENTS_DIR="+filepath.Join(workdir, "events"))
	process.Stdout, process.Stderr = log, log
	if err = process.Start(); err != nil {
		_ = log.Close()
		removeListener()
		return "", nil, err
	}
	stop := func() {
		_ = process.Process.Kill()
		_, _ = process.Process.Wait()
		_ = log.Close()
		removeListener()
	}
	if err = recordOwnedProcess(process.Process); err != nil {
		stop()
		return "", nil, err
	}
	bindCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if waitFor(bindCtx, func() (string, bool) {
		if peerPortBound(network, endpoint) {
			return "bound", true
		}
		return "", false
	}) == "" {
		stop()
		return "", nil, fmt.Errorf("%s child did not bind its owned port", label)
	}
	beforeAgents := idSet(agentIDs(ctx))
	linkCtx, cancelLink := context.WithTimeout(ctx, 45*time.Second)
	defer cancelLink()
	if err = runJob(linkCtx, "link "+label+" peer", upstreamID, func() (*pb.Message, error) {
		return client.LinkAgent(linkCtx, &pb.AgentCMD{ID: upstreamID, Arguments: []string{network, endpoint}})
	}); err != nil {
		stop()
		return "", nil, err
	}
	childID := waitFor(linkCtx, func() (string, bool) {
		id := firstNew(agentIDs(linkCtx), beforeAgents)
		return id, id != ""
	})
	if childID == "" {
		stop()
		return "", nil, fmt.Errorf("%s child did not register through its parent", label)
	}
	if err = runJob(linkCtx, "pwd on "+label+" peer", childID, func() (*pb.Message, error) {
		return client.PWD(linkCtx, &pb.ID{Id: childID})
	}); err != nil {
		stop()
		return "", nil, err
	}
	step("%s child authenticated through %s: %s", label, upstreamID, childID)
	return childID, stop, nil
}

func copyPeerBinary(source, destination string) error {
	in, err := os.Open(source) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700) // #nosec G302 G304 -- owned loopback test reads its isolated fixture or evidence path
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func peerPortBound(network, endpoint string) bool {
	if network == "udp" {
		packet, err := net.ListenPacket("udp", endpoint)
		if err == nil {
			_ = packet.Close()
		}
		return err != nil && strings.Contains(err.Error(), "address already in use")
	}
	listener, err := net.Listen("tcp", endpoint)
	if err == nil {
		_ = listener.Close()
	}
	return err != nil && strings.Contains(err.Error(), "address already in use")
}

func peerDirections(ctx context.Context, addr, agentID, route string) error {
	session, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer session.Close()
	if _, err = session.exchange("interact " + agentID); err != nil {
		return err
	}
	directions := []string{"upload", "download"}
	if peerCase == "udp-download" {
		directions = []string{"download"}
	}
	for _, direction := range directions {
		label := "peer-" + route + "-" + direction
		row, e := startBehaviorTransfer(session, direction, label, agentID, 4<<20)
		row.Protocol = strings.ToUpper(route)
		if e != nil {
			return finishBehaviorRow(&row, e)
		}
		var final *pb.TransferStatus
		final, e = waitTransfer(ctx, row.Job)
		if e == nil {
			e = verifyDelivery(&row, final)
		}
		if e = finishBehaviorRow(&row, e); e != nil {
			return e
		}
	}
	return nil
}

// checkPeerMetrics accepts only numeric receipts from each tagged process.
// Each child's event log must show work but no periodic sleep in negative mode.
func checkPeerMetrics() error {
	values := make(map[string]map[string]int64)
	names := []string{"merlinServer", "merlinAgent", "merlinAgent-peer-udp"}
	if peerCase == "all" || peerCase == "reverse" {
		names = append(names, "merlinAgent-peer-tcp")
	}
	if peerCase == "all" {
		names = append(names, "merlinAgent-peer-nested")
	}
	for _, name := range names {
		path := filepath.Join(workdir, "metrics", name+".json")
		data, err := os.ReadFile(path) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
		if err != nil {
			return fmt.Errorf("missing %s numeric peer receipt: %w", name, err)
		}
		var peaks map[string]int64
		if err = json.Unmarshal(data, &peaks); err != nil {
			return err
		}
		if peaks["encoded_input_message"] <= 0 || peaks["encoded_retained_per_hop"] <= 0 {
			return fmt.Errorf("%s omitted required encoded observations", name)
		}
		if peaks["encoded_input_message"] > 4<<20 || peaks["encoded_retained_per_hop"] > 8<<20 || peaks["raw_receiver_chunk"] > 1<<20 || peaks["raw_sender_chunk"] > 1<<20 {
			return fmt.Errorf("%s exceeded a transfer envelope bound", name)
		}
		values[name] = peaks
	}
	children := []string{"merlinAgent-peer-udp"}
	if peerCase == "all" || peerCase == "reverse" {
		children = append(children, "merlinAgent-peer-tcp")
	}
	if peerCase == "all" {
		children = append(children, "merlinAgent-peer-nested")
	}
	for _, name := range children {
		file, err := os.Open(filepath.Join(workdir, "events", name+"-events.jsonl")) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
		if err != nil {
			return err
		}
		scanner := bufio.NewScanner(file)
		checks := 0
		for scanner.Scan() {
			var event struct {
				Kind string `json:"kind"`
			}
			if err = json.Unmarshal(scanner.Bytes(), &event); err != nil {
				break
			}
			if event.Kind == "check" {
				checks++
			}
			if event.Kind == "sleep" {
				err = fmt.Errorf("%s used periodic sleep in negative-wait mode", name)
				break
			}
		}
		if err == nil {
			err = scanner.Err()
		}
		_ = file.Close()
		if err != nil {
			return err
		}
		if checks == 0 {
			return fmt.Errorf("%s did not send a negative-wait result", name)
		}
	}
	data, err := json.MarshalIndent(values, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(workdir, "peer-metrics.json"), append(data, '\n'), 0600)
}
