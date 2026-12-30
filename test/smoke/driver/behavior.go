/*
Merlin is a post-exploitation command and control framework.
Copyright (C) 2024 Russel Van Tuyl

This file is part of Merlin. Merlin is free software: you can redistribute it
and/or modify it under the terms of the GNU General Public License as published
by the Free Software Foundation, either version 3 of the License, or any later
version. Merlin is distributed WITHOUT ANY WARRANTY; without even the implied
warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details: <http://www.gnu.org/licenses/>.
*/

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	wire "github.com/Ne0nd0g/merlin-message/jobs"
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
)

// observation contains numeric receipts only. No message bytes or credentials
// are decoded by the proxy or copied into its evidence.
type observation struct {
	Kind string `json:"kind"`
	At   int64  `json:"at_ns"`
	A    int64  `json:"a"`
	B    int64  `json:"b"`
}

func observations(binary string) ([]observation, error) {
	data, err := os.ReadFile(filepath.Join(workdir, "events", binary+"-events.jsonl")) // #nosec G304 -- owned loopback test reads its isolated fixture or evidence path
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) > 8<<20 {
		return nil, fmt.Errorf("observation size bound exceeded")
	}
	var rows []observation
	lines := bytes.Split(data, []byte{'\n'})
	for _, line := range lines[:len(lines)-1] {
		var row observation
		if err = json.Unmarshal(line, &row); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func markEvents(binary string) (int, error) { rows, err := observations(binary); return len(rows), err }
func sinceEvents(binary string, start int) ([]observation, error) {
	rows, err := observations(binary)
	if err != nil {
		return nil, err
	}
	if start > len(rows) {
		return nil, fmt.Errorf("event log shrank")
	}
	return rows[start:], nil
}

// faultProxy forwards opaque production HTTP traffic and discards exactly one
// armed request/response, correlated to numeric receiver and outbound receipts.
type faultProxy struct {
	mu                      sync.Mutex
	direction, phase        string
	agentStart, serverStart int
	dropped                 bool
	receipt                 map[string]any
	requests                int
	server                  *http.Server
	transport               *http.Transport
}

func startFaultProxy() (*faultProxy, error) {
	listener, err := net.Listen("tcp", net.JoinHostPort(lhost, "18081"))
	if err != nil {
		return nil, err
	}
	p := &faultProxy{transport: &http.Transport{Proxy: nil}}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = p.server.Serve(listener) }()
	return p, nil
}
func (p *faultProxy) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = p.server.Shutdown(ctx)
	p.transport.CloseIdleConnections()
}
func (p *faultProxy) arm(direction, phase string) error {
	a, err := markEvents("merlinAgent")
	if err != nil {
		return err
	}
	s, err := markEvents("merlinServer")
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.direction, p.phase = direction, phase
	p.agentStart, p.serverStart = a, s
	p.dropped = false
	p.receipt = nil
	return nil
}
func (p *faultProxy) result() (bool, map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropped, p.receipt
}
func (p *faultProxy) shouldDrop(response bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase == "" || p.dropped || (p.direction == "download") != response {
		return false
	}
	binary, start := "merlinAgent", p.agentStart
	if response {
		binary, start = "merlinServer", p.serverStart
	}
	rows, err := sinceEvents(binary, start)
	if err != nil {
		return false
	}
	kind := "write"
	if p.phase == "finish" {
		kind = "commit"
	}
	var accepted *observation
	var outgoing *observation
	for i := range rows {
		if rows[i].Kind == kind {
			accepted = &rows[i]
		}
		if rows[i].Kind == "outbound" {
			outgoing = &rows[i]
		}
	}
	if accepted == nil {
		return false
	}
	if !response {
		wanted := int64(wire.TransferAck)
		if p.phase == "finish" {
			wanted = int64(wire.TransferResult)
		}
		if outgoing == nil || outgoing.A != wanted || outgoing.B != accepted.A || outgoing.At < accepted.At {
			return false
		}
	}
	p.dropped = true
	p.receipt = map[string]any{"direction": p.direction, "phase": p.phase, "accepted_offset": accepted.A, "accepted_at_ns": accepted.At, "drop_at_ns": time.Now().UnixNano(), "request_number": p.requests}
	return true
}
func (p *faultProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.requests++
	p.mu.Unlock()
	discard := func() {
		if h, ok := w.(http.Hijacker); ok {
			if c, _, err := h.Hijack(); err == nil {
				_ = c.Close()
				return
			}
		}
		http.Error(w, "owned test drop", http.StatusBadGateway)
	}
	if p.shouldDrop(false) {
		discard()
		return
	}
	req := r.Clone(r.Context())
	req.URL.Scheme = "http"
	req.URL.Host = net.JoinHostPort(lhost, "18080")
	req.RequestURI = ""
	req.Host = req.URL.Host
	response, err := p.transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "owned proxy upstream failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = response.Body.Close() }()
	if p.shouldDrop(true) {
		discard()
		return
	}
	for key, values := range response.Header {
		for _, v := range values {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.CopyBuffer(w, response.Body, make([]byte, 32<<10))
}

func waitCondition(ctx context.Context, fn func() (bool, error)) error {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		ok, err := fn()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
func currentTransfer(ctx context.Context, id string) (*pb.TransferStatus, error) {
	return client.GetTransfer(ctx, &pb.ID{Id: id})
}
func terminalTransfer(ctx context.Context, id string) (*pb.TransferStatus, error) {
	var result *pb.TransferStatus
	err := waitCondition(ctx, func() (bool, error) {
		var e error
		result, e = currentTransfer(ctx, id)
		if e != nil {
			return false, e
		}
		return result.State == "Complete" || result.State == "Failed" || result.State == "Canceled", nil
	})
	return result, err
}
func startBehaviorTransfer(session *cliSession, direction, label, agentID string, size int64) (transferCase, error) {
	source := filepath.Join(workdir, label+"-source.bin")
	dest := filepath.Join(workdir, label+"-destination.bin")
	row := transferCase{ID: label, Protocol: "HTTP", Size: size, Outcome: "NOT RUN", Source: source, Agent: agentID}
	if err := writeFixture(source, size); err != nil {
		return row, err
	}
	_, row.Digest, _ = fixtureHash(source)
	if direction == "download" {
		dest = filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))
	}
	row.Destination = dest
	command := direction + " --chunk-size 524288 -- " + strconv.Quote(source)
	if direction == "upload" {
		command += " " + strconv.Quote(dest)
	}
	reply, err := session.exchange(command)
	row.Issued, row.Job = reply.Issued, reply.Job
	if err == nil && row.Job == "" {
		err = fmt.Errorf("CLI did not create transfer")
	}
	return row, err
}
func finishBehaviorRow(row *transferCase, err error) error {
	if err != nil {
		row.Error = err.Error()
		if row.Issued {
			row.Outcome = "FAIL"
		}
	} else {
		row.Outcome = "PASS"
	}
	if e := recordCase(*row); e != nil {
		return e
	}
	return err
}
func verifyDelivery(row *transferCase, final *pb.TransferStatus) error {
	if final.State != "Complete" || final.TotalBytes != row.Size || final.ConfirmedBytes != row.Size || final.ChunkSize != 524288 || final.TotalChunks != (row.Size+524287)/524288 {
		return fmt.Errorf("terminal state or geometry differs")
	}
	n, digest, err := fixtureHash(row.Destination)
	if err != nil {
		return err
	}
	row.ActualSize, row.ActualDigest = n, digest
	if n != row.Size || digest != row.Digest {
		return fmt.Errorf("independent destination differs")
	}
	return nil
}

// checkPacing validates the scheduler's selected intervals, observed waits and
// check-in order. It rejects an extra status-triggered send inside a sleep.
func checkPacing(rows []observation) error {
	var sleep *observation
	count := 0
	for i := range rows {
		row := rows[i]
		switch row.Kind {
		case "sleep":
			if sleep != nil {
				return fmt.Errorf("overlapping scheduler sleeps")
			}
			if row.A < int64(time.Second) || row.A >= int64(1250*time.Millisecond) || row.B != 250 {
				return fmt.Errorf("scheduler timing changed")
			}
			sleep = &rows[i]
		case "wake":
			if sleep == nil {
				continue
			}
			if row.A < sleep.A || row.B != int64(time.Second) {
				return fmt.Errorf("selected scheduler wait was bypassed")
			}
			sleep = nil
			count++
		case "check":
			if sleep != nil {
				return fmt.Errorf("check-in occurred within scheduler sleep")
			}
		}
	}
	if count < 4 {
		return fmt.Errorf("insufficient actual scheduler intervals")
	}
	return nil
}
func verifyWrites(rows []observation, size int64) error {
	offset := int64(0)
	commits := 0
	for _, row := range rows {
		if row.Kind == "write" {
			if row.B <= 0 || row.B > 524288 || row.A != offset+row.B {
				return fmt.Errorf("duplicate/noncontiguous destination write")
			}
			offset = row.A
		}
		if row.Kind == "commit" {
			commits++
			if row.A != size {
				return fmt.Errorf("wrong commit length")
			}
		}
	}
	if offset != size || commits != 1 {
		return fmt.Errorf("write/commit evidence incomplete")
	}
	return nil
}
func runPacingCase(ctx context.Context, s *cliSession, agentID, direction string) (err error) {
	start, err := markEvents("merlinAgent")
	if err != nil {
		return err
	}
	receiver := "merlinAgent"
	if direction == "download" {
		receiver = "merlinServer"
	}
	writes, err := markEvents(receiver)
	if err != nil {
		return err
	}
	row, e := startBehaviorTransfer(s, direction, "pacing-"+direction, agentID, 4<<20)
	err = e
	defer func() { err = finishBehaviorRow(&row, err) }()
	if err != nil {
		return err
	}
	var status *pb.TransferStatus
	err = waitCondition(ctx, func() (bool, error) {
		var e error
		status, e = currentTransfer(ctx, row.Job)
		if e != nil {
			return false, e
		}
		if status.State == "Complete" || status.State == "Failed" {
			return false, fmt.Errorf("nonterminal progress was not observed")
		}
		return status.ConfirmedBytes > 0 && status.ConfirmedBytes < row.Size, nil
	})
	if err != nil {
		return err
	}
	observed, err := sinceEvents(receiver, writes)
	if err != nil {
		return err
	}
	written := int64(0)
	for _, r := range observed {
		if r.Kind == "write" {
			written = r.A
		}
	}
	if status.ConfirmedBytes > written {
		return fmt.Errorf("progress exceeds receiver writes")
	}
	// Run a real status command near the start of a full ordinary sleep window.
	err = waitCondition(ctx, func() (bool, error) {
		rows, e := observations("merlinAgent")
		if e != nil {
			return false, e
		}
		if len(rows) == 0 {
			return false, nil
		}
		r := rows[len(rows)-1]
		return r.Kind == "sleep" && time.Now().UnixNano()-r.At < int64(200*time.Millisecond), nil
	})
	if err != nil {
		return err
	}
	before, err := markEvents("merlinAgent")
	if err != nil {
		return err
	}
	reply, err := s.exchange("transfer " + row.Job)
	if err != nil {
		return err
	}
	if !strings.Contains(reply.Text, "Confirmed:") || !strings.Contains(reply.Text, "/4194304 bytes") {
		return fmt.Errorf("real CLI omitted bounded progress")
	}
	after, err := sinceEvents("merlinAgent", before)
	if err != nil {
		return err
	}
	for _, r := range after {
		if r.Kind == "check" {
			return fmt.Errorf("status created a check-in during the sleep window")
		}
	}
	final, err := waitTransfer(ctx, row.Job)
	if err != nil {
		return err
	}
	if err = verifyDelivery(&row, final); err != nil {
		return err
	}
	paced, err := sinceEvents("merlinAgent", start)
	if err != nil {
		return err
	}
	if err = checkPacing(paced); err != nil {
		return err
	}
	observed, err = sinceEvents(receiver, writes)
	if err != nil {
		return err
	}
	return verifyWrites(observed, row.Size)
}
func runRetryCase(ctx context.Context, s *cliSession, p *faultProxy, agentID, direction, phase string) (err error) {
	receiver := "merlinAgent"
	if direction == "download" {
		receiver = "merlinServer"
	}
	mark, err := markEvents(receiver)
	if err != nil {
		return err
	}
	if err = p.arm(direction, phase); err != nil {
		return err
	}
	row, e := startBehaviorTransfer(s, direction, "retry-"+direction+"-"+phase, agentID, 4<<20)
	err = e
	defer func() { err = finishBehaviorRow(&row, err) }()
	if err != nil {
		return err
	}
	if err = waitCondition(ctx, func() (bool, error) { d, _ := p.result(); return d, nil }); err != nil {
		return fmt.Errorf("requested drop not reached: %w", err)
	}
	_, receipt := p.result()
	data, _ := json.Marshal(receipt)
	if err = os.WriteFile(filepath.Join(workdir, row.ID+"-drop.json"), append(data, '\n'), 0600); err != nil {
		return err
	}
	if err = runJob(ctx, "ordinary job after owned drop", agentID, func() (*pb.Message, error) { return client.PWD(ctx, &pb.ID{Id: agentID}) }); err != nil {
		return err
	}
	final, err := waitTransfer(ctx, row.Job)
	if err != nil {
		return err
	}
	if err = verifyDelivery(&row, final); err != nil {
		return err
	}
	rows, err := sinceEvents(receiver, mark)
	if err != nil {
		return err
	}
	return verifyWrites(rows, row.Size)
}
func runBehavior(ctx context.Context, t transport, agentID, addr string, p *faultProxy) error {
	s, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.exchange("interact " + agentID); err != nil {
		return err
	}
	for _, direction := range []string{"upload", "download"} {
		if err = runPacingCase(ctx, s, agentID, direction); err != nil {
			return err
		}
	}
	for _, phase := range []string{"ack", "finish"} {
		for _, direction := range []string{"upload", "download"} {
			if err = runRetryCase(ctx, s, p, agentID, direction, phase); err != nil {
				return err
			}
		}
	}
	return nil
}
