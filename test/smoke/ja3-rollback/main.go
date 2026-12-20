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

// Command ja3-rollback exercises a live Agent's JA3 change through Merlin's authenticated RPC.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

const signature = "771,49195-49199-47,0-10-11-13,23-24,0"

type helloProxy struct {
	listener         net.Listener
	target           string
	mu               sync.Mutex
	seen             []string
	reject           bool
	rejectAll        bool
	failDefaultAfter int
	rejected         int
	forwarded        int
	connections      map[net.Conn]struct{}
}

func (p *helloProxy) close() { _ = p.listener.Close() }
func (p *helloProxy) stats() ([]string, int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...), p.rejected, p.forwarded
}
func (p *helloProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}
func (p *helloProxy) handle(in net.Conn) {
	defer func() { _ = in.Close() }()
	p.mu.Lock()
	p.connections[in] = struct{}{}
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.connections, in); p.mu.Unlock() }()
	_ = in.SetDeadline(time.Now().Add(15 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(in, head); err != nil {
		return
	}
	if head[0] != 22 {
		return
	}
	size := int(binary.BigEndian.Uint16(head[3:]))
	if size < 4 || size > 65535 {
		return
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(in, body); err != nil {
		return
	}
	fingerprint, err := ja3String(body)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.seen = append(p.seen, fingerprint)
	reject := p.reject && (p.rejectAll || fingerprint == signature)
	if reject {
		p.rejected++
		if p.failDefaultAfter > 0 && p.rejected >= p.failDefaultAfter {
			p.rejectAll = true
		}
	} else {
		p.forwarded++
	}
	p.mu.Unlock()
	if reject {
		return
	}
	out, err := net.DialTimeout("tcp", p.target, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = out.Close() }()
	_ = out.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err = out.Write(append(head, body...)); err != nil {
		return
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(out, in); close(done) }()
	_, _ = io.Copy(in, out)
	<-done
}

// ja3String parses all five JA3 fields from the raw TLS ClientHello, excluding GREASE.
func ja3String(record []byte) (string, error) {
	if len(record) < 42 || record[0] != 1 {
		return "", errors.New("not a ClientHello")
	}
	data := record[4:]
	if len(data) < 35 {
		return "", errors.New("short ClientHello")
	}
	version := strconv.Itoa(int(binary.BigEndian.Uint16(data[:2])))
	off := 34
	sessionLen := int(data[off])
	off += 1 + sessionLen
	if off+2 > len(data) {
		return "", errors.New("short cipher length")
	}
	n := int(binary.BigEndian.Uint16(data[off:]))
	off += 2
	if n == 0 || n%2 != 0 || off+n > len(data) {
		return "", errors.New("bad cipher list")
	}
	ciphers := make([]string, 0, n/2)
	for i := 0; i < n; i += 2 {
		v := binary.BigEndian.Uint16(data[off+i:])
		if !grease(v) {
			ciphers = append(ciphers, strconv.Itoa(int(v)))
		}
	}
	off += n
	if off >= len(data) {
		return "", errors.New("missing compression")
	}
	compression := int(data[off])
	off++
	if off+compression > len(data) {
		return "", errors.New("bad compression")
	}
	off += compression
	if off+2 > len(data) {
		return "", errors.New("missing extensions")
	}
	end := off + 2 + int(binary.BigEndian.Uint16(data[off:]))
	off += 2
	if end > len(data) {
		return "", errors.New("bad extensions")
	}
	var extensions, curves, points []string
	for off < end {
		if off+4 > end {
			return "", errors.New("short extension")
		}
		typ := binary.BigEndian.Uint16(data[off:])
		size := int(binary.BigEndian.Uint16(data[off+2:]))
		off += 4
		if off+size > end {
			return "", errors.New("bad extension data")
		}
		value := data[off : off+size]
		off += size
		if !grease(typ) {
			extensions = append(extensions, strconv.Itoa(int(typ)))
		}
		if typ == 10 && len(value) >= 2 {
			listLen := int(binary.BigEndian.Uint16(value))
			if listLen+2 <= len(value) && listLen%2 == 0 {
				for i := 2; i < 2+listLen; i += 2 {
					v := binary.BigEndian.Uint16(value[i:])
					if !grease(v) {
						curves = append(curves, strconv.Itoa(int(v)))
					}
				}
			}
		}
		if typ == 11 && len(value) >= 1 {
			listLen := int(value[0])
			if listLen+1 <= len(value) {
				for _, v := range value[1 : 1+listLen] {
					points = append(points, strconv.Itoa(int(v)))
				}
			}
		}
	}
	return strings.Join([]string{version, strings.Join(ciphers, "-"), strings.Join(extensions, "-"), strings.Join(curves, "-"), strings.Join(points, "-")}, ","), nil
}
func grease(v uint16) bool { return byte(v>>8) == byte(v) && v&0x0f0f == 0x0a0a }
func newProxy(target string) (*helloProxy, error) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	p := &helloProxy{listener: l, target: target, connections: make(map[net.Conn]struct{})}
	go p.serve()
	return p, nil
}

func (p *helloProxy) rejectAndDisconnect(all bool) {
	p.mu.Lock()
	p.reject = true
	p.rejectAll = all
	for conn := range p.connections {
		_ = conn.Close()
	}
	p.mu.Unlock()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:50061", "gRPC address")
	password := flag.String("password", "ja3-smoke", "gRPC password")
	agentBin := flag.String("agent", "", "Agent binary")
	workdir := flag.String("workdir", "", "disk backed work directory")
	scenario := flag.String("scenario", "default", "default, below, below-default-fails, zero, disabled, or nonja3")
	flag.Parse()
	if *agentBin == "" || *workdir == "" {
		fatal("-agent and -workdir are required")
	}
	if filepath.Clean(*agentBin) != filepath.Join(filepath.Clean(*workdir), "agent") {
		fatal("-agent must name the binary built in -workdir")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	unary := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		return invoke(metadata.AppendToOutgoingContext(ctx, "authorization", *password), method, req, reply, cc, opts...)
	}
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})), grpc.WithUnaryInterceptor(unary))
	if err != nil {
		fatal("gRPC: %v", err)
	}
	defer func() { _ = conn.Close() }()
	rpc := pb.NewMerlinClient(conn)
	registration, err := rpc.Register(ctx, &emptypb.Empty{})
	if err != nil {
		fatal("register event stream: %v", err)
	}
	streamCtx := metadata.AppendToOutgoingContext(ctx, "authorization", *password)
	stream, err := rpc.Listen(streamCtx, registration)
	if err != nil {
		fatal("listen for events: %v", err)
	}
	var eventsMu sync.Mutex
	var events []string
	go func() {
		for {
			notice, recvErr := stream.Recv()
			if recvErr != nil {
				return
			}
			eventsMu.Lock()
			events = append(events, notice.GetMessage())
			eventsMu.Unlock()
		}
	}()
	cert, key, err := certificate(*workdir)
	if err != nil {
		fatal("cert: %v", err)
	}
	actual, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal("port: %v", err)
	}
	port := actual.Addr().(*net.TCPAddr).Port
	if err = actual.Close(); err != nil {
		fatal("release port: %v", err)
	}
	target := fmt.Sprintf("127.0.0.1:%d", port)
	proxy, err := newProxy(target)
	if err != nil {
		fatal("proxy: %v", err)
	}
	defer proxy.close()
	def, err := rpc.GetListenerDefaultOptions(ctx, &pb.String{Data: "http"})
	if err != nil {
		fatal("listener defaults: %v", err)
	}
	options := def.GetOptions()
	options["Protocol"] = "HTTPS"
	options["Interface"] = "127.0.0.1"
	options["Port"] = strconv.Itoa(port)
	options["PSK"] = "merlin"
	options["URLS"] = "/"
	options["X509Cert"] = cert
	options["X509Key"] = key
	before := idSet(listenerIDs(ctx, rpc))
	if _, err = rpc.CreateListener(ctx, &pb.Options{Options: options}); err != nil {
		fatal("create listener: %v", err)
	}
	lid := newID(listenerIDs(ctx, rpc), before)
	if lid == "" {
		fatal("listener ID missing")
	}
	defer func() {
		c, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_, _ = rpc.StopListener(c, &pb.ID{Id: lid})
		_, _ = rpc.RemoveListener(c, &pb.ID{Id: lid})
	}()
	if _, err = rpc.StartListener(ctx, &pb.ID{Id: lid}); err != nil {
		fmt.Printf("listener start note: %v\n", err)
	}
	beforeAgents := idSet(agentIDs(ctx, rpc))
	url := "https://" + proxy.listener.Addr().String() + "/"
	log, err := os.Create(filepath.Join(*workdir, "agent.log"))
	if err != nil {
		fatal("agent log: %v", err)
	}
	defer func() { _ = log.Close() }()
	maxretry := "5"
	if *scenario == "below" || *scenario == "below-default-fails" {
		maxretry = "2"
	}
	if *scenario == "zero" || *scenario == "disabled" || *scenario == "nonja3" {
		maxretry = "0"
	}
	// #nosec G204 -- The smoke script builds this binary in its private work directory; the path is checked above.
	agent := exec.CommandContext(ctx, *agentBin, "-url", url, "-psk", "merlin", "-proto", "https", "-secure", "false", "-sleep", "1s", "-maxretry", maxretry)
	agent.Stdout = log
	agent.Stderr = log
	if err = agent.Start(); err != nil {
		fatal("start Agent: %v", err)
	}
	defer func() { _ = agent.Process.Kill(); _, _ = agent.Process.Wait() }()
	id := waitID(ctx, func() string { return newID(agentIDs(ctx, rpc), beforeAgents) })
	if id == "" {
		fatal("Agent never registered; see %s", log.Name())
	}
	if err = job(ctx, rpc, id, "baseline pwd", func() (*pb.Message, error) { return rpc.PWD(ctx, &pb.ID{Id: id}) }); err != nil {
		fatal("%v", err)
	}
	seen, _, _ := proxy.stats()
	if len(seen) == 0 {
		fatal("baseline ClientHello absent")
	}
	baseline := seen[len(seen)-1]
	fmt.Printf("baseline ClientHello JA3: %s\n", baseline)
	if *scenario == "nonja3" {
		proxy.rejectAndDisconnect(true)
		if err = waitRejected(ctx, proxy, 3, 35*time.Second); err != nil {
			fatal("non-JA3 control: %v", err)
		}
		proxy.mu.Lock()
		proxy.reject = false
		proxy.mu.Unlock()
		if err = job(ctx, rpc, id, "non-JA3 recovery pwd", func() (*pb.Message, error) { return rpc.PWD(ctx, &pb.ID{Id: id}) }); err != nil {
			fatal("%v", err)
		}
		eventsMu.Lock()
		for _, event := range events {
			if strings.Contains(event, "recovered after JA3 check-in failures") {
				fatal("non-JA3 failures emitted rollback event")
			}
		}
		eventsMu.Unlock()
		fmt.Println("non-JA3 send failures did not trigger JA3 rollback")
		return
	}
	if *scenario == "disabled" {
		if err = job(ctx, rpc, id, "disabled rollback", func() (*pb.Message, error) {
			return rpc.JA3(ctx, &pb.AgentCMD{ID: id, Arguments: []string{"ja3", signature, "0"}})
		}); err != nil {
			fatal("%v", err)
		}
		_, beforeRejected, _ := proxy.stats()
		proxy.rejectAndDisconnect(false)
		if err = waitRejected(ctx, proxy, beforeRejected+3, 35*time.Second); err != nil {
			fatal("disabled rollback: %v", err)
		}
		seen, _, _ = proxy.stats()
		if seen[len(seen)-1] != signature {
			fatal("disabled rollback switched ClientHello to %q", seen[len(seen)-1])
		}
		fmt.Println("count zero kept selected JA3 through three failed sends")
		return
	}
	count := "3"
	threshold := 3
	if *scenario == "below" || *scenario == "below-default-fails" {
		count = "5"
		threshold = 2
	}
	if *scenario == "below-default-fails" {
		proxy.mu.Lock()
		proxy.failDefaultAfter = 2
		proxy.mu.Unlock()
	}
	proxy.rejectAndDisconnect(false)
	ja3Reply, err := rpc.JA3(ctx, &pb.AgentCMD{ID: id, Arguments: []string{"ja3", signature, count}})
	if err != nil || ja3Reply.GetError() {
		fatal("JA3 command: %v %v", err, ja3Reply)
	}
	ja3Words := strings.Fields(ja3Reply.GetMessage())
	if len(ja3Words) < 3 {
		fatal("JA3 job ID absent: %q", ja3Reply.GetMessage())
	}
	ja3JobID := ja3Words[2]
	var rejected int
	deadline := time.NewTimer(18 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		seen, rejected, _ = proxy.stats()
		if rejected >= threshold {
			break
		}
		select {
		case <-deadline.C:
			fatal("selected JA3 ClientHello absent or not rejected %d times; observed %v", threshold, seen)
		case <-ticker.C:
		}
	}
	if seen[len(seen)-1] == baseline {
		fatal("JA3 ClientHello did not change")
	}
	if *scenario == "below-default-fails" {
		done := make(chan error, 1)
		go func() { done <- agent.Wait() }()
		select {
		case waitErr := <-done:
			if waitErr != nil {
				fatal("Agent exited with an error after failed default attempt: %v", waitErr)
			}
		case <-time.After(25 * time.Second):
			fatal("Agent did not exit after failed default attempt")
		}
		seen, _, _ = proxy.stats()
		firstSelected := -1
		for i, hello := range seen {
			if hello == signature {
				firstSelected = i
				break
			}
		}
		if firstSelected < 0 {
			fatal("selected JA3 handshake absent")
		}
		var defaults int
		for _, hello := range seen[firstSelected+1:] {
			if hello == baseline {
				defaults++
			}
		}
		if defaults != 1 {
			fatal("after rollback, default ClientHello appeared %d times; want one: %v", defaults, seen)
		}
		fmt.Println("maxretry below rollback count gave one failed default attempt, then Agent exited")
		return
	}
	if err = waitJob(ctx, rpc, ja3JobID); err != nil {
		fatal("JA3 result: %v", err)
	}
	// Server rejects malformed input before any transport job can be created.
	for _, bad := range [][]string{{"ja3", "bad"}, {"ja3", signature, "nope"}, {"ja3", signature, "-1"}} {
		if _, err = rpc.JA3(ctx, &pb.AgentCMD{ID: id, Arguments: bad}); err == nil {
			fatal("server accepted invalid JA3 arguments %q", bad)
		}
	}
	// A returned job proves the authenticated Agent kept its queued work and resumed control.
	if err = job(ctx, rpc, id, "post-recovery pwd", func() (*pb.Message, error) { return rpc.PWD(ctx, &pb.ID{Id: id}) }); err != nil {
		fatal("%v", err)
	}
	seen, _, _ = proxy.stats()
	if seen[len(seen)-1] != baseline {
		fatal("post-recovery or invalid-command ClientHello was %q, want default %q", seen[len(seen)-1], baseline)
	}
	info, err := rpc.GetAgent(ctx, &pb.ID{Id: id})
	if err != nil {
		fatal("info: %v", err)
	}
	if info.GetComms().GetJA3() != "" {
		fatal("server still reports JA3 %q", info.GetComms().GetJA3())
	}
	// The JA3 job was queued during the rejected handshakes. Its tokened result
	// must be consumed once, followed by a single autonomous recovery notice.
	time.Sleep(500 * time.Millisecond)
	eventsMu.Lock()
	var recoveryEvents, ja3Results int
	for _, event := range events {
		if strings.Contains(event, "recovered after JA3 check-in failures") {
			recoveryEvents++
		}
		if strings.Contains(event, "Results of job "+ja3JobID) {
			ja3Results++
		}
	}
	eventsMu.Unlock()
	if recoveryEvents != 1 || ja3Results != 1 {
		fatal("event stream: %d recovery notices, %d JA3 results; want one each", recoveryEvents, ja3Results)
	}
	fmt.Printf("recovery: selected JA3 %s; recovered JA3 %s; %d rejected sends, queued result once, recovered job, empty server JA3, notice once\n", signature, baseline, rejected)
	if *scenario != "default" {
		fmt.Printf("%s recovery passed\n", *scenario)
		return
	}
	// A compatible signature remains selected after successful check-ins.
	proxy.mu.Lock()
	proxy.reject = false
	proxy.mu.Unlock()
	if err = job(ctx, rpc, id, "compatible ja3", func() (*pb.Message, error) {
		return rpc.JA3(ctx, &pb.AgentCMD{ID: id, Arguments: []string{"ja3", signature}})
	}); err != nil {
		fatal("%v", err)
	}
	if err = job(ctx, rpc, id, "compatible pwd", func() (*pb.Message, error) { return rpc.PWD(ctx, &pb.ID{Id: id}) }); err != nil {
		fatal("%v", err)
	}
	info, err = rpc.GetAgent(ctx, &pb.ID{Id: id})
	if err != nil || info.GetComms().GetJA3() != signature {
		fatal("compatible JA3 was not retained: %v %q", err, info.GetComms().GetJA3())
	}
	seen, _, _ = proxy.stats()
	if seen[len(seen)-1] != signature {
		fatal("compatible check-in used %q, want %q", seen[len(seen)-1], signature)
	}
	fmt.Println("compatible JA3 retained after successful job")
	fmt.Println("JA3 ROLLBACK PASS")
}
func waitID(ctx context.Context, fn func() string) string {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		if id := fn(); id != "" {
			return id
		}
		select {
		case <-ctx.Done():
			return ""
		case <-t.C:
		}
	}
}
func idSet(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}
func newID(xs []string, before map[string]bool) string {
	for _, x := range xs {
		if !before[x] {
			return x
		}
	}
	return ""
}
func listenerIDs(ctx context.Context, rpc pb.MerlinClient) []string {
	x, e := rpc.GetListenerIDs(ctx, &emptypb.Empty{})
	if e != nil {
		return nil
	}
	return x.GetData()
}
func agentIDs(ctx context.Context, rpc pb.MerlinClient) []string {
	x, e := rpc.GetAgents(ctx, &emptypb.Empty{})
	if e != nil {
		return nil
	}
	return x.GetData()
}
func job(ctx context.Context, rpc pb.MerlinClient, id, label string, issue func() (*pb.Message, error)) error {
	reply, err := issue()
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if reply.GetError() {
		return fmt.Errorf("%s: %s", label, reply.GetMessage())
	}
	words := strings.Fields(reply.GetMessage())
	if len(words) < 3 || words[0] != "Created" {
		return fmt.Errorf("%s: unexpected reply %q", label, reply.GetMessage())
	}
	jobID := words[2]
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		jobs, err := rpc.GetAllJobs(ctx, &emptypb.Empty{})
		if err == nil {
			for _, j := range jobs.GetJobs() {
				if j.GetID() == jobID && strings.EqualFold(j.GetStatus(), "Complete") {
					fmt.Printf("%s completed\n", label)
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s job %s did not complete", label, jobID)
		case <-ticker.C:
		}
	}
}

func waitJob(ctx context.Context, rpc pb.MerlinClient, jobID string) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		rows, err := rpc.GetAllJobs(ctx, &emptypb.Empty{})
		if err == nil {
			for _, row := range rows.GetJobs() {
				if row.GetID() == jobID && strings.EqualFold(row.GetStatus(), "Complete") {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("job %s did not complete", jobID)
		case <-ticker.C:
		}
	}
}
func certificate(dir string) (string, string, error) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", e
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ja3-smoke"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}}
	der, e := x509.CreateCertificate(rand.Reader, &template, &template, &k.PublicKey, k)
	if e != nil {
		return "", "", e
	}
	f, e := os.CreateTemp(dir, "listener-*.crt")
	if e != nil {
		return "", "", e
	}
	cert := f.Name()
	e = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	closeErr := f.Close()
	if e != nil {
		return "", "", e
	}
	if closeErr != nil {
		return "", "", closeErr
	}
	b, e := x509.MarshalECPrivateKey(k)
	if e != nil {
		return "", "", e
	}
	f, e = os.CreateTemp(dir, "listener-*.key")
	if e != nil {
		return "", "", e
	}
	key := f.Name()
	e = pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
	closeErr = f.Close()
	if e != nil {
		return "", "", e
	}
	return cert, key, closeErr
}
func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "JA3 ROLLBACK FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func waitRejected(ctx context.Context, p *helloProxy, want int, limit time.Duration) error {
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		seen, n, _ := p.stats()
		if n >= want {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("context ended after %d rejections: %v", n, seen)
		case <-deadline.C:
			return fmt.Errorf("only %d rejections, want %d: %v", n, want, seen)
		case <-tick.C:
		}
	}
}
