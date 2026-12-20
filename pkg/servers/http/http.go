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

package http

import (
	// Standard
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	// X Packages
	"github.com/google/uuid"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/ipv4"

	// Internal
	"github.com/Ne0nd0g/merlin/v2/pkg/client/message"
	"github.com/Ne0nd0g/merlin/v2/pkg/client/message/memory"
	"github.com/Ne0nd0g/merlin/v2/pkg/core"
	"github.com/Ne0nd0g/merlin/v2/pkg/servers"
)

// init registers the server types with the root servers package for discovery
func init() {
	// Register Server
	servers.RegisteredServers[servers.HTTP] = ""
	servers.RegisteredServers[servers.HTTPS] = ""
	servers.RegisteredServers[servers.H2C] = ""
	servers.RegisteredServers[servers.HTTP2] = ""
	servers.RegisteredServers[servers.HTTP3] = ""
}

// Server states
const (
	// Stopped is the server's state when it has not ever been started
	Stopped int = 0
	// Running means the server is actively accepting connections and serving content
	Running int = 1
	// Error is used when there was an error operating the server
	Error int = 2
	// Closed is used when the server was running but has been stopped; it can't be reused again
	Closed int = 3
)

// Server is a structure for an HTTP server that implements the Server interface
type Server struct {
	id        uuid.UUID // Unique identifier for the Server object
	iface     string    // The network adapter interface the server will listen on
	handler   *Handler
	port      int            // The port the server will listen on
	protocol  int            // The protocol (i.e., HTTP/2 or HTTP/3) the server will use from the servers' package
	runtime   *serverRuntime // Shared by copies; owns the active transport and its socket
	x509Cert  string
	x509Key   string
	routes    *routeState // Shared by server copies and the active transport
	psk       string
	jwtKey    string        // A Base64 encoded 32-byte key used to sign JSON Web Tokens
	jwtLeeway time.Duration // The amount of flexibility allowed in the JWT expiration time. Less than 0 disables checking JWT expiration
}

// serverRuntime serializes transport transitions and tracks the serve loop that
// must exit before a restart can bind the same address again.
type serverRuntime struct {
	sync.Mutex
	state     int          // Reported lifecycle state of the active transport
	transport interface{}  // Fresh http.Server or http3.Server for each bind
	listener  net.Listener // Owned TCP socket, closed before a rebind
	udpConn   *net.UDPConn // Owned UDP socket; http3.Server.Close does not close it
	done      chan error   // Closed after the serve loop exits
	stopping  bool         // Distinguishes an intentional close from a serve failure
}

// readyListener signals when net/http reaches its accept loop, after TLS setup.
type readyListener struct {
	net.Listener
	once  sync.Once     // Only the first Accept acknowledges startup
	ready chan struct{} // Signals that net/http entered its accept loop
}

// Accept acknowledges startup when net/http reaches the bound socket.
func (l *readyListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.ready) })
	return l.Listener.Accept()
}

// readyPacketConn signals after quic-go reads from its bound UDP socket. It
// embeds UDPConn so quic-go retains its batched UDP and ECN handling.
type readyPacketConn struct {
	*net.UDPConn
	batch *ipv4.PacketConn // Preserves quic-go's batch read path
	once  sync.Once        // Only the first successful read acknowledges startup
	ready chan struct{}    // Signals that quic-go can read packets
}

// ReadFrom acknowledges startup after a packet is read without a socket error.
func (c *readyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.UDPConn.ReadFrom(p)
	if err == nil {
		c.once.Do(func() { close(c.ready) })
	}
	return n, addr, err
}

// ReadMsgUDP acknowledges startup on quic-go's optimized UDP read path.
func (c *readyPacketConn) ReadMsgUDP(p, oob []byte) (int, int, int, *net.UDPAddr, error) {
	n, oobn, flags, addr, err := c.UDPConn.ReadMsgUDP(p, oob)
	if err == nil {
		c.once.Do(func() { close(c.ready) })
	}
	return n, oobn, flags, addr, err
}

// ReadBatch acknowledges startup on quic-go's batched UDP read path.
func (c *readyPacketConn) ReadBatch(messages []ipv4.Message, flags int) (int, error) {
	n, err := c.batch.ReadBatch(messages, flags)
	if err == nil && n > 0 {
		c.once.Do(func() { close(c.ready) })
	}
	return n, err
}

// routeSnapshot couples the reported URLs to the router built from them. It is
// immutable after publication so requests and ConfiguredOptions each see a
// complete update.
type routeSnapshot struct {
	urls []string       // Normalized patterns reported as URLS
	mux  *http.ServeMux // Router built from exactly those patterns
}

// routeState is the stable transport handler; only its snapshot pointer changes.
type routeState struct {
	current atomic.Pointer[routeSnapshot] // Published snapshot shared by transport and server copies
}

// ServeHTTP selects one complete route snapshot for each incoming request.
func (r *routeState) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.current.Load().mux.ServeHTTP(w, req)
}

// buildRoutes validates a candidate before it can replace the active routes.
// ServeMux panics on invalid or conflicting patterns, so convert those panics
// into option errors while the candidate is still unpublished.
func buildRoutes(value string, handler http.HandlerFunc) (snapshot *routeSnapshot, err error) {
	defer func() {
		if problem := recover(); problem != nil {
			snapshot = nil
			err = fmt.Errorf("invalid URLS route: %v", problem)
		}
	}()
	urls := strings.Split(value, ",")
	mux := http.NewServeMux()
	seen := make(map[string]bool, len(urls))
	for i, url := range urls {
		url = strings.TrimSpace(url)
		if url == "" {
			return nil, fmt.Errorf("URLS entry %d is empty", i+1)
		}
		if seen[url] {
			return nil, fmt.Errorf("URLS contains duplicate route %q", url)
		}
		seen[url] = true
		urls[i] = url
		mux.HandleFunc(url, handler)
	}
	return &routeSnapshot{urls: urls, mux: mux}, nil
}

// TODO make this template a generic structure across all HTTP servers in the root

// Template is a structure used to collect the information needed to create an instance with the New() function
type Template struct {
	Interface string
	Port      string
	Protocol  string
	X509Key   string // The x.509 private key used for TLS encryption
	X509Cert  string // The x.509 public key used for TLS encryption
	URLS      string // A comma separated list of URL that handle incoming web traffic
	PSK       string // The pre-shared key password used prior to Password Authenticated Key Exchange (PAKE)
	JWTKey    string // 32-byte Base64 encoded key used to sign/encrypt JWTs
	JWTLeeway string // The amount of flexibility allowed in the JWT expiration time. Less than 0 disables checking JWT expiration
}

// TODO update New to take the template instead of an options map

// New creates a new HTTP server based on the passed in Template
func New(options map[string]string) (Server, error) {
	var err error
	var s Server
	s.id = uuid.New()
	if id := options["ID"]; id != "" {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return Server{}, fmt.Errorf("invalid ID: %w", err)
		}
		s.id = parsed
	}
	s.runtime = &serverRuntime{state: Stopped}

	// Protocol
	proto, ok := options["Protocol"]
	if ok {
		proto = strings.ToLower(proto)
	} else {
		return s, fmt.Errorf("the \"Protocol\" key was not found in the options map and is required")
	}
	switch proto {
	case "http":
		s.protocol = servers.HTTP
	case "https":
		s.protocol = servers.HTTPS
	case "http2":
		s.protocol = servers.HTTP2
	case "h2c":
		s.protocol = servers.H2C
	case "http3":
		s.protocol = servers.HTTP3
	default:
		return Server{}, fmt.Errorf("http: invalid http protocol type: %s", proto)
	}

	// Interface
	s.iface, ok = options["Interface"]
	if !ok {
		return s, fmt.Errorf("the \"Interface\" key was not found in the options map and is required")
	}

	// Port
	port, ok := options["Port"]
	if !ok {
		return s, fmt.Errorf("the \"Port\" key was not found in the options map and is required")
	}
	// Convert port to integer from string
	s.port, err = strconv.Atoi(port)
	if err != nil {
		return s, fmt.Errorf("there was an error converting the port number to an integer: %s", err.Error())
	}

	// X.509 Certificate
	if cert, ok := options["X509Cert"]; ok {
		s.x509Cert = cert
	}

	// X.509 Key
	if key, ok := options["X509Key"]; ok {
		s.x509Key = key
	}

	// Pre-Shared Key
	s.psk, ok = options["PSK"]
	if !ok {
		return s, fmt.Errorf("the \"PSK\" key was not found in the options map and is required")
	}

	// JWT Key
	jwtKey, ok := options["JWTKey"]
	if !ok {
		return s, fmt.Errorf("the \"JWTKey\" key was not found in the options map and is required")
	}

	// Key must be 32 bytes
	jwt, err := base64.StdEncoding.DecodeString(options["JWTKey"])
	if err != nil {
		return s, fmt.Errorf("invalid JWTKey encoding: %w", err)
	}
	if len(jwt) != 32 {
		return s, fmt.Errorf("the provided JWT key was %d bytes but must be 32 bytes", len(jwt))
	}
	s.jwtKey = jwtKey

	// JWT Leeway
	leeway, ok := options["JWTLeeway"]
	if !ok {
		return s, fmt.Errorf("the \"JWTLeeway\" key was not found in the options map and is required")
	}
	s.jwtLeeway, err = time.ParseDuration(leeway)
	if err != nil {
		return s, fmt.Errorf("there was an error parsing the JWTLeeway duration %s: %s", leeway, err)
	}
	s.handler = &Handler{listener: s.id, jwtKey: jwt, jwtLeeway: s.jwtLeeway, psk: []byte(s.psk)}
	urls, hasURLs := options["URLS"]
	if !hasURLs {
		urls = "/"
	}
	snapshot, err := buildRoutes(urls, s.handler.agentHandler)
	if err != nil {
		return s, err
	}
	s.routes = &routeState{}
	s.routes.current.Store(snapshot)
	return s, nil
}

// Addr returns the network interface and port it is bound to
func (s *Server) Addr() string {
	return fmt.Sprintf("%s:%d", s.iface, s.port)
}

// ConfiguredOptions returns the server's current configuration for options that can be set by the user
func (s *Server) ConfiguredOptions() map[string]string {
	options := make(map[string]string)
	options["Protocol"] = s.ProtocolString()
	options["Interface"] = s.iface
	options["Port"] = fmt.Sprintf("%d", s.port)
	options["URLS"] = strings.Join(s.routes.current.Load().urls, ",")
	options["JWTKey"] = s.jwtKey
	options["JWTLeeway"] = s.jwtLeeway.String()

	if s.protocol != servers.HTTP && s.protocol != servers.H2C {
		options["X509Cert"] = s.x509Cert
		options["X509Key"] = s.x509Key
	}
	return options
}

// Handler returns the Server's current context information such as encryption keys
func (s *Server) Handler() *Handler {
	return s.handler
}

// Interface function returns the interface that the server is bound to
func (s *Server) Interface() string {
	return s.iface
}

// Listen creates a TCP network listener on the server's network interface and port
func (s *Server) Listen() (err error) {
	r := s.runtime
	r.Lock()
	defer r.Unlock()
	if r.transport != nil {
		return fmt.Errorf("the %s server on %s:%d already has a bound transport", s.ProtocolString(), s.iface, s.port)
	}
	err = s.generateServer()
	if err != nil {
		err = fmt.Errorf("there was an error generating a new %s server: %s", s, err)
		r.transport = nil
		r.state = Error
		slog.Error(err.Error())
		return
	}

	if s.protocol != servers.HTTP3 {
		r.listener, err = net.Listen("tcp", fmt.Sprintf("%s:%d", s.iface, s.port))
		if err != nil {
			r.transport = nil
			r.state = Error
			err = fmt.Errorf("bind TCP %s for %s server: %w", s.Addr(), s, err)
			slog.Error(err.Error())
			return
		}
	} else {
		r.udpConn, err = net.ListenUDP("udp", &net.UDPAddr{
			IP:   net.ParseIP(s.iface),
			Port: s.port,
			Zone: "",
		})
		if err != nil {
			r.transport = nil
			r.state = Error
			err = fmt.Errorf("bind UDP %s for %s server: %w", s.Addr(), s, err)
			slog.Error(err.Error())
			return
		}
	}
	r.state = Stopped
	return
}

// Port function returns the port that the server is bound to
func (s *Server) Port() int {
	return s.port
}

// Protocol returns the server's protocol as an integer for a constant in the servers package
func (s *Server) Protocol() int {
	return s.protocol
}

// ProtocolString function returns the server's protocol
func (s *Server) ProtocolString() string {
	switch s.protocol {
	case servers.HTTP:
		return "HTTP"
	case servers.HTTPS:
		return "HTTPS"
	case servers.HTTP2:
		return "HTTP2"
	case servers.H2C:
		return "H2C"
	case servers.HTTP3:
		return "HTTP3"
	default:
		return "UNKNOWN"
	}
}

func (s *Server) ID() uuid.UUID {
	return s.id
}

// SetOption function sets an option for an instantiated server object
func (s *Server) SetOption(option string, value string) error {
	var err error
	// Check non-string options first
	switch strings.ToLower(option) {
	case "interface":
		s.iface = value
	case "port":
		s.port, err = strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("there was an error converting the port number to an integer: %s", err.Error())
		}
	case "protocol":
		return fmt.Errorf("the protocol can not be changed; create a new listener instead")
	case "psk":
		s.handler.psk = []byte(value)
	case "urls":
		snapshot, routeErr := buildRoutes(value, s.handler.agentHandler)
		if routeErr != nil {
			return routeErr
		}
		s.routes.current.Store(snapshot)
	case "x509cert":
		if s.protocol == servers.HTTPS || s.protocol == servers.HTTP2 || s.protocol == servers.HTTP3 {
			s.x509Cert = value
		}
	case "x509key":
		if s.protocol == servers.HTTPS || s.protocol == servers.HTTP2 || s.protocol == servers.HTTP3 {
			s.x509Key = value
		}
	default:
		return fmt.Errorf("invalid option: %s", option)
	}
	return nil
}

// Start serves the bound transport until it stops. The listener service uses
// StartReady when it needs a synchronous startup result for an RPC.
func (s *Server) Start() {
	if err := s.StartReady(); err != nil {
		slog.Error("HTTP listener startup failed", "address", s.Addr(), "error", err)
		return
	}
	r := s.runtime
	r.Lock()
	done := r.done
	r.Unlock()
	if done != nil {
		if serveErr := <-done; serveErr != nil {
			slog.Debug("HTTP listener serve loop ended", "error", serveErr)
		}
	}
}

// StartReady serves the bound transport and returns after its accept or read
// loop is active. An immediate serve failure is returned to the caller.
func (s *Server) StartReady() error {
	r := s.runtime
	r.Lock()
	if r.transport == nil || (r.listener == nil && r.udpConn == nil) {
		r.Unlock()
		return fmt.Errorf("the %s server on %s has not bound a transport", s.ProtocolString(), s.Addr())
	}
	if r.done != nil {
		r.Unlock()
		return fmt.Errorf("the %s server on %s is already serving", s.ProtocolString(), s.Addr())
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	r.done = done
	transport, listener, udpConn := r.transport, r.listener, r.udpConn
	protocol, cert, key := s.protocol, s.x509Cert, s.x509Key
	r.Unlock()

	go func() {
		var serveErr error
		defer func() {
			if recovered := recover(); recovered != nil {
				serveErr = fmt.Errorf("serve panic: %v", recovered)
			}
			r.Lock()
			if !r.stopping {
				if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, quic.ErrServerClosed) {
					r.state = Error
					slog.Error("HTTP listener serve failed", "address", s.Addr(), "error", serveErr)
				} else {
					r.state = Closed
				}
			}
			r.Unlock()
			done <- serveErr
			close(done)
		}()
		switch protocol {
		case servers.HTTP, servers.H2C:
			serveErr = transport.(*http.Server).Serve(&readyListener{Listener: listener, ready: ready})
		case servers.HTTPS, servers.HTTP2:
			serveErr = transport.(*http.Server).ServeTLS(&readyListener{Listener: listener, ready: ready}, cert, key)
		case servers.HTTP3:
			serveErr = transport.(*http3.Server).Serve(&readyPacketConn{UDPConn: udpConn, batch: ipv4.NewPacketConn(udpConn), ready: ready})
		default:
			serveErr = fmt.Errorf("invalid HTTP server protocol %d", protocol)
		}
	}()
	if udpConn != nil {
		// One local datagram proves the newly bound socket can be read.
		// QUIC ignores the deliberately short packet.
		addr := *udpConn.LocalAddr().(*net.UDPAddr)
		if addr.IP.IsUnspecified() {
			if addr.IP.To4() != nil {
				addr.IP = net.IPv4(127, 0, 0, 1)
			} else {
				addr.IP = net.IPv6loopback
			}
		}
		probe, err := net.DialUDP("udp", nil, &addr)
		if err != nil {
			_ = s.Stop()
			return fmt.Errorf("serve %s on %s: startup UDP probe: %w", s.ProtocolString(), s.Addr(), err)
		}
		_, err = probe.Write([]byte{0})
		_ = probe.Close()
		if err != nil {
			_ = s.Stop()
			return fmt.Errorf("serve %s on %s: startup UDP probe: %w", s.ProtocolString(), s.Addr(), err)
		}
	}

	select {
	case <-ready:
		if listener != nil {
			// A TCP dial confirms the socket can still accept after Serve
			// enters its loop; a closed listener can reach Accept first.
			addr := *listener.Addr().(*net.TCPAddr)
			if addr.IP.IsUnspecified() {
				if addr.IP.To4() != nil {
					addr.IP = net.IPv4(127, 0, 0, 1)
				} else {
					addr.IP = net.IPv6loopback
				}
			}
			probe, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
			if err != nil {
				_ = s.Stop()
				return fmt.Errorf("serve %s on %s: startup TCP probe: %w", s.ProtocolString(), s.Addr(), err)
			}
			_ = probe.Close()
		}
		select {
		case err := <-done:
			_ = s.Stop()
			return fmt.Errorf("serve %s on %s: %w", s.ProtocolString(), s.Addr(), err)
		default:
		}
		r.Lock()
		state := r.state
		if state != Stopped {
			r.Unlock()
			if state == Error {
				_ = s.Stop()
			}
			return fmt.Errorf("serve %s on %s: startup ended in %s state", s.ProtocolString(), s.Addr(), State(state))
		}
		r.state = Running
		r.Unlock()
		return nil
	case err := <-done:
		_ = s.Stop()
		return fmt.Errorf("serve %s on %s: %w", s.ProtocolString(), s.Addr(), err)
	}
}

// Status enumerates if the server is currently running or stopped and returns the value as a string
func (s *Server) Status() string {
	r := s.runtime
	r.Lock()
	defer r.Unlock()
	return State(r.state)
}

// Stop function stops the server
func (s *Server) Stop() (err error) {
	r := s.runtime
	r.Lock()
	if r.transport == nil {
		r.Unlock()
		return nil
	}
	r.stopping = true
	transport, listener, udpConn, done := r.transport, r.listener, r.udpConn, r.done
	r.state = Closed
	r.Unlock()

	if s.protocol == servers.HTTP3 {
		err = transport.(*http3.Server).Close()
	} else {
		// Close ends active requests and releases the TCP listener immediately.
		err = transport.(*http.Server).Close()
	}
	if listener != nil {
		_ = listener.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close() // http3.Server.Close does not own the caller's UDP socket.
	}
	if done != nil {
		if serveErr := <-done; serveErr != nil {
			slog.Debug("HTTP listener serve loop stopped", "error", serveErr)
		}
	}
	r.Lock()
	r.transport, r.listener, r.udpConn, r.done = nil, nil, nil, nil
	r.stopping = false
	if err != nil {
		r.state = Error
	}
	r.Unlock()
	if err != nil {
		return fmt.Errorf("close %s server on %s: %w", s.ProtocolString(), s.Addr(), err)
	}
	return nil
}

// String function returns the server's protocol as a string
// (e.g., HTTP, HTTPS, HTTP2, H2C, HTTP3)
func (s *Server) String() string {
	return s.ProtocolString()
}

// State is used to transform a server state constant into a string for use in written messages or logs
func State(state int) string {
	switch state {
	case Stopped:
		return "Stopped"
	case Running:
		return "Running"
	case Error:
		return "Error"
	case Closed:
		return "Closed"
	default:
		return "Undefined"
	}
}

// GetDefaultOptions returns a map of configurable server options typically used when creating a listener
func GetDefaultOptions(protocol int) map[string]string {
	options := make(map[string]string)
	options["Interface"] = "127.0.0.1"
	if protocol == servers.HTTP || protocol == servers.H2C {
		options["Port"] = "80"
	} else {
		options["Port"] = "443"
	}
	options["JWTKey"] = base64.StdEncoding.EncodeToString([]byte(core.RandStringBytesMaskImprSrc(32)))
	options["JWTLeeway"] = "1m"
	options["URLS"] = "/"

	if protocol != servers.HTTP && protocol != servers.H2C {
		current, err := os.Getwd()
		if err != nil {
			slog.Error(fmt.Sprintf("there was an error getting the current working directory: %s", err))
		}
		options["X509Cert"] = filepath.Join(current, "data", "x509", "server.crt")
		options["X509Key"] = filepath.Join(current, "data", "x509", "server.key")
	}

	switch protocol {
	case servers.HTTP:
		options["Protocol"] = "HTTP"
	case servers.HTTPS:
		options["Protocol"] = "HTTPS"
	case servers.HTTP2:
		options["Protocol"] = "HTTP2"
	case servers.H2C:
		options["Protocol"] = "H2C"
	case servers.HTTP3:
		options["Protocol"] = "HTTP3"
	default:
		options["Protocol"] = "HTTP-UNKNOWN"
	}

	return options
}

// generateServer creates a transport with the stable routeState handler so URLS
// updates do not write to a serving http.Server's Handler field.
func (s *Server) generateServer() error {
	// JWT
	_, err := base64.StdEncoding.DecodeString(s.jwtKey)
	if err != nil {
		return fmt.Errorf("invalid JWTKey encoding: %w", err)
	}

	// Add server
	switch s.protocol {
	case servers.HTTP, servers.HTTPS, servers.HTTP2:
		s.runtime.transport = &http.Server{
			Addr:              fmt.Sprintf("%s:%d", s.iface, s.port),
			Handler:           s.routes,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			ReadHeaderTimeout: 30 * time.Second,
			MaxHeaderBytes:    1 << 20,
			ErrorLog:          log.Default(),
		}
	case servers.H2C:
		// Serve cleartext HTTP/2 (H2C) natively via net/http (Go 1.24+), keeping
		// HTTP/1.1 on the same listener. This replaces the deprecated
		// golang.org/x/net/http2/h2c handler wrapper + http2.Server.
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		s.runtime.transport = &http.Server{
			Addr:              fmt.Sprintf("%s:%d", s.iface, s.port),
			Handler:           s.routes,
			Protocols:         protocols,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			ReadHeaderTimeout: 30 * time.Second,
			MaxHeaderBytes:    1 << 20,
			ErrorLog:          log.Default(),
		}
	case servers.HTTP3:

		s.runtime.transport = &http3.Server{
			Addr:           fmt.Sprintf("%s:%d", s.iface, s.port),
			Port:           s.port,
			Handler:        s.routes,
			MaxHeaderBytes: 1 << 20,
			//TLSConfig:      &tls.Config{Certificates: []tls.Certificate{*certificates}, MinVersion: tls.VersionTLS12},
			QUICConfig: &quic.Config{
				// Opted for a long timeout to prevent the client from sending an HTTP/2 PING Frame
				MaxIdleTimeout:  time.Until(time.Now().AddDate(0, 42, 0)),
				KeepAlivePeriod: time.Second * 0,
			},
		}
	default:
		return fmt.Errorf("pkg/servers/http.generateServer(): unhandled server type %d", s.protocol)
	}

	// Add TLS X509 certificates
	if s.protocol == servers.HTTPS || s.protocol == servers.HTTP2 || s.protocol == servers.HTTP3 {
		certificates, err := GetTLSCertificates(s.x509Cert, s.x509Key)
		if err != nil {
			m := fmt.Sprintf("Certificate was not found at: \"%s\"\n", s.x509Cert)
			m += "Creating in-memory x.509 certificate used for this session only"
			slog.Info(fmt.Sprintf("Certificate was not found at: %s. Creating in-memory x.509 certificate used for this session only", s.x509Cert))
			memory.NewRepository().Add(message.NewMessage(message.Note, m))
			// Set to blank to force the HTTP server to use its TLS config. ListenAndServeTLS will fail with invalid file paths
			s.x509Key = ""
			s.x509Cert = ""
			// Generate in-memory certificates
			certificates, err = GenerateTLSCert(nil, nil, nil, nil, nil, nil, true)
			if err != nil {
				return err
			}
		}

		insecure, err := CheckInsecureFingerprint(*certificates)
		if err != nil {
			return err
		}

		if insecure {
			m := fmt.Sprintf("Insecure publicly distributed Merlin x.509 testing certificate in use for %s server on %s:%d\n", s.ProtocolString(), s.iface, s.port)
			m += "Additional details: https://merlin-c2.readthedocs.io/en/latest/server/x509.html"
			slog.Info(m)
			memory.NewRepository().Add(message.NewMessage(message.Note, m))
		}
		switch s.protocol {
		case servers.HTTPS, servers.HTTP2:
			tlsConfig := tls.Config{Certificates: []tls.Certificate{*certificates}} // #nosec G402 TLS version is not configured to facilitate dynamic JA3 configurations
			s.runtime.transport.(*http.Server).TLSConfig = &tlsConfig
		case servers.HTTP3:
			tlsConfig := tls.Config{Certificates: []tls.Certificate{*certificates}} // #nosec G402 TLS version is not configured to facilitate dynamic JA3 configurations
			s.runtime.transport.(*http3.Server).TLSConfig = http3.ConfigureTLSConfig(&tlsConfig)
		}
	}
	return nil
}
