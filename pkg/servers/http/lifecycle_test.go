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
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/Ne0nd0g/merlin/v2/pkg/servers"
)

// freePort finds an ephemeral loopback port for a real transport bind.
func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "tcp" {
		listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		defer func() { _ = listener.Close() }()
		return listener.Addr().(*net.TCPAddr).Port
	}
	conn, err := net.ListenPacket(network, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// TestTransportSocketReleasedForRestart checks repeat TCP and UDP binds.
func TestTransportSocketReleasedForRestart(t *testing.T) {
	for _, tc := range []struct {
		name, network, iface string
		protocol             int
	}{
		{"HTTP", "tcp", "127.0.0.1", servers.HTTP},
		{"HTTP wildcard", "tcp", "0.0.0.0", servers.HTTP},
		{"HTTP3", "udp", "127.0.0.1", servers.HTTP3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := GetDefaultOptions(tc.protocol)
			options["PSK"] = "merlin"
			options["Interface"] = tc.iface
			options["Port"] = strconv.Itoa(freePort(t, tc.network))
			options["URLS"] = "/one,/two"
			s, err := New(options)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Stop() })
			before := s.ConfiguredOptions()
			for attempt := 1; attempt <= 3; attempt++ {
				if err := s.Listen(); err != nil {
					t.Fatalf("bind %d: %v", attempt, err)
				}
				if err := s.StartReady(); err != nil {
					t.Fatalf("serve %d: %v", attempt, err)
				}
				if got := s.Status(); got != "Running" {
					t.Fatalf("serve %d status: %s", attempt, got)
				}
				if got := s.ConfiguredOptions(); got["URLS"] != before["URLS"] || got["Port"] != before["Port"] {
					t.Fatalf("configuration changed on start %d: %v", attempt, got)
				}
				if err := s.Stop(); err != nil {
					t.Fatalf("stop %d: %v", attempt, err)
				}
				if got := s.Status(); got != "Closed" {
					t.Fatalf("stop %d status: %s", attempt, got)
				}
				if tc.network == "tcp" {
					probe, err := net.Listen("tcp", s.Addr())
					if err != nil {
						t.Fatalf("TCP port held after stop %d: %v", attempt, err)
					}
					_ = probe.Close()
				} else {
					probe, err := net.ListenPacket("udp", s.Addr())
					if err != nil {
						t.Fatalf("UDP port held after stop %d: %v", attempt, err)
					}
					_ = probe.Close()
				}
			}
		})
	}
}

// TestFailedRebindReportsErrorStatus checks the occupied-port failure path.
func TestFailedRebindReportsErrorStatus(t *testing.T) {
	options := GetDefaultOptions(servers.HTTP)
	options["PSK"] = "merlin"
	options["Port"] = strconv.Itoa(freePort(t, "tcp"))
	s, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	if err := s.StartReady(); err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()
	if err := s.SetOption("Port", strconv.Itoa(occupied.Addr().(*net.TCPAddr).Port)); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Listen(); err == nil || !strings.Contains(err.Error(), "bind TCP") {
		t.Fatalf("expected bind error, got %v", err)
	}
	if got := s.Status(); got != "Error" {
		t.Fatalf("failed bind status: %s", got)
	}
}

// TestImmediateServeFailure checks that a closed socket cannot be acknowledged.
func TestImmediateServeFailure(t *testing.T) {
	for _, tc := range []struct {
		name, network string
		protocol      int
	}{
		{"HTTP", "tcp", servers.HTTP},
		{"HTTP3", "udp", servers.HTTP3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := GetDefaultOptions(tc.protocol)
			options["PSK"] = "merlin"
			options["Port"] = strconv.Itoa(freePort(t, tc.network))
			s, err := New(options)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Listen(); err != nil {
				t.Fatal(err)
			}
			if tc.network == "tcp" {
				err = s.runtime.listener.Close()
			} else {
				err = s.runtime.udpConn.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.StartReady(); err == nil {
				t.Fatal("closed socket was acknowledged as serving")
			}
			if got := s.Status(); got == "Running" {
				t.Fatalf("failed start reported %s", got)
			}
		})
	}
}
