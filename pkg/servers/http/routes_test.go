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

package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Ne0nd0g/merlin/v2/pkg/servers"
	"github.com/quic-go/quic-go/http3"
)

// routeStatus uses an invalid JWT after the route match: a registered path
// reaches authentication and returns 401, while an absent path returns 404.
func routeStatus(t *testing.T, handler http.Handler, path string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set("Content-Type", "application/octet-stream; charset=utf-8")
	req.Header.Set("Authorization", "Bearer eyJx")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

// TestRunningRoutesUpdate checks the handler installed in each transport, so
// route changes must work after the transport keeps its original handler.
func TestRunningRoutesUpdate(t *testing.T) {
	for _, protocol := range []int{servers.HTTP, servers.HTTPS, servers.HTTP2, servers.H2C, servers.HTTP3} {
		options := GetDefaultOptions(protocol)
		options["PSK"] = "merlin"
		options["URLS"] = "/one, /two "
		s, err := New(options)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(s.ProtocolString(), func(t *testing.T) {
			if err := s.generateServer(); err != nil {
				t.Fatal(err)
			}
			var handler http.Handler
			switch transport := s.runtime.transport.(type) {
			case *http.Server:
				handler = transport.Handler
			case *http3.Server:
				handler = transport.Handler
			default:
				t.Fatalf("unexpected transport %T", transport)
			}
			assertRoute := func(path string, want int) {
				t.Helper()
				if got := routeStatus(t, handler, path); got != want {
					t.Fatalf("route %s: got %d, want %d", path, got, want)
				}
			}
			if got := s.ConfiguredOptions()["URLS"]; got != "/one,/two" {
				t.Fatalf("initial URLs: %q", got)
			}
			assertRoute("/one", http.StatusUnauthorized)
			assertRoute("/two", http.StatusUnauthorized)
			if err := s.SetOption("URLS", "/one,/three"); err != nil {
				t.Fatal(err)
			}
			assertRoute("/one", http.StatusUnauthorized)
			assertRoute("/two", http.StatusNotFound)
			assertRoute("/three", http.StatusUnauthorized)
			if got := s.ConfiguredOptions()["URLS"]; got != "/one,/three" {
				t.Fatalf("updated URLs: %q", got)
			}
			for _, bad := range []string{"/one,", "/one, /one", "bad path", "/{x},/{y}"} {
				if err := s.SetOption("URLS", bad); err == nil {
					t.Errorf("accepted invalid URLs %q", bad)
				}
				assertRoute("/three", http.StatusUnauthorized)
				if got := s.ConfiguredOptions()["URLS"]; got != "/one,/three" {
					t.Fatalf("bad update changed URLs to %q", got)
				}
			}
		})
	}
}

// TestRouteValidationAtConstruction covers invalid initial lists and the
// trailing-slash prefix behavior of ServeMux.
func TestRouteValidationAtConstruction(t *testing.T) {
	options := GetDefaultOptions(servers.HTTP)
	options["PSK"] = "merlin"
	options["URLS"] = ""
	if _, err := New(options); err == nil {
		t.Fatal("accepted empty URLS at construction")
	}
	options["URLS"] = "/one, "
	if _, err := New(options); err == nil {
		t.Fatal("accepted empty route at construction")
	}
	options["URLS"] = "/base/ "
	s, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.generateServer(); err != nil {
		t.Fatal(err)
	}
	if got := routeStatus(t, s.runtime.transport.(*http.Server).Handler, "/base/child"); got != http.StatusUnauthorized {
		t.Fatalf("trailing slash route: got %d, want %d", got, http.StatusUnauthorized)
	}
}
