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
package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func allowed(protocol string) (map[string]string, error) {
	if protocol != "HTTP" {
		return nil, os.ErrInvalid
	}
	return map[string]string{"Name": "", "PSK": ""}, nil
}

func TestLoadStrictAndDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	defaults := DefaultServerSettings()
	cases := []struct{ name, raw, want string }{
		{"unknown server", `{"version":1,"server":{"pasword":"x"},"listeners":[]}`, "server.pasword"},
		{"duplicate field", `{"version":1,"server":{"addr":"a","addr":"b"},"listeners":[]}`, "config.server.addr"},
		{"wrong version", `{"version":2,"server":{},"listeners":[]}`, "version"},
		{"unknown option", `{"version":1,"server":{},"listeners":[{"options":{"Protocol":"HTTP","UDPPort":"9"},"running":false}]}`, "listeners[0].options.UDPPort"},
		{"duplicate id", `{"version":1,"server":{},"listeners":[{"options":{"Protocol":"HTTP","ID":"8ce4e2ec-22bc-4522-b9d3-6ea42c556bee"},"running":false},{"options":{"Protocol":"HTTP","ID":"8ce4e2ec-22bc-4522-b9d3-6ea42c556bee"},"running":false}]}`, "listeners[1].options.ID"},
		{"bad running", `{"version":1,"server":{},"listeners":[{"options":{"Protocol":"HTTP"},"running":"false"}]}`, "listeners[0].running"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			_, _, err := Load(path, defaults, allowed)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want path %s", err, tc.want)
			}
		})
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"server":{"addr":"localhost:1"},"listeners":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	doc, exists, err := Load(path, defaults, allowed)
	if err != nil || !exists {
		t.Fatal(err)
	}
	if doc.Server.Addr != "localhost:1" || doc.Server.Password != defaults.Password || doc.Server.DotNetBin != defaults.DotNetBin {
		t.Fatalf("defaults lost: %+v", doc.Server)
	}
}

func TestPreparedSaveAndProtection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	doc := NewDocument(DefaultServerSettings())
	prepared, err := Prepare(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prepared.Close() }()
	changed, err := prepared.Commit(doc)
	if err != nil || !changed {
		t.Fatalf("first commit: %v, %v", changed, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("permissions: %o", info.Mode().Perm())
	}
	prepared, err = Prepare(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prepared.Close() }()
	changed, err = prepared.Commit(doc)
	if err != nil || changed {
		t.Fatalf("unchanged commit: %v, %v", changed, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(path); err == nil {
		t.Fatal("insecure file accepted")
	}
	if _, _, err := Load(path, DefaultServerSettings(), allowed); err == nil {
		t.Fatal("insecure file loaded")
	}
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(link); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestCompleteRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	doc := NewDocument(ServerSettings{Addr: "127.0.0.1:9", Password: "private", Secure: true, TLSKey: "key.pem", TLSCert: "cert.pem", TLSCA: "ca.pem", Debug: true, Trace: true, Extra: true, DotNetBin: "/opt/dotnet"})
	doc.Listeners = []Listener{{Options: map[string]string{"Protocol": "HTTP", "ID": "8ce4e2ec-22bc-4522-b9d3-6ea42c556bee", "Name": "first", "PSK": "private-listener"}, Running: true}}
	prepared, err := Prepare(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prepared.Close() }()
	if _, err := prepared.Commit(doc); err != nil {
		t.Fatal(err)
	}
	loaded, exists, err := Load(path, DefaultServerSettings(), allowed)
	if err != nil || !exists {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc, loaded) {
		t.Fatalf("round trip differs: %#v", loaded)
	}
}
