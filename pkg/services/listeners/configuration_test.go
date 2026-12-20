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

package listeners

import (
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestConfigurationOptionsRoundTrip(t *testing.T) {
	for _, protocol := range []string{"HTTP", "HTTPS", "H2C", "HTTP2", "HTTP3", "SMB", "TCP", "UDP"} {
		t.Run(protocol, func(t *testing.T) {
			ls := NewListenerService()
			options, err := ls.DefaultOptions(protocol)
			if err != nil {
				t.Fatal(err)
			}
			options["Name"] = "roundtrip-" + protocol
			options["Transforms"] = "jwe,gob-base"
			created, err := ls.NewListener(options)
			if err != nil {
				t.Fatal(err)
			}
			id := created.ID()
			saved := created.ConfiguredOptions()
			if saved["Protocol"] != protocol || saved["ID"] != id.String() || strings.HasSuffix(saved["Transforms"], ",") {
				t.Fatalf("noncanonical options: %#v", saved)
			}
			if err := ls.Remove(id); err != nil {
				t.Fatal(err)
			}
			restored, err := ls.NewRestoredListener(saved)
			if err != nil {
				t.Fatal(err)
			}
			if restored.ID() != id || !reflect.DeepEqual(restored.ConfiguredOptions(), saved) {
				t.Fatalf("round trip changed options: saved=%#v restored=%#v", saved, restored.ConfiguredOptions())
			}
			if err := ls.Remove(id); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRestoredListenerRejectsInvalidIDAndOption(t *testing.T) {
	ls := NewListenerService()
	options, err := ls.DefaultOptions("HTTP")
	if err != nil {
		t.Fatal(err)
	}
	options["ID"] = "invalid"
	if _, err := ls.NewRestoredListener(options); err == nil {
		t.Fatal("invalid ID accepted")
	}
	options["ID"] = uuid.NewString()
	options["Pipe"] = "wrong protocol"
	if _, err := ls.NewRestoredListener(options); err == nil {
		t.Fatal("protocol-inapplicable option accepted")
	}
	delete(options, "Pipe")
	options["Transforms"] = "invalid"
	if _, err := ls.NewRestoredListener(options); err == nil {
		t.Fatal("invalid transform accepted")
	}
	options["Transforms"] = "jwe,gob-base"
	listener, err := ls.NewRestoredListener(options)
	if err != nil {
		t.Fatalf("failed construction left an HTTP server orphan: %v", err)
	}
	if err := ls.Remove(listener.ID()); err != nil {
		t.Fatal(err)
	}
}

func TestPeerListenerDesiredState(t *testing.T) {
	ls := NewListenerService()
	options, err := ls.DefaultOptions("SMB")
	if err != nil {
		t.Fatal(err)
	}
	options["ID"] = uuid.NewString()
	listener, err := ls.NewListener(options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ls.Remove(listener.ID()) }()
	if err := ls.Start(listener.ID()); err != nil {
		t.Fatal(err)
	}
	current, err := ls.Listener(listener.ID())
	if err != nil || current.Status() != "Running" {
		t.Fatalf("start status %v, %v", current, err)
	}
	if err := ls.Stop(listener.ID()); err != nil {
		t.Fatal(err)
	}
	current, err = ls.Listener(listener.ID())
	if err != nil || current.Status() != "Stopped" {
		t.Fatalf("stop status %v, %v", current, err)
	}
}

func TestTLSCertificateOptionRoundTrip(t *testing.T) {
	for _, protocol := range []string{"HTTPS", "HTTP2", "HTTP3"} {
		t.Run(protocol, func(t *testing.T) {
			ls := NewListenerService()
			options, err := ls.DefaultOptions(protocol)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := ls.NewListener(options)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ls.Remove(listener.ID()) }()
			for _, field := range []string{"X509Cert", "X509Key"} {
				path := "/protected/" + protocol + "/" + field
				if err = ls.SetOption(listener.ID(), field, path); err != nil {
					t.Fatal(err)
				}
				current, getErr := ls.Listener(listener.ID())
				if getErr != nil || current.ConfiguredOptions()[field] != path {
					t.Fatalf("%s option did not retain %q: %v", field, path, getErr)
				}
			}
		})
	}
}
