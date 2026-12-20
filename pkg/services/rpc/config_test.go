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

package rpc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ne0nd0g/merlin/v2/pkg/config"
)

func TestSaveFailureAfterMutationRestoresLiveListener(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "config")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	srv := newServer()
	srv.configPath = filepath.Join(dir, "server.json")
	srv.serverSettings = config.DefaultServerSettings()
	options, err := srv.ls.DefaultOptions("TCP")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := srv.ls.NewListener(options)
	if err != nil {
		t.Fatal(err)
	}
	id := listener.ID()
	prepared, err := config.Prepare(srv.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = prepared.Commit(config.Document{Version: config.Version, Server: srv.serverSettings, Listeners: srv.snapshot()}); err != nil {
		t.Fatal(err)
	}
	_ = prepared.Close()
	before, err := os.ReadFile(srv.configPath)
	if err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(root, "moved")
	err = srv.durableMutation(func() error {
		if err := srv.ls.SetOption(id, "Name", "changed"); err != nil {
			return err
		}
		return os.Rename(dir, moved) // Commit can no longer replace the original path.
	})
	if err == nil || !strings.Contains(err.Error(), "live state restored") {
		t.Fatalf("expected save failure with rollback, got %v", err)
	}
	if err = os.Rename(moved, dir); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(srv.configPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("saved file changed after failure: %v", err)
	}
	current, err := srv.ls.Listener(id)
	if err != nil || current.Name() != listener.Name() {
		t.Fatalf("live listener was not restored: %v", err)
	}
}
