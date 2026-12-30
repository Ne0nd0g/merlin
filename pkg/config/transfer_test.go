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
	"github.com/Ne0nd0g/merlin-message/jobs"
	"os"
	"path/filepath"
	"testing"
)

func TestTransferChunkDefaultAndValidation(t *testing.T) {
	for _, tc := range []struct {
		setting string
		want    int64
		bad     bool
	}{
		{"", jobs.DefaultChunkSize, false}, {`,"fileTransferChunkSize":1024`, 1024, false}, {`,"fileTransferChunkSize":1048576`, 1048576, false},
		{`,"fileTransferChunkSize":0`, 0, true}, {`,"fileTransferChunkSize":1023`, 0, true}, {`,"fileTransferChunkSize":1048577`, 0, true},
		{`,"fileTransferChunkSize":"524288"`, 0, true}, {`,"fileTransferChunkSize":1.5`, 0, true},
	} {
		path := filepath.Join(t.TempDir(), "server.json")
		body := `{"version":1,"server":{"addr":"127.0.0.1:0"` + tc.setting + `},"listeners":[]}`
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		got, _, err := Load(path, DefaultServerSettings(), nil)
		if tc.bad {
			if err == nil {
				t.Fatal("invalid size accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got.Server.FileTransferChunkSize != tc.want {
			t.Fatal("default/override mismatch")
		}
		prepared, err := Prepare(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = prepared.Commit(got); err != nil {
			t.Fatal(err)
		}
		_ = prepared.Close()
		again, _, err := Load(path, DefaultServerSettings(), nil)
		if err != nil || again.Server.FileTransferChunkSize != tc.want {
			t.Fatal("saved size changed")
		}
	}
}
