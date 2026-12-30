/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2023 Russel Van Tuyl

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

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// runOldCLICompatibility issues the pinned old CLI's real legacy methods and
// checks authenticated upgrade errors before either destination changes.
func runOldCLICompatibility(ctx context.Context, agentID, addr string) error {
	s, err := startCLI(ctx, addr)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.exchange("interact " + agentID); err != nil {
		return err
	}
	reply, issueErr := s.exchange("pwd")
	if !reply.Issued {
		return fmt.Errorf("old CLI ordinary command was not issued: %v", issueErr)
	}
	at := strings.Index(reply.Text, "Created job ")
	if at < 0 {
		return fmt.Errorf("old CLI ordinary command created no job")
	}
	jobID := parseJobID(reply.Text[at:])
	if jobID == "" || waitFor(ctx, func() (string, bool) {
		if jobComplete(ctx, jobID) {
			return "complete", true
		}
		return "", false
	}) == "" {
		return fmt.Errorf("old CLI ordinary job did not complete")
	}
	if err = recordCase(transferCase{ID: "compat-old-cli-controls", Protocol: "HTTP", Agent: agentID, Issued: true, Outcome: "PASS"}); err != nil {
		return err
	}
	for _, size := range []int64{1024, 8 << 20} {
		label := "compat-old-cli-upload-small"
		if size > 1024 {
			label = "compat-old-cli-upload-large"
		}
		source := filepath.Join(workdir, label+"-source.bin")
		dest := filepath.Join(workdir, label+"-destination.bin")
		sentinel := filepath.Join(workdir, label+"-sentinel.bin")
		if err = writeFixture(source, size); err != nil {
			return err
		}
		if err = os.WriteFile(sentinel, []byte("old CLI destination sentinel"), 0600); err != nil {
			return err
		}
		if err = os.WriteFile(dest, []byte("old CLI destination sentinel"), 0640); err != nil { // #nosec G306 -- permission preservation test intentionally creates a mode 0640 fixture
			return err
		}
		command := "upload " + strconv.Quote(source) + " " + strconv.Quote(dest)
		reply, e := s.exchange(command)
		row := transferCase{ID: label, Protocol: "HTTP", Agent: agentID, Issued: reply.Issued, Outcome: "NOT RUN"}
		if !reply.Issued {
			row.Error = "legacy upload was not issued"
			_ = recordCase(row)
			return fmt.Errorf("%s", row.Error)
		}
		if e == nil || !strings.Contains(strings.ToLower(reply.Error+reply.Text), "upgrade required") {
			row.Outcome = "FAIL"
			row.Error = "legacy upload did not receive upgrade-required rejection"
			_ = recordCase(row)
			return fmt.Errorf("%s", row.Error)
		}
		if err = verifyFixture(sentinel, dest); err != nil {
			row.Outcome = "FAIL"
			row.Error = "legacy upload changed destination"
			_ = recordCase(row)
			return err
		}
		info, e := os.Stat(dest)
		if e != nil || info.Mode().Perm() != 0640 {
			row.Outcome = "FAIL"
			row.Error = "legacy upload changed destination permissions"
			_ = recordCase(row)
			return fmt.Errorf("%s", row.Error)
		}
		row.Outcome = "PASS"
		if err = recordCase(row); err != nil {
			return err
		}
	}
	source := filepath.Join(workdir, "compat-old-cli-download-source.bin")
	if err = writeFixture(source, 1024); err != nil {
		return err
	}
	dest := filepath.Join(workdir, "data", "agents", agentID, filepath.Base(source))
	reply, e := s.exchange("download " + strconv.Quote(source))
	row := transferCase{ID: "compat-old-cli-download", Protocol: "HTTP", Agent: agentID, Issued: reply.Issued, Outcome: "NOT RUN"}
	if !reply.Issued {
		row.Error = "legacy download was not issued"
		_ = recordCase(row)
		return fmt.Errorf("%s", row.Error)
	}
	if e == nil || !strings.Contains(strings.ToLower(reply.Error+reply.Text), "upgrade required") {
		row.Outcome = "FAIL"
		row.Error = "legacy download did not receive upgrade-required rejection"
		_ = recordCase(row)
		return fmt.Errorf("%s", row.Error)
	}
	if _, e = os.Stat(dest); !os.IsNotExist(e) {
		row.Outcome = "FAIL"
		row.Error = "legacy download created destination"
		_ = recordCase(row)
		return fmt.Errorf("%s", row.Error)
	}
	row.Outcome = "PASS"
	if err = recordCase(row); err != nil {
		return err
	}
	return noOwnedPartials()
}
