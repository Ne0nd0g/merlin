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
	pb "github.com/Ne0nd0g/merlin/v2/pkg/rpc"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPacingRejectsExtraCheckAndShortSleep(t *testing.T) {
	rows := []observation{}
	for i := 0; i < 5; i++ {
		rows = append(rows, observation{Kind: "sleep", A: int64(1100 * time.Millisecond), B: 250}, observation{Kind: "wake", A: int64(1101 * time.Millisecond), B: int64(time.Second)}, observation{Kind: "check"})
	}
	if err := checkPacing(rows); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"early-send", "short-wait", "changed-setting"} {
		altered := append([]observation(nil), rows...)
		switch kind {
		case "early-send":
			altered[1] = observation{Kind: "check"}
		case "short-wait":
			altered[1].A = int64(900 * time.Millisecond)
		case "changed-setting":
			altered[0].B = 0
		}
		if err := checkPacing(altered); err == nil {
			t.Fatal("accepted", kind)
		}
	}
}
func TestWriteEvidenceRejectsDuplicateAndMissingCommit(t *testing.T) {
	rows := []observation{{Kind: "write", A: 524288, B: 524288}, {Kind: "write", A: 1048576, B: 524288}, {Kind: "commit", A: 1048576}}
	if err := verifyWrites(rows, 1048576); err != nil {
		t.Fatal(err)
	}
	for _, altered := range [][]observation{rows[:2], {rows[0], rows[0], rows[1], rows[2]}, {rows[0], rows[1], rows[2], rows[2]}} {
		if err := verifyWrites(altered, 1048576); err == nil {
			t.Fatal("invalid write evidence passed")
		}
	}
}

func TestCancellationEvidenceRejectsChangedSentinelOrPermissions(t *testing.T) {
	prior := workdir
	workdir = t.TempDir()
	defer func() { workdir = prior }()
	dest, reference, err := prepareSentinel("upload", "case", "agent")
	if err != nil {
		t.Fatal(err)
	}
	row := transferCase{Destination: dest}
	final := &pb.TransferStatus{State: "Canceled"}
	if err = verifyPreserved(&row, reference, final); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dest, 0600); err != nil {
		t.Fatal(err)
	}
	if err = verifyPreserved(&row, reference, final); err == nil {
		t.Fatal("permission loss passed")
	}
	if err = os.Chmod(dest, 0640); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dest, []byte("changed"), 0640); err != nil {
		t.Fatal(err)
	}
	if err = verifyPreserved(&row, reference, final); err == nil {
		t.Fatal("changed sentinel passed")
	}
	if err = os.WriteFile(filepath.Join(workdir, ".merlin-test.partial"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = noOwnedPartials(); err == nil {
		t.Fatal("partial leak passed")
	}
}
