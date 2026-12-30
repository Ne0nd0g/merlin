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
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/Ne0nd0g/merlin/v2/pkg/config"
	transfers "github.com/Ne0nd0g/merlin/v2/pkg/services/transfer"
	"github.com/google/uuid"
)

// Configure restores a validated file before gRPC begins accepting requests.
// Generated IDs and effective options are saved before any restored listener serves agents.
func (s *Service) Configure(path string, doc config.Document, effective config.ServerSettings, fileExists bool) error {
	srv := s.rpcServer
	srv.configPath = path
	srv.serverSettings = effective
	wanted := make(map[uuid.UUID]bool, len(doc.Listeners))
	for i, entry := range doc.Listeners {
		protocol := entry.Options["Protocol"]
		options, err := srv.ls.DefaultOptions(protocol)
		if err != nil {
			return fmt.Errorf("listeners[%d].options.Protocol: %w", i, err)
		}
		for key, value := range entry.Options {
			options[key] = value
		}
		listener, err := srv.ls.NewRestoredListener(options)
		if err != nil {
			return fmt.Errorf("listeners[%d]: %w", i, err)
		}
		wanted[listener.ID()] = entry.Running
	}

	// Canonicalize missing options and generated values before binding listeners.
	snapshot := srv.snapshot()
	for i := range snapshot {
		id, _ := uuid.Parse(snapshot[i].Options["ID"])
		snapshot[i].Running = wanted[id]
	}
	prepared, err := config.Prepare(path)
	if err != nil {
		return err
	}
	defer func() { _ = prepared.Close() }()
	savedServer := doc.Server
	if !fileExists {
		// A newly created file records this run's effective flags. An existing
		// file keeps its server values until a listener mutation saves them.
		savedServer = effective
	}
	if _, err = prepared.Commit(config.Document{Version: config.Version, Server: savedServer, Listeners: snapshot}); err != nil {
		return err
	}
	var started []uuid.UUID
	for _, entry := range snapshot {
		if !entry.Running {
			continue
		}
		id, _ := uuid.Parse(entry.Options["ID"])
		if err = srv.ls.Start(id); err != nil {
			for _, previous := range started {
				_ = srv.ls.Stop(previous)
			}
			return fmt.Errorf("start configured listener %s: %w", id, err)
		}
		started = append(started, id)
	}
	return nil
}

// snapshot captures effective options and desired running states in stable ID order.
func (s *Server) snapshot() []config.Listener {
	result := make([]config.Listener, 0)
	for _, listener := range s.ls.Listeners() {
		result = append(result, config.Listener{
			Options: listener.ConfiguredOptions(),
			Running: listener.Status() == "Running",
		})
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Options["ID"] < result[j].Options["ID"]
	})
	return result
}

// restoreSnapshot rebuilds the previous live state after a failed save. It may
// briefly interrupt traffic; a failure is reported as partial application.
func (s *Server) restoreSnapshot(before []config.Listener) error {
	var failures []string
	for _, listener := range s.ls.Listeners() {
		if err := s.ls.Remove(listener.ID()); err != nil {
			failures = append(failures, fmt.Sprintf("remove %s: %v", listener.ID(), err))
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	for _, entry := range before {
		listener, err := s.ls.NewRestoredListener(entry.Options)
		if err != nil {
			failures = append(failures, fmt.Sprintf("restore listener: %v", err))
			continue
		}
		if entry.Running {
			if err = s.ls.Start(listener.ID()); err != nil {
				failures = append(failures, fmt.Sprintf("restart %s: %v", listener.ID(), err))
			}
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

// durableMutation serializes a listener change, its file save, and any rollback.
func (s *Server) durableMutation(apply func() error) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if s.configPath == "" {
		return apply()
	}
	before := s.snapshot()
	prepared, err := config.Prepare(s.configPath)
	if err != nil {
		return fmt.Errorf("prepare configuration save: %w", err)
	}
	defer func() { _ = prepared.Close() }()
	if err = apply(); err != nil {
		if !reflect.DeepEqual(before, s.snapshot()) {
			if rollbackErr := s.restoreSnapshot(before); rollbackErr != nil {
				return fmt.Errorf("%w; partial application: rollback failed: %v", err, rollbackErr)
			}
		}
		return err
	}
	after := s.snapshot()
	changed, err := prepared.Commit(config.Document{Version: config.Version, Server: s.serverSettings, Listeners: after})
	if err == nil {
		return nil
	}
	if changed {
		return fmt.Errorf("configuration was replaced, but durability is uncertain; partial application: %w", err)
	}
	if rollbackErr := s.restoreSnapshot(before); rollbackErr != nil {
		return fmt.Errorf("configuration save failed: %w; partial application: rollback failed: %v", err, rollbackErr)
	}
	return fmt.Errorf("configuration save failed; live state restored: %w", err)
}

// SetFileTransferChunkSize sets the already-validated effective launch default.
// Transfer admission snapshots it; changing configuration cannot retime a job.
func (s *Service) SetFileTransferChunkSize(size int64) {
	s.rpcServer.serverSettings.FileTransferChunkSize = size
	transfers.NewService().SetDefault(size)
}
