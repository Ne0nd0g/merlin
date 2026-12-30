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

// Package config owns the versioned, local server configuration file.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/google/uuid"
)

// Version is the configuration format version supported by this server.
const Version = 1

// ServerSettings contains every durable server launch setting.
type ServerSettings struct {
	FileTransferChunkSize int64  `json:"fileTransferChunkSize"` // FileTransferChunkSize is the default raw file bytes per chunk.
	Addr                  string `json:"addr"`
	Password              string `json:"password"`
	Secure                bool   `json:"secure"`
	TLSKey                string `json:"tlsKey"`
	TLSCert               string `json:"tlsCert"`
	TLSCA                 string `json:"tlsCA"`
	Debug                 bool   `json:"debug"`
	Trace                 bool   `json:"trace"`
	Extra                 bool   `json:"extra"`
	DotNetBin             string `json:"dotnetBin"`
}

// DefaultServerSettings returns the launch defaults used when no file or flag supplies a setting.
func DefaultServerSettings() ServerSettings {
	return ServerSettings{FileTransferChunkSize: jobs.DefaultChunkSize, Addr: "127.0.0.1:50051", Password: "merlin", DotNetBin: "dotnet"}
}

// Listener is one saved listener definition and its desired lifecycle state.
type Listener struct {
	Options map[string]string `json:"options"`
	Running bool              `json:"running"`
}

// Document is the complete versioned configuration snapshot.
type Document struct {
	Version   int            `json:"version"`
	Server    ServerSettings `json:"server"`
	Listeners []Listener     `json:"listeners"`
}

// NewDocument creates an empty snapshot with effective server settings.
func NewDocument(server ServerSettings) Document {
	if server.FileTransferChunkSize == 0 {
		server.FileTransferChunkSize = jobs.DefaultChunkSize
	}
	return Document{Version: Version, Server: server, Listeners: []Listener{}}
}

// AllowedOptions returns the protocol's existing default option keys and values.
type AllowedOptions func(protocol string) (map[string]string, error)

// Load reads and validates a snapshot. The exists result distinguishes a missing file from an empty one.
func Load(path string, defaults ServerSettings, allowed AllowedOptions) (Document, bool, error) {
	doc := NewDocument(defaults)
	file, err := openProtected(path)
	if os.IsNotExist(err) {
		return doc, false, nil
	}
	if err != nil {
		return Document{}, false, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil {
		return Document{}, true, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > 16<<20 {
		return Document{}, true, fmt.Errorf("configuration file exceeds 16 MiB")
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, err = readValue(dec, "config")
	if err != nil {
		return Document{}, true, err
	}
	if _, err = dec.Token(); err != io.EOF {
		return Document{}, true, fmt.Errorf("config: extra JSON value")
	}
	if err = validateShape(root, allowed); err != nil {
		return Document{}, true, err
	}
	if err = json.Unmarshal(data, &doc); err != nil {
		return Document{}, true, fmt.Errorf("config: invalid field type: %w", err)
	}
	if doc.Version != Version {
		return Document{}, true, fmt.Errorf("version: unsupported configuration version %d", doc.Version)
	}
	if err := jobs.ValidateChunkSize(doc.Server.FileTransferChunkSize); err != nil {
		return Document{}, true, err
	}
	return doc, true, nil
}

func readValue(dec *json.Decoder, path string) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%s: malformed JSON: %w", path, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		result := map[string]any{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("%s: malformed object", path)
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("%s: invalid object key", path)
			}
			field := path + "." + key
			if _, exists := result[key]; exists {
				return nil, fmt.Errorf("%s: duplicate key", field)
			}
			value, err := readValue(dec, field)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("%s: malformed object", path)
		}
		return result, nil
	case '[':
		result := []any{}
		for dec.More() {
			value, err := readValue(dec, fmt.Sprintf("%s[%d]", path, len(result)))
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("%s: malformed array", path)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("%s: unexpected delimiter", path)
	}
}

func validateShape(value any, allowed AllowedOptions) error {
	root, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("config: expected object")
	}
	if err := keys(root, "config", []string{"version", "server", "listeners"}); err != nil {
		return err
	}
	if _, ok := root["version"].(json.Number); !ok {
		return fmt.Errorf("version: expected number")
	}
	if _, ok := root["server"]; !ok {
		return fmt.Errorf("server: required field missing")
	}
	server, ok := root["server"].(map[string]any)
	if !ok {
		return fmt.Errorf("server: expected object")
	}
	if err := keys(server, "server", []string{"addr", "password", "secure", "tlsKey", "tlsCert", "tlsCA", "debug", "trace", "extra", "dotnetBin", "fileTransferChunkSize"}); err != nil {
		return err
	}
	if _, ok := root["listeners"]; !ok {
		return fmt.Errorf("listeners: required field missing")
	}
	listeners, ok := root["listeners"].([]any)
	if !ok {
		return fmt.Errorf("listeners: expected array")
	}
	ids := map[uuid.UUID]bool{}
	for i, raw := range listeners {
		path := fmt.Sprintf("listeners[%d]", i)
		entry, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object", path)
		}
		if err := keys(entry, path, []string{"options", "running"}); err != nil {
			return err
		}
		options, ok := entry["options"].(map[string]any)
		if !ok {
			return fmt.Errorf("%s.options: expected object", path)
		}
		if _, ok := entry["running"].(bool); !ok {
			return fmt.Errorf("%s.running: expected boolean", path)
		}
		protocol, ok := options["Protocol"].(string)
		if !ok || protocol == "" {
			return fmt.Errorf("%s.options.Protocol: required string missing", path)
		}
		if allowed == nil {
			return fmt.Errorf("%s.options.Protocol: option validator unavailable", path)
		}
		defaults, err := allowed(protocol)
		if err != nil {
			return fmt.Errorf("%s.options.Protocol: unsupported protocol", path)
		}
		for key, val := range options {
			field := path + ".options." + key
			if _, ok := val.(string); !ok {
				return fmt.Errorf("%s: expected string", field)
			}
			if key != "Protocol" && key != "ID" {
				if _, ok := defaults[key]; !ok {
					return fmt.Errorf("%s: unsupported option for protocol %s", field, protocol)
				}
			}
		}
		if rawID, ok := options["ID"]; ok {
			id, err := uuid.Parse(rawID.(string))
			if err != nil || id == uuid.Nil {
				return fmt.Errorf("%s.options.ID: invalid ID", path)
			}
			if ids[id] {
				return fmt.Errorf("%s.options.ID: duplicate ID", path)
			}
			ids[id] = true
		}
	}
	return nil
}

func keys(object map[string]any, path string, allowed []string) error {
	valid := map[string]bool{}
	for _, key := range allowed {
		valid[key] = true
	}
	for key := range object {
		if !valid[key] {
			return fmt.Errorf("%s.%s: unknown field", path, key)
		}
	}
	return nil
}

func openProtected(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("configuration target is not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("configuration file permissions must be owner only")
	}
	file, err := os.Open(path) // #nosec G304 -- path is validated by Lstat and checked again with SameFile after opening
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, fmt.Errorf("configuration file changed while opening")
	}
	return file, nil
}

// Prepared owns a restricted same-directory staging file for a prospective save.
type Prepared struct {
	path string
	file *os.File
}

// Prepare checks the target and creates a staging file before a live mutation.
func Prepare(path string) (*Prepared, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("configuration path is empty")
	}
	if file, err := openProtected(path); err == nil {
		_ = file.Close()
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".merlin-config-*")
	if err != nil {
		return nil, fmt.Errorf("prepare configuration save: %w", err)
	}
	if err = file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, fmt.Errorf("protect configuration candidate: %w", err)
	}
	return &Prepared{path: path, file: file}, nil
}

// Close discards an unused candidate.
func (p *Prepared) Close() error {
	if p == nil || p.file == nil {
		return nil
	}
	name := p.file.Name()
	err := p.file.Close()
	p.file = nil
	return errors.Join(err, os.Remove(name))
}

// Commit durably replaces the target with a complete snapshot, or skips an unchanged snapshot.
func (p *Prepared) Commit(doc Document) (bool, error) {
	if p == nil || p.file == nil {
		return false, fmt.Errorf("configuration candidate is closed")
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, fmt.Errorf("encode configuration: %w", err)
	}
	data = append(data, '\n')
	if current, err := openProtected(p.path); err == nil {
		old, readErr := io.ReadAll(current)
		_ = current.Close()
		if readErr != nil {
			return false, fmt.Errorf("read configuration before save: %w", readErr)
		}
		if bytes.Equal(old, data) {
			return false, nil
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if _, err = p.file.Write(data); err != nil {
		return false, fmt.Errorf("write configuration candidate: %w", err)
	}
	if err = p.file.Sync(); err != nil {
		return false, fmt.Errorf("sync configuration candidate: %w", err)
	}
	name := p.file.Name()
	if err = p.file.Close(); err != nil {
		p.file = nil
		_ = os.Remove(name)
		return false, fmt.Errorf("close configuration candidate: %w", err)
	}
	p.file = nil
	if err = os.Rename(name, p.path); err != nil {
		_ = os.Remove(name)
		return false, fmt.Errorf("replace configuration: %w", err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(p.path))
		if err != nil {
			return true, fmt.Errorf("configuration replaced but directory sync failed: %w", err)
		}
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			return true, fmt.Errorf("configuration replaced but directory sync failed: %w", err)
		}
	}
	return true, nil
}
