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
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// automationRecord is the durable metadata and verifier for one operator-issued token.
// The bearer secret is never serialized.
type automationRecord struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Verifier    string   `json:"verifier"`
	Scopes      []string `json:"scopes"`
	CallbackIDs []string `json:"callbackIds,omitempty"`
	ListenerIDs []string `json:"listenerIds,omitempty"`
	CreatedUnix int64    `json:"createdUnix"`
	ExpiresUnix int64    `json:"expiresUnix"`
	Revoked     bool     `json:"revoked"`
}

// automationStore owns the protected on-disk token index and serializes updates.
type automationStore struct {
	mu      sync.RWMutex
	path    string
	records map[string]automationRecord
}

// automationTokenFile is a versioned store so incompatible records fail closed.
type automationTokenFile struct {
	Version int                `json:"version"`
	Tokens  []automationRecord `json:"tokens"`
}

var allowedAutomationScopes = map[string]bool{
	"callbacks.read": true, "callbacks.write": true, "callbacks.remove": true,
	"listeners.read": true, "listeners.write": true, "listeners.secrets.read": true,
	"jobs.read": true, "job_results.read": true, "jobs.clear": true, "jobs.clear.all": true,
	"tasks.submit": true, "tasks.arbitrary": true,
	"transfers.read": true, "transfers.write": true,
	"modules.read": true, "modules.run": true,
	"tunnels.read": true, "tunnels.write": true,
}

// openAutomationStore loads a private, versioned token index and rejects malformed records.
// A missing file starts an empty store without creating it until the first mutation.
func openAutomationStore(path string) (*automationStore, error) {
	store := &automationStore{path: path, records: make(map[string]automationRecord)}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect automation token store: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("automation token store must be a private regular file")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- configured token store path is checked as a private regular file above
	if err != nil {
		return nil, fmt.Errorf("read automation token store: %w", err)
	}
	var document automationTokenFile
	if err := json.Unmarshal(data, &document); err != nil || document.Version != 1 {
		return nil, fmt.Errorf("invalid automation token store")
	}
	for _, record := range document.Tokens {
		if _, exists := store.records[record.ID]; exists || !validAutomationRecord(record) {
			return nil, fmt.Errorf("invalid automation token record")
		}
		store.records[record.ID] = record
	}
	return store, nil
}

// validAutomationRecord checks the persisted identity, verifier encoding, lifetime, grants, and
// resource IDs before a record is accepted.
func validAutomationRecord(record automationRecord) bool {
	if _, err := uuid.Parse(record.ID); err != nil || record.Label == "" || record.ExpiresUnix <= record.CreatedUnix {
		return false
	}
	if len(record.Verifier) != sha256.Size*2 {
		return false
	}
	if _, err := hex.DecodeString(record.Verifier); err != nil {
		return false
	}
	if len(record.Scopes) == 0 {
		return false
	}
	for _, scope := range record.Scopes {
		if !allowedAutomationScopes[scope] {
			return false
		}
	}
	for _, id := range append(append([]string{}, record.CallbackIDs...), record.ListenerIDs...) {
		if _, err := uuid.Parse(id); err != nil {
			return false
		}
	}
	return true
}

// normalizedScopes validates a nonempty grant list and returns its sorted, unique scope names.
func normalizedScopes(scopes []string) ([]string, error) {
	unique := make(map[string]bool)
	for _, scope := range scopes {
		if !allowedAutomationScopes[scope] {
			return nil, fmt.Errorf("unknown automation scope %q", scope)
		}
		unique[scope] = true
	}
	if len(unique) == 0 {
		return nil, fmt.Errorf("at least one scope is required")
	}
	result := make([]string, 0, len(unique))
	for scope := range unique {
		result = append(result, scope)
	}
	slices.Sort(result)
	return result, nil
}

// normalizedIDs validates resource UUIDs and returns their sorted, unique canonical forms.
func normalizedIDs(ids []string) ([]string, error) {
	unique := make(map[string]bool)
	for _, value := range ids {
		id, err := uuid.Parse(value)
		if err != nil {
			return nil, fmt.Errorf("invalid resource ID")
		}
		unique[id.String()] = true
	}
	result := make([]string, 0, len(unique))
	for id := range unique {
		result = append(result, id)
	}
	slices.Sort(result)
	return result, nil
}

// create returns a one-time bearer secret and persists only its verifier.
func (store *automationStore) create(label string, scopes, callbacks, listeners []string, expires int64) (automationRecord, string, error) {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 128 {
		return automationRecord{}, "", fmt.Errorf("token label must contain 1 to 128 characters")
	}
	now := time.Now().UTC()
	if expires < now.Add(time.Hour).Unix() || expires > now.AddDate(1, 0, 0).Unix() {
		return automationRecord{}, "", fmt.Errorf("token expiry must be between one hour and one year")
	}
	grants, err := normalizedScopes(scopes)
	if err != nil {
		return automationRecord{}, "", err
	}
	callbackIDs, err := normalizedIDs(callbacks)
	if err != nil {
		return automationRecord{}, "", err
	}
	listenerIDs, err := normalizedIDs(listeners)
	if err != nil {
		return automationRecord{}, "", err
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return automationRecord{}, "", fmt.Errorf("generate automation token: %w", err)
	}
	id := uuid.NewString()
	secret := "mt_" + id + "_" + base64.RawURLEncoding.EncodeToString(secretBytes)
	verifier := sha256.Sum256([]byte(secret))
	record := automationRecord{
		ID: id, Label: label, Verifier: hex.EncodeToString(verifier[:]),
		Scopes: grants, CallbackIDs: callbackIDs, ListenerIDs: listenerIDs,
		CreatedUnix: now.Unix(), ExpiresUnix: expires,
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	next := make(map[string]automationRecord, len(store.records)+1)
	for key, value := range store.records {
		next[key] = value
	}
	next[id] = record
	if err := store.save(next); err != nil {
		return automationRecord{}, "", err
	}
	store.records = next
	return record, secret, nil
}

// verify authenticates an unexpired, unrevoked bearer secret against its stored verifier with a
// constant-time digest comparison.
func (store *automationStore) verify(secret string) (automationRecord, bool) {
	parts := strings.SplitN(secret, "_", 3)
	if len(parts) != 3 || parts[0] != "mt" {
		return automationRecord{}, false
	}
	store.mu.RLock()
	record, exists := store.records[parts[1]]
	store.mu.RUnlock()
	if !exists || record.Revoked || time.Now().Unix() >= record.ExpiresUnix {
		return automationRecord{}, false
	}
	want, err := hex.DecodeString(record.Verifier)
	if err != nil {
		return automationRecord{}, false
	}
	have := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(have[:], want) != 1 {
		return automationRecord{}, false
	}
	return record, true
}

// active rechecks token expiry and revocation by ID for an already-authenticated stream.
func (store *automationStore) active(id string) bool {
	store.mu.RLock()
	record, exists := store.records[id]
	store.mu.RUnlock()
	return exists && !record.Revoked && time.Now().Unix() < record.ExpiresUnix
}

// list returns token records in stable ID order for the password-only metadata listing.
func (store *automationStore) list() []automationRecord {
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]automationRecord, 0, len(store.records))
	for _, record := range store.records {
		result = append(result, record)
	}
	slices.SortFunc(result, func(a, b automationRecord) int { return strings.Compare(a.ID, b.ID) })
	return result
}

// revoke persists a token revocation before replacing the in-memory index and succeeds if the token is
// already revoked.
func (store *automationStore) revoke(id string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, ok := store.records[id]
	if !ok {
		return fmt.Errorf("automation token not found")
	}
	if record.Revoked {
		return nil
	}
	next := make(map[string]automationRecord, len(store.records))
	for key, value := range store.records {
		next[key] = value
	}
	record.Revoked = true
	next[id] = record
	if err := store.save(next); err != nil {
		return err
	}
	store.records = next
	return nil
}

// save atomically replaces the private token file with a sorted snapshot.
// The caller holds the store write lock and updates memory only after persistence succeeds.
func (store *automationStore) save(records map[string]automationRecord) error {
	directory := filepath.Dir(store.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create automation token directory: %w", err)
	}
	file := automationTokenFile{Version: 1, Tokens: make([]automationRecord, 0, len(records))}
	for _, record := range records {
		file.Tokens = append(file.Tokens, record)
	}
	slices.SortFunc(file.Tokens, func(a, b automationRecord) int { return strings.Compare(a.ID, b.ID) })
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("encode automation token store: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".operator-tokens-*")
	if err != nil {
		return fmt.Errorf("stage automation token store: %w", err)
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	if _, err = temporary.Write(data); err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err != nil {
		return fmt.Errorf("write automation token store: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close automation token store: %w", closeErr)
	}
	if err := os.Rename(temporary.Name(), store.path); err != nil {
		return fmt.Errorf("replace automation token store: %w", err)
	}
	dir, err := os.Open(directory) // #nosec G304 -- configured token store directory is opened only to sync the atomic replacement
	if err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}
