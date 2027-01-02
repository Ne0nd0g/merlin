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

package opaque

import (
	"testing"
	"time"

	wire "github.com/Ne0nd0g/merlin-message/opaque"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	serveropaque "github.com/Ne0nd0g/merlin/v2/pkg/opaque"
	"github.com/cretz/gopaque/gopaque"
	"github.com/google/uuid"
)

// securityRegistration creates a fresh client-side OPAQUE registration request for the supplied
// callback ID.
func securityRegistration(t *testing.T, id uuid.UUID) (*gopaque.UserRegister, wire.Opaque) {
	t.Helper()
	user := gopaque.NewUserRegister(gopaque.CryptoDefault, id[:], nil)
	payload, err := user.Init([]byte("fixture")).ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return user, wire.Opaque{Type: wire.RegInit, Payload: payload}
}

// TestSecurityRegistrationCannotReplaceAnEstablishedCallback verifies that registration cannot
// overwrite an authenticated identity.
func TestSecurityRegistrationCannotReplaceAnEstablishedCallback(t *testing.T) {
	t.Chdir(t.TempDir())
	a, err := NewAuthenticator()
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	_, request := securityRegistration(t, id)
	old := &serveropaque.Server{}
	callback, err := agents.NewAgent(id, []byte("fixture"), old, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	callback.SetAuthenticated(true)
	if err = a.agentService.Add(callback); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { servers.Delete(id) })
	if _, err = a.registrationInit(id, request, key); err == nil {
		t.Error("registration accepted an established callback ID")
	}
	got, err := a.agentService.Agent(id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authenticated() || got.OPAQUE() != old {
		t.Error("registration changed established identity")
	}
}

// TestSecurityRegistrationCompletionRechecksIdentity verifies that completion rejects an identity
// established after registration began.
func TestSecurityRegistrationCompletionRechecksIdentity(t *testing.T) {
	t.Chdir(t.TempDir())
	a, err := NewAuthenticator()
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	user, request := securityRegistration(t, id)
	response, err := a.registrationInit(id, request, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { servers.Delete(id) })
	var serverInit gopaque.ServerRegisterInit
	if err = serverInit.FromBytes(gopaque.CryptoDefault, response.Payload); err != nil {
		t.Fatal(err)
	}
	payload, err := user.Complete(&serverInit).ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	old := &serveropaque.Server{}
	callback, err := agents.NewAgent(id, []byte("fixture"), old, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	callback.SetAuthenticated(true)
	if err = a.agentService.Add(callback); err != nil {
		t.Fatal(err)
	}
	if _, err = a.registrationComplete(id, wire.Opaque{Type: wire.RegComplete, Payload: payload}); err == nil {
		t.Error("completion replaced an identity established after initialization")
	}
	got, err := a.agentService.Agent(id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authenticated() || got.OPAQUE() != old {
		t.Error("completion changed established identity")
	}
}

// TestSecurityFreshRegistrationRemainsAvailable verifies that the identity guard preserves enrollment
// of a new callback.
func TestSecurityFreshRegistrationRemainsAvailable(t *testing.T) {
	t.Chdir(t.TempDir())
	a, err := NewAuthenticator()
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	user, request := securityRegistration(t, id)
	response, err := a.registrationInit(id, request, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { servers.Delete(id) })
	var serverInit gopaque.ServerRegisterInit
	if err = serverInit.FromBytes(gopaque.CryptoDefault, response.Payload); err != nil {
		t.Fatal(err)
	}
	payload, err := user.Complete(&serverInit).ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.registrationComplete(id, wire.Opaque{Type: wire.RegComplete, Payload: payload}); err != nil {
		t.Fatal("fresh registration failed", err)
	}
	got, err := a.agentService.Agent(id)
	if err != nil || got.OPAQUE() == nil {
		t.Fatal("fresh enrollment missing", err)
	}
}
