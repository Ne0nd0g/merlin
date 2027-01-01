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

package message

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/Ne0nd0g/merlin/v2/pkg/listeners/tcp"
	"github.com/google/uuid"
)

func TestSecurityMalformedRecoveryPreservesEstablishedIdentity(t *testing.T) {
	s, ids := envelopeService(t)
	original, err := s.agentService.Agent(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	original.SetSecret(bytes.Repeat([]byte{7}, 32))
	if err = s.agentService.Update(original); err != nil {
		t.Fatal(err)
	}
	other, err := tcp.NewTCPListener(tcp.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	s.listener = &other
	if _, err = s.Handle(ids[0], []byte{255, 1, 2}); err == nil {
		t.Error("malformed established-identity traffic did not fail")
	}
	got, err := s.agentService.Agent(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authenticated() || !bytes.Equal(got.Secret(), original.Secret()) || got.OPAQUE() != original.OPAQUE() {
		t.Error("malformed traffic changed established authentication")
	}
	if got.Listener() != original.Listener() {
		t.Error("malformed traffic changed listener association")
	}
}

func TestSecurityEmptyDelegateRequiresExistingRelationship(t *testing.T) {
	s, ids := envelopeService(t)
	for _, id := range ids {
		if _, err := s.jobService.Add(id, "agentInfo", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.jobService.Get(id); err != nil {
			t.Fatal(err)
		}
	}
	for _, child := range []uuid.UUID{ids[1], uuid.New()} {
		err := s.delegate(ids[0], []messages.Delegate{{Agent: child, Listener: s.listener.ID()}})
		linked, linkErr := s.agentService.Linked(ids[0], child)
		if err == nil || linkErr != nil || linked {
			t.Error("empty unapproved delegate claimed a route")
		}
	}
	child, err := s.agentService.Agent(ids[1])
	if err != nil {
		t.Fatal(err)
	}
	child.SetSecret(bytes.Repeat([]byte{9}, 32))
	if err = s.agentService.Update(child); err != nil {
		t.Fatal(err)
	}
	encoded, err := s.listener.Construct(messages.Base{ID: ids[1], Type: messages.CHECKIN}, child.Secret())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.delegate(ids[0], []messages.Delegate{{Agent: ids[1], Listener: s.listener.ID(), Payload: encoded}}); err != nil {
		t.Fatal("child-authenticated route rejected", err)
	}
	linked, err := s.agentService.Linked(ids[0], ids[1])
	if err != nil || !linked {
		t.Fatal("child-authenticated route was not established", err)
	}
	if err = s.delegate(ids[0], []messages.Delegate{{Agent: ids[1], Listener: s.listener.ID()}}); err != nil {
		t.Fatal("authorized empty refresh rejected", err)
	}
}

type securityBodyReader struct {
	remaining, read int64
	calls           int
}

func (r *securityBodyReader) Read(p []byte) (int, error) {
	r.calls++
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > r.remaining {
		n = r.remaining
	}
	clear(p[:int(n)])
	r.remaining -= n
	r.read += n
	return int(n), nil
}

func TestSecurityRawBodiesHaveAnExplicitMaximum(t *testing.T) {
	s, ids := envelopeService(t)
	const maximum = int64(64 << 20)
	known := &securityBodyReader{remaining: 1}
	if _, err := s.HandleStream(context.Background(), ids[0], known, maximum+1); err == nil {
		t.Error("oversized declared request accepted")
	}
	if known.calls != 0 {
		t.Error("oversized declared request read before rejection")
	}
	unknown := &securityBodyReader{remaining: maximum + 1024}
	if _, err := s.HandleStream(context.Background(), ids[0], unknown, -1); err == nil {
		t.Error("oversized unknown-length request accepted")
	}
	if unknown.read > maximum+1 {
		t.Error("unknown-length read exceeded the ceiling")
	}
}

func TestSecurityLargeOrdinaryCheckinStillWorks(t *testing.T) {
	s, ids := envelopeService(t)
	if _, err := s.jobService.Add(ids[0], "agentInfo", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.jobService.Get(ids[0]); err != nil {
		t.Fatal(err)
	}
	payload, err := s.listener.Construct(messages.Base{ID: ids[0], Type: messages.CHECKIN, Padding: string(bytes.Repeat([]byte{'x'}, 5<<20))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, length := range []int64{int64(len(payload)), -1} {
		result, err := s.HandleStream(context.Background(), ids[0], bytes.NewReader(payload), length)
		if err != nil {
			t.Fatal("valid multi-megabyte ordinary message rejected", err)
		}
		result.Release()
	}
}

func TestSecurityConstructionRejectsStoredUnsafePadding(t *testing.T) {
	s, ids := envelopeService(t)
	if err := s.agentService.UpdateComms(ids[0], agents.Comms{Padding: 1048577}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Construct(messages.Base{ID: ids[0], Type: messages.IDLE}); err == nil {
		t.Error("unsafe stored padding reached response construction")
	}
	if err := s.agentService.UpdateComms(ids[0], agents.Comms{Padding: 4096}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Construct(messages.Base{ID: ids[0], Type: messages.IDLE}); err != nil {
		t.Fatal("valid padding rejected", err)
	}
}

// A legacy reader can block without allocating a large fixture body.
type securityBlockingReader struct {
	entered chan<- struct{}
	release <-chan struct{}
	started bool
}

func (r *securityBlockingReader) Read([]byte) (int, error) {
	if !r.started {
		r.started = true
		r.entered <- struct{}{}
	}
	<-r.release
	return 0, io.EOF
}

func TestSecurityUnreservedBodiesApplyBackpressure(t *testing.T) {
	s, ids := envelopeService(t)
	entered, release, done := make(chan struct{}, 4), make(chan struct{}), make(chan struct{}, 4)
	defer func() {
		close(release)
		for i := 0; i < 4; i++ {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("blocked fixture did not terminate")
			}
		}
	}()
	for i := 0; i < 4; i++ {
		go func() {
			out, _ := s.HandleStream(context.Background(), ids[0], &securityBlockingReader{entered: entered, release: release}, -1)
			out.Release()
			done <- struct{}{}
		}()
	}
	for i := 0; i < 4; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("ordinary request did not enter reader")
		}
	}
	reader := &securityBodyReader{remaining: 1}
	if _, err := s.HandleStream(context.Background(), ids[0], reader, -1); !errors.Is(err, envelope.ErrBusy) {
		t.Error("unreserved readers have no admission bound")
	}
	if reader.calls != 0 {
		t.Error("busy request read before admission")
	}
}

func TestSecurityMalformedDelegateCannotResetOrClaimKnownChild(t *testing.T) {
	s, ids := envelopeService(t)
	child, err := s.agentService.Agent(ids[1])
	if err != nil {
		t.Fatal(err)
	}
	child.SetSecret(bytes.Repeat([]byte{3}, 32))
	if err = s.agentService.Update(child); err != nil {
		t.Fatal(err)
	}
	_ = s.delegate(ids[0], []messages.Delegate{{Agent: ids[1], Listener: uuid.New(), Payload: []byte{255, 1, 2}}})
	got, err := s.agentService.Agent(ids[1])
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authenticated() || !bytes.Equal(got.Secret(), child.Secret()) || got.Listener() != child.Listener() {
		t.Error("malformed delegated recovery changed child identity")
	}
	linked, err := s.agentService.Linked(ids[0], ids[1])
	if err != nil || linked {
		t.Error("malformed delegated recovery established a route")
	}
}
