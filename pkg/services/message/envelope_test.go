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
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin.  If not, see <http://www.gnu.org/licenses/>.
*/

package message

import (
	"bytes"
	"context"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/agents"
	"github.com/Ne0nd0g/merlin/v2/pkg/listeners/tcp"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/job"
	"github.com/google/uuid"
	"testing"
	"time"
)

// Actual transforms and listener repositories are exercised without opening any
// listener sockets. This verifies accounting/serialization, not live delivery.
func envelopeService(t *testing.T) (*Service, []uuid.UUID) {
	t.Helper()
	t.Chdir(t.TempDir())
	l, err := tcp.NewTCPListener(tcp.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err = withTCPMemoryListenerRepository().Add(l); err != nil {
		t.Fatal(err)
	}
	as := agent.NewAgentService()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for _, id := range ids {
		a, err := agents.NewAgent(id, nil, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		a.SetAuthenticated(true)
		a.UpdateAlive(true)
		if err = as.Add(a); err != nil {
			t.Fatal(err)
		}
		if err = as.UpdateListener(id, l.ID()); err != nil {
			t.Fatal(err)
		}
		if err = as.UpdateComms(id, agents.Comms{Wait: "-1s"}); err != nil {
			t.Fatal(err)
		}
	}
	return &Service{agentService: as, jobService: job.NewJobService(), listener: &l, delegates: withDelegateMemoryRepository(), clientMsgRepo: withClientMessageMemoryRepository(), budget: &envelope.Budget{}}, ids
}

func TestNestedEncodingOwnsOnlyFinalBuffer(t *testing.T) {
	s, ids := envelopeService(t)
	frame := jobs.Transfer{Protocol: jobs.TransferProtocol, TransferID: uuid.New(), Direction: jobs.Upload, Phase: jobs.TransferData, TotalSize: 1 << 30, ChunkSize: jobs.DefaultChunkSize, Data: make([]byte, jobs.DefaultChunkSize)}
	out, err := s.constructOwned(messages.Base{ID: ids[0], Type: messages.JOBS, Payload: []jobs.Job{{Type: jobs.TRANSFER, Payload: frame}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[1:] {
		child := messages.Delegate{Agent: ids[0], Payload: out.Data, FileTransfer: true}
		child.Own(out.Reservation)
		out, err = s.constructOwned(messages.Base{ID: id, Type: messages.IDLE, Delegates: []messages.Delegate{child}})
		if err != nil {
			t.Fatal(err)
		}
		used, peak := s.budget.Usage()
		if used != int64(cap(out.Data)) || peak > envelope.RetainedLimit || len(out.Data) > int(envelope.MessageLimit) {
			t.Fatal("ownership/bounds", used, peak, len(out.Data))
		}
	}
	// Queueing a response prevents another construction reservation from silently
	// overcommitting this hop. Releasing after Write frees the same owner.
	if _, err = s.budget.Try(envelope.RetainedLimit); err == nil {
		t.Fatal("overcommitted retained response")
	}
	out.Release()
	if used, _ := s.budget.Usage(); used != 0 {
		t.Fatal("leaked encoded storage", used)
	}
}

func TestCollectionKeepsLargeOrdinaryOutputAndPeersSeparate(t *testing.T) {
	s, ids := envelopeService(t)
	for _, child := range ids[1:] {
		if err := s.agentService.Link(ids[0], child); err != nil {
			t.Fatal(err)
		}
	}
	// Authentication replies are opaque and can be large; they must not be drained
	// together, or mixed with a local job, into a file-bearing outer envelope.
	payload := bytes.Repeat([]byte{7}, 5<<20)
	s.delegates.Add(ids[1], payload)
	s.delegates.Add(ids[1], []byte("second"))
	s.delegates.Add(ids[2], []byte("third"))
	if _, err := s.jobService.Add(ids[0], "agentInfo", nil); err != nil {
		t.Fatal(err)
	}
	first, err := s.getBase(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := s.listener.Deconstruct(first.Data, nil)
	first.Release()
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Type != messages.JOBS || len(decoded.Delegates) != 0 {
		t.Fatal("local/peer groups mixed")
	}
	second, err := s.getBase(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = s.listener.Deconstruct(second.Data, nil)
	second.Release()
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Delegates) != 1 || !bytes.Equal(decoded.Delegates[0].Payload, payload) {
		t.Fatal("ordinary output truncated/aggregated")
	}
	third, err := s.getBase(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = s.listener.Deconstruct(third.Data, nil)
	third.Release()
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Delegates) != 1 || string(decoded.Delegates[0].Payload) != "third" {
		t.Fatal("peer rotation starved")
	}
	if string(s.nextQueuedDelegate(ids[1])) != "second" {
		t.Fatal("drained multiple queued frames")
	}
}

func TestDecodedFileRejectsUnaccountedBody(t *testing.T) {
	s, ids := envelopeService(t)
	frame := jobs.Transfer{Protocol: jobs.TransferProtocol, TransferID: uuid.New(), Direction: jobs.Upload, Phase: jobs.TransferAck, TotalSize: 0, ChunkSize: 1024}
	data, err := s.Construct(messages.Base{ID: ids[0], Type: messages.JOBS, Payload: []jobs.Job{{Type: jobs.TRANSFER, Payload: frame}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.handle(ids[0], &envelope.Buffer{Data: data}); err == nil {
		t.Fatal("file accepted without read reservation")
	}
	// HTTP busy is reported before consuming any body, allowing normal retry.
	occupied, _ := budgetFor(ids[0]).Try(envelope.RetainedLimit)
	defer occupied.Release()
	body := bytes.NewReader(data)
	if _, err = s.HandleStream(context.Background(), ids[0], body, int64(len(data))); err == nil {
		t.Fatal("busy request accepted")
	}
	if body.Len() != len(data) {
		t.Fatal("busy request body consumed")
	}
}
