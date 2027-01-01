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
	"context"
	"fmt"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"github.com/google/uuid"
	"io"
	"sync"
)

// maxRawBody preserves ordinary multi-megabyte results while placing a finite
// ceiling on the legacy unreserved path. File envelopes retain their lower cap.
const maxRawBody int64 = 64 << 20

// ordinaryBodySlots bound concurrent legacy decoders whose bodies cannot use
// the file-envelope reservation ledger. Busy requests retry before any read.
var ordinaryBodySlots = make(chan struct{}, 4)

// hopBudgets share a ledger across concurrent requests from one physical Agent.
// Entries hold counters only; no file data survives a request in this map.
var hopBudgets sync.Map

func budgetFor(id uuid.UUID) *envelope.Budget {
	value, _ := hopBudgets.LoadOrStore(id, &envelope.Budget{})
	return value.(*envelope.Budget)
}

// HandleStream owns request decoding and the response until the HTTP writer completes.
// Backpressure returns before allocation; the normal Agent scheduler retries.
func (s *Service) HandleStream(ctx context.Context, id uuid.UUID, body io.Reader, length int64) (*envelope.Buffer, error) {
	scoped := *s
	scoped.legacyAPI = false
	scoped.budget = budgetFor(id)
	if length < -1 || length > maxRawBody {
		return nil, fmt.Errorf("raw request body exceeds the %d-byte limit", maxRawBody)
	}
	if _, err := envelope.DecodeSize(length); err != nil {
		select {
		case ordinaryBodySlots <- struct{}{}:
			defer func() { <-ordinaryBodySlots }()
		default:
			return nil, envelope.ErrBusy
		}
	}
	input, err := envelope.ReadBody(ctx, scoped.budget, io.LimitReader(body, maxRawBody+1), length)
	if err != nil {
		return nil, err
	}
	if int64(len(input.Data)) > maxRawBody {
		input.Release()
		return nil, fmt.Errorf("raw request body exceeds the %d-byte limit", maxRawBody)
	}
	return scoped.handle(id, input)
}

// handleDelegate keeps the opaque input owned while reserving decoder copies.
func (s *Service) handleDelegate(d *messages.Delegate) (*envelope.Buffer, error) {
	input := &envelope.Buffer{Data: d.Payload, File: d.FileBearing(), Reservation: d.TakeOwnership()}
	d.Payload = nil
	if input.File || input.Reservation != nil {
		size, err := envelope.DecodeSize(int64(len(input.Data)))
		if err != nil {
			input.Release()
			return nil, err
		}
		needed := size - input.Reservation.Size()
		if needed > 0 {
			extra, err := s.budget.Try(needed)
			if err != nil {
				input.Release()
				return nil, err
			}
			if input.Reservation == nil {
				input.Reservation = extra
			} else {
				if err = extra.MoveTo(input.Reservation, needed); err != nil {
					extra.Release()
					input.Release()
					return nil, err
				}
				extra.Release()
			}
		}
	}
	return s.handle(d.Agent, input)
}

// constructOwned reserves before transforms and releases child inputs after they
// have been copied into the parent envelope. Only final encoded capacity remains.
func (s *Service) constructOwned(msg messages.Base) (*envelope.Buffer, error) {
	defer msg.Release()
	result := &envelope.Buffer{File: msg.FileBearing()}
	var bound envelope.Sizes
	if result.File {
		a, err := s.agentService.Agent(msg.ID)
		if err != nil {
			return nil, err
		}
		l, err := listener(a.Listener())
		if err != nil {
			return nil, err
		}
		padding := a.Padding()
		if padding < 4096 {
			padding = 4096
		}
		content, err := msg.ContentBound(0, padding)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(l.Transformers()))
		for _, t := range l.Transformers() {
			names = append(names, t.String())
		}
		bound, err = envelope.Bound(content, names, false)
		if err != nil {
			return nil, err
		}
		if _, err = envelope.DecodeSize(bound.Encoded); err != nil {
			return nil, err
		}
		if s.budget == nil {
			s.budget = budgetFor(msg.ID)
		}
		needed := bound.Scratch - msg.ReservedBytes()
		if needed < 0 {
			needed = 0
		}
		if s.working != nil {
			result.Reservation = s.working
			s.working = nil
		} else {
			result.Reservation, err = s.budget.Try(needed)
		}
		if err != nil {
			return nil, err
		}
	}
	var err error
	result.Data, err = s.Construct(msg)
	if err != nil {
		result.Release()
		return nil, err
	}
	if result.File {
		if int64(len(result.Data)) > bound.Encoded {
			result.Release()
			return nil, fmt.Errorf("file output exceeded reservation")
		}
		if err = msg.SettleEncoding(result.Reservation, int64(cap(result.Data))); err != nil {
			result.Release()
			return nil, err
		}
	}
	return result, nil
}

// Handle preserves the byte-slice API for authentication and ordinary messages.
// Deprecated: use HandleStream for accounted file input/output ownership. File
// phases are rejected or deferred here rather than escaping their byte budget.
func (s *Service) Handle(id uuid.UUID, data []byte) ([]byte, error) {
	scoped := *s
	scoped.legacyAPI = true
	scoped.budget = budgetFor(id)
	response, err := scoped.handle(id, &envelope.Buffer{Data: data})
	if err != nil || response == nil {
		return nil, err
	}
	if response.File {
		response.Release()
		return nil, fmt.Errorf("file transfer upgrade required: use HandleStream")
	}
	return response.Data, nil
}

// nextQueuedDelegate uses bounded retrieval where supported while retaining the
// existing public repository interface for ordinary authentication integrations.
func (s *Service) nextQueuedDelegate(id uuid.UUID) []byte {
	if one, ok := s.delegates.(interface{ GetOne(uuid.UUID) []byte }); ok {
		return one.GetOne(id)
	}
	queued := s.delegates.Get(id)
	if len(queued) == 0 {
		return nil
	}
	for _, data := range queued[1:] {
		s.delegates.Add(id, data)
	}
	return queued[0]
}
