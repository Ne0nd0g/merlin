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
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/Ne0nd0g/merlin/v2/pkg/listeners"
	"github.com/google/uuid"
)

// checkTransferRoute verifies each wrapping hop before admission. All opaque
// child bytes count at a parent, including Gob/TLV overhead on peer transports.
func (s *Server) checkTransferRoute(id uuid.UUID, frame jobs.Transfer) error {
	msg := messages.Base{Type: messages.JOBS, Payload: []jobs.Job{{Type: jobs.TRANSFER, Payload: frame}}}
	input, err := msg.ContentBound(frame.ChunkSize, 0)
	if err != nil {
		return err
	}
	visited := map[uuid.UUID]bool{}
	for {
		if visited[id] {
			return fmt.Errorf("file transfer route contains a peer cycle")
		}
		visited[id] = true
		a, err := s.agentService.Agent(id)
		if err != nil {
			return err
		}
		if a.Build().TransferProtocol != jobs.TransferProtocol {
			return fmt.Errorf("file transfer upgrade required on every peer routing hop")
		}
		listener, err := s.ls.Listener(a.Listener())
		if err != nil {
			return fmt.Errorf("file transfer listener configuration unavailable: %w", err)
		}
		names := make([]string, 0, len(listener.Transformers()))
		for _, t := range listener.Transformers() {
			names = append(names, t.String())
		}
		peer := listener.Protocol() != listeners.HTTP
		bounds, err := envelope.Bound(input+int64(a.Padding()), names, peer)
		if err != nil {
			return err
		}
		if _, err = envelope.DecodeSize(bounds.Encoded); err != nil {
			return err
		}
		var parent uuid.UUID
		for _, candidate := range s.agentService.Agents() {
			for _, child := range candidate.Links() {
				if child == id {
					if parent != uuid.Nil && parent != candidate.ID() {
						return fmt.Errorf("file transfer route has ambiguous parents")
					}
					parent = candidate.ID()
				}
			}
		}
		if parent == uuid.Nil {
			if peer {
				return fmt.Errorf("file transfer peer route has no connected parent")
			}
			return nil
		}
		// The next content bound includes the complete retained child. Bound's
		// Scratch already includes its input; do not count that same buffer twice.
		input = bounds.Encoded + 16384
		id = parent
	}
}
