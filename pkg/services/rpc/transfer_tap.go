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
	"context"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
	"strings"
)

func transferUpgradeRequired() error {
	return status.Error(codes.FailedPrecondition, "file transfer upgrade required: use a compatible CLI, server and Agent with the bounded transfer protocol")
}

// transferTap rejects retired unary methods before gRPC receives or decodes their
// payloads. InTapHandle is deliberately isolated here and tested against the
// pinned gRPC implementation. Other methods keep their existing interceptors.
func (s *Service) transferTap(ctx context.Context, info *tap.Info) (context.Context, error) {
	if info.FullMethodName != "/rpc.Merlin/Upload" && info.FullMethodName != "/rpc.Merlin/Download" {
		return ctx, nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok || len(md.Get("authorization")) == 0 || strings.Join(md.Get("authorization"), "") != s.password {
		return ctx, status.Error(codes.Unauthenticated, "access denied")
	}
	return ctx, transferUpgradeRequired()
}
