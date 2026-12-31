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

package main

import (
	// Standard
	"flag"
	"fmt"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"log"

	// Internal
	merlin "github.com/Ne0nd0g/merlin/v2/pkg"
	"github.com/Ne0nd0g/merlin/v2/pkg/config"
	"github.com/Ne0nd0g/merlin/v2/pkg/logging"
	"github.com/Ne0nd0g/merlin/v2/pkg/modules/sharpgen"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/listeners"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/rpc"
)

func main() {
	defaults := config.DefaultServerSettings()
	chunkSize := flag.Int64("file-transfer-chunk-size", defaults.FileTransferChunkSize, "Default raw bytes per file-transfer chunk (1024 through 1048576)")
	addr := flag.String("addr", defaults.Addr, "The address to listen on for client connections")
	password := flag.String("password", defaults.Password, "the password to for CLI RPC clients to connect to this server")
	secure := flag.Bool("secure", defaults.Secure, "Require client TLS certificate verification")
	tlsKey := flag.String("tlsKey", defaults.TLSKey, "TLS private key file path")
	tlsCert := flag.String("tlsCert", defaults.TLSCert, "TLS certificate file path")
	tlsCA := flag.String("tlsCA", defaults.TLSCA, "TLS Certificate Authority file path to verify client certificates")
	debug := flag.Bool("debug", defaults.Debug, "Enable debug logging")
	trace := flag.Bool("trace", defaults.Trace, "Enable trace logging")
	extra := flag.Bool("extra", defaults.Extra, "Enable extra debug logging")
	dotnetBin := flag.String("dotnetBin", defaults.DotNetBin, "File path to the 'dotnet' executable used by the SharpGen module; defaults to 'dotnet' resolved from the server's PATH")
	configPath := flag.String("config", "", "Read and automatically save server and listener configuration at this path")
	tokenStore := flag.String("token-store", "data/operator-tokens.json", "Protected local store for operator-issued automation tokens")
	mcpAddr := flag.String("mcp-addr", "", "Optional loopback address for the built-in MCP control endpoint")
	v := flag.Bool("version", false, "Print the version number and exit")
	flag.Parse()

	if *v {
		fmt.Printf("Merlin Version: %s, Build: %s\n", merlin.Version, merlin.Build)
		return
	}

	settings := defaults
	document := config.NewDocument(defaults)
	configExists := false
	if *configPath != "" {
		defaultsService := listeners.NewListenerService()
		var err error
		document, configExists, err = config.Load(*configPath, defaults, defaultsService.DefaultOptions)
		if err != nil {
			log.Fatal(err)
		}
		settings = document.Server
	}
	// Only flags the operator supplied override the configuration file. A later save
	// records these effective values, without making dotnetBin mutable over RPC.
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "file-transfer-chunk-size":
			settings.FileTransferChunkSize = *chunkSize
		case "addr":
			settings.Addr = *addr
		case "password":
			settings.Password = *password
		case "secure":
			settings.Secure = *secure
		case "tlsKey":
			settings.TLSKey = *tlsKey
		case "tlsCert":
			settings.TLSCert = *tlsCert
		case "tlsCA":
			settings.TLSCA = *tlsCA
		case "debug":
			settings.Debug = *debug
		case "trace":
			settings.Trace = *trace
		case "extra":
			settings.Extra = *extra
		case "dotnetBin":
			settings.DotNetBin = *dotnetBin
		}
	})

	if err := jobs.ValidateChunkSize(settings.FileTransferChunkSize); err != nil {
		log.Fatal(err)
	}

	// Configure the SharpGen module's dotnet executable path. This is a server-launch setting only;
	// it is deliberately not exposed as a gRPC/operator option (GHSA-gmq6-43v4-9vrv).
	sharpgen.SetDotNetBin(settings.DotNetBin)

	// Set the logging level
	if settings.Extra {
		logging.SetLevel(logging.LevelExtraDebug)
	} else if settings.Trace {
		logging.SetLevel(logging.LevelTrace)
	} else if settings.Debug {
		logging.SetLevel(logging.LevelDebug)
	}

	// Get the RPC service
	service, err := rpc.NewRPCService(settings.Password, settings.Secure, settings.TLSCert, settings.TLSKey, settings.TLSCA)
	if err != nil {
		log.Fatal(err)
	}
	service.SetFileTransferChunkSize(settings.FileTransferChunkSize)
	if err = service.ConfigureAutomation(*tokenStore, *mcpAddr); err != nil {
		log.Fatal(err)
	}
	if *configPath != "" {
		if err = service.Configure(*configPath, document, settings, configExists); err != nil {
			log.Fatal(err)
		}
	}
	err = service.Run(settings.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Exiting without error")
}
