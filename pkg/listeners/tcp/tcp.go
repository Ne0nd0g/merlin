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

// Package tcp contains the structures and interface for peer-to-peer communications through a TCP bind listener used for Agent communications
// TCP listener's do not have a server because the Merlin Server does not send/receive messages. They are sent through
// peer-to-peer communications
package tcp

import (
	// Standard
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"

	// 3rd Party
	"github.com/google/uuid"

	// Merlin Message
	"github.com/Ne0nd0g/merlin-message"

	// Merlin
	"github.com/Ne0nd0g/merlin/v2/pkg/authenticators"
	"github.com/Ne0nd0g/merlin/v2/pkg/authenticators/none"
	"github.com/Ne0nd0g/merlin/v2/pkg/authenticators/opaque"
	"github.com/Ne0nd0g/merlin/v2/pkg/listeners"
	"github.com/Ne0nd0g/merlin/v2/pkg/logging"
	"github.com/Ne0nd0g/merlin/v2/pkg/servers"
	"github.com/Ne0nd0g/merlin/v2/pkg/services/agent"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encoders/base64"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encoders/gob"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encoders/hex"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encrypters/aes"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encrypters/jwe"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encrypters/rc4"
	"github.com/Ne0nd0g/merlin/v2/pkg/transformer/encrypters/xor"
)

// Listener is an aggregate structure that implements the Listener interface
type Listener struct {
	state        *atomic.Int32                // Shared by repository copies; 0 created, 1 running, 2 stopped.
	id           uuid.UUID                    // id is the Listener's unique identifier
	auth         authenticators.Authenticator // auth is the process or method to authenticate Agents
	transformers []transformer.Transformer    // transformers is a list of transformers to encode and encrypt Agent messages
	description  string                       // description of the listener
	name         string                       // name of the listener
	options      map[string]string            // options is a map of the listener's configurable options used with NewTCPListener function
	psk          []byte                       // psk is the Listener's Pre-Shared Key used for initial message encryption until the Agent is authenticated
	iface        string                       // iface is the interface generated tcp-bind Agents will listen on; used when compiling TCP Agents
	port         int                          // port is the generated tcp-bind agent will listen on; used when compiling TCP Agents
	agentService *agent.Service               // agentService is used to interact with Agents
}

// NewTCPListener is a factory that creates and returns a Listener aggregate that implements the Listener interface
func NewTCPListener(options map[string]string) (listener Listener, err error) {
	listener.state = &atomic.Int32{}
	// Create and set the listener's ID
	id, ok := options["ID"]
	if ok {
		if id != "" {
			listener.id, err = uuid.Parse(id)
			if err != nil {
				return listener, fmt.Errorf("invalid ID: %w", err)
			}
		} else {
			listener.id = uuid.New()
		}
	} else {
		listener.id = uuid.New()
	}

	// Ensure a listener name was provided
	listener.name = options["Name"]
	if listener.name == "" {
		return listener, fmt.Errorf("a listener name must be provided")
	}

	// Set the description
	if _, ok := options["Description"]; ok {
		listener.description = options["Description"]
	}

	// Set the PSK
	if _, ok := options["PSK"]; ok {
		psk := sha256.Sum256([]byte(options["PSK"]))
		listener.psk = psk[:]
	}

	// Set the Interface
	if options["Interface"] == "" {
		err = fmt.Errorf("a network interface address must be provided")
		return
	}
	ip := net.ParseIP(options["Interface"])
	if ip == nil {
		err = fmt.Errorf("%s is not a valid network interface", options["Interface"])
		return
	}
	listener.iface = options["Interface"]

	// Set the port
	if options["Port"] == "" {
		err = fmt.Errorf("a network interface port must be provided")
		return
	}
	listener.port, err = strconv.Atoi(options["Port"])
	if err != nil {
		err = fmt.Errorf("there was an error converting the port number to an integer: %s", err.Error())
		return
	}

	// Set the Transforms
	if _, ok := options["Transforms"]; ok {
		transforms := strings.Split(options["Transforms"], ",")
		for _, transform := range transforms {
			var t transformer.Transformer
			switch strings.ToLower(transform) {
			case "aes":
				t = aes.NewEncrypter()
			case "base64-byte":
				t = base64.NewEncoder(base64.BYTE)
			case "base64-string":
				t = base64.NewEncoder(base64.STRING)
			case "hex-byte":
				t = hex.NewEncoder(hex.BYTE)
			case "hex-string":
				t = hex.NewEncoder(hex.STRING)
			case "gob-base":
				t = gob.NewEncoder(gob.BASE)
			case "gob-string":
				t = gob.NewEncoder(gob.STRING)
			case "jwe":
				t = jwe.NewEncrypter()
			case "rc4":
				t = rc4.NewEncrypter()
			case "xor":
				t = xor.NewEncrypter()
			default:
				err = fmt.Errorf("pkg/listeners/tcp.NewTCPListener(): unhandled transform type: %s", transform)
			}
			if err != nil {
				return
			}
			listener.transformers = append(listener.transformers, t)
		}
	}

	// Add the (optional) authenticator
	if _, ok := options["Authenticator"]; ok {
		switch strings.ToLower(options["Authenticator"]) {
		case "opaque":
			listener.auth, err = opaque.NewAuthenticator()
			if err != nil {
				return listener, fmt.Errorf("pkg/listeners/tcp.NewTCPListener(): there was an error getting the authenticator: %s", err)
			}
		default:
			listener.auth = none.NewAuthenticator()
		}
	}

	// Store the passed in options for later
	listener.options = options

	// Add the agent service
	listener.agentService = agent.NewAgentService()

	return listener, nil
}

// DefaultOptions returns a map of configurable listener options that will subsequently be passed to the NewTCPListener function
func DefaultOptions() map[string]string {
	options := make(map[string]string)
	options["ID"] = ""
	options["Name"] = "My TCP Listener"
	options["Description"] = "Default TCP Listener"
	options["Interface"] = "127.0.0.1"
	options["Port"] = "7777"
	options["PSK"] = "merlin"
	options["Transforms"] = "jwe,gob-base"
	options["Protocol"] = "TCP"
	options["Authenticator"] = "OPAQUE"
	return options
}

// Addr returns the network interface and port the peer-to-peer Agent is using
func (l *Listener) Addr() string {
	return fmt.Sprintf("%s:%d", l.iface, l.port)
}

// Authenticate takes data coming into the listener from an agent and passes it to the listener's configured
// authenticator to authenticate the agent. Once an agent is authenticated, this function will no longer be used.
func (l *Listener) Authenticate(id uuid.UUID, data interface{}) (messages.Base, error) {
	auth := l.auth
	return auth.Authenticate(id, data)
}

// Authenticator returns the authenticator the listener is configured to use
func (l *Listener) Authenticator() authenticators.Authenticator {
	return l.auth
}

// ConfiguredOptions returns the server's current configuration for options that can be set by the user
func (l *Listener) ConfiguredOptions() (options map[string]string) {
	options = make(map[string]string)
	options["ID"] = l.id.String()
	options["Protocol"] = "TCP"
	options["Name"] = l.name
	options["Description"] = l.description
	options["Authenticator"] = l.auth.String()
	transforms := make([]string, 0, len(l.transformers))
	for _, transform := range l.transformers {
		transforms = append(transforms, fmt.Sprint(transform))
	}
	options["Transforms"] = strings.Join(transforms, ",")
	options["PSK"] = l.options["PSK"]
	options["Interface"] = l.iface
	options["Port"] = fmt.Sprintf("%d", l.port)
	return options
}

// Construct takes in a messages.Base structure that is ready to be sent to an agent and runs all the data transforms
// on it to encode and encrypt it. If an empty key is passed in, then the listener's interface encryption key will be used.
func (l *Listener) Construct(msg messages.Base, key []byte) (data []byte, err error) {
	slog.Log(context.Background(), logging.LevelTrace, "entering into function", "msg", msg, "key", key)

	if len(key) == 0 {
		key = l.psk
	}

	for i := len(l.transformers); i > 0; i-- {

		if i == len(l.transformers) {
			//fmt.Printf("TCP construct transformer %T: %+v\n", l.transformers[i-1], l.transformers[i-1])
			// First call should always take a Base message
			data, err = l.transformers[i-1].Construct(msg, key)
		} else {
			//fmt.Printf("TCP construct transformer %T: %+v\n", l.transformers[i-1], l.transformers[i-1])
			data, err = l.transformers[i-1].Construct(data, key)
		}
		if err != nil {
			return nil, fmt.Errorf("pkg/listeners.Construct(): there was an error calling the transformer construct function: %s", err)
		}
	}
	// Prepend agent UUID bytes so outside functions can determine the ID
	//data = append(msg.ID.Bytes(), data...)
	//fmt.Printf("Returning data(%d) and error: %v\n", len(data), err)
	return
}

// Deconstruct takes in data that an agent sent to the listener and runs all the listener's transforms on it until
// a messages.Base structure is returned. The key is used for decryption transforms. If an empty key is passed in, then
// the listener's interface encryption key will be used.
func (l *Listener) Deconstruct(data, key []byte) (messages.Base, error) {
	slog.Debug(fmt.Sprintf("pkg/listeners/tcp.Deconstruct(): entering into function with Data length %d and key: %x", len(data), key))
	//fmt.Printf("pkg/listeners/tcp.Deconstruct(): entering into function with Data length %d and key: %x\n", len(data), key)

	// Get the listener's interface encryption key
	if len(key) == 0 {
		key = l.psk
	}

	for _, transform := range l.transformers {
		//fmt.Printf("TCP deconstruct transformer %T: %+v\n", transform, transform)
		ret, err := transform.Deconstruct(data, key)
		if err != nil {
			return messages.Base{}, err
		}
		switch ret := ret.(type) {
		case []uint8:
			data = ret
		case string:
			data = []byte(ret) // Probably not what I should be doing
		case messages.Base:
			//fmt.Printf("pkg/listeners/tcp.Deconstruct(): returning Base message: %+v\n", ret)
			return ret, nil
		default:
			return messages.Base{}, fmt.Errorf("pkg/listeners.Deconstruct(): unhandled data type for Deconstruct(): %T", ret)
		}
	}
	return messages.Base{}, fmt.Errorf("pkg/listeners/tcp.Deconstruct(): unable to transform data into messages.Base structure")

}

// Description returns the listener's description
func (l *Listener) Description() string {
	return l.description
}

// ID returns the listener's unique identifier
func (l *Listener) ID() uuid.UUID {
	return l.id
}

// Name returns the listener's name
func (l *Listener) Name() string {
	return l.name
}

// Options returns the original map of options passed into the NewTCPListener function
func (l *Listener) Options() map[string]string {
	return l.options
}

// Protocol returns a constant from the listeners package that represents the protocol type of this listener
func (l *Listener) Protocol() int {
	return listeners.TCP
}

// PSK returns the listener's pre-shared key used for encrypting & decrypting agent messages
func (l *Listener) PSK() string {
	return string(l.psk)
}

// Server is not used by TCP listeners because the Merlin Server itself does not listen for or send Agent messages.
// TCP listeners are used for peer-to-peer communications that come in from other listeners like the HTTP listener.
// This functions returns nil because it is not used but required to implement the interface.
func (l *Listener) Server() *servers.ServerInterface {
	return nil
}

// String returns the listener's name
func (l *Listener) String() string {
	return l.name
}

// SetOption sets the value for a configurable option on the Listener
func (l *Listener) SetOption(option string, value string) error {
	var err error
	var key string
	switch strings.ToLower(option) {
	case "authenticator":
		switch strings.ToLower(value) {
		case "opaque":
			l.auth, err = opaque.NewAuthenticator()
			if err != nil {
				return fmt.Errorf("pkg/listeners/tcp.SetOptions(): there was an error getting the authenticator: %s", err)
			}
		default:
			l.auth = none.NewAuthenticator()
		}
		key = "Authenticator"
	case "description":
		l.description = value
		key = "Description"
	case "interface":
		ip := net.ParseIP(value)
		if ip == nil {
			return fmt.Errorf("pkg/listeners/tcp.SetOptions(): %s is not a valid network interface", value)
		}
		l.iface = value
		key = "Interface"
	case "name":
		l.name = value
		key = "Name"
	case "port":
		l.port, err = strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("pkg/listeners/tcp.SetOptions(): there was an error converting the port number to an integer: %s", err.Error())
		}
		key = "Port"
	case "psk":
		psk := sha256.Sum256([]byte(value))
		l.psk = psk[:]
		key = "PSK"
	case "transforms":
		var tl []transformer.Transformer
		transforms := strings.Split(value, ",")
		for _, transform := range transforms {
			var t transformer.Transformer
			switch strings.ToLower(transform) {
			case "aes":
				t = aes.NewEncrypter()
			case "base64-byte":
				t = base64.NewEncoder(base64.BYTE)
			case "base64-string":
				t = base64.NewEncoder(base64.STRING)
			case "hex-byte":
				t = hex.NewEncoder(hex.BYTE)
			case "hex-string":
				t = hex.NewEncoder(hex.STRING)
			case "gob-base":
				t = gob.NewEncoder(gob.BASE)
			case "gob-string":
				t = gob.NewEncoder(gob.STRING)
			case "jwe":
				t = jwe.NewEncrypter()
			case "rc4":
				t = rc4.NewEncrypter()
			case "xor":
				t = xor.NewEncrypter()
			default:
				return fmt.Errorf("pkg/listeners/tcp.SetOption(): unhandled transform type: %s", transform)
			}
			tl = append(tl, t)
		}
		l.transformers = tl
		key = "Transforms"
	default:
		return fmt.Errorf("pkg/listeners/tcp.SetOptions(): unhandled option %s", option)
	}
	// Update the option map
	_, ok := l.options[key]
	if !ok {
		return fmt.Errorf("pkg/listeners/tcp.SetOptions(): invalid options map key: \"%s\"", key)
	}
	l.options[key] = value
	return nil
}

// Status returns the peer listener's desired lifecycle state.
func (l *Listener) Status() string {
	if l.state == nil {
		return "Created"
	}
	switch l.state.Load() {
	case 1:
		return "Running"
	case 2:
		return "Stopped"
	default:
		return "Created"
	}
}

// SetRunning records the peer listener's desired state without opening a socket.
func (l *Listener) SetRunning(running bool) {
	if running {
		l.state.Store(1)
	} else {
		l.state.Store(2)
	}
}

// Transformers returns a list of transforms the lister is configured to use
func (l *Listener) Transformers() []transformer.Transformer {
	return l.transformers
}
