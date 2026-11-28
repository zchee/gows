// Copyright 2026 The gows Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gows_test

import (
	"context"
	"net"
	"net/http"

	"github.com/zchee/gows"
)

var (
	_ func(*gows.Conn, context.Context, gows.CloseCode, string) error               = (*gows.Conn).Close
	_ func(*gows.Dialer, context.Context, string) (net.Conn, gows.Handshake, error) = (*gows.Dialer).DialNetConn
	_ func(gows.Handshake) gows.ConnOption                                          = gows.WithHandshake
	_ func(*gows.Conn) net.Conn                                                     = (*gows.Conn).NetConn

	_ func(context.Context, string, ...gows.ConnOption) (*gows.Conn, gows.Handshake, error)               = gows.Dial
	_ func(*gows.Dialer, context.Context, string, ...gows.ConnOption) (*gows.Conn, gows.Handshake, error) = (*gows.Dialer).Dial

	_ func(net.Conn, ...gows.ConnOption) (*gows.Conn, gows.Handshake, error)                                           = gows.Upgrade
	_ func(*gows.Upgrader, net.Conn, ...gows.ConnOption) (*gows.Conn, gows.Handshake, error)                           = (*gows.Upgrader).Upgrade
	_ func(http.ResponseWriter, *http.Request, ...gows.ConnOption) (*gows.Conn, gows.Handshake, error)                 = gows.UpgradeHTTP
	_ func(*gows.Upgrader, http.ResponseWriter, *http.Request, ...gows.ConnOption) (*gows.Conn, gows.Handshake, error) = (*gows.Upgrader).UpgradeHTTP

	_ func(*gows.Upgrader, net.Conn) (gows.Handshake, error)                                     = (*gows.Upgrader).Handshake
	_ func(*gows.Upgrader, http.ResponseWriter, *http.Request) (net.Conn, gows.Handshake, error) = (*gows.Upgrader).UpgradeHTTPNetConn
)
