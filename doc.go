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

// Package gows implements the WebSocket protocol defined in RFC 6455,
// including the permessage-deflate compression extension defined in
// RFC 7692, using only the standard library.
//
// [Dial] connects to a WebSocket server. [Upgrade] accepts a connection
// from a listener; [UpgradeHTTP] accepts a request in an HTTP handler.
// All three return a [Conn] and a [Handshake] on success. The Conn reads
// any bytes buffered past the handshake first and uses the negotiated
// compression settings. These take precedence over caller options, and
// the returned [Handshake.Buffered] is nil. Use [Dialer] or [Upgrader]
// to configure the handshake, for example to negotiate a subprotocol.
// [Dialer.HTTPClient] sends the handshake through a caller's [net/http.Client].
// The dial context bounds the handshake only. On an HTTP refusal, inspect
// [UnexpectedStatusError] for the status, headers, and, with a positive
// [Dialer.MaxErrorBodyBytes], the start of the response body.
//
// For a handshake without constructing a Conn, use [Dialer.DialNetConn],
// [Upgrader.Handshake], or [Upgrader.UpgradeHTTPNetConn]. To start framing
// messages on the upgraded transport, pass [WithHandshake] to [NewClientConn]
// or [NewServerConn]. To inspect the transport of an existing Conn, use
// [Conn.NetConn]; do not read, write, or close that transport directly.
//
// Use [Conn.ReadMessage] and [Conn.WriteMessage] for whole messages or
// [Conn.NextReader] and [Conn.NextWriter] for streams. One goroutine owns
// the read side; any number may write. [Conn.Serve] calls a handler for each
// message and flushes replies queued with [Conn.WriteMessageBuffered]. Use
// [Conn.WritePreparedMessage] to broadcast the same [PreparedMessage] on
// multiple server connections. A transport write failure not interrupted by
// a local close ends the connection; later data writes return the same error,
// which matches both the cause and [net.ErrClosed]. To work with individual
// frames instead, use [Conn.ReadFrame] and [Conn.WriteFrame]; frame and
// message methods cannot be mixed on the same Conn.
//
// In message mode, call [Conn.Close] on the reading goroutine or after it
// has returned. Its context deadline (or [WithCloseTimeout] if none is set)
// bounds the Close-frame write and the wait for the peer's reply. While
// another goroutine reads, use [Conn.WriteClose] to send the frame and let
// the reader consume the reply. In either message or frame mode, any goroutine
// may call [Conn.CloseNow] to close the transport without the handshake.
// [Conn.ReadMessageContext] and [Conn.WriteMessageContext] close the transport
// if their context ends during the call.
//
// Set EnableCompression on [Upgrader] and [Dialer] to negotiate
// permessage-deflate. [SetDeflateBackend] selects the compressor; the default
// uses compress/flate, and the separate flatekp module provides a
// klauspost/compress backend. [NewPreparedMessage] uses the backend active
// at construction; changing the backend does not rebuild existing messages.
//
// The implementation targets strict RFC conformance (validated against
// the full Autobahn|Testsuite matrix in both directions) and high
// throughput: frame masking and UTF-8 validation dispatch to SIMD
// kernels at runtime, reads are allocation-free steady-state, and the
// handshake path can operate zero-copy.
package gows
