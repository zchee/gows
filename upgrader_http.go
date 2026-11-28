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

package gows

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"

	"github.com/zchee/gows/internal/extension"
	"github.com/zchee/gows/internal/httpx"
)

// UpgradeHTTP is [Upgrader.UpgradeHTTP] with a zero-value Upgrader.
func UpgradeHTTP(w http.ResponseWriter, r *http.Request, opts ...ConnOption) (*Conn, Handshake, error) {
	var u Upgrader
	return u.UpgradeHTTP(w, r, opts...)
}

// UpgradeHTTP upgrades a request from a net/http handler and returns a server
// [Conn] that owns the hijacked connection. Negotiated compression settings
// and bytes net/http buffered past the request take precedence over opts.
// The Conn consumes those bytes, so [Handshake.Buffered] is nil.
//
// On failure, UpgradeHTTP returns a nil Conn. [ErrInvalidWindowBits] leaves
// w untouched. A rejected request is answered with [http.Error]; a failed
// hijack is answered with status 500. If writing the 101 fails after hijacking,
// UpgradeHTTP closes the hijacked connection and returns the write error.
func (u *Upgrader) UpgradeHTTP(w http.ResponseWriter, r *http.Request, opts ...ConnOption) (*Conn, Handshake, error) {
	nc, hs, err := u.UpgradeHTTPNetConn(w, r)
	if err != nil {
		return nil, hs, err
	}
	c := newConnFromHandshake(nc, false, &hs, opts)
	hs.Buffered = nil
	return c, hs, nil
}

// UpgradeHTTPNetConn performs the server side of a WebSocket opening
// handshake (RFC 6455 §4.2) from within a net/http handler and returns
// the hijacked [net.Conn], for callers that need to sit behind the rest
// of net/http's routing, middleware, and TLS handling while owning the
// raw transport directly (see [Upgrader.Handshake] for handshaking on a
// [net.Conn] without net/http).
//
// Unlike [Upgrader.Handshake], UpgradeHTTPNetConn validates the request
// using the already-parsed r.Method, r.Header, and r.URL, which
// necessarily allocates (e.g. converting header values to []byte for
// reuse with the internal/httpx helpers); this is the accepted cost of
// interoperating with net/http. [Upgrader.MaxHeaderBytes] and
// [Upgrader.RawPath] have no effect here: header block size is already
// bounded by net/http's own http.Server.MaxHeaderBytes, and
// [Handshake.Path] and [Handshake.Query] always come from the
// already-allocated r.URL.
//
// UpgradeHTTPNetConn hijacks the connection via
// [http.ResponseController.Hijack]. On failure, [ErrInvalidWindowBits]
// returns without touching w; a rejected request is answered with
// [http.Error] (or 500 for invalid [Upgrader.ForwardResponseHeaders]);
// a hijack failure (such as on HTTP/2) is answered with 500; and after
// hijacking, a failed 101 write closes the hijacked connection and
// returns the error. On success, any bytes net/http had already buffered
// past the request headers are copied out and returned as
// [Handshake.Buffered] (nil when there were none); build a server [Conn]
// on top of the returned [net.Conn] with [NewServerConn] and
// [WithHandshake].
func (u *Upgrader) UpgradeHTTPNetConn(w http.ResponseWriter, r *http.Request) (net.Conn, Handshake, error) {
	if err := u.validateClientWindowBits(); err != nil {
		return nil, Handshake{}, err
	}
	if r.Method != http.MethodGet {
		http.Error(w, "gows: method is not GET", http.StatusBadRequest)
		return nil, Handshake{}, ErrNotUpgrade
	}
	if !httpx.ContainsToken([]byte(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "gows: Upgrade header does not contain \"websocket\"", http.StatusBadRequest)
		return nil, Handshake{}, ErrNotUpgrade
	}
	if !httpx.ContainsToken([]byte(r.Header.Get("Connection")), "upgrade") {
		http.Error(w, "gows: Connection header does not contain \"upgrade\"", http.StatusBadRequest)
		return nil, Handshake{}, ErrNotConnectionUpgrade
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "gows: Sec-WebSocket-Version is not 13", http.StatusUpgradeRequired)
		return nil, Handshake{}, ErrUnsupportedVersion
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if len(key) != 24 {
		http.Error(w, "gows: missing or invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, Handshake{}, ErrMissingKey
	}
	if u.OriginCheck != nil {
		var origin []byte
		if v := r.Header.Get("Origin"); v != "" {
			origin = []byte(v)
		}
		if !u.OriginCheck(origin) {
			http.Error(w, "gows: Origin rejected", http.StatusForbidden)
			return nil, Handshake{}, ErrOriginRejected
		}
	}

	selected := ""
	if clientProtocols := r.Header.Get("Sec-WebSocket-Protocol"); len(u.Subprotocols) > 0 && clientProtocols != "" {
		selected = negotiateSubprotocol(u.Subprotocols, []byte(clientProtocols))
	}

	var deflateParams extension.DeflateParams
	var clientWindowBitsHint int
	var deflateOK bool
	if u.EnableCompression {
		if extValue := r.Header.Get("Sec-WebSocket-Extensions"); extValue != "" {
			deflateParams, clientWindowBitsHint, deflateOK = negotiateDeflateWithHint([]byte(extValue), u.deflateNegotiatePolicy())
		}
	}

	var responseHeaders http.Header
	if u.ForwardResponseHeaders {
		responseHeaders = w.Header().Clone()
		if err := validateExtraHeaders(responseHeaders); err != nil {
			// The rejection answers the request itself, so a caller that
			// just returns on error does not leave net/http to send an
			// implicit 200. Only the headers the validator refuses are
			// removed first: net/http would echo a reserved header such as
			// a non-identity Transfer-Encoding next to its own framing and
			// make the 500 unparseable, while the handler's other headers
			// (e.g. CORS set by middleware) still belong on the reply.
			pending := w.Header()
			for name, values := range pending {
				if !httpx.IsToken(name) || reservedHeaderName(name) || slices.ContainsFunc(values, func(v string) bool { return !validHeaderValue(v) }) {
					deleteHeaderFold(pending, name)
				}
			}
			http.Error(w, "gows: invalid pending response headers", http.StatusInternalServerError)
			return nil, Handshake{}, err
		}
	}

	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "gows: hijack: "+err.Error(), http.StatusInternalServerError)
		return nil, Handshake{}, fmt.Errorf("gows: hijack: %w", err)
	}

	var buffered []byte
	if n := brw.Reader.Buffered(); n > 0 {
		peeked, _ := brw.Reader.Peek(n) // Peek(Buffered()) always succeeds.
		buffered = append([]byte(nil), peeked...)
	}

	resp := appendSwitchingProtocolsResponse(make([]byte, 0, 160+len(selected)), []byte(key), selected, deflateParams, deflateOK)
	if len(responseHeaders) != 0 {
		resp = appendExtraHeaders(resp[:len(resp)-2], responseHeaders)
		resp = append(resp, '\r', '\n')
	}
	written, werr := conn.Write(resp)
	if werr == nil && written != len(resp) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		conn.Close()
		return nil, Handshake{}, werr
	}

	hs := Handshake{
		Path:        r.URL.Path,
		Query:       r.URL.RawQuery,
		Subprotocol: selected,
		Buffered:    buffered,
		Compressed:  deflateOK,
	}
	if deflateOK {
		hs.CompressionParams = compressionParamsFromDeflate(deflateParams)
		if u.TrustClientWindowBitsHint && !deflateParams.HasClientMaxWindowBits() {
			hs.CompressionParams.ClientMaxWindowBitsHint = clientWindowBitsHint
		}
	}
	return conn, hs, nil
}
