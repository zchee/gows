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
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zchee/gows"
)

type upgradeWriter struct {
	http.ResponseWriter
	nc net.Conn
	rw *bufio.ReadWriter
}

func (w upgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.nc, w.rw, nil }

func parsedUpgrade(t *testing.T, nc net.Conn) (upgradeWriter, *http.Request) {
	t.Helper()
	rw := bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc))
	r, err := http.ReadRequest(rw.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return upgradeWriter{httptest.NewRecorder(), nc, rw}, r
}

func scriptedUpgrade(t *testing.T, viaHTTP bool, u *gows.Upgrader, nc net.Conn, opts ...gows.ConnOption) (*gows.Conn, gows.Handshake, error) {
	t.Helper()
	if viaHTTP {
		w, r := parsedUpgrade(t, nc)
		return u.UpgradeHTTP(w, r, opts...)
	}
	return u.Upgrade(nc, opts...)
}

func runUpgradePeerText(viaHTTP bool) func(*testing.T, *gows.Upgrader, string) (gows.Handshake, error) {
	return func(t *testing.T, u *gows.Upgrader, req string) (gows.Handshake, error) {
		t.Helper()
		c, hs, err := scriptedUpgrade(t, viaHTTP, u, &fakeConn{readBuf: []byte(req)})
		if c != nil {
			defer c.CloseNow()
		}
		if (c == nil) != (err != nil) {
			t.Fatalf("Upgrade returned conn=%v, err=%v; want a Conn only on success", c, err)
		}
		return hs, err
	}
}

func TestUpgradeDeliversPipelinedFrame(t *testing.T) { testPipelinedUpgrade(t, false) }

func TestUpgradeHTTPDeliversPipelinedFrame(t *testing.T) { testPipelinedUpgrade(t, true) }

func testPipelinedUpgrade(t *testing.T, viaHTTP bool) {
	t.Helper()
	type result struct {
		c   *gows.Conn
		hs  gows.Handshake
		err error
	}
	upgraded := make(chan result, 1)
	var peer net.Conn
	if viaHTTP {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, hs, err := gows.UpgradeHTTP(w, r, gows.WithReadLimit(16))
			upgraded <- result{c, hs, err}
		}))
		defer srv.Close()
		var err error
		peer, err = (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
	} else {
		var server net.Conn
		peer, server = net.Pipe()
		defer server.Close()
		go func() {
			c, hs, err := gows.Upgrade(server, gows.WithReadLimit(16))
			upgraded <- result{c, hs, err}
		}()
	}
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	wire := append([]byte(validUpgradeRequest), maskedClientTextFrame([]byte("pipelined"))...)
	if _, err := peer.Write(wire); err != nil {
		t.Fatal(err)
	}
	if response := readRawHeaderBlock(t, peer); !bytes.HasPrefix(response, []byte("HTTP/1.1 101 ")) {
		t.Fatalf("upgrade response: %q", response)
	}
	var res result
	select {
	case res = <-upgraded:
	case <-time.After(time.Until(deadline)):
		t.Fatal("upgrade did not return after writing the response")
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.c.CloseNow()
	if err := res.c.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if res.hs.Buffered != nil {
		t.Fatalf("returned handshake still has %d buffered bytes", len(res.hs.Buffered))
	}
	op, p, err := res.c.ReadMessage()
	if err != nil || op != gows.OpcodeText || string(p) != "pipelined" {
		t.Fatalf("first ReadMessage = (%v, %q, %v), want pipelined text", op, p, err)
	}
}

func TestUpgradeRawPathReleaseBeforeRead(t *testing.T) {
	wire := append([]byte(validUpgradeRequest), maskedClientTextFrame([]byte("early"))...)
	u := gows.Upgrader{RawPath: true}
	c, hs, err := u.Upgrade(&fakeConn{readBuf: wire})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if string(hs.RawPath()) != "/chat" || string(hs.RawQuery()) != "room=1" {
		t.Errorf("RawPath/RawQuery = %q/%q", hs.RawPath(), hs.RawQuery())
	}
	hs.Release()
	if hs.RawPath() != nil || hs.RawQuery() != nil || hs.Buffered != nil {
		t.Fatal("released handshake retains request or frame bytes")
	}
	op, p, err := c.ReadMessage()
	if err != nil || op != gows.OpcodeText || string(p) != "early" {
		t.Fatalf("first ReadMessage after Release = (%v, %q, %v)", op, p, err)
	}
}

var takeoverRequest = strings.TrimSuffix(validUpgradeRequest, "\r\n") +
	"Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=15; client_max_window_bits=13\r\n" +
	"Sec-WebSocket-Protocol: chat\r\n\r\n"

func TestUpgradeNegotiatedFactsWin(t *testing.T) {
	opts := make([]gows.ConnOption, 5, 8)
	opts[0] = gows.WithHandshake(gows.Handshake{})
	opts[1] = gows.WithCompressionParams(gows.CompressionParams{})
	opts[2] = gows.WithCompression(false)
	opts[3] = gows.WithBuffered(maskedClientTextFrame([]byte("junk")))
	opts[4] = gows.WithReadLimit(4096)
	opts[:6][5] = gows.WithBuffered(maskedClientTextFrame([]byte("sentinel")))
	tests := map[string]struct{ viaHTTP bool }{"Upgrade": {}, "UpgradeHTTP": {viaHTTP: true}}
	t.Run("concurrent upgrades", func(t *testing.T) {
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				nc := &fakeConn{readBuf: []byte(takeoverRequest)}
				u := gows.Upgrader{EnableCompression: true, AllowContextTakeover: true}
				c, _, err := scriptedUpgrade(t, tt.viaHTTP, &u, nc, opts...)
				if err != nil {
					t.Fatal(err)
				}
				defer c.CloseNow()
				msg := bytes.Repeat([]byte("use the shared compression dictionary; "), 40)
				var dict []byte
				for i := range 2 {
					nc.writeBuf = nc.writeBuf[:0]
					if err := c.WriteMessage(gows.OpcodeBinary, msg); err != nil {
						t.Fatal(err)
					}
					h, n, err := gows.DecodeHeader(nc.writeBuf)
					if err != nil || h.Rsv != gows.RSV1 || h.Masked || h.Opcode != gows.OpcodeBinary || h.Length != int64(len(nc.writeBuf)-n) {
						t.Fatalf("outbound frame %d: header=%+v err=%v", i, h, err)
					}
					payload := nc.writeBuf[n:]
					if i == 1 {
						if _, err := inflateDialFrame(payload, nil); err == nil {
							t.Fatal("second outbound frame inflated without the first message's dictionary")
						}
					}
					dict, err = inflateDialFrame(payload, dict)
					if err != nil || !bytes.Equal(dict, msg) {
						t.Fatalf("inflate outbound frame %d: got %d bytes, err=%v", i, len(dict), err)
					}
					// Replay the same dictionary-dependent payload in the client role.
					h.Masked = true
					nc.readBuf = append(gows.AppendHeader(nil, h), payload...)
					nc.readPos = 0
					op, p, err := c.ReadMessage()
					if err != nil || op != gows.OpcodeBinary || !bytes.Equal(p, msg) {
						t.Fatalf("inbound frame %d: opcode=%v len=%d err=%v", i, op, len(p), err)
					}
				}
				nc.readBuf, nc.readPos = maskedClientTextFrame(make([]byte, 5000)), 0
				_, _, err = c.ReadMessage()
				if ce, ok := errors.AsType[*gows.CloseError](err); !ok || !ce.Sent || ce.Code != gows.CloseMessageTooBig {
					t.Fatalf("5000-byte message: got %v, want sent Close 1009", err)
				}
			})
		}
	})
	probe := gows.NewServerConn(&fakeConn{}, opts[:6][5])
	defer probe.CloseNow()
	if _, p, err := probe.ReadMessage(); err != nil || string(p) != "sentinel" {
		t.Fatalf("option in spare capacity overwritten: payload=%q err=%v", p, err)
	}
	for name, tt := range tests {
		t.Run(name+" declines compression", func(t *testing.T) {
			nc := &fakeConn{readBuf: []byte(takeoverRequest)}
			c, _, err := scriptedUpgrade(t, tt.viaHTTP, &gows.Upgrader{}, nc, gows.WithCompression(true))
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			nc.writeBuf = nc.writeBuf[:0]
			msg := bytes.Repeat([]byte("x"), 4096)
			if err := c.WriteMessage(gows.OpcodeText, msg); err != nil {
				t.Fatal(err)
			}
			h, n, err := gows.DecodeHeader(nc.writeBuf)
			if err != nil || h.Rsv != 0 || h.Masked || h.Opcode != gows.OpcodeText || !bytes.Equal(nc.writeBuf[n:], msg) {
				t.Fatalf("wire frame: header=%+v err=%v; want uncompressed text", h, err)
			}
		})
	}
}

func TestUpgradeHandshakeMetadata(t *testing.T) {
	tests := map[string]struct{ viaHTTP bool }{"Upgrade": {}, "UpgradeHTTP": {viaHTTP: true}}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cases := map[string]struct{ binding, hint int }{"binding window": {binding: 12}, "offer hint": {hint: 13}}
			for name, tc := range cases {
				t.Run(name, func(t *testing.T) {
					u := gows.Upgrader{Subprotocols: []string{"chat"}, EnableCompression: true, AllowContextTakeover: true, ClientWindowBits: tc.binding, TrustClientWindowBitsHint: true}
					nc := &fakeConn{readBuf: []byte(takeoverRequest)}
					var low gows.Handshake
					var err error
					if tt.viaHTTP {
						w, r := parsedUpgrade(t, nc)
						_, low, err = u.UpgradeHTTPNetConn(w, r)
					} else {
						low, err = u.Handshake(nc)
					}
					if err != nil {
						t.Fatal(err)
					}
					nc.reset()
					c, hs, err := scriptedUpgrade(t, tt.viaHTTP, &u, nc)
					if err != nil {
						t.Fatal(err)
					}
					defer c.CloseNow()
					want := gows.CompressionParams{ClientContextTakeover: true, ServerContextTakeover: true, ServerMaxWindowBits: 15, ClientMaxWindowBits: tc.binding, ClientMaxWindowBitsHint: tc.hint}
					if hs.Subprotocol != "chat" || !hs.Compressed || hs.CompressionParams != want || hs.Subprotocol != low.Subprotocol || hs.Compressed != low.Compressed || hs.CompressionParams != low.CompressionParams {
						t.Fatalf("handshake metadata: high=%+v low=%+v want chat with params=%+v", hs, low, want)
					}
				})
			}
		})
	}
}

func TestUpgradeFailureOwnership(t *testing.T) {
	tests := map[string]struct {
		u         gows.Upgrader
		req       string
		failWrite bool
		wantErr   error
		status    string
	}{
		"invalid ClientWindowBits":         {u: gows.Upgrader{ClientWindowBits: 7}, req: validUpgradeRequest, wantErr: gows.ErrInvalidWindowBits},
		"EOF in the middle of the request": {req: "GET / HTTP/1.1\r\nHost: ex", wantErr: io.EOF},
		"oversized header block":           {u: gows.Upgrader{MaxHeaderBytes: 32}, req: validUpgradeRequest, wantErr: gows.ErrHeaderTooLarge, status: "HTTP/1.1 431 "},
		"rejected request":                 {req: strings.Replace(validUpgradeRequest, "Version: 13", "Version: 12", 1), wantErr: gows.ErrUnsupportedVersion, status: "HTTP/1.1 426 "},
		"failed 101 write":                 {req: validUpgradeRequest, failWrite: true, wantErr: io.ErrClosedPipe},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			spy := &spyHandshakeConn{reads: [][]byte{[]byte(tt.req)}}
			var nc net.Conn = spy
			if tt.failWrite {
				nc = headerWriteFailure{Conn: spy}
			}
			c, _, err := tt.u.Upgrade(nc)
			if c != nil || !errors.Is(err, tt.wantErr) || spy.closeCount.Load() != 0 {
				t.Fatalf("conn=%v err=%v closes=%d; want nil, %v, 0", c, err, spy.closeCount.Load(), tt.wantErr)
			}
			if tt.wantErr == gows.ErrInvalidWindowBits && spy.readCalls != 0 {
				t.Fatalf("invalid configuration made %d reads", spy.readCalls)
			}
			out := spy.written()
			if tt.status == "" && len(out) != 0 || !bytes.HasPrefix(out, []byte(tt.status)) {
				t.Fatalf("response = %q, want status %q", out, tt.status)
			}
		})
	}
}

func TestUpgradeHTTPFailureOwnership(t *testing.T) {
	tests := map[string]struct {
		u         gows.Upgrader
		version   string
		failWrite bool
		wantErr   error
		status    int
		closes    int32
	}{
		"invalid ClientWindowBits":          {u: gows.Upgrader{ClientWindowBits: 7}, wantErr: gows.ErrInvalidWindowBits},
		"rejected request":                  {version: "12", wantErr: gows.ErrUnsupportedVersion, status: http.StatusUpgradeRequired},
		"hijack failure":                    {wantErr: http.ErrNotSupported, status: http.StatusInternalServerError},
		"failed 101 write after the hijack": {failWrite: true, wantErr: io.ErrClosedPipe, closes: 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			spy := &spyHandshakeConn{reads: [][]byte{[]byte(validUpgradeRequest)}}
			hijacker, req := parsedUpgrade(t, spy)
			if tt.version != "" {
				req.Header.Set("Sec-WebSocket-Version", tt.version)
			}
			recorder := httptest.NewRecorder()
			recorder.Code = 0 // Distinguish no WriteHeader call from an explicit 200.
			var w http.ResponseWriter = recorder
			if tt.failWrite {
				hijacker.ResponseWriter = recorder
				hijacker.nc = headerWriteFailure{Conn: spy}
				w = hijacker
			}
			c, _, err := tt.u.UpgradeHTTP(w, req)
			if c != nil || !errors.Is(err, tt.wantErr) || recorder.Code != tt.status || spy.closeCount.Load() != tt.closes {
				t.Fatalf("conn=%v err=%v status=%d closes=%d; want nil, %v, %d, %d", c, err, recorder.Code, spy.closeCount.Load(), tt.wantErr, tt.status, tt.closes)
			}
			if tt.status == 0 && (len(recorder.Header()) != 0 || recorder.Body.Len() != 0) {
				t.Fatalf("unexpected HTTP headers/body = %v/%q", recorder.Header(), recorder.Body)
			}
		})
	}
}

func TestUpgradeConnAllocs(t *testing.T) {
	u := gows.Upgrader{RawPath: true}
	nc := &fakeConn{readBuf: []byte(validUpgradeRequest)}
	allocs := testing.AllocsPerRun(200, func() {
		nc.reset()
		c, hs, err := u.Upgrade(nc)
		if err != nil {
			t.Fatal(err)
		}
		hs.Release()
		if err := c.CloseNow(); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("Upgrade + Release + CloseNow: %.2f allocs/op", allocs)
	// The explicit Handshake + NewServerConn path takes three allocations.
	if !gows.RaceEnabled && allocs != 3 {
		t.Errorf("Upgrade + Release + CloseNow: %.2f allocs/op, want 3", allocs)
	}
}
