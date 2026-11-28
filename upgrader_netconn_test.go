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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zchee/gows"
)

// spyHandshakeConn serves scripted read chunks in order, records all written
// bytes, and counts Close calls.
type spyHandshakeConn struct {
	mu         sync.Mutex
	reads      [][]byte
	readIdx    int
	readOffset int
	readCalls  int
	out        bytes.Buffer
	closeCount atomic.Int32
}

func (c *spyHandshakeConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readCalls++
	for c.readIdx < len(c.reads) {
		chunk := c.reads[c.readIdx]
		if c.readOffset < len(chunk) {
			n := copy(p, chunk[c.readOffset:])
			c.readOffset += n
			if c.readOffset == len(chunk) {
				c.readIdx++
				c.readOffset = 0
			}
			return n, nil
		}
		c.readIdx++
		c.readOffset = 0
	}
	return 0, io.EOF
}

func (c *spyHandshakeConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(p)
}

func (c *spyHandshakeConn) Close() error {
	c.closeCount.Add(1)
	return nil
}

func (c *spyHandshakeConn) LocalAddr() net.Addr { return fakeAddr{} }

func (c *spyHandshakeConn) RemoteAddr() net.Addr { return fakeAddr{} }

func (c *spyHandshakeConn) SetDeadline(time.Time) error { return nil }

func (c *spyHandshakeConn) SetReadDeadline(time.Time) error { return nil }

func (c *spyHandshakeConn) SetWriteDeadline(time.Time) error { return nil }

func (c *spyHandshakeConn) written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.out.Bytes())
}

func maskedClientTextFrame(payload []byte) []byte {
	const maskKey = uint32(0x11223344)
	masked := slices.Clone(payload)
	for i := range masked {
		masked[i] ^= byte(maskKey >> (8 * (i & 3)))
	}
	hdr := gows.AppendHeader(nil, gows.Header{
		Fin:     true,
		Opcode:  gows.OpcodeText,
		Masked:  true,
		MaskKey: maskKey,
		Length:  int64(len(masked)),
	})
	return append(hdr, masked...)
}

func TestUpgraderHandshakeLeavesConn(t *testing.T) {
	firstFrame := maskedClientTextFrame([]byte("pipelined"))
	secondFrame := maskedClientTextFrame([]byte("subsequent"))

	tests := map[string]struct {
		upgrader       *gows.Upgrader
		reads          [][]byte
		wantErr        error
		wantStatusLine string
		wantBuffered   []byte
		wantNilBuf     bool
		wantNextMsg    string
	}{
		"pipelined frame": {
			upgrader:       &gows.Upgrader{},
			reads:          [][]byte{append([]byte(validUpgradeRequest), firstFrame...), secondFrame},
			wantStatusLine: "HTTP/1.1 101 Switching Protocols\r\n",
			wantBuffered:   firstFrame,
			wantNextMsg:    "subsequent",
		},
		"no bytes past request": {
			upgrader:       &gows.Upgrader{},
			reads:          [][]byte{[]byte(validUpgradeRequest)},
			wantStatusLine: "HTTP/1.1 101 Switching Protocols\r\n",
			wantNilBuf:     true,
		},
		"rejected wrong version": {
			upgrader: &gows.Upgrader{},
			reads: [][]byte{[]byte(
				"GET /chat HTTP/1.1\r\n" +
					"Host: example.com\r\n" +
					"Upgrade: websocket\r\n" +
					"Connection: Upgrade\r\n" +
					"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
					"Sec-WebSocket-Version: 8\r\n\r\n",
			)},
			wantErr:        gows.ErrUnsupportedVersion,
			wantStatusLine: "HTTP/1.1 426 Upgrade Required\r\n",
		},
		"rejected missing upgrade": {
			upgrader: &gows.Upgrader{},
			reads: [][]byte{[]byte(
				"GET /chat HTTP/1.1\r\n" +
					"Host: example.com\r\n" +
					"Connection: Upgrade\r\n" +
					"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
					"Sec-WebSocket-Version: 13\r\n\r\n",
			)},
			wantErr:        gows.ErrNotUpgrade,
			wantStatusLine: "HTTP/1.1 400 Bad Request\r\n",
		},
		"rejected origin": {
			upgrader: &gows.Upgrader{
				OriginCheck: func([]byte) bool { return false },
			},
			reads: [][]byte{[]byte(
				"GET /chat HTTP/1.1\r\n" +
					"Host: example.com\r\n" +
					"Upgrade: websocket\r\n" +
					"Connection: Upgrade\r\n" +
					"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
					"Sec-WebSocket-Version: 13\r\n" +
					"Origin: https://denied.example\r\n\r\n",
			)},
			wantErr:        gows.ErrOriginRejected,
			wantStatusLine: "HTTP/1.1 403 Forbidden\r\n",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			nc := &spyHandshakeConn{reads: tt.reads}
			hs, err := tt.upgrader.Handshake(nc)
			if got := nc.closeCount.Load(); got != 0 {
				t.Fatalf("Close count = %d, want 0", got)
			}
			out := nc.written()
			if len(out) == 0 || !bytes.HasPrefix(out, []byte(tt.wantStatusLine)) {
				t.Fatalf("written response = %q, want prefix %q", out, tt.wantStatusLine)
			}

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Handshake err = %v, want errors.Is %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Handshake unexpected error: %v", err)
			}
			if tt.wantNilBuf {
				if hs.Buffered != nil {
					t.Fatalf("Buffered = %x (non-nil), want nil", hs.Buffered)
				}
				return
			}
			if hs.Buffered == nil || !bytes.Equal(hs.Buffered, tt.wantBuffered) {
				t.Fatalf("Buffered = %x, want %x", hs.Buffered, tt.wantBuffered)
			}

			ws := gows.NewServerConn(nc, gows.WithBuffered(hs.Buffered))
			op, msg, err := ws.ReadMessage()
			if err != nil || op != gows.OpcodeText || string(msg) != "pipelined" {
				t.Fatalf("first ReadMessage = (%v, %q, %v), want (OpcodeText, %q, nil)", op, msg, err, "pipelined")
			}
			if tt.wantNextMsg != "" {
				op, msg, err = ws.ReadMessage()
				if err != nil || op != gows.OpcodeText || string(msg) != tt.wantNextMsg {
					t.Fatalf("second ReadMessage = (%v, %q, %v), want (OpcodeText, %q, nil)", op, msg, err, tt.wantNextMsg)
				}
			}
			if got := nc.closeCount.Load(); got != 0 {
				t.Fatalf("Close count after reading left-open conn = %d, want 0", got)
			}
		})
	}
}

type hijackCaptureWriter struct {
	http.ResponseWriter
	hijacked net.Conn
}

func (w *hijackCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.hijacked = conn
	return conn, rw, nil
}

func TestUpgradeHTTPNetConn(t *testing.T) {
	pipelinedFrame := maskedClientTextFrame([]byte("pipelined"))
	after101Frame := maskedClientTextFrame([]byte("after-101"))

	tests := map[string]struct {
		pipelined   []byte
		post101     []byte
		wantNilBuf  bool
		wantMessage string
	}{
		"pipelined frame": {
			pipelined:   pipelinedFrame,
			wantMessage: "pipelined",
		},
		"no bytes past request": {
			post101:     after101Frame,
			wantNilBuf:  true,
			wantMessage: "after-101",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			handlerDone := make(chan error, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				spyW := &hijackCaptureWriter{ResponseWriter: w}
				nc, hs, err := (&gows.Upgrader{}).UpgradeHTTPNetConn(spyW, r)
				if err != nil {
					handlerDone <- fmt.Errorf("UpgradeHTTPNetConn: %w", err)
					return
				}
				defer nc.Close()

				if nc == nil || nc != spyW.hijacked {
					handlerDone <- fmt.Errorf("returned conn = %v, want exact hijacked conn %v", nc, spyW.hijacked)
					return
				}
				if hs.Path != "/ws" || hs.Query != "k=v" {
					handlerDone <- fmt.Errorf("Path/Query = %q/%q, want /ws and k=v", hs.Path, hs.Query)
					return
				}
				if tt.wantNilBuf {
					if hs.Buffered != nil {
						handlerDone <- fmt.Errorf("Buffered = %x (non-nil), want nil", hs.Buffered)
						return
					}
				} else if hs.Buffered == nil || !bytes.Equal(hs.Buffered, tt.pipelined) {
					handlerDone <- fmt.Errorf("Buffered = %x, want %x", hs.Buffered, tt.pipelined)
					return
				}

				if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					handlerDone <- fmt.Errorf("SetDeadline: %w", err)
					return
				}
				ws := gows.NewServerConn(nc, gows.WithBuffered(hs.Buffered))
				op, payload, err := ws.ReadMessage()
				if err != nil {
					handlerDone <- fmt.Errorf("ReadMessage: %w", err)
					return
				}
				if op != gows.OpcodeText || string(payload) != tt.wantMessage {
					handlerDone <- fmt.Errorf("ReadMessage = (%v, %q), want (OpcodeText, %q)", op, payload, tt.wantMessage)
					return
				}
				handlerDone <- ws.WriteMessage(gows.OpcodeText, payload)
			}))
			t.Cleanup(srv.Close)

			addr := srv.Listener.Addr().String()
			clientConn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			t.Cleanup(func() { _ = clientConn.Close() })
			if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("SetDeadline: %v", err)
			}

			req := "GET /ws?k=v HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"Sec-WebSocket-Version: 13\r\n\r\n"
			wire := append([]byte(req), tt.pipelined...)
			if _, err := clientConn.Write(wire); err != nil {
				t.Fatalf("write request: %v", err)
			}

			respBuf := readRawHeaderBlock(t, clientConn)
			respHdr, afterHdr, ok := bytes.Cut(respBuf, []byte("\r\n\r\n"))
			if !ok || !bytes.HasPrefix(respHdr, []byte("HTTP/1.1 101 Switching Protocols\r\n")) {
				t.Fatalf("response header = %q, want 101 Switching Protocols", respBuf)
			}

			if len(tt.post101) > 0 {
				if _, err := clientConn.Write(tt.post101); err != nil {
					t.Fatalf("write post-101 frame: %v", err)
				}
			}

			clientWS := gows.NewClientConn(clientConn, gows.WithBuffered(afterHdr))
			op, echoed, err := clientWS.ReadMessage()
			if err != nil || op != gows.OpcodeText || string(echoed) != tt.wantMessage {
				t.Fatalf("client ReadMessage = (%v, %q, %v), want (OpcodeText, %q, nil)", op, echoed, err, tt.wantMessage)
			}

			select {
			case herr := <-handlerDone:
				if herr != nil {
					t.Fatal(herr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not complete within 5s")
			}
		})
	}
}

func runUpgraderHandshakePeerText(t *testing.T, u *gows.Upgrader, rawReq string) (gows.Handshake, error) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_, _ = clientConn.Write([]byte(rawReq))
		_, _ = io.Copy(io.Discard, clientConn)
	}()
	hs, err := u.Handshake(serverConn)
	_ = serverConn.Close()
	_ = clientConn.Close()
	<-clientDone
	return hs, err
}

func runUpgradeHTTPNetConnPeerText(t *testing.T, u *gows.Upgrader, rawReq string) (gows.Handshake, error) {
	t.Helper()
	type outcome struct {
		hs      gows.Handshake
		err     error
		hasConn bool
	}
	resCh := make(chan outcome, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, hs, err := u.UpgradeHTTPNetConn(w, r)
		hasConn := conn != nil
		if conn != nil {
			_ = conn.Close()
		}
		resCh <- outcome{hs: hs, err: err, hasConn: hasConn}
	}))
	srv.Config.SetKeepAlivesEnabled(false)
	srv.Start()
	t.Cleanup(srv.Close)

	clientConn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial httptest server: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_, _ = clientConn.Write([]byte(rawReq))
		_, _ = io.Copy(io.Discard, clientConn)
	}()

	var res outcome
	select {
	case res = <-resCh:
	case <-time.After(5 * time.Second):
		t.Fatal("UpgradeHTTPNetConn handler did not finish within 5s")
	}
	_ = clientConn.Close()
	<-clientDone

	if (res.err == nil) != res.hasConn {
		t.Fatalf("UpgradeHTTPNetConn err = %v, hasConn = %v; want conn iff err == nil", res.err, res.hasConn)
	}
	return res.hs, res.err
}
