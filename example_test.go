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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/zchee/gows"
)

const exampleTimeout = 5 * time.Second

func greeting(w http.ResponseWriter, r *http.Request) {
	c, _, err := gows.UpgradeHTTP(w, r)
	if err != nil {
		return
	}
	defer c.CloseNow()
	ctx, cancel := context.WithTimeout(r.Context(), exampleTimeout)
	defer cancel()
	_ = c.WriteMessageContext(ctx, gows.OpcodeText, []byte("hello"))
}

func ExampleDial() {
	srv := httptest.NewServer(http.HandlerFunc(greeting))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	c, _, err := gows.Dial(ctx, "ws://"+srv.Listener.Addr().String(), gows.WithReadLimit(1<<20))
	if err != nil {
		panic(err)
	}
	defer c.CloseNow()
	_, msg, err := c.ReadMessageContext(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(msg))
	// Output: hello
}

func ExampleDialer_Dial_httpClient() {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "room is private", http.StatusForbidden)
	}))
	defer srv.Close()

	// The supplied client trusts the server's TLS certificate.
	d := gows.Dialer{HTTPClient: srv.Client(), MaxErrorBodyBytes: 256}
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	c, _, err := d.Dial(ctx, "wss://"+srv.Listener.Addr().String()+"/room")
	if refused, ok := errors.AsType[*gows.UnexpectedStatusError](err); ok {
		fmt.Printf("HTTP %d: %s", refused.StatusCode, refused.Body)
		return
	}
	if err != nil {
		panic(err)
	}
	defer c.CloseNow()
	// Output: HTTP 403: room is private
}

func ExampleDialer_DialNetConn() {
	srv := httptest.NewServer(http.HandlerFunc(greeting))
	defer srv.Close()

	var d gows.Dialer
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	nc, hs, err := d.DialNetConn(ctx, "ws://"+srv.Listener.Addr().String())
	if err != nil {
		panic(err)
	}
	// WithHandshake preserves any frame bytes already read during the upgrade.
	c := gows.NewClientConn(nc, gows.WithHandshake(hs))
	defer c.CloseNow()
	_, msg, err := c.ReadMessageContext(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(msg))
	// Output: hello
}

func ExampleUpgrader_Upgrade() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	clientDone := make(chan error, 1)
	go func() {
		c, _, err := gows.Dial(ctx, "ws://"+ln.Addr().String()+"/chat")
		if err != nil {
			ln.Close() // Unblock Accept if the dial failed before connecting.
		} else {
			err = c.CloseNow()
		}
		clientDone <- err
	}()

	nc, err := ln.Accept()
	if err != nil {
		panic(err)
	}
	if err := nc.SetDeadline(time.Now().Add(exampleTimeout)); err != nil {
		nc.Close()
		panic(err)
	}
	var up gows.Upgrader
	c, hs, err := up.Upgrade(nc, gows.WithReadLimit(1<<20))
	if err != nil {
		nc.Close() // Upgrade leaves the transport open on failure.
		panic(err)
	}
	defer c.CloseNow()
	if err := <-clientDone; err != nil {
		panic(err)
	}
	fmt.Println(hs.Path)
	// Output: /chat
}

func ExampleUpgrader_UpgradeHTTP() {
	up := gows.Upgrader{Subprotocols: []string{"chat"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := up.UpgradeHTTP(w, r)
		if err != nil {
			return
		}
		defer c.CloseNow()
		if err := c.NetConn().SetDeadline(time.Now().Add(exampleTimeout)); err != nil {
			return
		}
		_ = c.Serve(func(op gows.Opcode, msg []byte) error {
			return c.WriteMessageBuffered(op, msg)
		})
	}))
	defer srv.Close()

	d := gows.Dialer{Subprotocols: []string{"chat"}}
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	c, hs, err := d.Dial(ctx, "ws://"+srv.Listener.Addr().String())
	if err != nil {
		panic(err)
	}
	defer c.CloseNow()
	if err := c.WriteMessageContext(ctx, gows.OpcodeText, []byte("hi")); err != nil {
		panic(err)
	}
	_, msg, err := c.ReadMessageContext(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s: %s\n", hs.Subprotocol, msg)
	// Output: chat: hi
}

func ExampleConn_Close() {
	a, b := net.Pipe()
	c, peer := gows.NewClientConn(a), gows.NewServerConn(b)
	defer peer.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	peerErr := make(chan error, 1)
	go func() {
		_, _, err := peer.ReadMessageContext(ctx) // Reading a Close frame sends the reply.
		peerErr <- err
	}()
	if err := c.Close(ctx, gows.CloseNormalClosure, "bye"); err != nil {
		panic(err)
	}
	err := <-peerErr
	closed, ok := errors.AsType[*gows.CloseError](err)
	if !ok {
		panic(fmt.Errorf("expected a peer Close frame, got %v", err))
	}
	fmt.Printf("%d: %s\n", closed.Code, closed.Reason)
	// Output: 1000: bye
}

func ExampleConn_Close_besideReader() {
	a, b := net.Pipe()
	c, peer := gows.NewClientConn(a), gows.NewServerConn(b)
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.CloseNow() })
	defer stop()

	go func() {
		defer peer.CloseNow()
		for _, text := range []string{"first", "second"} {
			if err := peer.WriteMessage(gows.OpcodeText, []byte(text)); err != nil {
				return
			}
		}
		_, _, _ = peer.ReadMessage() // Receive the Close and reply.
	}()

	readerDone := make(chan error, 1)
	go func() {
		for {
			_, payload, err := c.ReadMessage()
			if err != nil {
				readerDone <- err
				return
			}
			fmt.Println(string(payload)) // Finish using the payload before reading again.
		}
	}()

	writeErr := c.WriteClose(gows.CloseNormalClosure, "bye")
	if writeErr != nil {
		c.CloseNow() // No reply to wait for if the send failed.
	}
	readErr := <-readerDone // The reader no longer uses the connection or its payload.
	closeErr := c.Close(ctx, gows.CloseNormalClosure, "bye")
	closed, ok := errors.AsType[*gows.CloseError](readErr)
	if !ok || closed.Sent {
		// The reader did not accept a peer Close. Close returns nil after CloseNow,
		// so the failure is built from what each step reported.
		err := errors.Join(writeErr, readErr, closeErr)
		if ctx.Err() != nil {
			// errors.Is then matches ctx.Err() and a distinct cancellation cause.
			err = errors.Join(ctx.Err(), context.Cause(ctx), err)
		}
		panic(err)
	}
	// A received Close gives the peer's outcome even if ctx has since ended.
	if closed.Code != gows.CloseNormalClosure {
		panic(readErr)
	}
	if err := errors.Join(writeErr, closeErr); err != nil {
		panic(err)
	}
	fmt.Println("peer close:", closed.Code)
	// Output:
	// first
	// second
	// peer close: 1000
}

func ExampleConn_CloseNow() {
	a, peer := net.Pipe()
	defer peer.Close()
	c := gows.NewClientConn(a)
	readErr := make(chan error, 1)
	go func() {
		_, _, err := c.ReadMessage()
		readErr <- err
	}()

	// No peer reply is needed to stop the reader.
	if err := c.CloseNow(); err != nil {
		panic(err)
	}
	select {
	case err := <-readErr:
		fmt.Println("reader closed:", errors.Is(err, net.ErrClosed))
	case <-time.After(exampleTimeout):
		panic("reader did not return after CloseNow")
	}
	// Output: reader closed: true
}

func ExampleConn_NetConn() {
	srv := httptest.NewServer(http.HandlerFunc(greeting))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	c, _, err := gows.Dial(ctx, "ws://"+srv.Listener.Addr().String())
	if err != nil {
		panic(err)
	}
	defer c.CloseNow()

	// Inspect the transport, but read and write messages through c.
	fmt.Println(c.NetConn().RemoteAddr().Network())
	// Output: tcp
}

func ExampleConn_WriteMessage_retainedError() {
	a, peer := net.Pipe()
	defer peer.Close()
	c := gows.NewClientConn(a)
	defer c.CloseNow()

	// An already expired deadline makes the first write fail immediately.
	if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		panic(err)
	}
	err := c.WriteMessage(gows.OpcodeText, []byte("first"))
	again := c.WriteMessage(gows.OpcodeText, []byte("second"))
	fmt.Println("deadline exceeded:", errors.Is(err, os.ErrDeadlineExceeded))
	fmt.Println("same error:", again == err)
	fmt.Println("connection closed:", errors.Is(again, net.ErrClosed))
	// Output:
	// deadline exceeded: true
	// same error: true
	// connection closed: true
}
