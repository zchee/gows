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
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"

	"github.com/zchee/gows/internal/pool"
)

// defaultMaxHeaderBytes is the handshake header block size limit used
// when [Upgrader.MaxHeaderBytes] is zero, and for the client-side
// handshake response read in [Dialer.Dial], which has no configurable
// limit of its own.
const defaultMaxHeaderBytes = 8192

// --- permessage-deflate (RFC 7692) backend seam -----------------------
//
// compress.go never calls compress/flate (or any other compression
// package) directly; it only goes through the pooled [DeflateWriter]/
// [DeflateReader] values a [DeflateBackend] constructs, so swapping the
// backend -- e.g. to github.com/klauspost/compress/flate via the
// separate github.com/zchee/gows/flatekp submodule -- means calling
// [SetDeflateBackend] once, without core gows ever depending on
// klauspost/compress itself (the zero-dependency invariant survives
// because flatekp is its own module).

// DeflateWriter is the subset of *compress/flate.Writer's method set (or
// a third-party backend's equivalent, e.g.
// *github.com/klauspost/compress/flate.Writer) compress.go needs to run
// one permessage-deflate compression cycle: Write the payload, Flush to
// force the RFC 7692 §7.2.1 sync-flush marker, Reset to reuse the writer
// for the next message (or the next pooled borrower) without allocating
// a new one.
type DeflateWriter interface {
	io.Writer
	// Reset discards the writer state and directs future output to dst.
	Reset(dst io.Writer)
	// Flush forces buffered compressed data to the destination.
	Flush() error
}

// DeflateReader is the subset of the value *compress/flate.NewReader (or
// a third-party backend's equivalent) returns -- which also implements
// that package's own Resetter interface, Reset(io.Reader, []byte) error
// -- that compress.go needs to decompress one message and reuse the
// reader afterward without allocating a new one.
type DeflateReader interface {
	io.Reader
	// Reset discards the reader state and reads a new stream from r.
	Reset(r io.Reader, dict []byte) error
}

// DeflateBackend supplies compress.go's permessage-deflate (RFC 7692)
// compressor and decompressor implementation, installed process-wide
// with [SetDeflateBackend]. compress.go's built-in default (stdlib
// compress/flate, [defaultDeflateLevel], a fixed 32KB window) needs no
// DeflateBackend value at all; construct one to switch backends, e.g.
// via github.com/zchee/gows/flatekp's Backend function, which wraps
// github.com/klauspost/compress/flate (kept out of gows's own go.mod
// by living in its own submodule).
//
// When gows reports a backend writer's Write or Flush error, it wraps the
// error so callers can inspect it with [errors.Is] or [errors.As]. The writer
// is caller-supplied code; gows does not filter the text of a Write or Flush
// error it reports.
//
// A connection's own negotiated window bits ([Upgrader.NegotiateWindowBits],
// [Dialer.WindowBits]) and the window bits [SetDeflateBackend] actually
// runs with are independent knobs a caller must keep consistent: see
// [SetDeflateBackend] for why compress.go's pools -- and so the backend,
// level, and window bits actually used to compress/decompress -- are a
// process-wide setting, not a per-Conn one.
type DeflateBackend struct {
	// Name identifies the backend for diagnostics (e.g. "compress/flate",
	// "klauspost/compress/flate"). Optional.
	Name string

	// NewWriter constructs a compressor at level, restricted to at most
	// 2^windowBits bytes of LZ77 history (RFC 7692 §7.1.2's window-bits
	// range, 8-15). By the time compress.go calls this, [SetDeflateBackend]
	// has already validated level against [DeflateBackend.MinLevel]/
	// [DeflateBackend.MaxLevel] and windowBits against
	// [DeflateBackend.MinWindowBits]/[DeflateBackend.MaxWindowBits].
	NewWriter func(level, windowBits int) (DeflateWriter, error)

	// NewReader constructs a decompressor for messages compressed with at
	// most 2^windowBits bytes of LZ77 history. Most DEFLATE
	// implementations (including stdlib compress/flate and
	// klauspost/compress/flate) need no window-size configuration on the
	// decompression side at all -- back-reference distances are
	// self-describing in the compressed stream -- so windowBits is often
	// unused by a NewReader implementation; it is still passed through
	// for backends that do size an internal buffer from it.
	NewReader func(windowBits int) DeflateReader

	// MinLevel and MaxLevel report the inclusive range of compression
	// levels NewWriter accepts when windowBits requests the full,
	// RFC 7692 default 32KB window (windowBits == 15). A backend whose
	// windowed mode (windowBits < 15) uses a fixed internal encoder
	// instead of an adjustable level -- true of both stdlib
	// compress/flate (which has no windowed mode at all) and
	// klauspost/compress/flate's NewWriterWindow -- should document that
	// caveat on NewWriter itself; MinLevel/MaxLevel describes the
	// windowBits == 15 case only.
	MinLevel, MaxLevel int

	// MinWindowBits and MaxWindowBits report the inclusive range of
	// window sizes (RFC 7692 §7.1.2) this backend's NewWriter/NewReader
	// honor. A backend that can only compress at the RFC 7692 default
	// 32KB window -- like compress.go's built-in stdlib compress/flate
	// backend -- reports MinWindowBits == MaxWindowBits == 15.
	MinWindowBits, MaxWindowBits int
}

// CompressionParams describes one negotiated permessage-deflate (RFC 7692)
// configuration's context-takeover settings: whether the server's own
// outgoing compression, and separately the client's own outgoing
// compression, may reuse their LZ77 sliding window across messages
// instead of starting fresh each time (RFC 7692 §7.1.1's
// server_no_context_takeover/client_no_context_takeover, inverted for a
// more direct name -- "true" here means takeover is in effect, matching
// how [WithCompressionParams] and [Upgrader.AllowContextTakeover]/
// [Dialer.AllowContextTakeover] are phrased).
//
// [Handshake.CompressionParams] reports what a completed handshake
// actually agreed; pass it to [WithCompressionParams] when constructing
// a [Conn] that should honor context takeover for whichever direction(s)
// were negotiated. The zero value (both false) describes this package's
// original permessage-deflate behavior: no-context-takeover in both
// directions, identical to a [Conn] built with only [WithCompression]
// and no [WithCompressionParams] call at all.
//
// Use keyed literals when constructing CompressionParams. As with any
// exported Go struct, adding fields in a future release can break external
// positional composite literals even when the new fields have compatible
// zero values.
type CompressionParams struct {
	// ServerContextTakeover reports whether the server's own outgoing
	// (server-to-client) compression reuses its LZ77 window across
	// messages.
	ServerContextTakeover bool
	// ClientContextTakeover reports whether the client's own outgoing
	// (client-to-server) compression reuses its LZ77 window across
	// messages.
	ClientContextTakeover bool
	// ServerMaxWindowBits is the negotiated ceiling (RFC 7692 §7.1.2.1) on
	// the SERVER's own outgoing compression window: the
	// server_max_window_bits value the completed handshake actually carried
	// in the server's response, or 0 if the response carried none (no
	// negotiated bound; the RFC default 32KB / 15 bits applies). Valid
	// non-zero range 8..15.
	ServerMaxWindowBits int
	// ClientMaxWindowBits is the mirror for the CLIENT's own outgoing
	// window (RFC 7692 §7.1.2.2): the client_max_window_bits value the
	// server's response carried, else — for the client role only — the
	// valued client_max_window_bits the client itself offered (a
	// self-imposed bound holds even without an echo), else 0. Valid
	// non-zero range 8..15.
	ClientMaxWindowBits int
	// ClientMaxWindowBitsHint is a server-local, non-negotiated ceiling
	// copied from a valued client_max_window_bits offer when
	// [Upgrader.TrustClientWindowBitsHint] is enabled and the response did
	// not emit that parameter. Valid values are 8..15; zero and invalid
	// values are treated as absent. Client-role connections ignore it.
	//
	// This field is intentionally distinct from ClientMaxWindowBits: an
	// offer-side hint is not a binding RFC 7692 response parameter.
	ClientMaxWindowBitsHint int
}

// defaultDeflateLevel is the compression level compress.go's default
// (stdlib compress/flate) backend uses. The bench/ deflate study
// (bench/results/deflate-baseline-*.txt) measured stdlib level 6's
// Writer.Reset cost at ~11.6µs -- large enough to dominate small-message
// overhead under the no-context-takeover, pool-and-reset-per-message
// model -- so level 1 (BestSpeed) is the default; level 6 is not used
// unless [SetDeflateBackend] explicitly asks for it (e.g. with the
// flatekp/klauspost backend, whose Writer.Reset cost is flat across levels).
const defaultDeflateLevel = 1

// Upgrader performs the server side of a WebSocket opening handshake
// (RFC 6455 §4.2). The zero value is a ready-to-use Upgrader with no
// subprotocols, no Origin check, and the default header size limit.
type Upgrader struct {
	// Subprotocols lists the server's supported subprotocols in order of
	// preference (RFC 6455 §4.1). When negotiating, [Upgrader.Upgrade]
	// and [Upgrader.UpgradeHTTP] select the first entry here that also
	// appears in the client's Sec-WebSocket-Protocol request header, and
	// report it as the string value already present in this slice (no
	// new string is allocated for the match). A nil or empty
	// Subprotocols never selects a subprotocol, even if the client
	// offered some.
	Subprotocols []string

	// OriginCheck, if non-nil, is called with the raw value of the
	// handshake request's Origin header (or nil if the request had no
	// Origin header at all) and must report whether the request should
	// be accepted. A nil OriginCheck accepts every origin, including a
	// missing one.
	//
	// The byte slice passed to OriginCheck is only valid for the
	// duration of the call: it references the Upgrader's internal read
	// buffer (from [Upgrader.Upgrade]) or is freshly allocated (from
	// [Upgrader.UpgradeHTTP]); OriginCheck must not retain it.
	OriginCheck func(origin []byte) bool

	// ForwardResponseHeaders opts UpgradeHTTP in to emitting the pending
	// ResponseWriter.Header values on its 101 response, one line per value
	// (including multiple Set-Cookie values). Upgrade ignores this field.
	// Headers are copied and validated before hijacking. Invalid names or
	// values return ErrMalformedHeader; protocol-owned or framing headers
	// return ErrReservedHeader: Host, Upgrade, Connection, Sec-WebSocket-*,
	// Content-Length, Transfer-Encoding, Trailer, TE, Keep-Alive,
	// Proxy-Authorization and Proxy-Connection. Additional serialized
	// headers exceeding 8KB return ErrHeaderTooLarge. Errors never include
	// header values. On any of these failures UpgradeHTTP removes from
	// ResponseWriter.Header every header whose name or value it refused
	// (none for the size limit), writes a generic 500 Internal Server Error
	// carrying the remaining headers, and returns the error, so a caller
	// that simply returns on error has already answered the request. The
	// caller must not mutate headers during the call. The zero value
	// ignores pending headers, preserving existing behavior.
	ForwardResponseHeaders bool

	// MaxHeaderBytes caps the size of the request line plus header block
	// [Upgrader.Upgrade] will read before giving up with
	// [ErrHeaderTooLarge]. Zero means [defaultMaxHeaderBytes] (8KB).
	// [Upgrader.UpgradeHTTP] does not use this field: net/http's own
	// server already enforces its http.Server.MaxHeaderBytes before an
	// http.Handler ever runs.
	MaxHeaderBytes int

	// RawPath, when true, makes [Upgrader.Upgrade] and [Upgrader.Handshake]
	// skip the string conversions for Handshake.Path and Handshake.Query;
	// use [Handshake.RawPath] and [Handshake.RawQuery] instead and call
	// [Handshake.Release] when finished with those bytes. This
	// trades the two allocations Upgrade otherwise makes on every call
	// for an explicit buffer-lifetime obligation; see [Handshake.Release]
	// for the exact contract. RawPath has no effect on
	// HTTP upgrades, which take Path and Query from r.URL.Path and
	// r.URL.RawQuery.
	RawPath bool

	// EnableCompression, when true, makes [Upgrader.Upgrade] and
	// [Upgrader.UpgradeHTTP] negotiate permessage-deflate (RFC 7692) with
	// a client that offers it. By default it responds with both
	// server_no_context_takeover and client_no_context_takeover set
	// (see [Upgrader.AllowContextTakeover]), and -- unless
	// [Upgrader.NegotiateWindowBits] is also set -- declines any offer
	// requesting a server_max_window_bits other than 15 (the only window
	// size compress.go's default stdlib compress/flate backend can
	// actually honor), falling back to the client's next offer or no
	// compression per RFC 7692 §7's decline conditions. Declining is
	// never a handshake failure: the connection still succeeds, just
	// without compression. When negotiated, [Handshake.Compressed] is
	// true; prefer [WithCompressionParams](hs.CompressionParams) when
	// constructing the [Conn] (or [WithCompression](hs.Compressed) when
	// context-takeover policy does not matter).
	EnableCompression bool

	// NegotiateWindowBits, when true (and EnableCompression is also
	// true), lets [Upgrader.Upgrade] and [Upgrader.UpgradeHTTP] accept a
	// client's server_max_window_bits offer smaller than the RFC 7692
	// default 32KB window, provided the process's active permessage-
	// deflate backend ([SetDeflateBackend]) is actually configured to
	// compress at a window that small (or smaller) -- see
	// [SetDeflateBackend]'s doc for why that is a process-wide setting
	// this field only opts an individual Upgrader into consulting,
	// rather than a value configured directly here. The response echoes
	// exactly the active window bits (RFC 7692 §7.1.2.1) whenever they
	// are below 15.
	//
	// The zero value (false) preserves this package's original behavior
	// exactly: any server_max_window_bits other than 15 is declined,
	// falling back to the client's next offer, regardless of what
	// backend is process-wide active.
	NegotiateWindowBits bool

	// AllowContextTakeover, when true (and EnableCompression is also
	// true), lets [Upgrader.Upgrade] and [Upgrader.UpgradeHTTP] agree to
	// permessage-deflate context takeover (RFC 7692 §7.1.1) for either
	// direction the client's offer allows: the response's
	// server_no_context_takeover exactly echoes whether the offer
	// required it (binding per RFC 7692 §7.1.1 -- the client has final
	// say for its own receiving direction), and client_no_context_takeover
	// echoes the offer's own hint for its direction (the server's own
	// policy choice this package makes when opted in: honor the
	// client's stated intent rather than second-guessing it). A [Conn]
	// built from this handshake via [WithCompressionParams] (not
	// [WithCompression]) then keeps a persistent per-direction LZ77
	// window alive across messages for whichever direction(s) were
	// actually agreed -- see [WithCompressionParams] for the real,
	// non-trivial memory cost of doing so, which is why this defaults to
	// off.
	//
	// The zero value (false) preserves this package's original behavior
	// exactly: the response always sets both server_no_context_takeover
	// and client_no_context_takeover, regardless of what the client's
	// offer contained.
	AllowContextTakeover bool

	// TrustClientWindowBitsHint, when true, lets a server-role [Conn]
	// retain at most 2^N bytes of incoming context-takeover dictionary when
	// the client offered valued client_max_window_bits=N but the response
	// omitted that parameter. Bare, absent, and invalid offers are ignored,
	// and an actually emitted ClientWindowBits value always takes precedence.
	// This changes only local [CompressionParams.ClientMaxWindowBitsHint]
	// state; it never changes the handshake response bytes.
	//
	// This is a deliberately non-strict RFC 7692 trust optimization. With
	// no client_max_window_bits response parameter, a conforming peer may
	// use the default 32KB window despite its earlier hint. Such output can
	// fail decompression and terminate the connection. Use ClientWindowBits
	// to negotiate a binding wire ceiling when that risk is unacceptable.
	// The zero value preserves the RFC-strict 32KB incoming ceiling.
	TrustClientWindowBitsHint bool

	// ClientWindowBits, when 8-15 (and EnableCompression is also true),
	// makes [Upgrader.Upgrade] and [Upgrader.UpgradeHTTP] emit
	// client_max_window_bits in the permessage-deflate response whenever
	// the client's offer included that parameter at all (bare or valued),
	// restricting the client's own outgoing compression to
	// min(ClientWindowBits, offeredValue) where offeredValue only
	// participates when the offer was valued (RFC 7692 §7.1.2.2: the
	// response must be equal-or-smaller). When the offer lacks the
	// parameter entirely, nothing is emitted regardless of this field
	// (RFC 7692 §7.1.2.2 forbids introducing it unsolicited) and the
	// server's incoming sliding-window bound stays the RFC default 15.
	//
	// The zero value preserves this package's original behavior exactly:
	// nothing is emitted, even when the offer had the parameter. Any other
	// non-zero value outside 8-15 is a configuration bug:
	// Upgrade/UpgradeHTTP fail with [ErrInvalidWindowBits] before reading
	// from the connection.
	ClientWindowBits int
}

// Dialer performs the client side of a WebSocket opening handshake
// (RFC 6455 §4.1). The zero value is a ready-to-use Dialer that dials
// plain TCP with [net.Dialer]'s defaults and offers no subprotocols.
type Dialer struct {
	// Subprotocols lists the subprotocols this client supports, sent as
	// the Sec-WebSocket-Protocol request header (RFC 6455 §4.1). If the
	// server's response selects a value not in this list, [Dialer.Dial]
	// fails with [ErrUnrequestedSubprotocol].
	Subprotocols []string

	// TLSConfig configures the TLS client connection used for "wss" URLs
	// (RFC 6455 §4.1: wss is WebSocket-over-TLS). If TLSConfig is nil, a
	// zero-value [tls.Config] is used. If TLSConfig.ServerName is empty,
	// [Dialer.Dial] sets it to the URL's hostname before use;
	// TLSConfig itself is never mutated (it is cloned first).
	// Unused for "ws" URLs.
	TLSConfig *tls.Config

	// NetDial, if non-nil, replaces [net.Dialer.DialContext] for
	// establishing the underlying TCP connection, e.g. to use a custom
	// resolver or transport. It receives "tcp" as the network argument
	// and "host:port" as addr. When [Dialer.Proxy] selects a proxy,
	// NetDial receives the proxy's address rather than the origin's.
	//
	// NetDial may return a connection the caller already holds. Use a "ws"
	// URL if it is already secured with TLS; a "wss" URL runs TLS over it.
	// Once NetDial returns it successfully, a failed handshake closes it.
	// Failures before NetDial is called leave the caller's connection alone.
	// Each redirected hop calls NetDial again, so a one-shot dialer must
	// return an error rather than supply the same connection twice.
	NetDial func(ctx context.Context, network, addr string) (net.Conn, error)

	// HTTPHeader optionally supplies extra HTTP headers for the opening
	// handshake request -- e.g. Authorization, Cookie, Origin,
	// User-Agent, or ordinary application extension headers. Keys are
	// emitted in sorted order, one line per value in slice order.
	//
	// [Dialer.Dial] deep-copies the map and every value slice at the
	// start of the call, before any network I/O, and uses only that
	// snapshot for validation, redirects, and serialization. Per Go's
	// ordinary collection-ownership rules the caller must not mutate
	// the map or its value slices concurrently with an in-flight Dial,
	// but is free to do so as soon as Dial returns: later mutations are
	// never observed by the snapshot or the established connection.
	//
	// Headers this package computes itself -- and headers that would
	// desynchronize HTTP framing, routing, or hop-by-hop state -- are
	// reserved and rejected with [ErrReservedHeader]: Host, Upgrade,
	// Connection, every Sec-WebSocket-* field (use
	// [Dialer.Subprotocols] and the compression fields instead),
	// Content-Length, Transfer-Encoding, Trailer, TE, Keep-Alive,
	// Proxy-Authorization, and Proxy-Connection (proxy credentials belong
	// in the [Dialer.Proxy] URL and are sent only to the proxy). Names must be
	// valid RFC 7230 tokens and values valid field-content (no CR, LF,
	// NUL, or other control bytes) or Dial fails with
	// [ErrMalformedHeader], and the combined serialized size of every
	// entry must fit the 8KB handshake header ceiling or Dial fails
	// with [ErrHeaderTooLarge] -- all before any network I/O. Error
	// text names the offending header but never includes a value.
	//
	// When redirects are followed (see [Dialer.CheckRedirect]),
	// Authorization and Cookie entries are dropped from the snapshot at
	// the first hop whose origin (scheme, canonical hostname, effective
	// port) differs from the previous hop's, and stay dropped even if a
	// later hop returns to the original origin. A nil map adds no
	// headers and no cost.
	//
	// With [Dialer.HTTPClient] set, a cookie jar on that client adds its
	// cookies through [net/http.Request.AddCookie]: they are appended to
	// the first value of a Cookie entry given here under the canonical key
	// "Cookie", whose other values are then dropped, and an entry under
	// any other spelling of the name stays beside a second Cookie line
	// holding the jar's cookies.
	HTTPHeader http.Header

	// Proxy, if non-nil, selects the HTTP proxy for the handshake
	// exactly like [net/http.Transport.Proxy]: it receives the request
	// about to be issued and returns the proxy URL to use, or nil for a
	// direct connection. The request's URL scheme is translated to the
	// carrying HTTP protocol ("http" for a ws dial, "https" for wss),
	// so [net/http.ProxyFromEnvironment] -- which resolves only http
	// and https URLs, honoring HTTP_PROXY, HTTPS_PROXY, and NO_PROXY --
	// may be assigned directly. Only
	// "http" proxy URLs are supported; any other proxy scheme fails
	// [Dialer.Dial] with [ErrProxyUnsupportedScheme] before any network
	// I/O for that hop.
	//
	// For a "ws" URL, Dial connects to the proxy and issues the
	// handshake as an absolute-form GET (RFC 7230 §5.3.2) whose Host
	// header remains the origin's authority. For a "wss" URL, Dial
	// establishes an RFC 7231 §4.3.6 CONNECT tunnel through the proxy,
	// then performs the origin TLS handshake inside it, with ServerName
	// defaulted to the origin hostname and certificate verification
	// unchanged from a direct dial. Credentials in the proxy URL's
	// userinfo are sent as a Proxy-Authorization header on the proxy
	// leg only (the absolute-form GET or the CONNECT), never to the
	// origin, and are never merged into [Dialer.HTTPHeader]. A CONNECT
	// the proxy refuses fails Dial with an error matching
	// [ErrProxyConnectFailed] that carries the numeric status
	// ([*UnexpectedStatusError]) and no proxy-controlled text.
	//
	// The zero value (nil) preserves this package's original behavior
	// exactly: every URL is dialed directly.
	Proxy func(*http.Request) (*url.URL, error)

	// CheckRedirect, if non-nil, opts this Dialer in to following HTTP
	// redirects (status 301, 302, 303, 307, or 308 with a Location
	// header). It is consulted before each followed hop, like
	// [net/http.Client.CheckRedirect]: req is the upcoming request
	// (URL scheme "ws" or "wss") and via lists the requests already
	// issued, oldest first; returning a non-nil error stops the chain
	// and fails [Dialer.Dial] with an error wrapping it. A chain is
	// bounded at 10 hops, past which Dial fails with
	// [ErrTooManyRedirects] -- a redirect loop hits the same bound. A
	// relative Location is resolved against the current URL; http and
	// https Locations map to ws and wss. Only the final hop's [Handshake]
	// is returned, and every intermediate connection is closed before the
	// next hop is dialed. [Dialer.DialNetConn] returns that hop's read-ahead
	// in [Handshake.Buffered]; [Dialer.Dial] gives those bytes to its [Conn].
	// Each hop re-runs scheme, proxy, TLS, and port handling against
	// its own URL; see [Dialer.HTTPHeader] for the credential-stripping
	// rules applied on cross-origin hops.
	//
	// The zero value (nil) preserves this package's original behavior
	// exactly: nothing is followed, and a redirect status fails Dial
	// like any other non-101 response, with a [*UnexpectedStatusError].
	CheckRedirect func(req *http.Request, via []*http.Request) error

	// EnableCompression, when true, makes [Dialer.Dial] offer
	// permessage-deflate (RFC 7692) in its handshake request, by default requesting
	// both server_no_context_takeover and client_no_context_takeover
	// (see [Dialer.AllowContextTakeover]) and no particular window size.
	// If the server declines (no Sec-WebSocket-Extensions in its
	// response), that is not a Dial failure: [Handshake.Compressed] is
	// simply false. If the server's response is present but invalid (see
	// [ErrInvalidCompressionResponse]), Dial fails.
	EnableCompression bool

	// WindowBits, if non-zero, must be 8-15 (RFC 7692 §7.1.2.2) and adds
	// a client_max_window_bits=WindowBits parameter to [Dialer.Dial]'s
	// permessage-deflate offer, restricting this connection's own
	// outgoing (client-to-server) compression to that window size. The
	// ceiling is enforced: [Dial] fails with [ErrUnsupportedWindowBits]
	// before any network I/O when the process's active permessage-deflate
	// backend ([SetDeflateBackend]) cannot compress within it (stdlib
	// compress/flate is 15-only; see github.com/zchee/gows/flatekp for a
	// backend that can go smaller), and the negotiated ceiling -- which
	// the server's response may tighten further -- is honored by this
	// connection's own compressor thereafter. [Dial] fails with
	// [ErrInvalidWindowBits] before dialing anything if WindowBits is out
	// of range.
	//
	// The zero value adds no window-bits restriction to the offer,
	// matching this package's original behavior exactly.
	WindowBits int

	// OfferClientMaxWindowBits, when true, adds one bare
	// client_max_window_bits parameter to the permessage-deflate offer,
	// allowing the server to select a valued 8..15 response ceiling for
	// this client's outgoing compressor. Response omission keeps the RFC
	// default 15. A bare response remains invalid.
	//
	// WindowBits and OfferClientMaxWindowBits are mutually exclusive;
	// [Dialer.Dial] returns [ErrConflictingClientWindowBits] before URL
	// parsing or network I/O when both are set, even if compression is
	// disabled. The zero value preserves the original request bytes.
	OfferClientMaxWindowBits bool

	// AllowContextTakeover, when true (and EnableCompression is also
	// true), makes [Dialer.Dial]'s offer omit server_no_context_takeover
	// and client_no_context_takeover entirely, letting the server decide
	// context takeover for either or both directions (RFC 7692 §7.1.1)
	// instead of requiring no-context-takeover on both. [Handshake.CompressionParams]
	// reports what the server's response actually agreed to; pass it to
	// [WithCompressionParams] (not [WithCompression]) when constructing
	// a [Conn] that should honor it -- see [WithCompressionParams] for
	// the real, non-trivial memory cost of a persistent per-direction
	// LZ77 window, which is why this defaults to off.
	//
	// The zero value (false) preserves this package's original
	// behavior exactly: the offer always requests no-context-takeover on
	// both directions.
	AllowContextTakeover bool

	// ServerWindowBits, if non-zero, must be 8-15 (RFC 7692 §7.1.2.1) and
	// adds a server_max_window_bits=ServerWindowBits parameter to
	// [Dialer.Dial]'s permessage-deflate offer, requesting that the
	// server's own outgoing compression stay within 2^N bytes of LZ77
	// history. A server that cannot compress within that ceiling must
	// decline permessage-deflate (or this offer element); the connection
	// then simply proceeds uncompressed — never a handshake failure from
	// this Dialer's side. [Dial] fails with [ErrInvalidWindowBits] before
	// dialing anything if ServerWindowBits is out of range.
	//
	// The zero value adds no server_max_window_bits restriction to the
	// offer, matching this package's original behavior exactly.
	ServerWindowBits int

	// MaxErrorBodyBytes, if positive, makes [Dialer.Dial] read up to that
	// many bytes of the body of an opening-handshake response whose status
	// is not 101 into [UnexpectedStatusError.Body] -- e.g. the JSON error
	// document a server sends with a 401. The read is bounded by this
	// limit and by Dial's context only: a server that stalls mid-body
	// holds Dial until the context ends, so give the context a deadline
	// when setting this field.
	//
	// The zero value (or a negative value) preserves this package's
	// original behavior exactly: the body is never read.
	// [UnexpectedStatusError.Header] is reported either way.
	MaxErrorBodyBytes int

	// HTTPClient, if non-nil, makes [Dialer.Dial] perform the opening
	// handshake as one HTTP/1.1 GET through this client instead of over a
	// connection Dial establishes itself, so the client's Transport (and
	// any RoundTripper wrapping it), redirect policy, and cookie jar apply.
	// The ws and wss schemes are requested as http and https, and URL
	// userinfo is dropped, as on the native path. The request carries the
	// same handshake headers the native path sends, including the
	// [Dialer.HTTPHeader] snapshot. net/http parses the response first;
	// the handshake fields of the 101 it returns then go through the same
	// checks as on the native path. The few responses whose outcome
	// differs because of that parsing are listed below.
	//
	// The client owns dialing, TLS, proxying, and redirects: setting
	// NetDial, TLSConfig, Proxy, or CheckRedirect as well fails Dial with
	// [ErrConflictingHTTPClient] before any network I/O.
	//
	// Dial's context and the client's Timeout bound the handshake only,
	// including any [Dialer.MaxErrorBodyBytes] body read; neither applies
	// to the returned connection. Dial never modifies the client: it turns
	// a Timeout into a bound on the handshake context and sends with a
	// copy whose Timeout is zero, because net/http otherwise wraps the 101
	// body in a timer that makes it read-only.
	//
	// The 101 response body supplies any read-ahead, so [Handshake.Buffered]
	// is nil on this path. [Dialer.DialNetConn] returns the [net.Conn] that
	// [Dialer.Dial] wraps in a WebSocket [Conn] (see [Conn.NetConn]). This
	// transport reads, writes, and closes through the body. Its deadlines and
	// addresses are those of the connection the transport reported through
	// [net/http/httptrace.ClientTrace.GotConn]; Dial adds its hook to any
	// trace already in the context and keeps the last connection reported.
	// When the request's client trace has a GotConn hook, a custom RoundTripper
	// calls it with the connection carrying the 101 response. A wrapper that
	// replaces the request context must preserve its trace, cancellation and
	// deadline: the dial context and client Timeout reach the transport through
	// the request context. Sending the request with req.Context() itself keeps
	// all three, and so does a context derived from it with [context.WithValue];
	// [context.WithoutCancel] drops the cancellation and the deadline.
	// A transport that reports no connection, or whose 101 body is not
	// writable, fails Dial with [ErrUnsupportedHTTPTransport]. Round
	// trippers wrapped around the transport must not send other requests
	// with the handshake request's context after the handshake request:
	// the transport reports those requests' connections too, and the
	// returned connection's deadlines and addresses would then belong to
	// a connection that does not carry its frames.
	//
	// Limits and parsing on this path are the transport's: the response
	// header size limit is its own (net/http's MaxResponseHeaderBytes, not
	// this package's 8KB ceiling, so an oversized header is reported as
	// [ErrHTTPRequestFailed] and not [ErrHeaderTooLarge]), and a refusal
	// body it received
	// gzip-encoded is reported decompressed. Three responses also have a
	// different outcome: informational (1xx) responses before the 101 are
	// skipped, where the native path fails with [ErrUnexpectedStatus]; a
	// header continuation line (obs-fold) is joined to the line before
	// it, where the native path rejects the response; and a 101 whose
	// Connection header also carries "close" fails with
	// [ErrNotConnectionUpgrade], because net/http removes that header,
	// where the native path accepts it. By default, when the client's Do fails,
	// Dial keeps only the errors the native path also reports, never net/http's
	// wording of the peer's bytes: the context's error and cause, network
	// errors, the TLS handshake error ([net/http.ErrSchemeMismatch] for a
	// plain HTTP answer to a wss dial, where the native path reports the
	// TLS record error), an early end of the response, a transport timeout
	// (as [os.ErrDeadlineExceeded]), and an error the client's
	// CheckRedirect returned. A client without a CheckRedirect follows
	// redirects up to net/http's default limit and then fails with
	// [ErrTooManyRedirects]. When the client's policy follows it, a
	// redirect to a ws or wss Location fails with [ErrHTTPRequestFailed],
	// where the native path with a CheckRedirect follows it: net/http
	// follows only http and https. As on the native path, a TLS or network
	// error can name a host or certificate name the peer chose, such as a
	// redirect target's host. Every other failure, such as a malformed
	// response, a proxy's refusal, or an error of the caller's own
	// RoundTripper, is reported as [ErrHTTPRequestFailed]. To inspect the
	// client's original error, set [Dialer.ExposeHTTPClientError].
	HTTPClient *http.Client

	// ExposeHTTPClientError adds the error returned by the HTTP client's Do to
	// the dial error's chain without changing its text. [errors.Is] matches the
	// added error. [errors.As] searches the ordinary dial error before the added
	// error, so a matching CheckRedirect error, for example, is found first.
	// Formatting or logging the unwrapped error can reveal text net/http quotes
	// from the peer, such as a malformed response line or header, a Location
	// value, or a proxy's refusal. The default is false. This field has no
	// effect when [Dialer.HTTPClient] is nil.
	ExposeHTTPClientError bool
}

// Handshake describes a completed WebSocket opening handshake.
// When [Upgrader.Upgrade] or [Upgrader.Handshake] succeeds with
// [Upgrader.RawPath] set, call [Handshake.Release] when finished with
// the raw path and query. Other handshakes do not need to be released.
type Handshake struct {
	// Path is the part of the request-target before the first '?' on native
	// server handshakes, without percent-decoding. HTTP upgrades use r.URL.Path
	// (the decoded path supplied by net/http). Dials and native server
	// handshakes with [Upgrader.RawPath] set leave Path empty.
	Path string
	// Query is the part of the request-target after the first '?' on native
	// server handshakes, without percent-decoding. HTTP upgrades use
	// r.URL.RawQuery. Like Path, Query is empty on dials and when the
	// native server handshake uses [Upgrader.RawPath].
	Query string
	// Subprotocol is the negotiated subprotocol, or the empty string if
	// none was negotiated. It is always either empty or exactly one of
	// the strings offered via [Upgrader.Subprotocols] /
	// [Dialer.Subprotocols] (never a newly allocated string).
	Subprotocol string
	// Buffered holds bytes already read past the opening handshake.
	// [Upgrader.Handshake] and native [Dialer.DialNetConn] copy them from
	// the handshake read; [Upgrader.UpgradeHTTPNetConn] copies bytes already
	// buffered in the reader returned by Hijack. Buffered is nil when there
	// were no such bytes. [Dial], [Upgrade], [UpgradeHTTP] and their
	// corresponding methods always return nil here: their Conn consumes
	// these bytes. [Dialer.DialNetConn] also
	// returns nil here on the [Dialer.HTTPClient] path, where the response
	// body retains them. Pass [WithHandshake] when constructing a Conn
	// from a raw transport to consume Buffered before reading the transport.
	Buffered []byte
	// Compressed reports whether permessage-deflate (RFC 7692) was
	// negotiated for this connection. [WithHandshake] enables it only
	// when this field is true.
	Compressed bool

	// CompressionParams holds the negotiated context-takeover settings and
	// window limits. It is zero when Compressed is false. [WithHandshake]
	// applies these parameters when constructing a Conn.
	CompressionParams CompressionParams

	// buf backs the raw path and query until [Handshake.Release].
	buf               []byte
	rawPath, rawQuery []byte
}

// WithHandshake configures [NewClientConn] or [NewServerConn] from a completed
// handshake. The Conn reads hs.Buffered before reading the transport. It uses
// hs.CompressionParams if hs.Compressed is true and disables compression otherwise.
// Dial and upgrade entry points that return a [Conn] apply their own handshake
// after caller options, overriding hs.
func WithHandshake(hs Handshake) ConnOption {
	buffered, compressed, params := hs.Buffered, hs.Compressed, hs.CompressionParams
	if !compressed {
		params = CompressionParams{}
	}
	return func(c *connConfig) {
		c.buffered = buffered
		c.compression = compressed
		c.compressionParams = params
	}
}

// RawPath returns a slice of the request-target before the first '?' for
// [Upgrader.Upgrade] and [Upgrader.Handshake] with [Upgrader.RawPath] set.
// It returns nil for other handshakes.
//
// The returned slice is valid until the first call to
// [Handshake.Release]; see there for the full lifetime contract.
func (h *Handshake) RawPath() []byte { return h.rawPath }

// RawQuery returns the handshake request-target's query component (RFC
// 6455 §4.2.1) as a subslice of the Upgrader's internal read buffer,
// avoiding the allocation [Handshake.Query] requires. See
// [Handshake.RawPath] for when it is populated, and [Handshake.Release]
// for its lifetime.
func (h *Handshake) RawQuery() []byte { return h.rawQuery }

// Release relinquishes the buffer backing [Handshake.RawPath] and
// [Handshake.RawQuery] so it can be reused. Call it on one copy of the
// Handshake when finished with both slices. Do not use either slice or
// release a second copy afterward. RawPath and RawQuery then return nil
// on the receiver; Path and Query strings remain valid.
//
// Release is a no-op, and safe to call, when there is nothing to
// release -- e.g. RawPath mode was never used for this Handshake, or
// Release was already called once.
func (h *Handshake) Release() {
	if h.buf == nil {
		return
	}
	pool.Put(h.buf)
	h.buf, h.rawPath, h.rawQuery = nil, nil, nil
}
