# gows

gows implements [WebSocket](https://www.rfc-editor.org/rfc/rfc6455) and
[permessage-deflate](https://www.rfc-editor.org/rfc/rfc7692) in Go using only
the standard library. Use `Dial` to connect to a server, `UpgradeHTTP` to
accept a request in an HTTP handler, or `Upgrade` on a connection you accepted.

> **Benchmark evidence status (2026-07-15):** every numeric performance
> statement in this README, including the feature bullets and tables below,
> is a **historical, non-current measurement** unless it is explicitly tied
> to an immutable Phase 0 receipt under
> `bench/evidence/phase0/current` (created by a benchmark session). Historical
> reports and local run-directory names do not prove current-HEAD performance
> and must not support a current `gows`-versus-`quickws` superiority claim.
> Current performance remains unknown until the fail-closed evaluator in
> [`bench/README.md`](bench/README.md) resolves all receipts and exits zero.

## Features

- **Zero-dependency core.** Every package in the root module — `gows`
  itself, `internal/*`, and the Autobahn conformance tooling under
  `autobahn/` — imports only the standard library: the root `go.mod`
  has no `require` directives, and the tracked `go.sum` is empty.
  The comparison libraries only appear in the separate
  `bench/` Go module, never in the core module's dependency graph.
- **SIMD frame masking** (SSE2 / AVX2 / AVX-512 on amd64, NEON on arm64),
  runtime-dispatched by CPU feature detection with a `GOWS_SIMD` kill
  switch and a pure-Go fallback (`purego` build tag) for every kernel.
  Historical calibration peaked at **166.8 GB/s at 16KB on an Intel Xeon
  8481C (Sapphire Rapids)**,
  ~154 GB/s at 4KB — 2.4-2.7× SSE2's throughput at those sizes, and up to
  **4.9× the fastest of four vendored competitor masking kernels** (gorilla,
  coder, gws, gobwas) benchmarked head-to-head in the same process
  (4.4× at 4KB, 4.9× at 16KB; see
  [`bench/results/phase5-linux-amd64.md`](bench/results/phase5-linux-amd64.md)
  and the calibration godocs in [`internal/mask`](internal/mask/)).
- **Streaming SIMD UTF-8 validation, on by default.** gows validates UTF-8
  Text-message payloads by default (RFC 6455 §8.1 conformance out of the
  box, not an opt-in). The Phase 0 strict comparison also enables quickws
  UTF-8 checking explicitly, so current strict evidence does not compare
  validation ON with validation OFF. See
  [`bench/README.md`](bench/README.md)'s comparator contract. The validator
  itself (NEON on arm64, AVX2 on amd64, both gated behind exhaustive
  differential testing against `unicode/utf8.Valid` plus fuzzing) is
  27-45× faster than the scalar DFA it augments, depending on workload and
  size, with zero regression on pure-ASCII input (calibration documented
  in [`internal/utf8x`](internal/utf8x/)'s godocs).
  Its historical calibration is not a current macro-performance claim.
- **Handshake without constructing a `Conn`.** A historical `BenchmarkUpgrade`
  run measured **363-369 ns/op, 0 B/op, 0 allocs/op** with `RawPath` enabled
  (~2.6-2.7× faster than a gobwas reference point of 973 ns/op). The benchmark
  exercises `Upgrader.Handshake`, not the `Conn`-returning `Upgrader.Upgrade`.
- **0-allocation `ReadMessage`, ≤1-allocation `WriteMessage`.**
  Historical microbenchmarks reported `BenchmarkConnReadMessage`: 0 B/op,
  0 allocs/op (~49.5 ns/op, ~20.7 GB/s), and
  `BenchmarkConnWriteMessage`: 24 B/op, 1 allocs/op (~25.3 ns/op, ~40.6
  GB/s). The one allocation is the client-role masking copy; see
  [`writer.go`](writer.go)'s `WriteMessage` doc comment. Compressed
  (permessage-deflate) `WriteMessage` is also **0 allocs/op** steady-state
  on the pooled path.
- **Drain-and-coalesce serving** (`Conn.Serve` + `WriteMessageBuffered` /
  `Flush`): a single-goroutine callback loop that consumes every complete
  message already resident in the read buffer per wakeup (fairness budget
  64) and flushes the framed replies in one write — an echo handler settles
  a whole drain round with **one syscall each way** (1/64th the write
  syscalls on coalesced input at identical ns/op, 0 allocs/msg both
  directions). It was associated with a historical pipelined result; that
  result is not current Phase 0 evidence. See [`serve.go`](serve.go).
- **Transport-aware single-write guarantee.** `net.Buffers` writev is only
  real on `*net.TCPConn`; through `crypto/tls` or any wrapping `net.Conn`
  it silently degrades to one `Write` per buffer. gows picks its write
  strategy once at `Conn` construction: plain TCP keeps the writev path,
  everything else gets contiguous staging — **one `Write` per message over
  TLS** (down from two), pinned by a `crypto/tls` loopback regression test.
- **Table-driven frame-header decode**: role- and negotiation-specialized
  256-entry classification tables replace the general branch tree. A
  historical microbenchmark measured **-34% header-decode time (geomean
  across five frame shapes)**; correctness is held
  byte-identical to the reference decoder by a 16.9M-execution
  differential fuzz over accept/reject, fields, close codes, and error
  strings.
- **permessage-deflate (RFC 7692)**, negotiated via
  `Upgrader.EnableCompression` / `Dialer.EnableCompression`, with a
  pluggable compressor backend, direction-specific window negotiation,
  trusted valued/bare `client_max_window_bits` handling, and opt-in context
  takeover. The root module defaults to stdlib `compress/flate`; the optional
  klauspost backend lives in the separate zero-impact `flatekp/` module (see
  [`options.go`](options.go)'s "permessage-deflate backend seam" comment).
- **Client handshake through your own `*http.Client`.** Set
  `Dialer.HTTPClient` and the opening handshake goes out as an HTTP/1.1
  GET through that client: its transport, wrapping `RoundTripper`s,
  redirect policy and cookie jar apply. `net/http` parses the response, and
  the 101's handshake fields then pass the same checks as the built-in dial
  path; the few responses the two paths treat differently are listed on
  `Dialer.HTTPClient`. The dial context and the client's
  `Timeout` bound the handshake only, never the established connection.
  A refused handshake fails with `*UnexpectedStatusError`, which carries
  the response `Header` and, when `Dialer.MaxErrorBodyBytes` is positive,
  up to that many bytes of the `Body` (a 401's JSON error document, for
  example); its `Error()` text never includes peer content.
- **Writes from any number of goroutines, abrupt close, context-bound
  I/O.** `WriteMessage`, `WriteMessageBuffered` and `WritePreparedMessage`
  are safe from any number of goroutines beside the single reader. On an
  open, writable connection, an active `NextWriter` stream makes otherwise
  valid calls to those methods return `ErrWriterBusy`. `Conn.CloseNow`
  closes a connection from any goroutine, also while another one is
  blocked reading or writing. `Conn.ReadMessageContext` and
  `Conn.WriteMessageContext` close it the same way when their context
  ends during the call (a context that had already ended fails the call
  without closing anything), and neither touches the connection's
  deadlines.
- **Autobahn|Testsuite conformance**: the full 517-case matrix passes in
  both directions ("All cases passed"), most recently on 2026-10-13 on
  GitHub-hosted linux/amd64 and on darwin/arm64. See
  [Conformance](#conformance).
- **93.9% statement coverage** across the core module and `internal/*`
  packages (≥85% required), and **1,461,410,711 combined fuzz executions**
  across four targets (`FuzzMask`, `FuzzValidator`, `FuzzDecodeHeader`,
  `FuzzParseExtensions`), 10 minutes each, **zero crashes**.

## Benchmarks

The current Phase 0 harness uses strict policy schema v3, sample schema v2, and
load-generator result schema v5; balanced AB/BA blocks; session/block-
preserving hierarchical inference; mergeable HDR histograms; and fail-closed
open-loop accounting for exact offered arrivals, scheduler lateness, queue
rejection, post-window backlog, and bounded drain completion. Missed or
over-limit scheduler slots are rejected rather than replayed and remain
distinct from full-queue rejection. Only an exchange whose worker starts
before the measurement boundary may complete successfully during the bounded
drain; queued work first started at or after the boundary is a post-window
drop. The harness also records `gows`/`gobwas`/raw client series, strict
quickws UTF-8 and write-error accounting, normalized rusage fields, raw macro
allocation rates with separately recorded control overhead,
immutable CAS receipts, and amd64/arm64 assembly provenance. Stock and custom
`GOEXPERIMENT` series are non-interchangeable. The current baseline is
record-only: Phase 0 requires complete honest measurements, not quickws
superiority. See [`bench/README.md`](bench/README.md) for the exact gate and
fixed evaluator command.

### Historical benchmark archive (not current Phase 0 evidence)

The tables and prose below describe 2026-07-14 and earlier runs. They predate
the complete Phase 0 receipt contract; some use the old flat paired bootstrap,
shorter windows, historical clients, local-only run directories, or validation
profiles that are not eligible for the strict current baseline. They remain
for engineering history only and are not mixed into the current evaluator.

#### darwin/arm64 paired final gate (Apple M3 Max) — gows-serve vs quickws, n=20, 2026-07-14

Pre-registered gate (commit 9b5993e, before the optimization code landed):
seven cells, ratios are gows/quickws with bootstrap 95% CIs, 280/280
samples, zero echo-verification errors. Run directory (local benchrun
output, not committed):
`bench/results/v-next/darwin-arm64/claude-final-324b7b8-20260714T091557Z`.

| cell | throughput ratio [95% CI] | p99 ratio [95% CI] |
|---|---|---|
| 1KiB × 200 conns, pipelined ×8 | **1.3589 [1.3475, 1.4193]** | **0.7364 [0.7280, 0.7445]** |
| 1KiB × 1000 conns, pipelined ×4 | **1.2800 [1.2557, 1.3333]** | **0.7725 [0.7629, 0.8029]** |
| 64B × 1000 conns (closed-loop) | 0.9961 [0.9859, 1.0003] | 0.9914 [0.9638, 1.0388] |
| 1KiB × 200 conns (closed-loop) | 0.9930 [0.9897, 0.9985] | 0.9959 [0.9807, 1.0038] |
| 1KiB × 1000 conns (closed-loop) | 1.0009 [0.9950, 1.0070] | 0.9966 [0.9810, 1.0075] |
| 16KiB × 200 conns (closed-loop) | 1.0000 [0.9955, 1.0040] | 1.0105 [0.9979, 1.0290] |
| 16KiB × 1000 conns (closed-loop) | 1.0039 [0.9873, 1.0068] | 1.0034 [0.9709, 1.0336] |
| **geomean** | **1.0813** | |

Reading it honestly: the pipelined cells — the only cells where a server
architecture *can* differentiate, because the closed-loop cells are
client/kernel-saturated (proven by a five-hypothesis causal study) —
show gows **+35.9% / +28.0% throughput with 26.4% / 22.8% lower p99**,
at **0.73× quickws's server CPU per message and 0.78-0.80× its memory per
connection**. Every closed-loop cell is statistical parity (centers
0.993-1.004). The strict pre-registered letter ("CI lower bound > 1.00 in
every cell") is recorded as FAIL because a saturated tie cannot exceed
1.00 by construction; the run directory above carries the full
verdict.json, provenance, and environment snapshots, including the
disclosed measurement-window deviation (3s+10s windows instead of the
frozen 5s+30s, n=20 and all thresholds unchanged).

#### linux/amd64 (Intel Xeon 8481C, Sapphire Rapids, 44 vCPU) — 1KB payload, 1000 connections, n=5

| lib | msg/s (median) | p50 | p90 | p99 | p999 | allocs/msg |
|---|---:|---|---|---|---|---:|
| **gows** | **974,627** | 931.1µs | 1.748ms | 3.351ms | 6.727ms | 1.00 |
| quickws | 972,038 | 934.6µs | 1.754ms | 3.340ms | 6.682ms | 1.00 |
| gows-noutf8 | 969,779 | 936.2µs | 1.755ms | 3.365ms | 6.681ms | 1.00 |
| gws | 964,603 | 936.0µs | 1.764ms | 3.488ms | 6.810ms | 2.00 |
| fasthttp | 794,148 | 1.020ms | 2.592ms | 4.629ms | 7.132ms | 5.00 |
| gorilla | 781,202 | 1.023ms | 2.637ms | 4.946ms | 7.573ms | 6.01 |
| coder | 670,114 | 1.015ms | 3.634ms | 7.259ms | 12.368ms | 24.01 |
| nbio | 634,932 | 1.455ms | 2.063ms | 3.568ms | 5.889ms | 11.02 |
| gobwas | 372,882 | 1.576ms | 4.977ms | 16.274ms | 25.692ms | 8.01 |

gows has the highest median throughput of all 9 configurations — this
result reproduced across three independent measurement sessions on this
hardware (n=5, then n=10, then a final n=10 after two rounds of read-path
tuning), landing in a 972,112-974,876 msg/s band every time. Full detail,
every session, in
[`bench/results/phase5-linux-amd64.md`](bench/results/phase5-linux-amd64.md).

#### darwin/arm64 (Apple M3 Max, NEON) — 1KB payload, 200 connections, n=5

| lib | msg/s (median) | p50 | p90 | p99 | p999 | allocs/msg |
|---|---:|---|---|---|---|---:|
| quickws | 80,801 | 2.435ms | 2.779ms | 3.060ms | 3.923ms | 1.19 |
| **gows** | **80,643** | 2.435ms | 2.785ms | 3.056ms | 3.795ms | 1.00 |
| fasthttp | 80,610 | 2.429ms | 2.801ms | 3.123ms | 4.117ms | 5.00 |
| gws | 80,569 | 2.436ms | 2.786ms | 3.075ms | 3.976ms | 2.00 |
| gows-noutf8 | 80,567 | 2.435ms | 2.772ms | 3.057ms | 3.847ms | 1.00 |
| gorilla | 80,471 | 2.438ms | 2.803ms | 3.166ms | 4.105ms | 6.02 |
| coder | 80,355 | 2.447ms | 2.790ms | 3.492ms | 4.569ms | 24.01 |
| nbio | 79,934 | 2.440ms | 2.875ms | 3.278ms | 3.712ms | 11.16 |
| gobwas | 67,721 | 2.878ms | 3.460ms | 4.610ms | 5.928ms | 8.01 |

Full table and machine-load caveats in
[`bench/results/phase6-darwin-arm64.md`](bench/results/phase6-darwin-arm64.md).

#### Allocations per message

The one ranking that reproduced identically, with zero reversals, across
every platform and session in this project: `gows` / `gows-noutf8` tied
lowest at **1.00 alloc/msg**, `quickws` close behind at 1.00-1.19,
`gws` at 2.00, up through `coder`'s 24.01. See either table above, or
[`bench/results/phase5-linux-amd64.md`](bench/results/phase5-linux-amd64.md)
and [`bench/results/phase6-darwin-arm64.md`](bench/results/phase6-darwin-arm64.md)
for the cross-platform reproduction.

#### Historical closed-loop interpretation

At the time, the verdict above superseded an older "statistical peers" story
for pipelined traffic. Its closed-loop interpretation was: **on strict
1-request-1-response same-host echo, gows and quickws are statistical
performance peers —
across 5 independent measurement sessions on two ISAs (amd64 and arm64),
whichever of throughput or p99 either library "won" flipped between
overlapping sample distributions every time. Every other library measured
in this project is consistently, unambiguously behind both of them.**
A five-hypothesis causal study (read-buffer geometry, GC mode, send-buffer
admission on both sides, scheduler wakeup-latency traces) rejected every
mechanism that might separate them there and showed an earlier apparent
+5.2% p99 deficit does not reproduce — the cells are saturated, not
hiding a difference (per-experiment run directories with verdict.json
CIs live under the local, uncommitted `bench/results/v-next/darwin-arm64/`:
the `claude-h1-*`, `claude-h5-*`, and `claude-h2-*` runs).

The evidence, session by session (full data in
[`bench/results/phase5-linux-amd64.md`](bench/results/phase5-linux-amd64.md)):

| session | platform | throughput | p99 |
|---|---|---|---|
| original (n=5) | linux/amd64 | gows ahead, +0.27% | quickws ahead, +0.33% |
| rerun (n=10) | linux/amd64 | gows ahead, +0.03% | quickws ahead, +0.10% |
| final (n=10) | linux/amd64 | gows ahead, +0.10% | quickws ahead, +0.95% |
| AC6 (n=5) | darwin/arm64 | quickws ahead, +0.20% | gows ahead, +0.14% |

In every one of these eight comparisons, the two libraries' sample ranges
overlap substantially to completely — e.g. the final linux/amd64 session's
p99: gows's full 10-sample range is [3.319, 3.396]ms, quickws's is
[3.301, 3.551]ms, one fully contains most of the other. A CPU profile of
gows under the primary-config load found **zero sampled time in UTF-8
validation** (grep for `utf8`/`Valid`/`Feed` across the full profile: no
matches — its cost is below the ~0.5% sampling resolution), which rules
out "validation is the tax" as an explanation for any of this. The honest
reading: gows has the highest throughput of the full 9-library field at
every configuration measured, and its tail latency is statistically
indistinguishable from the one library that sometimes edges it out. This
is reported as a tie, not rounded up to a win.

#### Historical 16KB investigation

The 2026-07-14 paired gate reported the 16KiB cells vs quickws as
statistical ties on darwin/arm64 (throughput ratios 1.0000 and 1.0039,
CIs straddling 1.0) — the earlier quickws-side gap does not reproduce
there with the then-current write path and measurement client. What remained
open: the older linux/amd64 sessions had gows trailing `gws` (~2.3-2.6%)
and `quickws` (~0.9-1.6%) at 16KB with **zero overlap** between throughput
ranges — a real gap in that context, not noise — and that configuration
has not been re-measured since the write-path and header-decode changes
landed. `gows-noutf8` didn't close it, ruling out validation cost as the
cause.

Root-caused via `strace -c -f` under matched load: for the same 16KB
frame, gows issues **~5.02 `read(2)` calls per message against gws's
~2.00** — not because of a hard buffer-size cap (gows's read path
(`reader.go`, `readFramePayload`/`readDirect`) requests the entire
remaining payload length in one logical `Read` call, not a fixed-size
chunk), but because of **arrival pacing**: a leaner, shorter read loop
re-enters `conn.Read` sooner after the netpoller wakes it, which means
less of a wire peer's second, separately-written chunk (many client
implementations write a frame's header and payload as two distinct
`Write` calls) has actually arrived in the kernel by the time gows asks —
so it takes more reads to drain the same message. Being faster per
iteration perversely costs more iterations here. `MSG_WAITALL` was
evaluated as a fix and rejected: on the non-blocking sockets Go's
netpoller requires, it doesn't block in-kernel across multiple future
arrivals — it's an atomic single-attempt gate that returns `EAGAIN`
immediately (discarding whatever partial bytes did arrive) if the full
requested length isn't already buffered, so it doesn't reduce the read
count and can add wasted round-trips instead. Two tuning attempts
(copy-elimination, then an uncapped single `readDirect` call) were tried
during this project; neither moved the number. This is recorded as an
open, unresolved item — not a fix claimed and not swept under the rug.
The full read-size histograms, CPU profiles, and strace evidence are in
[`bench/results/phase5-raw/profiles/`](bench/results/phase5-raw/profiles/) and
`reader.go`'s own doc comments on `readFramePayload`/`readDirect`.

#### Historical report locations

Committed historical reports remain under [`bench/results`](bench/results).
Local run-directory names above are provenance hints, not immutable artifacts,
and may no longer exist. Reproduce current Phase 0 evidence only through the
tracked receipt and evaluator described in [`bench/README.md`](bench/README.md).

## Quick start

`Dial`, `Upgrade`, and `UpgradeHTTP` return `(*gows.Conn, gows.Handshake, error)`.
Use the `Conn` directly for WebSocket I/O. Use the `Handshake` to inspect the
selected subprotocol or compression parameters. The `Conn` reads any bytes
buffered past the handshake first, so the returned `Handshake.Buffered` is nil.
Pass connection options such as `WithReadLimit` to any of the three calls;
options cannot override the buffered bytes or negotiated compression settings.

[`TestREADMECodeBlocksCompile`](readme_test.go) checks that every Go example
in this README compiles against the local module.

### Server (`net.Conn`)

On a connection from your listener, `Upgrader.Upgrade` performs the handshake.
It leaves the connection open on failure; the caller must close it.

```go
package main

import (
	"context"
	"log"
	"net"

	"github.com/zchee/gows"
)

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:9001")
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(conn)
	}
}

func serve(conn net.Conn) {
	up := gows.Upgrader{EnableCompression: true}
	c, _, err := up.Upgrade(conn, gows.WithReadLimit(1<<20))
	if err != nil {
		conn.Close()
		return
	}
	defer c.Close(context.Background(), gows.CloseNormalClosure, "")

	for {
		op, payload, err := c.ReadMessage()
		if err != nil {
			return
		}
		if err := c.WriteMessage(op, payload); err != nil {
			return
		}
	}
}
```

### Server (`net/http`)

In an HTTP handler, use `UpgradeHTTP` to hijack the connection. This echo
handler uses `Serve` and `WriteMessageBuffered` to send replies to buffered
messages in batches.

```go
package main

import (
	"log"
	"net/http"

	"github.com/zchee/gows"
)

func main() {
	http.HandleFunc("/ws", handleWS)
	log.Fatal(http.ListenAndServe("127.0.0.1:9001", nil))
}

func handleWS(w http.ResponseWriter, r *http.Request) {
	up := gows.Upgrader{
		OriginCheck: func(origin []byte) bool {
			return len(origin) == 0 || string(origin) == "http://127.0.0.1:9001"
		},
	}
	c, _, err := up.UpgradeHTTP(w, r, gows.WithReadLimit(1<<20))
	if err != nil {
		return
	}
	defer c.CloseNow()
	_ = c.Serve(func(op gows.Opcode, payload []byte) error {
		return c.WriteMessageBuffered(op, payload)
	})
}
```

`gows.UpgradeHTTP` uses a zero-value `Upgrader`, which accepts every origin.
Set `OriginCheck` to enforce your application's browser origin policy.
`UpgradeHTTP` writes an HTTP error for a rejected request or a failed hijack.
Invalid window settings leave the response writer untouched. If the 101
response fails after the hijack, `UpgradeHTTP` closes the hijacked connection.

### Client

`gows.Dial` accepts `ws` and `wss` URLs. Its context bounds the opening
handshake, not the lifetime of the connection. Use a `Dialer` to configure
compression, subprotocols, or the transport.

```go
package main

import (
	"context"
	"log"
	"time"

	"github.com/zchee/gows"
)

func main() {
	if err := echo(); err != nil {
		log.Fatal(err)
	}
}

func echo() error {
	ctx := context.Background()
	c, hs, err := gows.Dial(ctx, "ws://127.0.0.1:9001/ws", gows.WithReadLimit(1<<20))
	if err != nil {
		return err
	}
	defer c.CloseNow()
	log.Printf("peer=%s subprotocol=%q", c.NetConn().RemoteAddr(), hs.Subprotocol)

	if err := c.WriteMessage(gows.OpcodeText, []byte("hello")); err != nil {
		return err
	}
	op, payload, err := c.ReadMessage()
	if err != nil {
		return err
	}
	log.Printf("received opcode=%d payload=%q", op, payload)

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return c.Close(closeCtx, gows.CloseNormalClosure, "")
}
```

### Client through an `*http.Client`

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/zchee/gows"
)

// open dials through hc, so its transport, redirect policy and cookie jar
// apply, and returns a refused handshake's status as an error.
func open(ctx context.Context, hc *http.Client, url string) (*gows.Conn, error) {
	dialer := gows.Dialer{HTTPClient: hc, MaxErrorBodyBytes: 4096}
	c, _, err := dialer.Dial(ctx, url)
	if refused, ok := errors.AsType[*gows.UnexpectedStatusError](err); ok {
		// refused.Header and refused.Body hold the server's response.
		return nil, fmt.Errorf("handshake refused with status %d: %w", refused.StatusCode, err)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func main() {
	// The server can stall while Dial reads a refusal body.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := open(ctx, http.DefaultClient, "ws://127.0.0.1:9001/ws")
	if err != nil {
		panic(err)
	}
	defer c.CloseNow()
}
```

`NetDial`, `TLSConfig`, `Proxy` and `CheckRedirect` cannot be combined with
`HTTPClient` (`ErrConflictingHTTPClient`): the client owns those concerns.
A transport that does not report its connection through
`net/http/httptrace`, or whose 101 response body is not writable, is refused
with `ErrUnsupportedHTTPTransport`, because gows could not write frames
through it or set its deadlines. When the request's client trace has a
`GotConn` hook, a custom transport calls it with the connection carrying the
101 response. A wrapper that replaces the request context must preserve its
trace, cancellation and deadline; use `req.Context()` itself, or a context
derived from it that keeps them (`context.WithValue` does,
`context.WithoutCancel` does not). Do not send later requests with that trace, or the
deadlines could reach the wrong connection.

By default, a failed request keeps only the kinds of error the built-in path also
reports: the context's error and cause, network and TLS errors
(`net/http.ErrSchemeMismatch` for a plain-HTTP answer to a `wss` dial), an
early end of the response, a transport timeout (as
`os.ErrDeadlineExceeded`), and your `CheckRedirect`'s error
(`ErrTooManyRedirects` when the client has none). Any other failure, such
as a malformed response, a proxy's refusal or another error of your own
`RoundTripper`, is reported as `ErrHTTPRequestFailed` without `net/http`'s
text, which could quote the peer. `Dialer.ExposeHTTPClientError` adds the
client's `Do` error to the chain after the ordinary dial error. The dial
error's text stays the same; the unwrapped error's text may quote the peer.

### Working with a `net.Conn`

To inspect a connection's addresses or set deadlines, use `c.NetConn()`.
Do not read, write, or close it directly: those operations bypass WebSocket
framing and the `Conn`'s state. On a native `ws` dial this is the dialed
connection; on `wss` it is the `*tls.Conn`. With `Dialer.HTTPClient` it is a
wrapper around the HTTP 101 response body, not the underlying socket.

To supply a Unix socket or an existing connection to `Dial`, set `Dialer.NetDial`.
Once `NetDial` returns a connection successfully, a failed handshake closes it.
If you enable redirects, `NetDial` must supply a new connection for each hop.

If you need to own the transport separately, use the handshake-only methods:

| Starting point | Handshake call | To start using gows framing |
|---|---|---|
| Client | `nc, hs, err := d.DialNetConn(ctx, url)` | `gows.NewClientConn(nc, gows.WithHandshake(hs))` |
| Server with an accepted `net.Conn` | `hs, err := up.Handshake(nc)` | `gows.NewServerConn(nc, gows.WithHandshake(hs))` |
| Server in an HTTP handler | `nc, hs, err := up.UpgradeHTTPNetConn(w, r)` | `gows.NewServerConn(nc, gows.WithHandshake(hs))` |

Check `err` before constructing the `Conn`. `WithHandshake` preserves any
bytes buffered past the handshake and applies the negotiated compression
settings. With `Dialer.HTTPClient`, `hs.Buffered` is nil even for `DialNetConn`:
the response body supplies those bytes. With `Upgrader.RawPath` on an accepted
connection, call `hs.Release()` when finished with `hs.RawPath()` and `hs.RawQuery()`.

### Closing a connection

- **Graceful, message mode:** `c.Close(ctx, code, reason)` sends a Close frame,
  waits for the peer's Close, and closes the transport. Call it on the reading
  goroutine or after that goroutine has returned. The write and wait share the
  context deadline, or `WithCloseTimeout` if there is no deadline. Do not change
  transport deadlines during the handshake.
- **Graceful, message mode with another goroutine reading:** call `c.WriteClose(code, reason)`.
  It does not wait for a reply. With `ReadMessage`, read until an error;
  a peer Close returns `*gows.CloseError`. The received reason is in `Reason`,
  not the error text.
- **Graceful, frame mode:** send the Close with `WriteFrame`. Once `ReadFrame`
  has returned the peer's Close frame and your Close has been sent, call `CloseNow`.
- **Abrupt, either mode:** `c.CloseNow()` closes the transport without sending
  a Close frame and interrupts blocked I/O. Any goroutine can call it. It does
  not invalidate an already returned frame payload. The reader releases buffers
  when it observes the closed transport. In message mode, `Close` can also
  release them after the reader has stopped.

Do not retry a failed transport write on the same connection. If gows retained
the error, later message-mode `WriteMessage` calls return it. A retained error
wraps its cause and matches `net.ErrClosed`.
An empty message-mode `Flush` still
returns nil. A graceful `Close` on an already closed message-mode connection
returns nil; it does not report an earlier write failure.

## Migrating from other Go WebSocket libraries

### From `github.com/coder/websocket`

| coder/websocket | gows |
|---|---|
| `websocket.Dial(ctx, url, opts)` | `gows.Dial(ctx, url)` or `d.Dial(ctx, url)` with a configured `gows.Dialer`. The second result is a `gows.Handshake`, not an `*http.Response`. Check the error for `*gows.UnexpectedStatusError` to get the HTTP status when available. |
| `websocket.Accept(w, r, opts)` | `up.UpgradeHTTP(w, r)` returns a `*gows.Conn`, `gows.Handshake`, and error. Set `up.OriginCheck` explicitly to retain an origin restriction; unlike coder's default, gows accepts every origin by default. |
| `c.Read(ctx)` | `c.ReadMessageContext(ctx)` returns a payload owned by the connection until the next read or `Close`; use `bytes.Clone` to keep it. |
| `c.Close(code, reason)` | Call `c.Close(ctx, gows.CloseCode(code), reason)` on the reader goroutine or after the reader has exited and finished using its last payload; with a separate reader, follow the [runnable `WriteClose` example](https://pkg.go.dev/github.com/zchee/gows#example-Conn.Close-BesideReader). |
| `websocket.CloseStatus(err)` | Check `errors.AsType[*gows.CloseError](err)` and its code before treating `net.ErrClosed` as success. |
| Invalid UTF-8 in a text message | If `ReadMessage` detects invalid UTF-8, it fails the connection with code 1007; `gows.WithSkipUTF8Validation(true)` disables that check. |
| `c.SetReadLimit(n)` | For a positive limit, pass `gows.WithReadLimit(n)` at construction. coder uses -1 for unlimited and 0 for empty messages only; gows ignores a non-positive value, so the limit stays what it was (32 MiB by default). |
| Dial URL | Use `ws` or `wss`, not `http` or `https`. |
| Extra request headers | Reserved handshake headers in `Dialer.HTTPHeader` are rejected with `gows.ErrReservedHeader`, not overwritten. |
| Custom HTTP transport | Its 101 body must support reads, writes and close, and the transport must report the connection carrying it through the request's `GotConn` trace hook. |
| HTTP client errors | Set `Dialer.ExposeHTTPClientError` to include the original `Do` error in the dial error's chain. |
| `c.CloseNow()` | `c.CloseNow()` closes without a WebSocket handshake, including from a goroutine other than the reader. |

### From `github.com/gorilla/websocket`

| gorilla/websocket | gows |
|---|---|
| `d.Dial(url, header)` or `d.DialContext(ctx, url, header)` | Set `gows.Dialer.HTTPHeader`, then call `d.Dial(ctx, url)`. Use `gows.Dial(ctx, url)` for defaults. Inspect the returned `gows.Handshake` on success. On failure, check the error for `*gows.UnexpectedStatusError` to get the HTTP status when available. |
| `up.Upgrade(w, r, header)` | Use `up.UpgradeHTTP(w, r)`, not `up.Upgrade(nc)`. Set `OriginCheck` to preserve gorilla's default origin restriction. For extra response headers, add them to `w.Header()` before the call and enable `ForwardResponseHeaders`. |
| `c.Close()` (gorilla has no `CloseNow` method) | `c.CloseNow()` closes the transport without a Close frame. It can run alongside the reader. |
| `c.WriteControl(websocket.CloseMessage, data, deadline)` | `c.WriteClose(code, reason)` sends a Close frame without waiting. To bound the write, use `c.SetWriteDeadline(deadline)`; this affects all writers. For the full handshake, use `c.Close(ctx, code, reason)` on the reading goroutine or after it has returned. |

## Conformance

gows is run against the full [Autobahn|Testsuite](https://github.com/crossbario/autobahn-testsuite)
517-case matrix in both directions, with the pinned image digest and the
case-generator hash recorded in each run's `provenance.json` by
[`autobahn/run.sh`](autobahn/run.sh). The verdict is "All cases passed"
in both directions; the per-direction counts are:

| Direction | OK | UNIMPLEMENTED | INFORMATIONAL | NON-CONFORMANT |
|---|---:|---:|---:|---:|
| server (gows accepts the suite's fuzzingclient) | 478 | 36 | 3 | 0 |
| client (gows dials the suite's fuzzingserver) | 442 | 72 | 3 | 0 |

UNIMPLEMENTED entries are the optional permessage-deflate parameter
offers the suite probes; INFORMATIONAL cases carry no verdict by design.

Most recent runs, both on the library code of commit `f9d6f0a`:

- 2026-10-13, GitHub-hosted `ubuntu-26.04` with stock Go 1.26.8
  (linux/amd64, host network mode), both directions:
  [workflow run 38400935857](https://github.com/zchee/gows/actions/runs/38400935857).
  The report trees are attached to that run as artifacts.
- 2026-10-13, darwin/arm64 (Apple M3 Max) against Docker Desktop (bridge
  network mode), both directions, identical counts.

Earlier full-matrix runs on 2026-07-14 at commits `44c8417` and `324b7b8`
produced the same counts. The `autobahn` workflow is dispatched by hand
because a full run takes several minutes per direction on a hosted
runner; `ci.yaml` covers the unit, race, purego and fuzz gates on every
push and pull request.

The implementation covers:

- the `NextReader` / `NextWriter` streaming message APIs;
- opt-in permessage-deflate context takeover;
- valued and bare `client_max_window_bits` offers, including the trusted
  server hint path; and
- a zero-dependency core module, with the optional klauspost backend
  isolated in the separate `github.com/zchee/gows/flatekp` module.

## Non-goals and deferred work

- **gorilla compatibility surface**: the streaming APIs are implemented, but
  a broader `compat/gorilla` package is deferred until there is demonstrated
  demand. It would create a long-lived compatibility contract beyond the
  current API.
- **klauspost in the core module**: the optional backend is implemented in
  `flatekp/`, a separate Go module. It is intentionally not imported by the
  root module, which remains zero-dependency.
- **Event-loop / reactor mode**: deliberately not pursued. Historical
  evidence pointed the other way for throughput-bound workloads: reactor
  designs pay mandatory extra copies per message (nbio's own model loses the echo
  matrix above), and the 2026-07 platform study found darwin offers no
  cross-connection batching syscalls for a reactor to exploit — the
  drain-and-coalesce `Serve` loop captures the batching win inside the
  goroutine-per-connection model instead. A reactor only becomes
  interesting again at very high connection counts (C100k+), where
  per-connection memory dominates.
- **16 KiB performance tuning (linux/amd64 vs gws)**: historical darwin/arm64
  16KiB cells measured ties vs quickws (see Benchmarks), but the
  older linux/amd64 gap vs gws predates the new write path and has not
  been re-measured. Prior syscall-pacing and `MSG_WAITALL` experiments did
  not produce an accepted improvement; further work requires re-running
  that matrix under the current Phase 0 contract first.
- **arm64 SIMD dispatch thresholds are calibrated; amd64's UTF-8 threshold
  is not.** `internal/utf8x/valid_simd_amd64.go` still carries its
  pre-campaign placeholder pending a benchstat pass on amd64 hardware
  (the M-series calibration methodology to replicate is documented in the
  calibration godocs of [`internal/mask`](internal/mask/) and
  [`internal/utf8x`](internal/utf8x/), whose thresholds also record that
  two strengthening kernels were built, measured, and rejected on their
  pre-set gates).

## License

[Apache License 2.0](LICENSE).
