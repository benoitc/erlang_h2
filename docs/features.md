# Features

`h2` implements HTTP/2 as a client and a server on top of Erlang/OTP sockets. This page lists what is supported, what is intentionally left out, and the internal modules a library user may want to know about.

## Supported

### Protocol (RFC 7540 / RFC 9113)

- Connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) and exact-match validation on the server.
- All frame types: `DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`. `PUSH_PROMISE` is decoded but not generated (push disabled).
- Stream state machine per §5.1 with correct transitions for `idle → open → half_closed_{local,remote} → closed`, including reserved states for reception of PUSH_PROMISE.
- Flow control at both connection and stream level, including `SETTINGS_INITIAL_WINDOW_SIZE` retroactive adjustment with signed 32-bit overflow detection.
- Configurable connection receive window: `connection_window_size` (client and server, 65535..2147483647, default 65535) is granted with one stream-0 `WINDOW_UPDATE` after our SETTINGS and is the refill target afterwards.
- SETTINGS negotiation: synchronous ACK timing, `SETTINGS_TIMEOUT`, validation of each parameter's legal range.
- Graceful GOAWAY (§6.8): a warning GOAWAY (last stream id 2^31-1), then the real one after 100 ms. Streams at or below its last stream id run to completion and the connection closes when the last one ends, bounded by `goaway_timeout` (default 3000 ms; per call with `h2:goaway(Conn, #{timeout => Ms})`). Streams the peer opens above it are discarded: their header blocks are still decoded to keep HPACK in step and their DATA still counts against the connection window. A later GOAWAY never raises the last stream id. On a client GOAWAY the built-in server finishes the client's requests the same way.
- CONTINUATION interleaving: only CONTINUATION frames on the same stream accepted between HEADERS and END_HEADERS; anything else is a `PROTOCOL_ERROR`.
- Pseudo-header validation: required set per direction, order rule, lowercase header names, `:path` non-empty for non-CONNECT, singleton `Host` (duplicate or conflicting `Host` fields rejected per RFC 9110 §5.2/§7.2 and RFC 9113 §8.3.1), and `:authority` / `Host` consistency.
- Field syntax: names restricted to RFC 9110 §5.6.2 `tchar` (rejects SP/HTAB/colon in regular headers, DEL, non-ASCII); values reject NUL/CR/LF and leading/trailing SP/HTAB.
- Connection-specific headers rejected (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`).
- `Content-Length` enforcement (RFC 9110 §8.6, RFC 9113 §8.1.1): strict `1*DIGIT` ASCII decimal syntax (signed values like `+1`/`-1`, empty values, whitespace, and non-digits rejected on both inbound and outbound requests and responses), mismatched duplicates rejected, DATA overshoot or END_STREAM mismatch → stream `PROTOCOL_ERROR`.
- Responses with no content (HEAD, 204, 304; RFC 9110 §6.4.1). Server: the response is one HEADERS block (plus CONTINUATION) with END_STREAM. A body or trailers offered anyway are dropped and `respond/5`, `send_data` and `send_trailers` return `ok`; no flow-control window is charged. Client: DATA after such a response is rejected and never delivered (stream `PROTOCOL_ERROR` without END_STREAM on HEADERS, connection `STREAM_CLOSED` after it, §5.1).
- `Content-Length` is removed from 1xx and 204 responses the server sends (RFC 9110 §8.6); kept on 304 and HEAD.
- A request body still arriving after an early 204 is accepted.
- Any stream h2 resets because of what the peer sent (malformed headers or trailers, a `Content-Length` mismatch, trailers on a CONNECT tunnel, a flow-control violation, a frame on a half-closed stream) is closed and delivers `{stream_reset, StreamId, ErrorCode}` once to the stream handler or owner, with the error code h2 sent (§5.4.2).
- DATA and bounded in-flight HEADERS (response or trailers) the peer sent before it saw our RST_STREAM (`h2:cancel/3`, handler crash reset, or another reset h2 sent) are minimally processed (connection window §6.9, HPACK decode §4.3) and discarded, not reset again (§5.1, §5.4.2). Discarded DATA is bounded by what was left of the stream window at the reset (since a closed stream gets no WINDOW_UPDATE) and in-flight HEADERS are capped at 2 blocks; frames past those bounds, frames on a stream the peer had already ended, and frames after the peer's own RST_STREAM remain a stream error `STREAM_CLOSED` counted against the reset budget.
- 1xx interim responses delivered as a distinct `informational` event; 101 rejected on both send and receive (§8.6). The server never ends the stream on a 1xx, even on HEAD; `respond/5` refuses 1xx (`{error, informational_status}`), a 1xx or second final response after a final response has already been sent on an open/half-closed stream returns `{error, final_response_sent}`, and DATA or trailers after only a 1xx return `{error, no_final_response}`.
- `SETTINGS_MAX_HEADER_LIST_SIZE` enforced in both directions (outbound: `{error, header_list_too_large}`; inbound: stream `PROTOCOL_ERROR`).
- Padded DATA: full padded payload counted against the wire flow-control window (RFC 9113 §6.1, §6.9); post-reset DATA still consumes the connection window. In `manual` receive flow-control mode, discarded padding is accounted for internally separately from unconsumed application bytes so padding cannot permanently leak stream receive credit or deadlock a stream.
- Oversized HEADERS blocks automatically split into HEADERS + CONTINUATION chain (§4.2).
- Error codes per §7 plus per-type stream-id validation on receive.
- CONNECT tunnel mode (§8.3): a 2xx response promotes the stream to a raw byte tunnel; `END_STREAM` is half-close, trailers rejected, CL/TE rejected.
- Extended CONNECT (RFC 8441): server opt-in via `enable_connect_protocol => true` advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`; client opts in via `h2:request(Conn, Headers, #{protocol => <<"websocket">>})`. `:scheme`, `:path`, `:authority`, `:protocol` all required; client refuses with `{error, extended_connect_disabled}` until the peer has advertised the setting; server rejects inbound `:protocol` with `PROTOCOL_ERROR` if it has not opted in. Tunnel semantics same as vanilla CONNECT.

### HPACK (RFC 7541)

- Static table (61 entries), dynamic table (FIFO eviction), Huffman coding, variable-length integer encoding.
- `SETTINGS_HEADER_TABLE_SIZE` propagated to both encoders; the encoder emits the mandatory Dynamic Table Size Update(s) at the start of the next header block when the peer changes the table size (RFC 7541 §4.2, §6.3), and the decoder enforces that any size update is `≤` the peer-advertised cap and appears only at the start of a header block.
- Huffman decoder is a table-driven 8-bit state machine (one tuple lookup per input byte); it rejects an embedded EOS symbol and rejects padding that isn't strictly a prefix of `11…1`.
- Dynamic table is a map keyed by insertion sequence, so indexed lookup/insert/eviction are O(1); the encoder static-table lookup is an O(1) precomputed map.
- Encode and decode tables are precomputed, shared (`persistent_term`), and initialized at module load.

### TLS

- ALPN `h2` required on the client, advertised on the server.
- TLS 1.2 and 1.3.
- SNI carried automatically from the client hostname. A host given as an IP
  address gets no server name (RFC 6066 §3), and the server certificate is
  still checked against the address. IPv6 addresses connect over TLS and TCP.
- Handshake runs in the per-connection process, so a stalled peer can't block
  an acceptor's accept queue.
- Dual-stack listeners are the caller's to own: resolve ALPN yourself and pass
  the `h2` sockets to `h2:serve_socket/2`.

### API surface

Public module `h2`:

```erlang
%% Client
h2:connect/2,3
h2:wait_connected/1,2
h2:request/2,3,4,5
h2:send_data/3,4,5      %% /5 takes #{block => Timeout} for blocking backpressure
h2:consume/3            %% replenish receive window in manual flow-control mode
h2:consume_async/3      %% fire-and-forget cast variant of consume/3 (coalesced)
h2:send_trailers/3
h2:cancel/2,3
h2:cancel_async/2,3     %% fire-and-forget cast variant of cancel/2,3
h2:set_stream_handler/3,4
h2:unset_stream_handler/2
h2:goaway/1,2         %% /2 takes an error code or #{error, timeout}
h2:close/1
h2:controlling_process/2

%% Server
h2:start_server/2,3
h2:stop_server/1
h2:server_port/1
h2:serve_socket/2       %% serve a socket you accepted and handshook yourself
h2:send_response/4,5    %% /5 takes #{report_peer_settings => true}
h2:respond/5            %% combined headers+body fast path (coalesced & batched)
h2:respond_async/5      %% fire-and-forget cast variant of respond/5 (coalesced)

%% Inspection
h2:get_settings/1
h2:get_peer_settings/1
h2:peername/1
h2:peercert/1           %% peer TLS certificate (DER); connection or socket
h2:connection_info/1    %% transport, TLS version, ALPN, SNI; connection or socket
```

See the README for usage snippets and `src/h2.erl` for full edoc.

### Events to the owner process

```erlang
{h2, Conn, connected}
{h2, Conn, {request, StreamId, Method, Path, Headers}}             %% server owner (default)
{h2, Conn, {request, StreamId, Method, Path, Headers, EndStream}}  %% server owner with request_end_stream => true
{h2, Conn, {response, StreamId, Status, Headers}}
{h2, Conn, {informational, StreamId, Status, Headers}}    %% 1xx interim
{h2, Conn, {data, StreamId, Data, EndStream}}
{h2, Conn, {trailers, StreamId, Headers}}
{h2, Conn, {stream_reset, StreamId, ErrorCode}}
{h2, Conn, {goaway, LastStreamId, ErrorCode}}
{h2, Conn, {closed, Reason}}
{h2, Conn, {peer_settings, Settings}}   %% with notify_peer_settings => true
{h2, Conn, stream_available}            %% with notify_stream_available => true
```

A client connection is not linked to its owner: it monitors the owner and reports every close, the server's included, with `{closed, Reason}`, never with an exit signal (see [Architecture](architecture.md)).

All per-stream events (`response`, `informational`, `data`, `trailers`, `stream_reset`) are routed to the process registered via `h2:set_stream_handler/3,4` (or set at creation with `#{handler => Pid}`) if one is set; otherwise on a server with connection-wide `stream_handler => Pid` they go directly to `Pid`, on a server without one (or a client with `defer => true`) they are buffered and replayed in arrival order when `set_stream_handler/3,4` is called, and on a client without `defer => true` they fall back to the connection owner. `unset_stream_handler/2` clears a per-stream override so subsequent events revert to the connection-wide `stream_handler` (if set) or default routing. The connection-wide `goaway` and `closed` events are delivered to the owner, any connection-wide `stream_handler`, and every registered per-stream handler so call processes and embedder routers learn the connection is going away.

### Server dispatch and transport options

- **Dispatch mode (`handler_mode`):** `spawn` (default) spawns a process per request in the server connection owner loop; `inline` calls the handler directly in the owner loop without spawning an intermediate process (must not block, so request dispatch, `peer_settings`, and `goaway` handling on that connection do not stall).
- **Per-connection event loop (`connection_handler`):** `connection_handler => fun((Conn, ConnInfo) -> any())` (supported in both `h2:start_server/2,3` and `h2:serve_socket/2`; `handler` is optional when provided) runs a single embedder-owned event loop inside the connection owner process with `trap_exit` enabled and `stream_handler => self()` auto-wired (unless `stream_handler` is set explicitly), delivering `{request, ...}` and stream/connection events in strict FIFO order while honoring `flow_control => manual` from byte 0 and per-stream `set_stream_handler/3,4` overrides.
- **Bodyless-request fast path (`request_end_stream`):** `request_end_stream => true` (default `false`) emits `{h2, Conn, {request, StreamId, Method, Path, Headers, EndStream}}` and skips emitting or buffering the synthetic trailing `{data, StreamId, <<>>, true}` when `EndStream =:= true`.
- **Handler metadata and callbacks:** 6-arity handlers (`fun/6` or `Mod:handle_request/6`, preferred over `Mod:handle_request/5`) receive cached `ConnInfo = #{peer := Peer, peercert := PeerCert}` read once at connection startup.
- **Connection-wide receive defaults:** `flow_control => manual` enables manual receive flow control from byte 0 of every accepted stream; `stream_handler => Pid` sets a default per-stream event receiver (overridable per stream with `set_stream_handler/3,4`).
- **Bounded socket activation (`socket_active`):** `socket_active => once | 1..32767` (client and server) controls inbound socket activation in live states. TLS (`ssl`) defaults to `16` (re-arming on `{ssl_passive, Socket}` to avoid 15/16 per-read `ssl:setopts` calls while bounding unread mailbox data to at most 16 TLS records), cleartext (`gen_tcp`) defaults to `once`, and `closing` always switches back to `{active, once}`.
- **`TCP_NODELAY`:** enabled by default on built-in TLS and cleartext server listeners (`ssl_opts => [{nodelay, false}]` overrides on TLS listeners; cleartext TCP listeners always enable `{nodelay, true}`; `serve_socket/2` leaves socket options to the caller).

`peer_settings` is sent only with the `notify_peer_settings => true` connect option, after each peer SETTINGS frame is applied and acknowledged (the first one included). On the server, a handler module may export `handle_peer_settings(Conn, Settings)` to receive the same map.

`stream_available` is sent only on a client with the `notify_stream_available => true` connect option. After a request is refused with `max_streams_exceeded`, it is sent once, the first time a new stream fits under the peer's SETTINGS_MAX_CONCURRENT_STREAMS: one of your streams ends or the peer raises the limit. It is not sent if nothing was refused, or after a GOAWAY in either direction. Another caller may take the slot first, so a retry can be refused again, which arms the next notice.

`stream_reset` means the stream is over: the peer sent RST_STREAM, or h2 sent one because the peer broke the protocol on that stream. `ErrorCode` is the code on the wire, as an atom (`protocol_error`, `flow_control_error`, `stream_closed`, `cancel`, ...), or `body_too_large` for a body over `max_body_size`.

Identical shape to `quic_h3` so application code that dispatches on protocol events can be shared between h2 and h3.

### gRPC bidirectional streaming

The library satisfies the gRPC bidi contract over a single stream: both peers send interleaved DATA concurrently, the client half-closes with `END_STREAM` on its last DATA while still receiving, and the server ends with trailers carrying `grpc-status`. Each call can run in its own process that owns only its stream's events.

- One stream, two directions: after `h2:request(Conn, Headers, #{handler => self(), end_stream => false})`, call `h2:send_data(Conn, Sid, Msg, false)` repeatedly and `h2:send_data(Conn, Sid, <<>>, true)` to half-close the send side; the receive side stays open for response DATA and trailers. The server mirrors this with `h2:send_response/4`, `h2:send_data/4` and `h2:send_trailers/3`.
- Ownership: a call process registers its handler per stream; `h2:controlling_process/2` is not required per call, and an exiting call process does not take down the connection or sibling streams.
- Receive backpressure: `#{flow_control => manual}` (per stream or connection-wide on a server) plus `h2:consume/3` (or the fire-and-forget `h2:consume_async/3` cast) gate WINDOW_UPDATE on consumer progress, bounding in-flight application data to one window when streaming from an untrusted peer while accounting for discarded DATA padding internally.
- Send backpressure: `h2:send_data/5` with `#{block => Timeout}` blocks until the buffered bytes are written to the transport (`ok` only after the write succeeds), the deadline elapses (`{error, timeout}`), or the stream/connection fails (`{error, Reason}`); the default path returns `{error, send_buffer_full}` past the 1 MiB per-stream buffer cap.
- Cancel/teardown: `h2:cancel/2,3` (or the fire-and-forget `h2:cancel_async/2,3` cast) emits RST_STREAM and the peer's handler receives `{stream_reset, Sid, Code}`; `goaway` and `closed` reach the handler too. Deadline/cancel map to RST_STREAM `CANCEL`; `grpc-status` rides in trailers.

## Intentionally out of scope

- **Server push (§8.2)** — deprecated by browsers, removed from HTTP/3.
- **Stream priorities (§5.3)** — deprecated by RFC 9218 (Extensible Priorities). PRIORITY frames and the PRIORITY block on HEADERS are parsed and self-dependency is rejected (§5.3.1), but the priority signal is otherwise ignored; no scheduler applies it.
- **HTTP/2 cleartext upgrade (§3.2)** — this release is ALPN-only. Starting an h2 connection over prior knowledge TCP is supported (`transport => tcp`), but `Upgrade: h2c` from an HTTP/1.1 request is not.
- **Alt-Svc advertisement** — library concern, leave to the caller.
- **The WebTransport session layer** (streams, datagrams and flow control inside the tunnel): it lives in [erlang-webtransport](https://github.com/benoitc/erlang-webtransport). This library supplies what it builds on: Extended CONNECT, extension SETTINGS, the peer's SETTINGS, the TLS version, and the capsule codec.
- **WebSocket framing on top of an Extended CONNECT tunnel** — out of scope here; this library exposes the tunnel via `:protocol`, the framing layer belongs in a dedicated module.

## Internal modules

Useful to know when extending or debugging. [Architecture](architecture.md) explains how they fit together and which of them are public.

| Module | Role |
|---|---|
| `h2_connection` | `gen_statem` owning the socket; one process per connection. |
| `h2_app` / `h2_sup` | Application callback and top-level supervisor. `h2_sup` is a `simple_one_for_one` parent of per-server listeners, so calling `h2:start_server/2` from a short-lived process no longer tears the listener down when the caller exits. |
| `h2` | Besides the public API, holds the accept loop and the per-connection serving code. It is here, not in `h2_listener`, because `h2:serve_socket/2` runs the same code in a process the caller owns (a listener that picks h2 or HTTP/1.1 by ALPN, for example). |
| `h2_listener` | Per-server process spawned under `h2_sup`: owns the listen socket and the lifetime of the acceptors, which run the loop `h2` gives it. |
| `h2_server` | Standalone escript entry point; not used by `h2:start_server/2`. |
| `h2_headers` | Pure validation and reading of header lists: pseudo-headers, field syntax, Content-Length, trailers. |
| `h2_closed_streams` | Bounded memory of how recently closed streams ended, used to classify late frames. |
| `h2_frame` | Pure frame encode/decode with per-type stream-id 0 and size validation. |
| `h2_hpack` | HPACK context type, encode/decode, size updates, Huffman. |
| `h2_settings` | Typed settings map, encode/decode/validate, parameter defaults. |
| `h2_error` | HTTP/2 error code ↔ atom ↔ format-string mapping. |
| `h2_capsule` / `h2_varint` | Capsule Protocol (RFC 9297) and variable-length integer codecs, for protocols carried in an Extended CONNECT tunnel. |

## Testing

[Contributing](contributing.md) says how to run these, how to write a new test, and which file covers which area.

- `rebar3 eunit` — unit tests, raw-socket behaviour tests, and PropEr properties across frame/HPACK/settings/varint.
- `rebar3 ct --suite=test/h2_compliance_SUITE` — RFC compliance, client/server round-trips, CONNECT and Extended CONNECT tunnels, API-parity with `quic_h3`, malformed-message enforcement, flow-control accounting, error paths.
- `rebar3 ct --suite=test/h2_interop_SUITE` — external interop via h2spec (generic + HPACK).
- `rebar3 ct --suite=test/h2_grpc_interop_SUITE` — gRPC interop: a real gRPC client (grpcurl) drives an h2-hosted echo service over a bidi stream. Skipped when grpcurl is absent.
- `rebar3 ct --suite=test/h2_grpc_client_interop_SUITE` — gRPC interop, other direction: our h2 client drives a real grpc-python echo server (identity-serialized bytes, no protobuf) over a bidi stream, exercising client half-close and flow control. Skipped when python3/grpcio is absent (set GRPC_PYTHON to pick the interpreter).
- gRPC bidi coverage: `test/h2_grpc_tests.erl` (behavioural - interleaved roundtrip, late-handler replay, receive/send backpressure, cancel each side, goaway/closed to handler, ownership, plus small-window / many-stream / high-message-count stress) and `test/h2_grpc_frame_tests.erl` (frame vectors - exact WINDOW_UPDATE gating, RST_STREAM CANCEL, no DATA while the window is shut, and trailers queued strictly after buffered DATA).
- `rebar3 dialyzer` / `rebar3 xref` — clean.
