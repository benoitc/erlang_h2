# Changelog

All notable changes to `h2` are documented here. This project follows [Semantic Versioning](https://semver.org/).

## [0.24.0] - 2027-01-01

### Added

- Fire-and-forget asynchronous complete responses let per-request server workers
  hand off status, headers, and body without waiting for a synchronous reply or
  socket write, while coalescing consecutive responses and window updates into
  fewer writes and returning closed immediately if the connection has gone away.
  Oversized header blocks and tunnel responses are handled inside the
  connection, and outbound validation or buffer-cap failures reset open streams
  with an internal error so peers do not hang.
- Bounded multi-read socket activation reduces per-read socket option overhead
  on TLS connections by defaulting TLS sockets to sixteen reads per passive
  refill while keeping cleartext sockets at single-read mode, configurable on
  both clients and servers, and switching back to single-read mode during
  error shutdowns.

## [0.23.0] - 2026-12-31

### Added

- Fire-and-forget asynchronous variants for manual receive-window replenishment
  and stream cancellation let high-throughput streaming consumers and
  connection routers issue window updates and resets without waiting for a
  round-trip reply or socket write, while coalescing consecutive window updates
  into fewer writes.

## [0.22.0] - 2026-12-29

### Added

- Servers now accept an optional per-connection event loop callback
  (`connection_handler`) in both built-in listeners and externally accepted
  sockets, letting embedders handle requests, body chunks, trailers, resets,
  and connection shutdowns in one process in arrival order without spawning a
  process or registering a stream handler per request. Existing manual flow
  control and per-stream handler overrides continue to work alongside it.
- Servers now accept an opt-in `request_end_stream` option that delivers the
  end-of-stream flag directly on request notifications and skips the extra
  synthetic empty data event for requests with no body.

## [0.21.2] - 2026-12-29

### Fixed

- Connections closing after sending a GOAWAY for a connection error (such as
  rate-limiting an abusive flood with ENHANCE_YOUR_CALM) no longer stay parked
  for five seconds when the peer has already closed its socket before the
  connection re-arms reads. On TLS in particular, peers closing immediately
  after receiving GOAWAY left both the connection and server owner processes
  alive until the five-second close timer expired; they now stop immediately.

## [0.21.1] - 2026-12-29

### Fixed

- When a peer changed its advertised HPACK header table size (for example,
  proxies and CDNs that disable the dynamic table by setting it to zero, or
  peers that raise it above the default 4096 bytes), `h2` updated its local
  table without signaling the change in the next header block, causing strict
  peers to close the connection with `COMPRESSION_ERROR` (RFC 7541 §4.2, §6.3).
  The encoder now emits the required dynamic table size update instructions at
  the beginning of the next header block, including both the smallest and final
  sizes when multiple changes occur before the next block.
- A server that refused a request before reading its body and reset the
  stream, for example with `h2:cancel/3` or after a handler crash, answered
  every DATA or header frame the client already had on the way with another
  RST_STREAM. When more than 100 arrived in a second, the server closed the
  whole connection with ENHANCE_YOUR_CALM, and a client cancelling a download
  or request saw the same. In-flight DATA (within the remaining stream window)
  and bounded in-flight header blocks are now minimally processed (counting
  DATA against the connection flow-control window and decoding headers to keep
  HPACK synchronized) and discarded without sending another reset. Frames
  beyond those bounds, frames after the peer already ended its stream, and
  frames on a stream the peer reset are still answered with a reset, so a peer
  that floods is still dropped.

## [0.21.0] - 2026-12-29

### Added

- Server handlers can now accept a sixth argument with cached peer address and
  client certificate information read once when the connection starts, avoiding
  per-request lookups (module handlers prefer `handle_request/6` over
  `handle_request/5`).
- Servers now accept opt-in dispatch and receive options: `handler_mode => inline`
  (runs the handler directly in the server connection owner loop without
  spawning an extra process per request; inline handlers must not block),
  connection-wide `flow_control => manual` from the first byte of each stream,
  and a default `stream_handler => Pid` receiver (overridable per stream with
  `h2:set_stream_handler/3,4`).

### Changed

- Built-in server listen sockets now enable `TCP_NODELAY` (`{nodelay, true}`) by
  default on both TLS and cleartext listeners (overridable on TLS listeners via
  `ssl_opts => [{nodelay, false}]`), paired with strict-FIFO outbound response
  batching (bounded by 64 responses and a 64 KiB exact wire-byte budget) and
  bounded flow-control batching across streams so both single-stream latency
  and multiplexed throughput improve without reordering state-machine events.
- Peer addresses are read once when a connection starts and served from cache,
  returning `{error, closed}` once the connection is gone.
- Header validation, large-response coalescing, and flow-control draining now
  avoid redundant traversals and allocations, maintain a bounded FIFO outbound
  send queue with no stale entries, and skip stream-level window updates for
  streams whose peer has already ended sending.

### Fixed

- Outbound flush and response batches no longer close streams or report `ok` to
  blocking `h2:send_data/5` callers before transport writes succeed. After a
  coalesced DATA write succeeds, every drained stream's DATA transition,
  closure, and blocking waiter `ok` reply is committed before any deferred
  trailer write is attempted; on a transport write failure (including a failed
  `SETTINGS` ACK, a failed buffered DATA flush after `SETTINGS` ACK, or a
  failed deferred trailer write), the connection stops and settles only
  remaining unsatisfied callers and parked waiters once with `{error, Reason}`.
  A fallback-requiring `h2:respond/5` call queued behind a failing response
  batch now receives `{error, Reason}` directly instead of retrying against the
  stopping connection.
- Committed buffered responses, pending `END_STREAM`, and deferred trailers can
  no longer be modified or overwritten while waiting for flow-control credit:
  handler crash recovery now runs atomically inside `h2_connection` (sending
  `500` before final headers or after 1xx only, preserving already-committed
  buffered `END_STREAM` or deferred trailers, and resetting incomplete
  streaming/tunnel responses with `RST_STREAM(INTERNAL_ERROR)` to release the
  stream slot without burning peer-abuse reset budgets), and subsequent
  blocking or non-blocking `send_data` or `send_trailers` calls after a
  committed buffered `END_STREAM` or queued trailers return
  `{error, invalid_stream_state}`.
- `h2:respond/5` now rejects non-empty bodies exceeding the 1 MiB per-stream
  send buffer cap atomically with `{error, send_buffer_full}` before encoding
  or writing headers, instead of emitting orphan `200` headers first; the
  stream stays intact for chunked recovery via `h2:send_response/4` and
  `h2:send_data/4,5` (no-content responses such as HEAD, 204, and 304 still
  drop the body and succeed).
- Closing, cancelling, or resetting a stream now clears deferred trailers and
  guards deferred DATA/trailer drains against closed streams (RFC 9113 §5.1,
  §6.4).
- Sending a second final response on an open or half-closed stream is now
  rejected with `{error, final_response_sent}` on both `h2:send_response/4,5`
  and `h2:respond/5` without mutating pending body data, windows, or HPACK
  state (RFC 9113 §8.1).
- Manual receive flow control now accounts for discarded DATA frame padding
  internally (RFC 9113 §6.1, §6.9) so padding cannot permanently leak stream
  receive credit or deadlock padding-only streams while preserving backpressure
  over unconsumed application bytes.
- `Content-Length` now requires strict ASCII decimal digits (`1*DIGIT`,
  RFC 9110 §8.6), rejecting signed values such as `+1` on both inbound and
  outbound requests and responses while avoiding quadratic bignum conversion
  costs on long digit strings, and duplicate or conflicting `Host` request
  headers are now rejected (RFC 9110 §5.2, §7.2; RFC 9113 §8.3.1).

## [0.20.0] - 2026-12-13

### Added

- `h2:connection_info/1` and `h2:peercert/1` also take a socket, TLS or
  plain TCP, and return `{error, closed}` once the connection is gone. They
  now answer as their `h1` counterparts do, so a caller can treat HTTP/1.1
  and HTTP/2 connections the same way, for example to answer 421 when a
  request's host is not the TLS server name.

### Changed

- `h2:connection_info/1` and `h2:peercert/1` on a connection that had
  stopped made the caller exit; they now return `{error, closed}`. While a
  connection closed after an error they returned `{error, closing}`; they
  now return the values, which are read once when the connection starts.

### Fixed

- Connecting over TLS to an IP address sent that address as the server name
  (SNI), which TLS does not allow; a strict server or proxy could refuse the
  connection or route it wrongly. No server name is sent for an address now,
  and the server certificate is still checked against it. Connecting to an
  IPv6 address failed, over TLS or plain TCP; it now works. The `h2_client`
  script follows the same rule, and now accepts an IPv6 address in brackets
  in its URL, which it used to misread.

## [0.19.1] - 2026-11-30

### Fixed

- A server started with an invalid `connection_window_size`,
  `max_body_size` or `goaway_timeout` started without complaint, then
  dropped every connection it accepted. `h2:serve_socket/2` took the socket
  and closed it the same way. Both now return an error at once, and the
  socket stays yours. `h2:connect` with such a value no longer reaches the
  server first and leaves the socket open: it returns the error before it
  connects.

## [0.19.0] - 2026-11-30

### Fixed

- A server closing a client connection killed the process that had opened
  it, unless that process trapped exits, even when it already had its
  response. Any close by the server did it, with or without a GOAWAY first.
  A close during the connection setup killed the caller instead of making
  `h2:connect` return an error. A process that trapped exits got an exit
  message on top of the `{closed, Reason}` event, and after
  `h2:controlling_process/2` the process that had opened the connection
  could still die with it, or stop it by exiting. A client connection is no
  longer linked to the process that opens it: it watches its owner, stops
  when the owner exits, and reports every close with `{closed, Reason}`.

### Changed

- If your code relied on dying together with its client connection, it no
  longer does: watch for the `{closed, Reason}` event, or monitor the
  connection. Server connections are not affected.

## [0.18.3] - 2026-11-19

### Changed

- Internal reorganisation with no change in behaviour or in the API. Header
  validation and the memory of closed streams moved out of the connection
  module into their own modules, and the calls that send requests and
  responses now share their common steps. Nothing to do when upgrading.

## [0.18.2] - 2026-11-19

### Fixed

- `h2:goaway/1` called from a request handler could return a `not_ready`
  error and do nothing. It happened when the handler ran before the client
  had acknowledged the server's settings, which is common for the first
  request on a connection. The shutdown is now accepted at that point and
  the requests already running still finish.

## [0.18.1] - 2026-11-19

### Fixed

- When h2 reset a stream because of what the peer sent, for example trailers
  on a CONNECT tunnel, malformed headers or a flow-control violation, the
  stream handler was not told and kept waiting on a dead stream. It now
  receives a `stream_reset` event with the error code. On a client without a
  stream handler the owner receives it, so a request answered with a
  malformed response fails at once instead of hanging.
- In a few of these cases the stream was reset for the peer but stayed open
  on our side. It is now closed, and later calls on it return an error.

## [0.18.0] - 2026-11-15

### Fixed

- `h2:goaway/1` closed the connection about 100 ms later even when requests
  were still running, so their responses were lost and the handler failed
  when it answered. The connection now stays open until the requests already
  accepted have finished, then closes (#41).
- When a client sent GOAWAY, the built-in server dropped the connection at
  once, cutting off the responses to requests the client had already sent.
  It now finishes them before closing.
- A peer that opened streams after our final GOAWAY could get the connection
  closed with a protocol error. Those streams are now ignored, as the
  specification requires, and the peer can retry them elsewhere.
- A process returned by `h2:serve_socket/2` exited with a shutdown reason
  instead of `normal` when the client closed the connection without sending
  GOAWAY, which also took down a linked caller.

### Added

- `goaway_timeout` option for clients and servers: how long a graceful
  shutdown waits for open requests before closing anyway. Default 3 seconds.
- `h2:goaway/2` also takes a map, `#{error => Code, timeout => Ms}`, to set
  the wait for one shutdown.

## [0.17.0] - 2026-11-11

### Fixed

- `send_data` and `send_trailers` after a 204, 304 or HEAD response failed
  with `invalid_stream_state`, so a server that ended an empty 204 with
  `send_data` got an error on every such response. They now succeed and send
  nothing, as `respond/5` already did.
- A 100 or 103 sent on a HEAD request ended the stream, so the final response
  could not be sent. A 1xx never ends the stream now.
- `content-length` set on a 1xx or 204 response was sent, which HTTP forbids.
  It is now removed. It is still sent on 304 and HEAD responses.
- A server that answered 204 before the request body had fully arrived reset
  the rest of the upload as a protocol error. The body is now accepted.
- When a response or request body did not match its `content-length`, the
  stream was reset but the requester or handler was never told and waited
  until it timed out. It is now told the stream was reset with a protocol
  error.

### Added

- `respond/5` with a 1xx status returns `{error, informational_status}`. Send
  1xx with `send_response/4`. A 1xx after the final response returns
  `{error, final_response_sent}`, and `send_data` or `send_trailers` after only
  a 1xx returns `{error, no_final_response}`.

## [0.16.0] - 2026-11-11

### Added

- New option `max_body_size`, for clients and servers: the most body bytes
  one stream may receive. Without it a peer could send a body of any size.
  A server answers a request that declares more with 413 Content Too Large
  before its handler runs, and one that sends more with 413 while no response
  has started; either way the stream is then reset. A client cancels a
  response over the limit. The handler or the requester gets
  `{stream_reset, StreamId, body_too_large}`. The default is `infinity`, so
  nothing changes unless you set it.

## [0.15.1] - 2026-11-10

### Fixed

- When the other side of a connection went away, stream handlers and the
  owner could learn it only about five seconds later. A server closing a TLS
  connection waited for the client to answer, and a connection that had
  stopped on a protocol error stopped watching the socket after the next bytes
  arrived, so it noticed the close only when its five second timer fired. The
  owner and stream handlers are now told before the socket is closed, the TLS
  close no longer waits for the peer, and a closing connection keeps watching
  for the peer to close.

## [0.15.0] - 2026-11-08

### Added

- New client option `notify_stream_available`. When a request was refused
  because the server's limit on concurrent streams was reached, the connection
  now tells its owner once when a new request fits again, either because one of
  your streams ended or because the server raised its limit. Before, you could
  only poll, and you never learned about a raised limit. This lets a client
  queue requests instead of failing them. Off by default; nothing changes
  without it.

## [0.14.0] - 2026-11-08

### Added

- New `h2:peercert/1` returns the TLS certificate of the other side of a
  connection. A server built on h2 could not read the client certificate,
  because the socket stays inside the connection, so it could not authorize
  clients by mutual TLS. The server must ask for client certificates
  (`verify => verify_peer` with `cacerts`) for one to be present.

### Fixed

- A server stopped accepting connections as soon as the process that started
  it exited. The listen socket stayed tied to that process, so starting a
  server from a short-lived process (an `rpc:call`, a setup script, a test
  fixture) left it running but refusing every new connection. The server now
  owns its socket and keeps serving. `h2:stop_server/1` now also waits until
  the server is fully stopped before returning.
- Stopping the application, or the supervisor shutting a server down, took
  5 seconds per server: the listener ignored the shutdown request and kept its
  socket open until it was killed. It now closes the socket and exits right
  away.

## [0.13.0] - 2026-11-08

### Security

- Fixed a denial-of-service bug where a peer could send SETTINGS frames
  without limit (SETTINGS flood, CVE-2019-9515). Each one made the connection
  write an acknowledgement and recompute every stream's flow-control window,
  so a single client could keep a connection busy and its outbound buffer
  growing. The connection now accepts at most 20 SETTINGS frames per second
  from a peer and closes the connection past that. Real clients send one or
  two per connection and are unaffected.

### Added

- New `notify_peer_settings` option for clients and servers. The peer can
  change its SETTINGS at any time, for example to turn WebTransport off, but
  h2 applied the change without telling anyone, so an application that read
  the settings once after connecting never saw a later value. With the option
  on, the connection owner gets a `peer_settings` message with the current
  settings after each SETTINGS frame from the peer, the first one included. On
  the server, a handler module can export `handle_peer_settings/2` to receive
  them. Off by default.
- New `h2:connection_info/1` reports whether a connection runs over TCP or TLS
  and, for TLS, the negotiated version, ALPN protocol and SNI host name.
  Applications had no way to check the TLS version, which WebTransport over
  HTTP/2 requires (only TLS 1.3 qualifies on OTP). Works on client and server
  connections.
- New `report_peer_settings` option for `h2:request/3` and a new
  `h2:send_response/5`. A WebTransport client or server must use the peer
  settings in effect at the moment it sends the session request or the
  response that accepts it, but reading them in a separate call could pick up
  a different set if a SETTINGS frame arrived in between. With the option on,
  the call that sends the headers also returns the peer settings that applied
  when they were sent. Return values without the option are unchanged.

## [0.12.7] - 2026-11-07

### Security

- Fixed a denial-of-service bug where a client could run far more requests at
  once than `max_concurrent_streams` allows (MadeYouReset, CVE-2025-8671). By
  repeatedly sending a frame that forces the server to reset the stream, the
  client freed the stream's slot while its handler kept running, so the
  concurrency limit no longer bounded the work in flight. The server now caps
  how many streams it resets per second and closes the connection once a peer
  goes past that cap. A well-behaved client is unaffected.

## [0.12.6] - 2026-11-07

### Fixed

- Extension settings passed by number in the `settings` map, such as
  WebTransport's `#{16#2b67 => 1}`, are now sent to the peer. They were
  accepted but silently left out of the SETTINGS frame, so the other side
  never saw them and a WebTransport client could not tell the server
  supports it.

## [0.12.5] - 2026-10-23

### Added

- New `connection_window_size` option for clients and servers. h2 kept the
  connection-wide flow-control window at 64 KB, so large downloads over slow
  links were capped at 64 KB per round trip, whatever `initial_window_size`
  was. Set `connection_window_size` together with a larger
  `initial_window_size` to raise it. Default stays 64 KB, so nothing changes
  unless you set it.

## [0.12.4] - 2026-10-03

### Fixed

- Existing streams keep working after a GOAWAY has been sent or received
  (RFC 9113 §6.8). The `goaway_sent` and `goaway_received` states only
  accepted `send_data`, `send_data_blocking` and `consume`, so
  `h2:cancel/2,3`, `h2:send_trailers/3`, `h2:send_response/4`, `h2:respond/5`
  and the stream handler calls got `{error, unknown_request}`. A client needs
  the reset to drop the streams a peer GOAWAY refused, and a gRPC stream
  needs trailers to finish. The per-stream calls now share one dispatcher
  across `settings`, `connected` and both goaway states.
- A received GOAWAY now keeps the client in `goaway_received`. The frame loop
  recomputed the state after every read and put a client whose settings were
  acked back in `connected`, so the GOAWAY state never stuck and new requests
  were still sent on a connection the peer was closing. `h2:request` now
  returns `{error, goaway_received}` there, and `h2:goaway/1,2` is accepted
  to answer the peer. The same recomputation could move a connection out of
  `goaway_sent` when a frame arrived during the drain window.

## [0.12.3] - 2026-09-24

### Fixed

- A SETTINGS frame that raises `SETTINGS_INITIAL_WINDOW_SIZE` now sends the
  DATA already buffered on open streams (RFC 9113 §6.9.2). The larger window
  was applied, but nothing drained the buffers, so a response body queued
  against a zero window stalled until an unrelated WINDOW_UPDATE arrived. Since
  0.12.0 this showed up as an intermittent h2spec 6.9.2/1 failure.

## [0.12.2] - 2026-09-24

### Fixed

- The `h2_client` CLI now reports a connection that closes while it waits for
  a response, along with the close reason. It matched a bare `closed` atom
  that `h2_connection` never sends, so it waited out its timeout and printed
  "Timeout waiting for response". The owner-message list in `h2` now documents
  `{h2, Conn, {closed, Reason}}`.

## [0.12.1] - 2026-09-21

### Fixed

- A HEADERS frame rejected with a stream error now has its field block
  decoded before it is dropped (RFC 9113 §4.3). This covers HEADERS on a reset
  or half-closed stream, a stream refused by `max_concurrent_streams`, and
  HEADERS whose priority depends on its own stream, including blocks
  continued in CONTINUATION frames. Skipping the block left the HPACK decoder
  behind the peer's encoder, so the next block that referenced the missing
  dynamic table entries failed with COMPRESSION_ERROR and the whole connection
  closed. A client hit this when a response crossed its own RST_STREAM.

## [0.12.0] - 2026-08-11

### Added

- `h2:serve_socket/2` runs the server connection loop over a socket the caller
  already accepted and handshook, so an embedder can own a single TLS listener,
  resolve ALPN itself, and dispatch `h2` here while sending `http/1.1`
  elsewhere. Takes the same `server_opts()` map as `start_server/2` and derives
  its connection options through the same code, so the two cannot drift. ALPN is
  not re-validated. Accepts a plain `gen_tcp` socket too, served as
  prior-knowledge h2c. Socket ownership transfers to the returned pid, which is
  linked to the caller.

### Changed

- The TLS handshake now runs in the per-connection process instead of the
  acceptor. A slow or stalled client no longer holds up that acceptor's accept
  queue. `start_server/2` behaviour is otherwise unchanged.

## [0.11.0] - 2026-07-15

### Added

- `h2:peername/1` returns the peer's `{IpAddress, Port}` for a live
  connection (server or client side), reading the underlying socket via
  `inet:peername`/`ssl:peername`. Enables SIP Via received/rport for
  embedders built on h2.

## [0.10.4] - 2026-07-05

### Fixed

- A blocking `send_data/5` whose data fully drained no longer gets
  `{error, stream_closed}` when the drain of its closing END_STREAM chunk is
  what closes the stream (peer already half-closed). `close_stream` now
  settles parked waiters by buffer state: `ok` when the send buffer drained,
  the close-reason error otherwise. Regression introduced in 0.10.3.

## [0.10.3] - 2026-07-04

### Fixed

- A blocking `send_data/5` caller parked on flow control is now released with
  `{error, stream_reset}` (peer or local RST_STREAM) or `{error, stream_closed}`
  when the stream closes. Previously the waiter list was dropped on close, so a
  sender blocked with `#{block => infinity}` hung for the connection's lifetime
  when the peer cancelled the stream mid-backpressure.
- A server request whose HEADERS frame carries END_STREAM now delivers the
  trailing `{data, StreamId, <<>>, true}` event to the stream handler, so
  handlers waiting on end-of-stream don't hang on body-less requests. This
  mirrors the client-side behaviour and quic_h3.

## [0.10.2] - 2026-06-16

### Changed

- Server request delivery now keeps `:authority` and `:scheme` in the handler
  `Headers` list (previously only `:protocol` survived). Adapters can reconstruct
  the request authority/scheme for virtual hosting and reverse-proxy use without
  relying on a `host` header, which a compliant client may omit. `:method` and
  `:path` are still passed as separate fields. Consumers that forward or reflect
  the header list should strip these pseudo-headers first.

## [0.10.1] - 2026-06-13

### Documentation

- Documented gRPC bidirectional streaming in the README and the `h2` module docs:
  per-stream handlers, half-close, receive backpressure (`consume/3`), blocking
  send (`send_data/5`), and cancel / goaway / closed delivery to the handler.
- Fixed ex_doc autolink warnings for private functions referenced in the
  changelog so the docs build clean.
- Synced the README install snippet to the current version.

## [0.10.0] - 2026-06-13

### Added

- gRPC bidirectional streaming support. A dedicated per-call process can own a
  single stream's events without owning the connection, while many calls
  multiplex one connection.
  - Per-stream event routing now covers every event type. `set_stream_handler/3`
    routes `{response,...}`, `{data,...}`, `{trailers,...}`, `{informational,...}`
    and `{stream_reset,...}` to the handler, and replays in arrival order any
    events buffered before registration (previously only DATA was buffered, and
    response/trailers went only to the owner). `h2:request(Conn, Headers,
    #{handler => Pid})' sets the handler at stream creation to avoid the
    registration race.
  - Receive-side backpressure: `#{flow_control => manual}' stops auto-replenishing
    the stream receive window on dispatch; `h2:consume(Conn, StreamId, N)' sends
    the WINDOW_UPDATE after the consumer has processed N bytes, bounding a slow
    consumer to one window instead of an unbounded mailbox.
  - Send-side backpressure: `h2:send_data/5' with `#{block => Timeout}' blocks
    until the peer's window accepts the data (`ok') or the deadline passes
    (`{error, timeout}'). The default non-blocking path still returns
    `{error, send_buffer_full}' once the per-stream buffer cap is reached.
  - Teardown is delivered per stream: a stream handler now also receives
    `{goaway, Last, Code}' and `{closed, Reason}', so a bidi call process learns
    its connection is going away. `cancel/2,3' RST_STREAM continues to reach the
    peer handler as `{stream_reset, StreamId, Code}'.
  - All additions are opt-in; default streams and the existing client/server and
    WebSocket-over-h2 (extended CONNECT) APIs are unchanged.
  - Interop coverage in both directions: a real gRPC client (grpcurl) against an
    h2-hosted echo service, and our h2 client against a real grpc-python echo
    server.

### Fixed

- `send_trailers/3` no longer lets the trailers (END_STREAM) overtake DATA still
  buffered behind a closed flow-control window. The trailers are now queued and
  emitted once the send buffer drains, so a `send_data` then `send_trailers`
  sequence under backpressure (e.g. a gRPC server response) cannot drop the tail
  of the body. Surfaced by the small-window bidi stress test.

## [0.9.0] - 2026-06-06

### Changed

- A response's frames are written to the socket in one `Transport:send` instead
  of one send per frame. `flush_stream_one_chunk/2` now stages every
  flow-control-ready DATA frame (chunked to `peer_max_frame_size`, bounded by a
  1 MiB coalescing cap) into a single write, and the `respond/5` fast path writes
  `[HEADERS | DATA...]` in one go. A 100 KiB TLS response drops from 8 socket
  writes to 1, cutting the per-frame gen_statem round-trips and TLS-record AEAD
  encryptions; large-body throughput roughly doubles (~37k -> ~65k req/s on
  h2load `-c64 -m32` over TLS). Flow control, framing and the public API are
  unchanged; multi-megabyte bodies still yield between cap-sized batches.
- Active stream counts are maintained incrementally instead of folding the whole
  stream map on every new stream. `count_peer_active_streams/2` (checked per
  inbound HEADERS) and `count_active_streams/1` (checked per outbound request)
  are now O(1) reads of counters kept in sync by `put_stream/3`, removing an
  O(n^2) cost under stream churn. About 13% h2load throughput gain at c=100
  m=100 over h2c. No behaviour change.

## [0.8.0] - 2026-06-03

### Added

- `h2:respond/5` sends a complete response (status, headers and body) in one call
  and one coalesced socket write (HEADERS plus DATA), instead of the two
  round-trips of `send_response/4` followed by `send_data/4`. It falls back to
  the granular path when the response cannot be coalesced (oversized headers or
  body, CONNECT tunnels). The existing send functions are unchanged.
- `backlog` server option (default 1024) sizes the listen queue.

### Fixed

- Connection collapse under concurrent load. The server dropped responses for
  requests pipelined before the client's SETTINGS-ACK (legal per RFC 9113): a
  handler's `send_response`/`send_data` was rejected while the connection was
  still in the `settings` state, so fast clients (h2load, browsers) lost whole
  connections under load. The server now serves while in the `settings` state.
- Client stream leak. Response HEADERS without END_STREAM reset a
  `half_closed_local` stream back to `open`, so the final DATA reached only
  `half_closed_remote` and completed streams never closed, eventually exhausting
  `SETTINGS_MAX_CONCURRENT_STREAMS`.

### Changed

- HPACK encoder static-table lookup is an O(1) precomputed map, and the dynamic
  table is a map keyed by insertion sequence for O(1) indexed lookup, insert and
  eviction (was `lists:nth/2`).
- HPACK Huffman decoding is a table-driven 8-bit state machine (one tuple lookup
  per input byte); cold header decode is about 9x faster.
- DATA frames are sent as iodata without copying the body.

## [0.7.0] - 2026-06-02

### Added

- Listeners can bind a specific address or family. `start_server/2,3`
  accept `ip => inet:ip_address()` (an 8-tuple selects IPv6) and
  `inet6 => boolean()` (bind the IPv6 wildcard `::`) for both the `ssl`
  and `tcp` transports.

## [0.6.1] - 2026-05-28

### Changed

- OTP 29 compatibility: replaced every deprecated old-style `catch Expr` in `src/` with `try ... catch ... end`. Fire-and-forget cleanup calls now go through a private `ignore_errors/1` helper; the `--port`/`--timeout`/URL-port argument parsers use `try`. No behaviour change. The build is clean under `warnings_as_errors` on OTP 29.
- CI now runs on OTP 29.0.

## [0.6.0] - 2026-05-20

Security and concurrency hardening pass driven by a multi-agent audit. Several behaviour changes are flagged below; the new error returns require callers to widen their pattern matches.

### Security

- **CONTINUATION flood (Critical).** `handle_continuation` caps the raw bytes of an in-flight HEADERS+CONTINUATION block at `?MAX_HEADER_BLOCK_BYTES` (256 KB). Past the cap the connection emits `GOAWAY(ENHANCE_YOUR_CALM)`. Pre-fix a peer could OOM the node before `max_header_list_size` (which acts on decoded headers) could fire, same class as CVE-2024-27316.
- **Owner liveness (Critical).** `controlling_process/2` now monitors the new owner and demonitors the previous one. Before the fix the new owner's death produced no signal and the connection orphaned the socket.
- **`send_frame/2` error propagation (High).** `send_request` / `send_request_headers` / `send_response` / `send_data` / `send_trailers` used to reply `ok` to the caller even after `Transport:send` returned `{error, closed}`. They now stop with `{shutdown, {send_failed, Reason}}` and propagate `{error, Reason}` to the in-flight caller.
- **Peer `SETTINGS_HEADER_TABLE_SIZE` capped (High)** at 64 KB before applying. RFC 7541 lets the peer advertise any 32-bit value; honoring it fed the encoder dynamic table (O(n) lookup) and turned a chatty peer into a CPU/memory exhaustion vector.
- **Per-stream send-buffer cap (High).** `Stream#stream.send_buffer` is capped at `?MAX_SEND_BUFFER_BYTES` (1 MB). A peer that stalls its receive window now gets `{error, send_buffer_full}` instead of growing the connection process unbounded.
- **Acceptor mailbox drain (High).** ssl and tcp acceptor loops drain queued `{'EXIT', _, _}` after every accept. Pre-fix every closed connection left an EXIT message in the trapping acceptor; on a busy server the mailbox grew without bound.
- **TLS server hardening (High).** `start_server` honors top-level `verify` (default `verify_none`), rejects `verify_peer` without `cacerts` (`{error, verify_peer_requires_cacerts}`), accepts an `ssl_opts` override list, and defaults `honor_cipher_order` to `true`.
- **Demo escript path traversal.** The `h2_server` escript's `safe_path` helper uses `filelib:safe_relative_path/2`; URL-encoded `%2e%2e` and normalised escapes (`/a/../../etc/passwd`) are now rejected.

### Breaking

- `h2:set_stream_handler/3,4` default flipped from `drain_buffer => true` to `drain_buffer => false`. The connection now replays previously-buffered DATA frames to the handler pid itself; the call returns `ok`. Callers that explicitly matched `{ok, Buf}` on the default and forwarded by hand can drop that code. Pass `#{drain_buffer => true}` to keep the old shape.
- `h2:send_data/3,4` may return `{error, send_buffer_full}` when the peer has stopped consuming. Widen any `ok = h2:send_data(...)` match.
- `h2:cancel_stream/2,3` is marked `-deprecated` in favour of `h2:cancel/2,3`. Same behaviour; compiler emits the deprecation warning.
- Default `SETTINGS_MAX_CONCURRENT_STREAMS` is now `100` (was `unlimited`, per RFC 9113 §5.1.2 floor). Peers attempting more than 100 concurrent streams now get `RST_STREAM(REFUSED_STREAM)`.
- TLS server `start_server`: `verify_peer` without `cacerts` now fails fast with `{error, verify_peer_requires_cacerts}` instead of silently accepting unauthenticated peers.

### Added

- `?MAX_HEADER_BLOCK_BYTES` (256 KB), `?MAX_PEER_HEADER_TABLE_SIZE` (64 KB), `?MAX_SEND_BUFFER_BYTES` (1 MB), `?DEFAULT_TIMEOUT_MS` (30 s) macros in `h2.hrl`.
- `h2_settings:setting_id/1` and `h2_settings:encode_value/1` exported; `h2_connection` reuses them so the literal-hex setting-id table cannot drift again.
- CT regressions in `h2_compliance_SUITE`:
  - `continuation_flood_triggers_enhance_your_calm_test`: > 256 KB of CONTINUATION traffic yields GOAWAY.
  - `controlling_process_monitors_new_owner_test`: killing the new owner terminates the connection.
  - `send_returns_error_on_closed_socket_test`: closed socket + `send_data` returns `{error, _}`.
  - `send_buffer_full_when_peer_stalls_window_test`: 2 MB push past stalled window yields `send_buffer_full`.
  - `set_stream_handler_default_replays_buffer_test`: the new auto-replay default is exercised.
  - `large_body_yields_to_inbound_frames_test`: PING ACK round-trips during a 512 KB upload.

### Changed

- `handle_send_data` no longer recurses inside the gen_statem callback for multi-frame bodies. It buffers the payload (subject to the cap) and `flush_stream_one_chunk/2` emits one DATA frame per gen_statem step via self-cast. Inbound frames (PING, WINDOW_UPDATE, RST_STREAM) are now interleaved with outbound chunks instead of queueing for the duration.
- HPACK decode failures and handler crashes log via `logger:error/2` (was the deprecated `error_logger:error_msg/2`). The HPACK reason term is dropped from the log line; it echoed attacker-supplied header bytes.
- An unsolicited `SETTINGS_ACK` preserves the current state name instead of forcing `connected` (still lenient-ignore, not the RFC 9113 §6.5.3 PROTOCOL_ERROR; just no longer short-circuits the preface state machine).
- `peel_reason/1` is recursive; doubly-wrapped `{shutdown, {shutdown, _}}` reasons collapse to the inner value.
- Default ssl/tcp transport tag, ALPN, and timeouts all flow from `?DEFAULT_TIMEOUT_MS` (30 s).

### Fixed

- `set_active/2` on a closed socket no longer crashes the gen_statem with `badmatch`; the connection stops cleanly with `{shutdown, {socket_error, _}}`.
- `cancel_timer` uses synchronous cancel + flushes any already-delivered `{timeout, Ref, _}` so stale messages cannot match a future reused timer.
- The `h2_listener` accept loop and the `h2` server connection loop `logger:debug` unknown messages instead of silently dropping.

## [0.5.0] - 2026-04-19

### Added
- `h2_settings`: WebTransport over HTTP/2 settings (draft-ietf-webtrans-http2-14 §11.2). IDs `0x2b61`-`0x2b66` encode/decode as `wt_initial_max_data`, `wt_initial_max_stream_data_uni`, `wt_initial_max_stream_data_bidi_local`, `wt_initial_max_stream_data_bidi_remote`, `wt_initial_max_streams_uni`, `wt_initial_max_streams_bidi`. No defaults: absence means "not advertised".

### Changed
- `h2_settings:decode/1`: unknown setting IDs are preserved under their raw 16-bit integer key in the returned map instead of being dropped. RFC 7540 §6.5.2 "MUST ignore" means "do not act on", not "discard"; keeping them lets higher layers (e.g. WebTransport) inspect extension settings without a patch here. `h2_settings:encode/1` also accepts integer keys for symmetric round-trip.

## [0.4.0] - 2026-04-15

Listener robustness + TLS regression guard. The server listener no longer dies when the process that called `h2:start_server/2` exits, which broke test helpers and init callbacks spinning up short-lived listeners.

### Added
- `h2_app` / `h2_sup` / `h2_listener`: `h2` is now a proper OTP application with a top-level `simple_one_for_one` supervisor for per-server listeners. Server listeners live under the application supervision tree instead of being linked to the caller of `h2:start_server/2`.
- CT regression `tls_transport_tag_detected_test` in `h2_compliance_SUITE`: asserts `h2_connection` classifies the TLS socket as `ssl` (not `gen_tcp`) after connect, so any future drift in OTP's `sslsocket` tuple shape is caught early.

### Changed
- **Breaking:** `h2:start_server/2` now requires the `h2` application to be started (`application:ensure_started(h2)`). Previously it worked from any process; now it registers a child under `h2_sup`.
- `h2:stop_server/1` sends a stop message to the listener process and lets it shut down the acceptor pool and close the listen socket under OTP supervision.

### Fixed
- `wait_connected/1,2` callers and the `{h2, Conn, connected}` owner event are now fired inline from `handle_frame` when the first SETTINGS ack transitions the connection to `connected`. Previously, if the same socket read buffer also contained a frame that caused a connection error, `gen_statem` would enter `closing` before the `connected` state-enter callback ran and waiters would only see the teardown reply.
- `closing` state-enter now replies to any still-queued `wait_connected/1,2` callers with `{error, ErrorCode}` instead of leaving them to time out.
- `closing` state-enter now half-closes the write side (`shutdown(write)`) and keeps reading to drain the recv buffer before the final close. A full `close()` with unread peer data was causing Linux to emit RST instead of FIN, which masked our GOAWAY on the h2spec oversized-frame case (`4.2 / 2: Sends a large size DATA frame that exceeds SETTINGS_MAX_FRAME_SIZE`).

## [0.3.0] - 2026-04-15

Third review pass + h2spec interop; behaviour-visible spec fixes across the whole state machine. No breaking API change, but callers that matched on specific error atoms may see different values on edge cases (ALPN, ENABLE_PUSH, IWS).

### Added
- External interop suite `test/h2_interop_SUITE.erl` drives the server from [h2spec](https://github.com/summerwind/h2spec). Six groups: TLS generic/HPACK, h2c plaintext generic/HPACK, small-window (forced flow-control fragmentation), `--strict` mode. 146/146 generic+HPACK cases pass. Skips cleanly when `h2spec` is not on `$PATH`.
- `.github/workflows/interop.yml`: CI runs h2spec v2.6.0 on every push/PR; logs uploaded on failure.
- `.github/workflows/ci.yml`: now runs `h2_compliance_SUITE` in addition to eunit; CT logs uploaded on failure.
- PING/RST_STREAM flood mitigation (RFC 9113 §10.5): per-second counters per connection, GOAWAY(ENHANCE_YOUR_CALM) on overflow.
- Extended CONNECT (RFC 8441): server opt-in via `h2:start_server(Port, #{enable_connect_protocol => true, ...})` advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`. Client uses `h2:request(Conn, Headers, #{protocol => <<"websocket">>})`. New errors: `{error, extended_connect_disabled}`, `{error, extended_connect_method}`. Inbound: server rejects `:protocol` with stream `PROTOCOL_ERROR` if it has not opted in.
- `h2:start_server` honors `transport => tcp` (cleartext h2c prior-knowledge listener with gen_tcp acceptor pool).
- `h2:connect/3` top-level `verify` and `cacerts` options merged into SSL options.
- Owner event `{h2, Conn, {informational, StreamId, Status, Headers}}` for 1xx interim responses (excluding 101).
- Send-side header validation runs before HPACK encode on `send_request`, `send_request_headers`, `send_response`, and `send_trailers`.
- README: "Using with Ranch" and "Coexisting with HTTP/1.1" sections with code sketches.

### Changed
- `SETTINGS_ENABLE_PUSH` default is now **0** (was 1). Server advertises 0; inbound PUSH_PROMISE on either side is a connection PROTOCOL_ERROR (RFC 9113 §6.5.2 / §8.4).
- TLS `connect/2,3` requires ALPN `h2`. Previously fell through silently on `protocol_not_negotiated`; now returns `{error, alpn_not_negotiated}` (§3.3).
- Connection-level receive window fixed at 65535 regardless of `SETTINGS_INITIAL_WINDOW_SIZE` (§6.9.2). IWS now only adjusts stream windows.
- Request builder no longer injects `:authority = ""` when the caller omits `host`. Non-CONNECT requests without host now send no `:authority`; CONNECT without host returns `{error, missing_authority}` (§8.3.1).
- Trailers from the peer transition the stream to `half_closed_remote` (was `closed`), so a handler mid-response isn't surprised by `invalid_stream_state` when the peer pipelines body+trailers (§5.1).
- `closing` state proactively closes the TCP/TLS socket on entry (§5.4) instead of waiting up to 5 s for the peer.
- Closed-stream error classification: closed-reason retained in a compact id → reason side map bounded at 10 000 entries. Late DATA/HEADERS on a recently-closed stream is scoped exactly (connection vs stream) regardless of whether the full record has been evicted from the 100-entry window.
- Owner event `{h2, Conn, {goaway, LastStreamId}}` is now `{goaway, LastStreamId, ErrorCode}`.
- Per-stream events (`data`, `trailers`, `stream_reset`) routed to the registered stream handler when set; connection owner receives them only as fallback.
- HEADERS whose encoded block exceeds peer `SETTINGS_MAX_FRAME_SIZE` are split into HEADERS + CONTINUATION chain (§4.2).
- Body-less responses (HEAD / 204 / 304) emit a trailing `{data, Sid, <<>>, true}` event so callers waiting for end-of-stream don't hang.
- HPACK: Huffman encode/decode tables precomputed once via `persistent_term` + `-on_load`; dynamic table caches length and uses a single `lists:reverse` on eviction.

### Fixed
- HEADERS/DATA on a stream closed via END_STREAM: connection STREAM_CLOSED (was stream-scoped RST) (§5.1).
- HEADERS/DATA on a stream closed via RST_STREAM: stream-scoped STREAM_CLOSED (was connection-scoped).
- CONTINUATION without an outstanding pending HEADERS: connection PROTOCOL_ERROR (§6.10).
- PRIORITY self-dependency on both the PRIORITY frame and inline HEADERS priority: stream PROTOCOL_ERROR (§5.3.1).
- PRIORITY frame with length != 5: stream FRAME_SIZE_ERROR (was connection) (§6.3).
- WINDOW_UPDATE on an idle stream: connection PROTOCOL_ERROR (was silently ignored) (§5.1).
- Unknown frame types: ignored per §4.1 (previously function_clause-crashed the connection).
- Inbound `MAX_CONCURRENT_STREAMS` enforced: peer HEADERS over our advertised limit now get `RST_STREAM(REFUSED_STREAM)` (§5.1.2).
- `SETTINGS_ENABLE_PUSH=1` received as client: connection PROTOCOL_ERROR (§6.5.2).
- `SETTINGS_INITIAL_WINDOW_SIZE` above 2³¹−1: connection FLOW_CONTROL_ERROR (was PROTOCOL_ERROR) (§6.9.2).
- Body-less responses (HEAD/204/304): accept `content-length > 0` with `END_STREAM` (RFC 9110 §9.3.2); reject when `END_STREAM` is absent on the header block.
- `in_closed_stream_range` was asymmetric in client mode (only matched peer-initiated ids); now mirrors server mode.
- HPACK decoder: truncated literal returns `{error, incomplete_string}` instead of `function_clause`.
- 1xx interim responses with `END_STREAM` or `Content-Length` → stream `PROTOCOL_ERROR` (§8.1, RFC 9110 §15.2).
- CONNECT tunnel flag no longer pre-set on the request; the stream becomes a tunnel only when the 2xx response is sent/received. Non-2xx CONNECT responses permit trailers and enforce body rules (RFC 7540 §8.3).
- `:authority` containing userinfo (`user@host`) rejected with `PROTOCOL_ERROR` on both inbound and outbound paths (§8.3.1); `check_authority_host` runs for CONNECT requests too.
- Extended CONNECT `:protocol` value validated as an RFC 7230 token (RFC 8441 §4).
- `:scheme` pseudo-header follows the actual transport (`http` on TCP, `https` on TLS).
- `:method = CONNECT` outbound: trailers rejected with `{error, tunnel_no_trailers}`.
- `WINDOW_UPDATE` with increment 0 on a non-zero stream → stream RST_STREAM(`PROTOCOL_ERROR`) (§6.9.1).
- `:status` parsing: malformed values trigger stream `PROTOCOL_ERROR` instead of crashing the gen_statem.
- `:status = 101` rejected on both send and receive (§8.6).
- Padding counted against receive flow control (§6.1). Connection-level receive window consumed on DATA for closed or unknown streams (§5.1).
- `Content-Length` enforcement (§8.1.1): duplicate/mismatched/non-numeric/negative values → `PROTOCOL_ERROR`; DATA overshoot or END_STREAM mismatch → stream RST.
- Server-side request trailers: trailing HEADERS without END_STREAM → `PROTOCOL_ERROR`.
- Field name validation tightened to RFC 7230 `tchar` (rejects SP, HTAB, colon in regular headers, other controls, DEL, non-ASCII). Field values: leading/trailing SP/HTAB rejected in addition to NUL/CR/LF.
- `SETTINGS_MAX_HEADER_LIST_SIZE` enforced in both directions: outbound exceed → `{error, header_list_too_large}`; inbound exceed → stream `PROTOCOL_ERROR`.

### Docs
- `docs/features.md`: PRIORITY metadata is parsed and self-dep rejected, but no scheduler is implemented (RFC 9218 supersedes RFC 7540 priorities).

## [0.2.0] - 2026-04-13

First usable release with a full connection-layer client and server. Previous 0.1.0 shipped only frame/HPACK primitives.

### Added
- Public API module `h2` with client and server entry points aligned with `quic_h3`:
  - `h2:connect/2,3`, `h2:wait_connected/1,2`
  - `h2:request/2,3,4,5`, `h2:send_data/3,4`, `h2:send_trailers/3`
  - `h2:start_server/2,3`, `h2:stop_server/1`, `h2:server_port/1`
  - `h2:send_response/4`, `h2:cancel/2,3`, `h2:cancel_stream/2,3`
  - `h2:set_stream_handler/3,4`, `h2:unset_stream_handler/2`
  - `h2:goaway/1,2`, `h2:close/1`, `h2:controlling_process/2`
  - `h2:get_settings/1`, `h2:get_peer_settings/1`
- `h2_connection` gen_statem implementing the full stream state machine (RFC 7540 §5.1) with flow control, SETTINGS negotiation, two-phase GOAWAY, and CONTINUATION handling.
- CONNECT tunnel mode (RFC 7540 §8.3): bidirectional byte tunnels over a stream, half-close semantics, trailers rejection, `Content-Length`/`Transfer-Encoding` rejection on 2xx.
- `h2_server` with TLS acceptor pool and ALPN `h2` negotiation.
- Owner-process event messages: `{h2, Conn, {response, ...}}`, `{data, ...}`, `{trailers, ...}`, `{stream_reset, ...}`, `{goaway, ...}`, `closed`, `connected`.
- Compliance test suite (Common Test) with 32 cases covering protocol conformance, API parity, and tunnel mode.

### Changed
- `h2_hpack`: persistent_term-backed precomputed Huffman encode tuple and sorted decode table; static table lookups via `element/2` (O(1)); dynamic table caches length and evicts with a single `lists:reverse`.
- `h2_connection`: cached `peer_max_frame_size`, `peer_initial_window_size`, `peer_max_concurrent_streams` on the state record; CONTINUATION header buffer uses `iodata()` (flattened once on END_HEADERS) instead of per-frame binary concatenation.
- Frame decoder (`h2_frame:decode/2`) takes `MaxFrameSize` and enforces per-type stream-id 0 rules (DATA/HEADERS/PRIORITY/RST_STREAM/PUSH_PROMISE/CONTINUATION reject 0; SETTINGS/PING/GOAWAY require 0).

### Fixed
- RFC 7540/7541 compliance gaps:
  - Padding bound in DATA/HEADERS frames now accepts `PadLength == byte_size(Rest)`.
  - `WINDOW_UPDATE` increment 0: stream-level RST_STREAM / connection-level GOAWAY with `PROTOCOL_ERROR`.
  - `SETTINGS_INITIAL_WINDOW_SIZE` change that overflows any open stream → connection `FLOW_CONTROL_ERROR`.
  - Pseudo-header validation: order, lowercase header names, connection-specific headers rejected, `:path`/`:authority` checks.
  - CONTINUATION interleaving on a different stream → `PROTOCOL_ERROR`.
  - RST_STREAM on an idle stream → `PROTOCOL_ERROR`.
  - HEADERS on a half-closed-remote or closed stream → `STREAM_CLOSED`.
  - HPACK: dynamic-table size update larger than peer-advertised max → `COMPRESSION_ERROR`; size update after a non-size-update representation → `COMPRESSION_ERROR`.
  - Huffman decoder: EOS symbol in the middle of a string rejected; padding must be < 8 bits of all-ones.
- Body duplication when `send_data` split buffers across frames.
- Connection owner notified with `closed` on termination.
- CT suite flakiness: acceptor socket defaulted to active mode, losing data between `ssl:handshake` return and `setopts({active, false})`.

## [0.1.0]

Initial release. Low-level HTTP/2 primitives (frames, HPACK, settings, capsule, varint).
