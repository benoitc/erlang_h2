# h2

HTTP/2 client and server for Erlang/OTP.

- Full **RFC 7540 / RFC 9113** protocol (frames, streams, flow control, SETTINGS negotiation, GOAWAY, CONTINUATION, malformed-message enforcement).
- **RFC 7541** HPACK with static + dynamic tables and Huffman coding.
- **RFC 9113 §8.5** CONNECT tunnel mode for bidirectional byte streams.
- **RFC 8441** Extended CONNECT (`:protocol` pseudo-header) for bootstrapping WebSockets and similar protocols over HTTP/2.
- **gRPC-style bidirectional streaming**: interleaved DATA both ways on one stream, per-stream event handlers owned by per-call processes, receive/send backpressure, and trailers.
- ALPN `h2` over TLS 1.2+ by default; cleartext (`h2c` over plain TCP) also supported.
- Owner-process event messages (`{h2, Conn, Event}`) mirroring the [`quic_h3`](https://github.com/benoitc/erlang_quic) HTTP/3 API so cross-protocol code stays symmetric.

## Install

Add to `rebar.config`:

```erlang
{deps, [
    {h2, "0.24.0", {git, "https://github.com/benoitc/erlang_h2.git", {tag, "0.24.0"}}}
]}.
```

Requires Erlang/OTP 24+.

## Client

```erlang
{ok, Conn} = h2:connect("example.com", 443),
{ok, StreamId} = h2:request(Conn, <<"GET">>, <<"/">>, [{<<"host">>, <<"example.com">>}]),
receive
    {h2, Conn, {response, StreamId, Status, _Headers}} ->
        io:format("status: ~p~n", [Status])
end,
receive
    {h2, Conn, {data, StreamId, Body, true}} ->
        io:format("body: ~p~n", [Body])
end,
ok = h2:close(Conn).
```

Messages delivered to the owner process:

| Message | Meaning |
|---|---|
| `{h2, Conn, connected}` | handshake + SETTINGS exchange complete |
| `{h2, Conn, {response, StreamId, Status, Headers}}` | final response headers (2xx–5xx) |
| `{h2, Conn, {informational, StreamId, Status, Headers}}` | 1xx interim response (100/103/…) |
| `{h2, Conn, {data, StreamId, Data, EndStream}}` | response body fragment (an empty final frame marks end-of-stream for body-less responses) |
| `{h2, Conn, {trailers, StreamId, Headers}}` | response trailers |
| `{h2, Conn, {stream_reset, StreamId, ErrorCode}}` | the stream was reset: the peer sent RST_STREAM, or h2 reset it because of what the peer sent |
| `{h2, Conn, {goaway, LastStreamId, ErrorCode}}` | peer is shutting down |
| `{h2, Conn, {closed, Reason}}` | connection closed |

A client connection is not linked to its owner: it monitors the owner and reports every close, the server's included, with `{closed, Reason}`, never with an exit signal (see [Architecture](docs/architecture.md)).

By default these go to the connection owner. Register a per-stream handler (see [Bidirectional streaming](#bidirectional-streaming-grpc)) to route a single stream's events to a dedicated process instead, so many concurrent calls can be driven independently over one connection.

Options to `h2:connect/3`:

```erlang
#{transport    => ssl | tcp,            %% default: ssl
  ssl_opts     => [ssl:tls_client_option()],
  verify       => verify_peer | verify_none,
  cacerts      => [binary()],
  settings     => h2_settings:settings(),
  notify_stream_available => boolean(), %% default: false
  socket_active => once | 1..32767,     %% default: 16 on ssl, once on tcp
  timeout      => timeout()}
```

Send a request body in chunks:

```erlang
{ok, Sid} = h2:request(Conn, <<"POST">>, <<"/upload">>, Headers, false),
ok = h2:send_data(Conn, Sid, Chunk1, false),
ok = h2:send_data(Conn, Sid, Chunk2, true).   %% last chunk: EndStream = true
```

### Wait for a free stream slot

The server caps how many streams you may have open at once
(SETTINGS_MAX_CONCURRENT_STREAMS). At the cap, `h2:request/4,5` and
`h2:request/3` return `{error, max_streams_exceeded}`. Use
`notify_stream_available => true` when you want to queue the request and retry
instead of failing it.

After a refusal, the connection sends `{h2, Conn, stream_available}` once, the
first time a slot frees: one of your streams ends, or the server raises its
limit. Nothing is sent if no request was refused, or after a GOAWAY.

```erlang
{ok, Conn} = h2:connect("example.com", 443, #{notify_stream_available => true}).
```

```erlang
request(Conn, Headers) ->
    case h2:request(Conn, <<"GET">>, <<"/">>, Headers) of
        {error, max_streams_exceeded} ->
            receive
                {h2, Conn, stream_available} -> request(Conn, Headers);
                {h2, Conn, {goaway, _, _}} -> {error, goaway}
            end;
        Other ->
            Other
    end.
```

Notes:

- Another process using the same connection can take the slot first, so the
  retry can be refused again. That refusal arms the next notice.
- If the server lowers its limit below the number of open streams, the notice
  waits until enough streams have ended.
- Timeouts and the queue of waiting requests are yours to manage.

## Server

`h2:start_server/2` starts the listener under the `h2` application's supervision tree, so make sure the application is started first:

```erlang
ok = application:ensure_started(h2).
```

```erlang
Handler = fun(Conn, StreamId, <<"GET">>, <<"/">>, _Headers) ->
    h2:send_response(Conn, StreamId, 200, [{<<"content-type">>, <<"text/plain">>}]),
    h2:send_data(Conn, StreamId, <<"Hello HTTP/2!">>, true)
end,

{ok, Server} = h2:start_server(8443, #{
    cert    => "server.pem",
    key     => "server.key",
    handler => Handler
}),

Port = h2:server_port(Server),
%% ... later ...
ok = h2:stop_server(Server).
```

For the common headers-plus-body response, `h2:respond/5` sends both in a single
call, coalescing HEADERS with flow-control-ready DATA frames (and batching
consecutive compatible responses when several arrive together), instead of the
two round-trips of `send_response/4` + `send_data/4`. It falls back to the
granular path automatically for oversized header blocks (CONTINUATION frames)
and CONNECT tunnels. Non-empty bodies larger than 1 MiB are rejected atomically
with `{error, send_buffer_full}` before encoding or writing any headers (no
orphan `200` headers are sent and the stream remains open so the handler can
stream chunks via `send_response/4` + `send_data/4,5`; no-content responses
such as HEAD, 204, and 304 still drop the body and succeed):

```erlang
Handler = fun(Conn, StreamId, <<"GET">>, <<"/">>, _Headers) ->
    h2:respond(Conn, StreamId, 200, [{<<"content-type">>, <<"text/plain">>}],
               <<"Hello HTTP/2!">>)
end.
```

Use the fire-and-forget `h2:respond_async/5` cast when a worker exits right
after sending a complete response and does not need to wait for the socket
write: it checks whether the connection is alive up front (returning
`{error, closed}` when dead), reuses the same outbound response batching
(coalescing with `respond/5` and `consume_async/3`), handles CONTINUATION and
CONNECT fallbacks inside the connection, and resets open streams with
`INTERNAL_ERROR` if outbound validation or the 1 MiB buffer cap rejects the
response. Use the granular `send_response/4` + `send_data/4` (or `send_data/4`
in chunks) when the body is streamed or produced incrementally.

### Responses with no content

A final response to HEAD, and any 204 or 304, has no content (RFC 9110 §6.4.1). The server ends the stream on its HEADERS, so you can keep the same code path as for GET: a body passed to `respond/5`, and any later `send_data` or `send_trailers`, is dropped and the call returns `ok`. A `content-length` you set on a 1xx or 204 is removed; on 304 and HEAD it is kept.

Send 1xx (100, 103) with `send_response/4` before the final response. `respond/5` refuses them with `{error, informational_status}`:

```erlang
Handler = fun(Conn, StreamId, _Method, _Path, _Headers) ->
    ok = h2:send_response(Conn, StreamId, 103, [{<<"link">>, <<"</app.css>; rel=preload">>}]),
    h2:respond(Conn, StreamId, 200, [{<<"content-type">>, <<"text/html">>}], Html)
end.
```

A 1xx after the final response returns `{error, final_response_sent}`, a second final response on an open or half-closed stream also returns `{error, final_response_sent}`, and `send_data` or `send_trailers` after only a 1xx returns `{error, no_final_response}`.

Options to `h2:start_server/2,3`:

```erlang
#{cert                    := binary() | string(),
  key                     := binary() | string(),
  cacerts                 => [binary()],
  handler                 => fun((Conn, StreamId, Method, Path, Headers) -> any())
                           | fun((Conn, StreamId, Method, Path, Headers, ConnInfo) -> any())
                           | module(),
  connection_handler      => fun((Conn, ConnInfo) -> any()),
  handler_mode            => spawn | inline,      %% default: spawn
  flow_control            => auto | manual,       %% default: auto (connection-wide)
  stream_handler          => pid(),               %% default stream-event receiver
  request_end_stream      => boolean(),           %% default: false
  settings                => h2_settings:settings(),
  acceptors               => pos_integer(),       %% default: schedulers
  backlog                 => pos_integer(),       %% listen queue, default: 1024
  transport               => ssl | tcp,           %% default: ssl
  socket_active           => once | 1..32767,     %% default: 16 on ssl, once on tcp
  goaway_timeout          => timeout(),           %% graceful shutdown bound, default: 3000
  enable_connect_protocol => boolean()}           %% RFC 8441, default: false
```

Each accepted connection has two processes: the **server connection owner loop**
(in `h2.erl`, and the process returned by `h2:serve_socket/2`) and the linked
**`h2_connection`** `gen_statem` that owns the socket. Handlers receive the
`h2_connection` pid as `Conn`.

- **6-arity handlers and module callback selection:** a 6-arity handler (`fun/6`
  or `Mod:handle_request/6`) receives `ConnInfo = #{peer := Peer, peercert := PeerCert}`
  read once from `h2_connection`'s startup cache before the socket is activated,
  avoiding per-request `h2:peername/1` and `h2:peercert/1` calls. When `handler`
  is a module atom, `h2` checks once per connection whether
  `Mod:handle_request/6` is exported and calls it in preference to
  `Mod:handle_request/5`.
- **Spawned vs inline dispatch (`handler_mode`):** by default (`spawn`), the
  server connection owner loop spawns an unlinked process per request. With
  `handler_mode => inline`, the owner loop invokes the handler directly without
  spawning an extra process (intended for embedders that spawn their own worker
  immediately). Because an inline handler runs inside the owner loop, it must
  not block on I/O, slow computation, stream `{data, ...}` receives, or
  blocking `h2:send_data/5`: blocking stalls request dispatch,
  `peer_settings`, and `goaway` handling for that connection.
- **Default `stream_handler` and per-stream overrides:** setting
  `stream_handler => Pid` routes per-stream events (`data`, `trailers`,
  `stream_reset`, including the trailing `{data, Sid, <<>>, true}` for bodyless
  requests) directly to `Pid` without a per-request `set_stream_handler/3,4`
  call, and delivers connection-wide `goaway` and `closed` events to `Pid`.
  Calling `h2:set_stream_handler/3,4` overrides it for that stream;
  `h2:unset_stream_handler/2` reverts that stream to the default. Without a
  default `stream_handler`, per-stream events on the server are buffered until
  `set_stream_handler/3,4` replays them in arrival order.
- **Per-connection event loop (`connection_handler`):** supply
  `connection_handler => fun((Conn, ConnInfo) -> any())` (supported in both
  `h2:start_server/2,3` and `h2:serve_socket/2`; `handler` is not required when
  set) to run one custom event loop in the connection owner process instead of
  dispatching per-request handlers. The connection owner keeps `trap_exit`
  enabled, auto-wires `stream_handler => self()` unless `stream_handler` was
  explicitly provided, activates `Conn`, and invokes the fun directly so
  `{request, ...}`, per-stream events (`{data, ...}`, `{trailers, ...}`,
  `{stream_reset, ...}`), connection events (`connected`, `{peer_settings, ...}`,
  `{goaway, ...}`, `{closed, ...}`), and `{'EXIT', Conn, Reason}` arrive in
  strict FIFO order without spawning a process or calling
  `set_stream_handler/3,4` per request. `flow_control => manual` continues to
  apply from byte 0, and per-stream `h2:set_stream_handler/3,4` still overrides
  the default receiver for individual streams (for example, WebSocket RFC 8441
  or WebTransport handoff).
- **Bodyless-request fast path (`request_end_stream`):** set
  `request_end_stream => true` (default `false`) to deliver server request
  events as `{h2, Conn, {request, StreamId, Method, Path, Headers, EndStream}}`
  and skip emitting or buffering the synthetic trailing
  `{data, StreamId, <<>>, true}` when `EndStream =:= true`. Requests with
  `EndStream =:= false` deliver normal DATA and trailer events as usual.
- **Connection-wide manual flow control:** `flow_control => manual` applies
  manual receive flow control from the first byte of every accepted stream
  (overridable per stream via `set_stream_handler/4`).
- **`TCP_NODELAY`:** built-in TLS and cleartext listeners enable `{nodelay, true}`
  by default so single-stream responses leave without Nagle delay while
  outbound batching coalesces multiplexed bursts. Override on TLS listeners with
  `ssl_opts => [{nodelay, false}]`; cleartext TCP listeners always set
  `{nodelay, true}`, and `h2:serve_socket/2` leaves listen-socket options to
  the caller.

The `Headers` argument is the request header list with pseudo-headers stripped, except `:authority`, `:scheme`, and `:protocol`, which are kept so adapters can reconstruct the request authority/scheme (a compliant client may send `:authority` and no `host` header) and read the Extended CONNECT token. `:method` and `:path` are already passed as the separate `Method`/`Path` arguments. Read what you need and strip these pseudo-headers before exposing the list as ordinary application headers:

```erlang
Handler = fun(Conn, StreamId, Method, Path, Headers) ->
    Authority  = proplists:get_value(<<":authority">>, Headers),
    Scheme     = proplists:get_value(<<":scheme">>, Headers),
    AppHeaders = [{K, V} || {<<C, _/binary>> = K, V} <- Headers, C =/= $:],
    my_app:handle(Conn, StreamId, Method, Path, Scheme, Authority, AppHeaders)
end.
```

### Graceful shutdown

Call `h2:goaway/1` on a connection to stop it taking new requests while the ones already running finish. It sends GOAWAY (RFC 9113 §6.8), keeps serving the open streams, and closes the connection once they have all ended:

```erlang
ok = h2:goaway(Conn),
receive
    {h2, Conn, {closed, goaway_drained}} -> ok;   %% every stream finished
    {h2, Conn, {closed, goaway_timeout}} -> ok    %% goaway_timeout ran out first
end.
```

The wait is bounded by the `goaway_timeout` option (default 3000 ms, `infinity` for no limit). Override it for one shutdown with `h2:goaway(Conn, #{timeout => Ms})`. A GOAWAY with an error code, `h2:goaway(Conn, protocol_error)`, closes without waiting.

Requests the client sends after the final GOAWAY are not processed and never reach your handler, so the client can retry them on a new connection. When the client sends GOAWAY first, the built-in server answers the same way: it finishes the requests already sent, then closes. The same applies to `h2:goaway/1` on a client connection: its own requests still get their responses.

### Scaling the acceptor pool

Each accepted socket runs its own `h2_connection` gen_statem, so concurrency on established connections scales with BEAM schedulers. The `acceptors` opt only sizes the pool of processes blocked in `ssl:transport_accept` / `gen_tcp:accept` on the shared listen socket — raise it when the incoming connection rate (not in-flight traffic) is the bottleneck:

```erlang
h2:start_server(8443, #{cert => ..., key => ..., handler => ...,
                        acceptors => 100}).
```

Default is `erlang:system_info(schedulers)` (one per core). 100 is a good ceiling for high connection-rate workloads; going higher rarely helps. Complementary knobs: kernel `somaxconn` / `tcp_max_syn_backlog`, OS-level SSL session cache, and a `handler` that spawns per request (the built-in server owner loop does this under the default `handler_mode => spawn`; with `handler_mode => inline`, spawn your own worker).

## CONNECT tunnels (RFC 9113 §8.5)

Open a bidirectional byte tunnel through an h2 proxy:

```erlang
%% Client
{ok, Conn} = h2:connect(ProxyHost, ProxyPort),
{ok, Sid}  = h2:request(Conn, [
    {<<":method">>, <<"CONNECT">>},
    {<<":authority">>, <<"target.example.com:443">>}
]),
receive {h2, Conn, {response, Sid, 200, _}} -> ok end,
ok = h2:send_data(Conn, Sid, <<"raw bytes">>, false),
receive {h2, Conn, {data, Sid, Reply, _}} -> Reply end.
```

Server handler establishes the tunnel by replying 2xx, then echoes / forwards bytes via `set_stream_handler/3`:

```erlang
fun(Conn, Sid, <<"CONNECT">>, _, _Headers) ->
    h2:send_response(Conn, Sid, 200, []),
    h2:set_stream_handler(Conn, Sid, self()),
    tunnel_loop(Conn, Sid)
end.
```

Tunnel semantics: DATA frames carry raw bytes (no body-length enforcement), `END_STREAM` is a half-close, trailers are rejected, and `Content-Length` / `Transfer-Encoding` on the 2xx response are rejected.

## Extended CONNECT (RFC 8441)

Bootstrap WebSockets (or any protocol) over an HTTP/2 stream. Server opts in:

```erlang
{ok, Server} = h2:start_server(8443, #{
    cert => "server.pem",
    key => "server-key.pem",
    handler => Handler,
    enable_connect_protocol => true   %% advertises SETTINGS_ENABLE_CONNECT_PROTOCOL=1
}).
```

Client uses the `protocol` opt; `:scheme`, `:path`, `:authority` are required:

```erlang
{ok, Conn} = h2:connect("localhost", 8443),
{ok, Sid}  = h2:request(Conn, [
    {<<":method">>, <<"CONNECT">>},
    {<<":scheme">>, <<"https">>},
    {<<":path">>, <<"/chat">>},
    {<<":authority">>, <<"localhost">>}
], #{protocol => <<"websocket">>}),
receive {h2, Conn, {response, Sid, 200, _}} -> ok end,
ok = h2:send_data(Conn, Sid, FrameBytes, false).
```

If the peer never advertised the setting, `h2:request/3` returns `{error, extended_connect_disabled}`. Server handlers read `:protocol` from the request `Headers` argument (alongside `:authority`/`:scheme`; see [Server](#server)). Tunnel semantics (no body length, no trailers) apply once the 2xx is sent.

## WebTransport over HTTP/2

h2 carries the connection-level pieces that draft-ietf-webtrans-http2 asks of
the HTTP/2 layer; the session protocol lives in erlang-webtransport. Use these
when you build WebTransport, or anything else that depends on extension
settings or the TLS version.

### Watch the peer's SETTINGS

The peer may change `SETTINGS_WT_ENABLED` (0x2b67) at any time. Ask to be told:

```erlang
{ok, Conn} = h2:connect("localhost", 8443, #{notify_peer_settings => true}),
receive
    {h2, Conn, {peer_settings, #{16#2b67 := V}}} when V > 1 ->
        h2:goaway(Conn, protocol_error);
    {h2, Conn, {peer_settings, _}} ->
        ok
end.
```

On a server, give `notify_peer_settings => true` to `h2:start_server/2` and
export `handle_peer_settings(Conn, Settings)` from the handler module.

### Check the TLS version

WebTransport over HTTP/2 needs TLS 1.3 on OTP. Check it before you accept a
session:

```erlang
case h2:connection_info(Conn) of
    {ok, #{tls_version := 'tlsv1.3'}} -> accept_session;
    {ok, _}                          -> h2:send_response(Conn, StreamId, 400, [])
end.
```

The map always has `transport => tcp | ssl`; TLS connections add
`tls_version`, `alpn` and, on a server, `sni_hostname` when the client sent
one. You can pass the connection or a socket. A connection reads the values
once, when it starts, and returns `{error, closed}` once it is gone. The keys
and answers are those of `h1:connection_info/1`, so you can treat HTTP/1.1 and
HTTP/2 connections alike.

### Use the SETTINGS in effect when you send HEADERS

The session request and the response that accepts it must use the peer
settings acknowledged at that moment. Get them from the same call:

```erlang
{ok, Sid, PeerSettings} =
    h2:request(Conn, Headers, #{protocol => <<"webtransport">>,
                                report_peer_settings => true}),

{ok, ClientSettings} =
    h2:send_response(Conn, StreamId, 200, [], #{report_peer_settings => true}).
```

Without the option, `h2:request/3` returns `{ok, StreamId}` and
`h2:send_response/5` returns `ok`, as `h2:send_response/4` does.

## Bidirectional streaming (gRPC)

A gRPC call is one HTTP/2 stream where both peers send interleaved DATA, the client half-closes with `END_STREAM` on its last DATA while still receiving, and the server ends with trailers carrying `grpc-status`. Each call runs in its own process that owns *its* stream's events without owning the connection, so many calls multiplex one connection.

Pass `#{handler => Pid}` at request time to route every event for that stream (`response`, `data`, `trailers`, `informational`, `stream_reset`) to `Pid` from creation, race-free:

```erlang
%% Client call process
{ok, Sid} = h2:request(Conn, [
    {<<":method">>, <<"POST">>},
    {<<":scheme">>, <<"https">>},
    {<<":path">>, <<"/pkg.Service/BidiMethod">>},
    {<<":authority">>, <<"localhost">>},
    {<<"content-type">>, <<"application/grpc">>},
    {<<"te">>, <<"trailers">>}
], #{handler => self(), end_stream => false}),
receive {h2, Conn, {response, Sid, 200, _}} -> ok end,
[ok = h2:send_data(Conn, Sid, Msg, false) || Msg <- OutMsgs],
ok = h2:send_data(Conn, Sid, <<>>, true),     %% half-close, keep receiving
{InMsgs, Trailers} = collect(Conn, Sid).       %% data frames, then {trailers, ...}
```

```erlang
%% Server handler: stream out while reading inbound, end with trailers
fun(Conn, Sid, _Method, _Path, _Headers) ->
    ok = h2:set_stream_handler(Conn, Sid, self()),
    ok = h2:send_response(Conn, Sid, 200, [{<<"content-type">>, <<"application/grpc">>}]),
    ok = bidi_loop(Conn, Sid),                  %% send_data / receive {data, ...} interleaved
    ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}])
end.
```

`h2:set_stream_handler/3,4` works after the stream exists too: when no connection-wide `stream_handler` is set (or on a client stream created with `defer => true`), events that arrived before registration are buffered and replayed to the handler in arrival order, never dropped to the owner. When a server configures a connection-wide `stream_handler => Pid`, events arriving before a per-stream `set_stream_handler/3,4` override are already delivered directly to that default `stream_handler` rather than buffered or replayed.

**Receive backpressure.** By default (`auto`) the stream receive window is replenished on dispatch, so a slow handler's mailbox can grow unbounded. Pass `#{flow_control => manual}` (at request time, in `set_stream_handler/4`, or connection-wide on a server) and call `h2:consume/3` (or the fire-and-forget `h2:consume_async/3` cast, which returns immediately and coalesces consecutive window updates) after processing, so `WINDOW_UPDATE` tracks consumer progress:

```erlang
{ok, Sid} = h2:request(Conn, Headers, #{handler => self(), flow_control => manual}),
%% ... after handling N received bytes:
ok = h2:consume(Conn, Sid, N).
```

Per RFC 9113 §6.1 and §6.9, DATA frame padding consumes the wire receive window even though applications only see the unpadded payload. `h2` tracks discarded padding separately from unconsumed application bytes, piggybacking it onto `h2:consume/3` (or replenishing only the discarded padding if padding alone exhausts or halves the window), so padding cannot leak credit or deadlock a stream while unconsumed application bytes remain strictly backpressured. Once the peer sends `END_STREAM`, no further stream-level `WINDOW_UPDATE` is sent.

**Receive windows for large downloads.** `settings.initial_window_size` only sizes each stream's window; every stream also shares one connection window, which stays at 65,535 bytes unless you set `connection_window_size` (65535..2147483647). With the default, a download moves at most 64 KB per round trip. Raise both for large bodies over high-latency links; the same option is accepted by `h2:start_server/2,3` and `h2:serve_socket/2`:

```erlang
{ok, Conn} = h2:connect(Host, 443, #{settings => #{initial_window_size => 8 * 1024 * 1024},
                                     connection_window_size => 32 * 1024 * 1024}).
```

An invalid value makes `h2:connect/3`, `h2:start_server/2,3` and `h2:serve_socket/2` return `{error, {invalid_option, {connection_window_size, V}}}` before any socket is opened or taken. An invalid `max_body_size` or `goaway_timeout` is refused the same way, with `{error, {badarg, {Option, V}}}`.

**Send backpressure.** `h2:send_data/4` buffers when the peer's window is shut and returns `{error, send_buffer_full}` once the per-stream cap (1 MiB) is reached (non-blocking; back off and retry). For a blocking send, `h2:send_data/5` with `#{block => Timeout}` waits until the buffered bytes are written to the transport (`ok` is returned only after the transport write succeeds), `Timeout` expires (`{error, timeout}`), or the stream/connection fails (`{error, Reason}`):

```erlang
case h2:send_data(Conn, Sid, Msg, false, #{block => 5000}) of
    ok              -> ok;
    {error, timeout} -> h2:cancel(Conn, Sid)
end.
```

**Cancel and teardown.** `h2:cancel/2,3` (or the fire-and-forget `h2:cancel_async/2,3` cast) sends `RST_STREAM`; the peer's stream handler receives `{stream_reset, Sid, Code}` (deadline/cancel map to `CANCEL`). A stream handler is also told about connection-wide `{goaway, ...}` and `{closed, Reason}`, so a call process learns of disconnect and can clean up without owning the connection.

The message framing (the 5-byte length prefix and protobuf) is the application's concern; h2 carries the HTTP/2 stream, flow control, and trailers. See `test/h2_grpc_tests.erl` for a full loopback example and `test/h2_grpc_interop_SUITE.erl` / `test/h2_grpc_client_interop_SUITE.erl` for interop against real gRPC peers.

## Client certificates (mutual TLS)

Use this when a handler authorizes clients by their TLS certificate. Ask for
client certificates when you start the server, then read the certificate from
the connection:

```erlang
{ok, Server} = h2:start_server(8443, #{
    cert    => "server.pem",
    key     => "server-key.pem",
    verify  => verify_peer,
    cacerts => [ClientCaDer],
    %% let clients without a certificate in, as anonymous
    ssl_opts => [{fail_if_no_peer_cert, false}],
    handler => fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Status = case h2:peercert(Conn) of
            {ok, _Der}           -> 200;
            {error, no_peercert} -> 403
        end,
        h2:send_response(Conn, StreamId, Status, []),
        h2:send_data(Conn, StreamId, <<>>, true)
    end
}).
```

`h2:peercert/1` returns the DER certificate, or `{error, no_peercert}` when
the client sent none or the connection is cleartext. On a client connection it
returns the server's certificate. It also takes a socket, and returns
`{error, closed}` once the connection is gone, as `h1:peercert/1` does.

## Using with Ranch

The built-in `h2:start_server/2` runs its own acceptor pool. To plug into an existing Ranch listener instead, hand the accepted socket to `h2:serve_socket/2`. A minimal Ranch protocol module:

```erlang
-module(h2_ranch_protocol).
-behaviour(ranch_protocol).
-export([start_link/3]).

start_link(Ref, Transport, Opts) ->
    {ok, spawn_link(fun() -> init(Ref, Transport, Opts) end)}.

init(Ref, _Transport, Opts) ->
    {ok, Socket} = ranch:handshake(Ref),
    {ok, Conn}   = h2:serve_socket(Socket, Opts),
    %% Ranch counts this process as the connection; outlive the h2 one.
    MRef = erlang:monitor(process, Conn),
    receive {'DOWN', MRef, process, Conn, _} -> ok end.
```

`Opts` is the same map `h2:start_server/2` takes. `serve_socket/2` reads `handler`, `connection_handler`, `handler_mode`, and the connection options from it (`settings`, `enable_connect_protocol`, `connection_window_size`, `notify_peer_settings`, `max_body_size`, `goaway_timeout`, `flow_control`, `stream_handler`, `request_end_stream`); the listener keys are ignored.

Wire it up:

```erlang
{ok, _} = ranch:start_listener(my_h2, ranch_ssl,
    #{socket_opts => [{port, 8443},
                      {certfile, "cert.pem"}, {keyfile, "key.pem"},
                      {alpn_preferred_protocols, [<<"h2">>]}]},
    h2_ranch_protocol,
    #{handler => fun my_app:handle/5}).
```

Ranch owns draining, acceptor-pool sizing, and metrics; h2 handles h2 semantics.

## Coexisting with HTTP/1.1

This library is HTTP/2-only. Where you need HTTP/1.1 too, the pattern is always "different library, same socket boundary".

**Client fallback.** `h2:connect/2,3` surfaces ALPN mismatches explicitly — no silent fall-through to assumed-h2 (RFC 9113 §3.3):

```erlang
case h2:connect(Host, 443) of
    {ok, Conn}                               -> h2_flow(Conn);
    {error, {alpn_mismatch, <<"http/1.1">>}} -> http1_flow(Host);
    {error, alpn_not_negotiated}             -> http1_flow(Host);
    Err                                      -> Err
end.
```

**Dual-stack server.** Own the listener yourself, advertise both protocols, and hand the `h2` connections to `h2:serve_socket/2` — same map `start_server/2` takes, over a socket you already accepted and handshook:

```erlang
{ok, Listen} = ssl:listen(8443, [{certfile, "cert.pem"}, {keyfile, "key.pem"},
                                 {alpn_preferred_protocols, [<<"h2">>, <<"http/1.1">>]},
                                 {active, false}, {mode, binary}]),

accept(Listen, Opts) ->
    {ok, Sock} = ssl:transport_accept(Listen),
    spawn(fun() -> dispatch(Sock, Opts) end),
    accept(Listen, Opts).

dispatch(Sock, Opts) ->
    {ok, Socket} = ssl:handshake(Sock, 30000),
    case ssl:negotiated_protocol(Socket) of
        {ok, <<"h2">>}       -> h2:serve_socket(Socket, Opts);
        {ok, <<"http/1.1">>} -> my_http1:serve(Socket);
        _                    -> ssl:close(Socket)
    end.
```

One port, TLS picks per connection. Handshake in the per-connection process, not the accept loop, so a stalled client can't block the queue.

`serve_socket/2` returns `{ok, Pid}` and takes ownership of the socket — don't read, write, or close it afterwards. `Pid` is spawned **linked** to the caller: a clean disconnect exits `normal`, a connection failure propagates unless you trap exits, and your death tears the connection down. Call it from the process whose lifetime the connection should follow. ALPN is not re-checked; you already resolved it. A plain `gen_tcp` socket works too and is served as prior-knowledge h2c.

**Cleartext `Upgrade: h2c` from HTTP/1.1.** Deprecated by RFC 9113 and not supported. Use prior-knowledge h2c instead — both peers agree out of band that the connection is plaintext h2:

```erlang
{ok, Conn}   = h2:connect(Host, Port, #{transport => tcp}).
{ok, Server} = h2:start_server(Port, #{transport => tcp, handler => Handler}).
```

## Modules

| Module | Purpose |
|---|---|
| `h2` | Public API (client + server), and the code that serves an accepted socket. |
| `h2_connection` | `gen_statem` per-connection state machine. |
| `h2_headers` | Header list validation and reading. |
| `h2_closed_streams` | Bounded memory of closed streams. |
| `h2_listener` | Owns a server's listen socket and its acceptors. |
| `h2_frame` | Frame encode/decode. |
| `h2_hpack` | HPACK encoder/decoder. |
| `h2_settings` | SETTINGS encode/decode/validate. |
| `h2_capsule`, `h2_varint` | Capsule and variable-length integer codecs (RFC 9297, RFC 9000 §16) for protocols carried in a tunnel. |
| `h2_error` | Error code mappings. |
| `h2_server`, `h2_client` | Standalone command-line server and client (escripts), not used by the library. |

## Performance

Each connection is one `h2_connection` gen_statem that owns the socket; under
the default `handler_mode => spawn`, each request is handled in its own process
so in-flight concurrency scales with BEAM schedulers (with
`handler_mode => inline`, the handler runs in the server connection owner loop
and should spawn its own worker for concurrent or blocking work).

For the common request/response, prefer `h2:respond/5` (status + headers + body
in one call, coalescing HEADERS with ready DATA frames and batching consecutive
compatible responses) over `h2:send_response/4` + `h2:send_data/4` (two
`gen_statem` round-trips). Use the granular pair when the body is produced or
streamed incrementally.

Indicative h2c throughput, `h2load` on a 14-core machine with a "Hello, World!"
handler, against cowboy 2.14 on the same box:

| clients x streams | `send_response` + `send_data` | `respond/5` | cowboy |
|---|---|---|---|
| 16 x 16 | 250k req/s | 388k req/s | 320k req/s |
| 32 x 32 | 268k req/s | 420k req/s | 397k req/s |

Numbers are machine-specific; treat them as relative. Reproduce with the harness
under `bench/` (`start_h2.sh`, raw-client and `fprof`/decode microbenches).

Tuning knobs: a handler that uses `respond/5`, `acceptors` (connection-accept
rate), and `backlog` (listen queue). HPACK decode is cheapest once a
connection's dynamic table is warm (repeated headers decode as indexed
references); the cold path (first request, or high header churn) decodes literal
values through a table-driven Huffman state machine.

## Build and test

```bash
rebar3 compile
rebar3 eunit          # unit tests + PropEr properties
rebar3 ct             # compliance, robustness and interop suites
rebar3 dialyzer       # clean
rebar3 xref           # clean
rebar3 ex_doc         # HTML docs
```

## Interop

External-peer interop tests live in `test/h2_interop_SUITE.erl` and drive
the server from [h2spec](https://github.com/summerwind/h2spec). Install
h2spec locally, then:

```bash
# macOS
brew install summerwind/h2spec/h2spec
# Linux: download a release tarball from
# https://github.com/summerwind/h2spec/releases

rebar3 ct --suite=test/h2_interop_SUITE
```

`test/h2_goaway_interop_SUITE.erl` checks graceful shutdown against curl
(nghttp2): responses in flight when the server sends GOAWAY arrive whole,
and a later request goes to a new connection. It needs curl with HTTP2
support and skips otherwise. `h2_grpc_interop_SUITE` (grpcurl) and
`h2_grpc_client_interop_SUITE` (grpcio) cover the same case for a gRPC call
in each direction.

Without h2spec on `PATH` the suite skips cleanly. The generic and HPACK
groups are run in observe mode — failures are logged with full output for
triage rather than treated as hard failures. Library-level conformance
(which does not need h2spec) stays in `h2_compliance_SUITE`.

## Status

Production-oriented: spec-correct and deterministic under the in-tree CT suite. Intentionally out of scope:

- Server push (§8.2) — deprecated and rarely useful.
- Stream priorities (§5.3) — deprecated by RFC 9218.
- Alt-Svc and HTTP/2 cleartext upgrade (§3.2) — ALPN-only in this release.

## Where to read next

- [Features](docs/features.md): what is supported, rule by rule, and the events your process receives.
- [Architecture](docs/architecture.md): how a connection is built, where events go, and the limits that protect it. Read it before you read the source.
- [Contributing](docs/contributing.md): the checks to run, how to write a test, and where to change what.
- [Inside h2_connection](docs/internals/connection.md) and [The wire codecs](docs/internals/wire.md): guides to the source.

## License

Apache License 2.0
