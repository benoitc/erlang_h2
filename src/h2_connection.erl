%% @doc HTTP/2 Connection State Machine (RFC 9113)
%%
%% One process per connection, client or server. It owns the socket and is
%% the single writer of everything streams share: the HPACK tables, the
%% connection flow-control window, the stream table and the order of frames
%% on the wire. Besides the states below it holds frame dispatch, HTTP message
%% validation, flow control in both directions, the routing of events to the
%% owner or a stream handler, and the limits that bound what a peer can make
%% it do.
%%
%% This module is internal: use the `h2' module. Before changing it, read
%% `docs/architecture.md' and `docs/internals/connection.md', which name the
%% functions every change should go through (`reset_stream/3',
%% `dispatch_stream_event/3', `put_stream/3', `close_stream/3').
%%
%% States:
%% - preface: Exchanging connection preface
%% - settings: Exchanging SETTINGS frames
%% - connected: Ready for requests/responses
%% - goaway_sent: Graceful shutdown initiated by us
%% - goaway_received: Peer initiated shutdown
%% - closing: Connection closing
%%
-module(h2_connection).
-behaviour(gen_statem).

%% API
-export([start/4, start_link/3, start_link/4, check_opts/1]).
-export([activate/1]).
-export([wait_connected/1, wait_connected/2]).
-export([send_request/4, send_request/5, send_request_headers/3, send_request_headers/4,
         send_response/4, send_response/5, respond/5, respond_async/5,
         send_data/3, send_data/4, send_data/5]).
-export([set_stream_handler/3, set_stream_handler/4, unset_stream_handler/2]).
-export([consume/3, consume_async/3]).
-export([send_trailers/3]).
-export([cancel_stream/2, cancel_stream/3,
         cancel_stream_async/2, cancel_stream_async/3,
         handler_crash/2]).
-export([send_goaway/1, send_goaway/2, close/1]).
-export([get_settings/1, get_peer_settings/1, peername/1, peercert/1, connection_info/1]).
-export([sock_peername/1, sock_peercert/1, sock_connection_info/1]).
-export([controlling_process/2]).
-export([verify_stream_counts/1]).

%% gen_statem callbacks
-export([init/1, callback_mode/0, terminate/3, code_change/4]).
-export([preface/3, settings/3, connected/3, goaway_sent/3, goaway_received/3, closing/3]).

-include("h2.hrl").

%% Small helpers shared by the send paths. They are functions so that each rule
%% is written once; they are inlined so that sharing them costs nothing on the
%% request path.
-compile({inline, [check_outbound/3, validate_outbound/2, after_local_end/1,
                   close_if_ended/3, send_failed/3, client_stream_slot/1]}).

-define(SETTINGS_TIMEOUT_MS, 5000).
-define(CLOSE_TIMEOUT_MS, 5000).
-define(GOAWAY_DRAIN_MS, 100).
%% Default bound on a graceful shutdown: how long streams still open after
%% the final GOAWAY may run before the connection closes anyway.
-define(GOAWAY_TIMEOUT_MS, 3000).
%% RFC 9113 §5.1: post-close error classification needs to know whether the
%% stream was closed via END_STREAM (connection-scoped error) or RST_STREAM
%% (stream-scoped). h2_closed_streams remembers that, within bounds: the full
%% #stream record of the most recently closed streams stays in `streams`
%% (needed for body/trailers follow-up logic that depends on the record), and
%% a compact id → reason map covers many more. Beyond both bounds we fall back
%% to a stream-id-range heuristic (in_closed_stream_range/2).
%% RFC 9113 §10.5: mitigate PING and RST_STREAM floods. Counters reset every
%% second; exceeding the limit triggers GOAWAY(ENHANCE_YOUR_CALM).
-define(PING_FLOOD_LIMIT_PER_SEC, 20).
-define(RST_FLOOD_LIMIT_PER_SEC, 100).
%% SETTINGS flood (CVE-2019-9515): each peer SETTINGS frame costs an ACK
%% write, a merge and a pass over every stream's window. A real peer sends one
%% at the preface and rarely another, so cap them like PING.
-define(SETTINGS_FLOOD_LIMIT_PER_SEC, 20).
%% MadeYouReset (CVE-2025-8671): a peer can keep breaking the protocol so that
%% *we* reset the stream, which frees its MAX_CONCURRENT_STREAMS slot while the
%% handler keeps running — bypassing the concurrency limit. The client-side RST
%% flood counter above never sees these, since we send them. Cap the resets we
%% emit for peer misbehaviour per second; past the cap the connection is a
%% write-off and we send GOAWAY(ENHANCE_YOUR_CALM). A well-behaved peer never
%% makes us reset a stream, so this is only ever reached under abuse.
-define(SENT_RST_FLOOD_LIMIT_PER_SEC, 100).
%% RFC 9113 §10.5 / §6.5.2: cap the raw bytes of a HEADERS+CONTINUATION
%% block before HPACK decode, so a CONTINUATION flood cannot OOM the node
%% before max_header_list_size (which acts on decoded headers) can fire.
-define(MAX_HEADER_BLOCK_BYTES, 256 * 1024).
%% RFC 7541 §4.2: the peer can advertise an arbitrarily large
%% SETTINGS_HEADER_TABLE_SIZE; honoring it verbatim turns our encoder
%% dynamic table into a memory- and CPU-exhaustion vector (lookup is O(n)).
%% Cap the value we actually apply.
-define(MAX_PEER_HEADER_TABLE_SIZE, 65536).
%% Per-stream outbound send buffer cap. If the peer stops opening its
%% receive window, the only thing limiting our memory is this. Callers
%% that exceed the cap get {error, send_buffer_full} so they back off
%% instead of growing the connection process indefinitely.
-define(MAX_SEND_BUFFER_BYTES, 1024 * 1024).

%% Upper bound on the body bytes staged into a single coalesced socket write.
%% flush_stream_one_chunk/2 batches every flow-control-ready DATA frame into one
%% Transport:send instead of one send per frame; this caps the per-write iolist
%% so a large window cannot build an unbounded binary. Bodies past this still
%% drain via the existing {flush_stream,_} self-cast, one write per cap-sized
%% batch, so multi-MB responses keep yielding to inbound frames.
-define(MAX_COALESCED_BODY_BYTES, 1024 * 1024).
%% Outbound response batch caps: with TCP_NODELAY enabled, every Transport:send
%% costs a syscall — and over TLS a sync gen_statem:call into tls_sender plus an
%% AEAD record. Staging consecutive compatible `{respond, ...}' calls in strict
%% FIFO order into `#state.out_batch_*' and flushing on cap, before any
%% non-respond event, or on a mailbox-tail `flush_out_batch' message coalesces
%% multiplexed bursts above TLS while adding zero timer delay to single-stream
%% requests and preserving exact state-machine ordering.
-define(GATHER_MAX_RESPONSES, 64).
-define(GATHER_MAX_BYTES, 65536).
%% Exact wire size of a WINDOW_UPDATE frame (9-byte header + 4-byte increment).
-define(WINDOW_UPDATE_WIRE_BYTES, 13).
%% Bounded `{active, N}' defaults and OTP setopts upper bound (inet/ssl accept
%% 1..32767). Defaulting TLS to `{active, 16}' eliminates 15/16 per-read
%% `ssl:setopts([{active, once}])' calls while strictly bounding unread mailbox
%% data to at most 16 TLS records (~256 KiB).
-define(DEFAULT_TLS_SOCKET_ACTIVE, 16).
-define(MAX_SOCKET_ACTIVE, 32767).

%% Stream states per RFC 7540 Section 5.1
-record(stream, {
    id :: non_neg_integer(),
    state = idle :: idle | open | half_closed_local | half_closed_remote | closed | reserved_local | reserved_remote,
    window_size :: integer(),
    recv_window_size :: integer(),
    send_buffer = <<>> :: binary(),
    pending_end_stream = false :: boolean(),
    header_buffer = [] :: iodata(),
    header_buffer_size = 0 :: non_neg_integer(),
    request_headers = [] :: [{binary(), binary()}],
    response_headers = [] :: [{binary(), binary()}],
    %% Optional pid to receive events for this stream (set_stream_handler).
    handler :: pid() | undefined,
    %% Where stream-scoped events go when no handler is registered yet.
    %%   owner  -> deliver to the connection owner (default; legacy client behaviour)
    %%   buffer -> hold in recv_buffer until a handler registers, then replay
    %% Server streams buffer implicitly (see dispatch_stream_event_inflight/4)
    %% to preserve the pre-existing "buffer DATA until set_stream_handler" model.
    dispatch_mode = owner :: owner | buffer,
    %% Events buffered before a handler is registered. Holds full event tuples
    %% in arrival order, most-recent first (reversed on replay). Generalises the
    %% old DATA-only buffer so response/trailers/stream_reset that race ahead of
    %% set_stream_handler are replayed too (gRPC bidi), never dropped to the owner.
    recv_buffer = [] :: [term()],
    %% Receive-side flow control mode (RFC 9113 §6.9):
    %%   auto   -> connection replenishes the stream window on dispatch (default)
    %%   manual -> window is only replenished by an explicit consume/3 call, so a
    %%             slow consumer applies backpressure instead of growing unbounded.
    flow_control = auto :: auto | manual,
    %% Bytes of delivered application DATA not yet acknowledged via consume/3
    %% (manual mode only). Discarded DATA padding (RFC 9113 §6.1) is tracked
    %% separately in `unacked_padding' so padding never permanently consumes
    %% stream receive credit.
    unacked = 0 :: non_neg_integer(),
    unacked_padding = 0 :: non_neg_integer(),
    %% Blocking send_data/5 callers parked until the send buffer drains, each with
    %% an optional timeout timer ref. Replied `ok` on drain, `{error, timeout}` on
    %% timer fire. Empty for the default non-blocking send path.
    send_waiters = [] :: [{term(), reference() | undefined}],
    %% Trailers queued behind still-buffered DATA: send_trailers carries
    %% END_STREAM, so it must not overtake DATA waiting on the flow-control
    %% window. Held here and emitted once the send_buffer drains (RFC 9113 §5.1
    %% ordering). undefined when no trailers are pending.
    pending_trailers :: undefined | [{binary(), binary()}],
    %% RFC 7540 §8.3: stream is a CONNECT tunnel — DATA frames carry raw
    %% bytes, END_STREAM is half-close, no trailers, no CL/TE on response.
    tunnel = false :: boolean(),
    %% RFC 9113 §8.1.1 body-length tracking:
    %% expected = parsed Content-Length (undefined if header absent).
    %% received = cumulative DATA payload size (flow-controlled).
    %% body_forbidden = HEAD request / 1xx / 204 / 304 response → no DATA allowed.
    %% Set once on initial HEADERS, used in handle_data_frame/5.
    expected_body_length :: undefined | non_neg_integer(),
    received_body_length = 0 :: non_neg_integer(),
    body_forbidden = false :: boolean(),
    %% Set once the final (2xx+) response HEADERS has been dispatched (client)
    %% or sent (server). Interim 1xx responses do NOT set this; on the client,
    %% subsequent HEADERS after it are trailers.
    response_seen_final = false :: boolean(),
    %% Server: a final response that has no content (HEAD, 204, 304; RFC 9110
    %% §6.4.1) went out and ended the stream on its HEADERS. Later send_data
    %% and send_trailers succeed and send nothing.
    no_content_sent = false :: boolean(),
    %% Request method, captured server-side to decide body-forbidden and tunnel rules.
    request_method :: undefined | binary(),
    %% RFC 8441: Extended CONNECT protocol token (e.g. <<"websocket">>).
    %% Set when the request carries a `:protocol` pseudo-header.
    protocol :: undefined | binary(),
    %% Monotonic key while this stream is queued in #state.send_queue so
    %% enqueue/dequeue/close maintain an exact bounded FIFO set without
    %% scanning the full streams map.
    send_queue_key = undefined :: undefined | pos_integer(),
    %% RFC 9113 §5.1: how this stream reached `closed`. Determines whether
    %% later frames on it are a connection error (end_stream) or a stream
    %% error (rst). undefined while not closed.
    closed_reason :: undefined | end_stream | rst
}).

%% Connection state
-record(state, {
    mode :: client | server,
    socket :: gen_tcp:socket() | ssl:sslsocket(),
    transport :: gen_tcp | ssl,
    %% Inbound socket active mode in live states (`once' or bounded `1..32767').
    %% `closing' always switches back to `{active, once}'.
    socket_active = once :: once | 1..32767,
    owner :: pid(),
    %% Monitor on the current owner, taken in init/1 and moved by
    %% controlling_process/2. A connection from start/4 has no link, so this
    %% is how it learns that its owner died. When the owner is also the
    %% start_link parent, the parent's exit arrives first and gen_statem
    %% stops on it.
    owner_monitor :: reference(),
    buffer = <<>> :: binary(),

    %% The most body bytes one stream may receive (`max_body_size`), or
    %% `infinity`. A request over it is answered 413 by the connection; a
    %% response over it is cancelled; the owner sees `body_too_large` either
    %% way. Not a SETTINGS value: RFC 9113 has none for body size.
    max_body_size = infinity :: pos_integer() | infinity,

    %% Settings
    local_settings :: h2_settings:settings(),
    peer_settings :: h2_settings:settings(),
    pending_settings = [] :: [h2_settings:settings()],

    %% Cached local & peer settings accessed on every frame / new stream.
    %% Refreshed whenever local_settings / peer_settings changes.
    local_max_frame_size = ?DEFAULT_MAX_FRAME_SIZE :: non_neg_integer(),
    local_initial_window_size = ?DEFAULT_INITIAL_WINDOW_SIZE :: integer(),
    local_max_concurrent_streams = ?DEFAULT_MAX_CONCURRENT_STREAMS :: non_neg_integer() | unlimited,
    local_max_header_list_size = ?DEFAULT_MAX_HEADER_LIST_SIZE :: non_neg_integer() | unlimited,
    peer_max_frame_size = ?DEFAULT_MAX_FRAME_SIZE :: non_neg_integer(),
    peer_initial_window_size = ?DEFAULT_INITIAL_WINDOW_SIZE :: integer(),
    peer_max_concurrent_streams = ?DEFAULT_MAX_CONCURRENT_STREAMS :: non_neg_integer() | unlimited,
    peer_max_header_list_size = ?DEFAULT_MAX_HEADER_LIST_SIZE :: non_neg_integer() | unlimited,

    %% HPACK contexts
    encode_context :: h2_hpack:context(),
    decode_context :: h2_hpack:context(),

    %% Streams
    streams = #{} :: #{non_neg_integer() => #stream{}},
    %% Incrementally maintained stream counters, kept in sync by put_stream/3.
    %% Avoid folding the whole `streams` map (which also holds retained closed
    %% streams) on every new stream. See put_stream/3 and stream_count_delta/4.
    %% active: streams whose state =/= closed (any initiator).
    %% peer_active: peer-initiated streams in open / half_closed_*.
    active_stream_count = 0 :: non_neg_integer(),
    peer_active_stream_count = 0 :: non_neg_integer(),
    %% Bounded memory of closed streams (see h2_closed_streams): which ids
    %% still have their record in `streams`, and how each one closed.
    closed = h2_closed_streams:new() :: h2_closed_streams:t(),
    next_stream_id :: non_neg_integer(),  % 1 for client, 2 for server
    last_peer_stream_id = 0 :: non_neg_integer(),

    %% Flow control
    conn_window_size :: integer(),       % Our send window
    recv_conn_window_size :: integer(),  % Our receive window
    %% Size the receive window is refilled to (connection_window_size option).
    recv_conn_window_target = ?DEFAULT_INITIAL_WINDOW_SIZE :: pos_integer(),
    %% Bounded FIFO set of live stream IDs with pending outbound DATA (or
    %% pending END_STREAM) waiting on flow control, ordered by monotonic
    %% sequence key (#stream.send_queue_key). Supports O(log K) FIFO pop and
    %% O(log K) arbitrary removal on stream drain/cancel/reset/close so
    %% gb_trees:size(send_queue) =< active_stream_count at all times.
    send_queue = gb_trees:empty() :: gb_trees:tree(pos_integer(), non_neg_integer()),
    send_queue_seq = 0 :: non_neg_integer(),

    %% Pending outbound frame batch (strict FIFO, zero selective receive).
    %% Consecutive compatible `{respond, ...}' calls and `{consume_async, ...}'
    %% WINDOW_UPDATE frames accumulate until the batch hits
    %% ?GATHER_MAX_RESPONSES / ?GATHER_MAX_BYTES, any other event arrives
    %% (flushed before that event via `{next_event, ...}'), or the mailbox-tail
    %% `flush_out_batch' message arrives. Callers wait until sock_send succeeds;
    %% stream closures are deferred until after sock_send.
    out_batch_io = [] :: [iodata()],
    out_batch_bytes = 0 :: non_neg_integer(),
    out_batch_count = 0 :: non_neg_integer(),
    out_batch_replies = [] :: [{reply, gen_statem:from(), ok}],
    out_batch_close_ids = [] :: [non_neg_integer()],
    out_flush_scheduled = false :: boolean(),

    %% State tracking
    preface_received = false :: boolean(),
    settings_acked = false :: boolean(),
    goaway_sent = false :: boolean(),
    goaway_received = false :: boolean(),
    last_stream_id = 0 :: non_neg_integer(),
    goaway_error = no_error :: atom(),
    %% Last stream id of the latest GOAWAY we sent. RFC 9113 §6.8: a later
    %% GOAWAY never carries a higher one, and frames on peer streams above it
    %% are discarded.
    goaway_last_id :: non_neg_integer() | undefined,
    %% True once the final GOAWAY of a graceful shutdown is out: the
    %% connection closes when its last stream ends.
    goaway_draining = false :: boolean(),
    %% How long a graceful shutdown waits for open streams (goaway_timeout).
    goaway_timeout = ?GOAWAY_TIMEOUT_MS :: timeout(),

    %% Timers
    settings_timer :: reference() | undefined,
    close_timer :: reference() | undefined,

    %% Callers waiting for connected state
    waiters = [] :: [gen_statem:from()],
    connected_notified = false :: boolean(),

    %% RFC 7540 §6.10: once HEADERS/PUSH_PROMISE/CONTINUATION without
    %% END_HEADERS arrives, the only frame we may accept until
    %% END_HEADERS is a matching CONTINUATION on the same stream.
    %% {StreamId, EndStream} while awaiting; undefined otherwise.
    expecting_continuation :: {non_neg_integer(), boolean()} | undefined,
    %% Field block of a HEADERS frame we rejected with a stream error,
    %% buffered until END_HEADERS so it can still be decoded (RFC 9113 §4.3):
    %% {StreamId, Buffer, Size}.
    discarded_block :: {non_neg_integer(), iodata(), non_neg_integer()} | undefined,

    %% Scheme to advertise on outbound :scheme pseudo-header.
    %% Derived from transport at init: ssl -> https, gen_tcp -> http.
    scheme = <<"https">> :: binary(),

    %% RFC 8441: when true, server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL=1
    %% and accepts requests with the `:protocol` pseudo-header. Server-side opt-in.
    enable_connect_protocol = false :: boolean(),

    %% When true, the owner gets `{h2, Conn, {peer_settings, Settings}}' after
    %% each peer SETTINGS frame is applied and acknowledged. Opt-in.
    notify_peer_settings = false :: boolean(),

    %% Client only. When true, a send_request refused with
    %% max_streams_exceeded sets `stream_blocked'; the first time a slot frees
    %% after that (a stream closes or the peer raises
    %% SETTINGS_MAX_CONCURRENT_STREAMS) the owner gets
    %% `{h2, Conn, stream_available}' once and the flag is cleared. Opt-in.
    notify_stream_available = false :: boolean(),
    stream_blocked = false :: boolean(),

    %% RFC 9113 §10.5 flood counters. `{BucketSec, Count}`; BucketSec is
    %% `erlang:monotonic_time(second)` for the current second.
    ping_flood = {0, 0} :: {integer(), non_neg_integer()},
    rst_flood  = {0, 0} :: {integer(), non_neg_integer()},
    settings_flood = {0, 0} :: {integer(), non_neg_integer()},
    %% {BucketSec, Count} of RST_STREAM frames we sent for peer protocol
    %% errors this second. MadeYouReset (CVE-2025-8671) budget.
    sent_rst_flood = {0, 0} :: {integer(), non_neg_integer()},

    %% Read once in init/1, after the TLS handshake, and answered from here in
    %% every state, `closing' included.
    peer = {error, closed} :: {ok, {inet:ip_address(), inet:port_number()}} | {error, term()},
    peercert = {error, closed} :: {ok, binary()} | {error, term()},
    conn_info = {error, closed} :: {ok, map()} | {error, term()},

    %% Server-side connection-level defaults for embedders (opt-in).
    %% `default_flow_control = manual' starts every accepted stream in manual
    %% flow-control mode from byte 0 (closing the race before set_stream_handler).
    %% `default_stream_handler = Pid' routes per-stream events for streams
    %% without a per-stream handler directly to Pid instead of buffering.
    %% `request_end_stream = true' emits `{request, Sid, Method, Path, Headers,
    %% EndStream}' and skips the synthetic trailing `{data, Sid, <<>>, true}'
    %% when EndStream is true.
    default_flow_control = auto :: auto | manual,
    default_stream_handler :: pid() | undefined,
    request_end_stream = false :: boolean()
}).

%% ============================================================================
%% API Functions
%% ============================================================================

%% @doc Start a connection as start_link/4 does, without the link. The
%% connection monitors `Owner' and stops with `{shutdown, {owner_exit,
%% Reason}}' when it exits. It tells the owner of every close with
%% `{h2, Conn, {closed, Reason}}', so its exit never reaches the owner as a
%% signal. Hand `Socket' to the returned process, then call activate/1.
-spec start(client | server, gen_tcp:socket() | ssl:sslsocket(), pid(), map()) -> {ok, pid()} | {error, term()}.
start(Mode, Socket, Owner, Opts) ->
    case check_opts(Opts) of
        ok -> gen_statem:start(?MODULE, {Mode, Socket, Owner, Opts}, []);
        Error -> Error
    end.

%% @doc Start a connection as a client.
-spec start_link(client, gen_tcp:socket() | ssl:sslsocket(), map()) -> {ok, pid()} | {error, term()}.
start_link(client, Socket, Opts) ->
    start_link(client, Socket, self(), Opts).

%% @doc Start a connection with explicit owner.
-spec start_link(client | server, gen_tcp:socket() | ssl:sslsocket(), pid(), map()) -> {ok, pid()} | {error, term()}.
start_link(Mode, Socket, Owner, Opts) ->
    case check_opts(Opts) of
        ok -> gen_statem:start_link(?MODULE, {Mode, Socket, Owner, Opts}, []);
        Error -> Error
    end.

%% @doc Check the connection options a caller can get wrong:
%% `connection_window_size', `max_body_size', `goaway_timeout',
%% `flow_control', `stream_handler', `request_end_stream', and `socket_active'.
%% start/4 and start_link/4 call it, so do the h2 calls that would otherwise
%% open or take a socket first. Checked before the start rather than in init/1:
%% a failing init/1 logs a crash report for what is a caller error.
-spec check_opts(map()) -> ok | {error, term()}.
check_opts(Opts) ->
    case maps:get(connection_window_size, Opts, ?DEFAULT_INITIAL_WINDOW_SIZE) of
        V when is_integer(V), V >= ?DEFAULT_INITIAL_WINDOW_SIZE, V =< ?MAX_WINDOW_SIZE ->
            %% The validators init/1 uses, so each option has one definition
            %% of a valid value and keeps its error.
            try
                _ = max_body_size(Opts),
                _ = goaway_timeout(maps:get(goaway_timeout, Opts, ?GOAWAY_TIMEOUT_MS)),
                check_embedder_opts(Opts)
            catch
                error:{badarg, _} = Reason -> {error, Reason}
            end;
        V ->
            {error, {invalid_option, {connection_window_size, V}}}
    end.

check_embedder_opts(Opts) ->
    case maps:get(flow_control, Opts, auto) of
        FC when FC =:= auto; FC =:= manual ->
            case maps:get(stream_handler, Opts, undefined) of
                undefined -> check_request_end_stream_opt(Opts);
                Pid when is_pid(Pid) -> check_request_end_stream_opt(Opts);
                BadPid -> {error, {invalid_option, {stream_handler, BadPid}}}
            end;
        BadFC ->
            {error, {invalid_option, {flow_control, BadFC}}}
    end.

check_request_end_stream_opt(Opts) ->
    case maps:get(request_end_stream, Opts, false) of
        B when is_boolean(B) -> check_socket_active_opt(Opts);
        Bad -> {error, {invalid_option, {request_end_stream, Bad}}}
    end.

check_socket_active_opt(Opts) ->
    case maps:find(socket_active, Opts) of
        error -> ok;
        {ok, once} -> ok;
        {ok, N} when is_integer(N), N >= 1, N =< ?MAX_SOCKET_ACTIVE -> ok;
        {ok, Bad} -> {error, {invalid_option, {socket_active, Bad}}}
    end.

%% @doc Wait for the connection to reach connected state.
-spec wait_connected(pid()) -> ok | {error, term()}.
wait_connected(Conn) ->
    wait_connected(Conn, ?DEFAULT_TIMEOUT_MS).

%% @doc Wait for the connection to reach connected state with timeout.
-spec wait_connected(pid(), timeout()) -> ok | {error, term()}.
wait_connected(Conn, Timeout) ->
    try
        gen_statem:call(Conn, wait_connected, Timeout)
    catch
        exit:{Reason, _} -> {error, Reason};
        exit:Reason -> {error, Reason}
    end.

%% @doc Activate the socket after ownership transfer.
%% Must be called after transferring socket ownership to this process.
%% Synchronous so the caller knows the preface + SETTINGS have been sent and
%% the socket has been set to active mode before it proceeds.
-spec activate(pid()) -> ok | {error, term()}.
activate(Conn) ->
    gen_statem:call(Conn, activate).

%% @doc Send a request (client mode).
-spec send_request(pid(), binary(), binary(), [{binary(), binary()}]) ->
    {ok, non_neg_integer()} | {error, term()}.
send_request(Conn, Method, Path, Headers) ->
    send_request(Conn, Method, Path, Headers, true).

%% @doc Send a request with EndStream flag (client mode).
-spec send_request(pid(), binary(), binary(), [{binary(), binary()}], boolean()) ->
    {ok, non_neg_integer()} | {error, term()}.
send_request(Conn, Method, Path, Headers, EndStream) ->
    gen_statem:call(Conn, {send_request, Method, Path, Headers, EndStream}).

%% @doc Send a request with a pre-built header list (including pseudo-headers).
-spec send_request_headers(pid(), [{binary(), binary()}], boolean()) ->
    {ok, non_neg_integer()} | {error, term()}.
send_request_headers(Conn, Headers, EndStream) ->
    send_request_headers(Conn, Headers, EndStream, #{}).

%% @doc Send a request with a pre-built header list and per-stream options.
%% `#{report_peer_settings => true}' makes it return `{ok, StreamId,
%% PeerSettings}', the peer settings in effect when the HEADERS were written.
%% For
%% gRPC bidi a dedicated call process passes `#{handler => self()}' so the
%% stream's events route to it from creation (race-free, no owner detour), and
%% optionally `#{flow_control => manual}' to apply receive-side backpressure.
%% `#{defer => true}' buffers events until a later set_stream_handler/3 replays
%% them when the handler pid is not known at creation time.
-spec send_request_headers(pid(), [{binary(), binary()}], boolean(), map()) ->
    {ok, non_neg_integer()} | {ok, non_neg_integer(), h2_settings:settings()}
    | {error, term()}.
send_request_headers(Conn, Headers, EndStream, Opts) when is_map(Opts) ->
    gen_statem:call(Conn, {send_request_headers, Headers, EndStream, Opts}).

%% @doc Register a pid to receive body data for StreamId.
%% By default any DATA frames that arrived before the handler was registered
%% are replayed to the handler pid as `{h2, Conn, {data, StreamId, Data, Fin}}'
%% messages, and the call returns `ok'. Pass `#{drain_buffer => true}' to
%% receive the raw buffer in the reply (`{ok, [{Data, Fin}, ...]}') and
%% forward it manually. Matches quic_h3:set_stream_handler/3,4.
-spec set_stream_handler(pid(), non_neg_integer(), pid()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, Pid) ->
    set_stream_handler(Conn, StreamId, Pid, #{}).

-spec set_stream_handler(pid(), non_neg_integer(), pid(), map()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, Pid, Opts) ->
    gen_statem:call(Conn, {set_stream_handler, StreamId, Pid, Opts}).

-spec unset_stream_handler(pid(), non_neg_integer()) -> ok.
unset_stream_handler(Conn, StreamId) ->
    gen_statem:call(Conn, {unset_stream_handler, StreamId}).

%% @doc Send a response (server mode).
-spec send_response(pid(), non_neg_integer(), non_neg_integer(), [{binary(), binary()}]) ->
    ok | {error, term()}.
send_response(Conn, StreamId, Status, Headers) ->
    gen_statem:call(Conn, {send_response, StreamId, Status, Headers}).

%% @doc Send a response with options. `#{report_peer_settings => true}' makes
%% it return `{ok, PeerSettings}', the peer settings in effect when the HEADERS
%% were written; otherwise it behaves like send_response/4.
-spec send_response(pid(), non_neg_integer(), non_neg_integer(),
                    [{binary(), binary()}], map()) ->
    ok | {ok, h2_settings:settings()} | {error, term()}.
send_response(Conn, StreamId, Status, Headers, Opts) when is_map(Opts) ->
    gen_statem:call(Conn, {send_response, StreamId, Status, Headers, Opts}).

%% @doc Send a complete response (headers + full body) in one call. Returns
%% `need_fallback' when the fast path does not apply; callers (h2:respond/5)
%% then use send_response/4 + send_data/4.
-spec respond(pid(), non_neg_integer(), non_neg_integer(),
              [{binary(), binary()}], binary()) ->
    ok | need_fallback | {error, term()}.
respond(Conn, StreamId, Status, Headers, Body) ->
    gen_statem:call(Conn, {respond, StreamId, Status, Headers, Body}).

%% @doc Fire-and-forget variant of respond/5: checks process liveness up front
%% (returning `{error, closed}' when dead) and sends a gen_statem cast so
%% consecutive responses coalesce in #state.out_batch_* without monitor/alias
%% overhead or reply wakeups for exiting workers.
-spec respond_async(pid(), non_neg_integer(), non_neg_integer(),
                    [{binary(), binary()}], binary()) ->
    ok | {error, closed}.
respond_async(Conn, StreamId, Status, Headers, Body)
  when is_pid(Conn), is_binary(Body) ->
    case erlang:is_process_alive(Conn) of
        true ->
            gen_statem:cast(Conn, {respond_async, StreamId, Status, Headers, Body}),
            ok;
        false ->
            {error, closed}
    end.

%% @doc Send data on a stream.
-spec send_data(pid(), non_neg_integer(), binary()) -> ok | {error, term()}.
send_data(Conn, StreamId, Data) ->
    send_data(Conn, StreamId, Data, false).

%% @doc Send data on a stream with end_stream flag.
%%
%% Default (non-blocking) backpressure: when the peer's flow-control window is
%% exhausted the data is buffered, and once the buffer would exceed the per-stream
%% cap the call returns `{error, send_buffer_full}' so the caller backs off rather
%% than growing the connection unboundedly.
-spec send_data(pid(), non_neg_integer(), binary(), boolean()) -> ok | {error, term()}.
send_data(Conn, StreamId, Data, EndStream) ->
    gen_statem:call(Conn, {send_data, StreamId, Data, EndStream}).

%% @doc Send data with per-call options. `#{block => Timeout}' turns send_data
%% into a blocking call: when the peer's window cannot accept the data yet the
%% caller is parked (bypassing the send_buffer_full cap) until the buffer drains,
%% returning `ok', or `{error, timeout}' if `Timeout' ms elapse first. Without
%% `block' this behaves exactly like send_data/4.
-spec send_data(pid(), non_neg_integer(), binary(), boolean(), map()) ->
    ok | {error, term()}.
send_data(Conn, StreamId, Data, EndStream, Opts) when is_map(Opts) ->
    case maps:get(block, Opts, undefined) of
        undefined ->
            gen_statem:call(Conn, {send_data, StreamId, Data, EndStream});
        Timeout ->
            %% Give the gen_statem call a longer deadline than the flow-control
            %% block so the {error, timeout} comes from us, not gen_statem.
            CallTimeout = call_timeout_for(Timeout),
            gen_statem:call(Conn, {send_data_blocking, StreamId, Data, EndStream, Timeout},
                            CallTimeout)
    end.

call_timeout_for(infinity) -> infinity;
call_timeout_for(Timeout) when is_integer(Timeout) -> Timeout + 1000.

%% @doc Acknowledge consumption of ByteCount received bytes on a manual-flow
%% stream, replenishing its receive window via WINDOW_UPDATE. No-op for streams
%% in the default `auto' flow-control mode. This is the receive-side backpressure
%% knob: a handler calls it only after it has processed data, so the peer's send
%% window tracks consumer progress instead of growing the mailbox unboundedly.
-spec consume(pid(), non_neg_integer(), non_neg_integer()) -> ok | {error, term()}.
consume(Conn, StreamId, ByteCount) when is_integer(ByteCount), ByteCount >= 0 ->
    gen_statem:call(Conn, {consume, StreamId, ByteCount}).

%% @doc Fire-and-forget variant of consume/3: sends a gen_statem cast so the
%% caller does not wait for the connection process or socket write. Silently
%% ignores auto-mode, closed, or unknown streams (and dead connections).
%% Emitted WINDOW_UPDATE frames coalesce in #state.out_batch_*.
-spec consume_async(pid(), non_neg_integer(), non_neg_integer()) -> ok.
consume_async(Conn, StreamId, ByteCount) when is_integer(ByteCount), ByteCount >= 0 ->
    gen_statem:cast(Conn, {consume_async, StreamId, ByteCount}).

%% @doc Send trailers on a stream.
-spec send_trailers(pid(), non_neg_integer(), [{binary(), binary()}]) -> ok | {error, term()}.
send_trailers(Conn, StreamId, Trailers) ->
    gen_statem:call(Conn, {send_trailers, StreamId, Trailers}).

%% @doc Cancel a stream.
-spec cancel_stream(pid(), non_neg_integer()) -> ok | {error, term()}.
cancel_stream(Conn, StreamId) ->
    cancel_stream(Conn, StreamId, cancel).

%% @doc Cancel a stream with a specific error code.
-spec cancel_stream(pid(), non_neg_integer(), atom()) -> ok | {error, term()}.
cancel_stream(Conn, StreamId, ErrorCode) ->
    gen_statem:call(Conn, {cancel_stream, StreamId, ErrorCode}).

%% @doc Fire-and-forget variant of cancel_stream/2: sends a gen_statem cast
%% with error code `cancel'. Silently ignores closed or unknown streams (and
%% dead connections).
-spec cancel_stream_async(pid(), non_neg_integer()) -> ok.
cancel_stream_async(Conn, StreamId) ->
    cancel_stream_async(Conn, StreamId, cancel).

%% @doc Fire-and-forget variant of cancel_stream/3: sends a gen_statem cast so
%% the caller does not wait for the RST_STREAM write. Validates `ErrorCode' in
%% the caller before casting and silently ignores closed or unknown streams
%% (and dead connections).
-spec cancel_stream_async(pid(), non_neg_integer(), h2_error:error_code()) -> ok.
cancel_stream_async(Conn, StreamId, ErrorCode) ->
    Code = h2_error:code(ErrorCode),
    gen_statem:cast(Conn, {cancel_stream_async, StreamId, Code}).

%% @doc Atomic server-side recovery when a request handler raises an exception.
-spec handler_crash(pid(), non_neg_integer()) -> ok | {error, term()}.
handler_crash(Conn, StreamId) ->
    gen_statem:call(Conn, {handler_crash, StreamId}).

%% @doc Send GOAWAY frame.
-spec send_goaway(pid()) -> ok | {error, term()}.
send_goaway(Conn) ->
    send_goaway(Conn, no_error).

%% @doc Send GOAWAY frame with an error code, or with options
%% `#{error => ErrorCode, timeout => timeout()}'. `timeout' bounds how long
%% a graceful shutdown waits for open streams (default: the connection's
%% `goaway_timeout' option).
-spec send_goaway(pid(), atom() | map()) -> ok | {error, term()}.
send_goaway(Conn, Opts) when is_map(Opts) ->
    ErrorCode = maps:get(error, Opts, no_error),
    Timeout = case maps:find(timeout, Opts) of
        {ok, T} -> goaway_timeout(T);
        error -> default
    end,
    gen_statem:call(Conn, {send_goaway, ErrorCode, Timeout});
send_goaway(Conn, ErrorCode) ->
    gen_statem:call(Conn, {send_goaway, ErrorCode, default}).

%% @doc Close the connection.
-spec close(pid()) -> ok.
close(Conn) ->
    gen_statem:stop(Conn).

%% @doc Get local settings.
-spec get_settings(pid()) -> h2_settings:settings().
get_settings(Conn) ->
    gen_statem:call(Conn, get_settings).

%% @doc Get peer settings.
-spec get_peer_settings(pid()) -> h2_settings:settings().
get_peer_settings(Conn) ->
    gen_statem:call(Conn, get_peer_settings).

%% @doc Return the address of the connection's peer, read when the connection
%% started. `{error, closed}' when the connection is gone.
-spec peername(pid()) ->
    {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
peername(Conn) ->
    call_or_closed(Conn, peername).

%% @doc Return the peer's TLS certificate (DER), read when the connection
%% started. `{error, no_peercert}' when the peer sent none or the connection
%% is not TLS, `{error, closed}' when the connection is gone.
-spec peercert(pid()) -> {ok, binary()} | {error, term()}.
peercert(Conn) ->
    call_or_closed(Conn, peercert).

%% @doc Return the connection's transport and, over TLS, the negotiated
%% version, ALPN protocol and SNI host name, read when the connection started.
%% `{error, closed}' when the connection is gone.
-spec connection_info(pid()) -> {ok, map()} | {error, term()}.
connection_info(Conn) ->
    call_or_closed(Conn, connection_info).

%% A connection that is gone, or stops during the call, answers
%% `{error, closed}' instead of making the caller exit, as h1 does.
call_or_closed(Conn, Request) ->
    try gen_statem:call(Conn, Request)
    catch exit:{Reason, _} when Reason =:= noproc; Reason =:= normal;
                                Reason =:= shutdown ->
              {error, closed};
          exit:{{shutdown, _}, _} ->
              {error, closed}
    end.

%% @doc Transfer ownership of the connection.
-spec controlling_process(pid(), pid()) -> ok | {error, term()}.
controlling_process(Conn, NewOwner) ->
    gen_statem:call(Conn, {controlling_process, NewOwner}).

%% ============================================================================
%% gen_statem Callbacks
%% ============================================================================

callback_mode() -> [state_functions, state_enter].

init({Mode, Socket, Owner, Opts}) ->
    process_flag(trap_exit, true),

    %% Determine transport
    Transport = case is_ssl_socket(Socket) of
        true -> ssl;
        false -> gen_tcp
    end,

    %% Initialize settings.
    %% RFC 9113 §6.5.2: a server MUST NOT advertise SETTINGS_ENABLE_PUSH=1.
    %% We don't implement push as either client or server, so always 0.
    UserSettings = maps:get(settings, Opts, #{}),
    EnableConnectProtocol = Mode =:= server
                            andalso maps:get(enable_connect_protocol, Opts, false) =:= true,
    %% RFC 8441 §3: server opts in by sending SETTINGS_ENABLE_CONNECT_PROTOCOL=1.
    ConnectProtoSettings = case EnableConnectProtocol of
        true  -> #{enable_connect_protocol => 1};
        false -> #{}
    end,
    LocalSettings = maps:merge(
        maps:merge(h2_settings:default(), UserSettings),
        ConnectProtoSettings#{enable_push => 0}),
    PeerSettings = h2_settings:default(),

    %% Scheme depends on transport: TCP → http, TLS → https.
    Scheme = case Transport of
        ssl     -> <<"https">>;
        gen_tcp -> <<"http">>
    end,

    %% Default bounded `{active, 16}' on TLS, `{active, once}' on TCP.
    DefaultSocketActive = case Transport of
        ssl     -> ?DEFAULT_TLS_SOCKET_ACTIVE;
        gen_tcp -> once
    end,
    SocketActive = maps:get(socket_active, Opts, DefaultSocketActive),

    %% Initialize HPACK contexts
    EncodeCtx = h2_hpack:new_context(h2_settings:get(header_table_size, PeerSettings)),
    DecodeCtx = h2_hpack:new_context(h2_settings:get(header_table_size, LocalSettings)),

    %% RFC 9113 §6.9.2: SETTINGS_INITIAL_WINDOW_SIZE only affects stream
    %% flow-control windows; the connection window starts at 65535 octets
    %% and only changes via WINDOW_UPDATE frames. A larger
    %% connection_window_size is granted once the preface is out, see
    %% grow_conn_window/1.

    State = #state{
        mode = Mode,
        socket = Socket,
        transport = Transport,
        socket_active = SocketActive,
        owner = Owner,
        %% An owner that is already dead gives an immediate 'DOWN', so the
        %% connection cannot outlive it.
        owner_monitor = erlang:monitor(process, Owner),
        local_settings = LocalSettings,
        peer_settings = PeerSettings,
        local_max_frame_size = h2_settings:get(max_frame_size, LocalSettings),
        local_initial_window_size = h2_settings:get(initial_window_size, LocalSettings),
        local_max_concurrent_streams = h2_settings:get(max_concurrent_streams, LocalSettings),
        local_max_header_list_size = h2_settings:get(max_header_list_size, LocalSettings),
        peer_max_frame_size = h2_settings:get(max_frame_size, PeerSettings),
        peer_initial_window_size = h2_settings:get(initial_window_size, PeerSettings),
        peer_max_concurrent_streams = h2_settings:get(max_concurrent_streams, PeerSettings),
        peer_max_header_list_size = h2_settings:get(max_header_list_size, PeerSettings),
        encode_context = EncodeCtx,
        decode_context = DecodeCtx,
        next_stream_id = case Mode of client -> 1; server -> 2 end,
        conn_window_size = ?DEFAULT_INITIAL_WINDOW_SIZE,
        recv_conn_window_size = ?DEFAULT_INITIAL_WINDOW_SIZE,
        recv_conn_window_target = maps:get(connection_window_size, Opts,
                                           ?DEFAULT_INITIAL_WINDOW_SIZE),
        scheme = Scheme,
        enable_connect_protocol = EnableConnectProtocol,
        notify_peer_settings = maps:get(notify_peer_settings, Opts, false) =:= true,
        max_body_size = max_body_size(Opts),
        goaway_timeout = goaway_timeout(maps:get(goaway_timeout, Opts,
                                                 ?GOAWAY_TIMEOUT_MS)),
        notify_stream_available = Mode =:= client andalso
            maps:get(notify_stream_available, Opts, false) =:= true,
        %% Every caller starts us after the TLS handshake, so the values are
        %% final. The ssl calls work before the socket is handed to us.
        peer = sock_peername(Socket),
        peercert = sock_peercert(Socket),
        conn_info = sock_connection_info(Socket),
        default_flow_control = case Mode of
            server -> maps:get(flow_control, Opts, auto);
            client -> auto
        end,
        default_stream_handler = case Mode of
            server -> maps:get(stream_handler, Opts, undefined);
            client -> undefined
        end,
        request_end_stream = case Mode of
            server -> maps:get(request_end_stream, Opts, false) =:= true;
            client -> false
        end
    },

    %% Note: Socket is NOT set to active here - it will be activated
    %% in the preface state after socket ownership is properly transferred.
    %% The caller must transfer socket ownership before the connection can receive data.

    {ok, preface, State}.

terminate(Reason, _StateName, #state{socket = Socket, transport = Transport, goaway_sent = GoawaySent} = State) ->
    %% Send GOAWAY if not already sent
    case GoawaySent of
        false ->
            Frame = h2_frame:goaway(0, no_error, <<>>),
            _ = sock_send(State, h2_frame:encode_iodata(Frame));
        true ->
            ok
    end,
    %% Notify owner exactly once that the connection is gone.
    PeeledReason = peel_reason(Reason),
    %% Fail any blocking send_data/5 callers still parked on open streams and
    %% any callers still waiting on an unflushed outbound response batch.
    _ = fail_all_send_waiters(PeeledReason, State),
    lists:foreach(fun({reply, From, _}) ->
        gen_statem:reply(From, {error, PeeledReason})
    end, lists:reverse(State#state.out_batch_replies)),
    notify_owner({h2, self(), {closed, PeeledReason}}, State),
    %% Also tell each per-stream handler so a bidi call process can clean up.
    notify_all_handlers({closed, PeeledReason}, State),
    %% Close last, so a slow close never delays the notifications above.
    close_socket(Transport, Socket),
    ok.

code_change(_OldVsn, StateName, State, _Extra) ->
    {ok, StateName, State}.

%% ============================================================================
%% State: preface
%% ============================================================================

preface(enter, _OldState, State) ->
    %% Don't send preface/settings yet - wait for socket activation
    %% The caller will transfer socket ownership and call activate
    {keep_state, State};

preface(info, {tcp, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(preface, Data, State);
preface(info, {ssl, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(preface, Data, State);

preface(info, {tcp_closed, Socket}, #state{socket = Socket} = State) ->
    stop_and_notify_waiters({shutdown, tcp_closed}, State);
preface(info, {ssl_closed, Socket}, #state{socket = Socket} = State) ->
    stop_and_notify_waiters({shutdown, ssl_closed}, State);

preface(info, {tcp_error, Socket, Reason}, #state{socket = Socket} = State) ->
    stop_and_notify_waiters({shutdown, {tcp_error, Reason}}, State);
preface(info, {ssl_error, Socket, Reason}, #state{socket = Socket} = State) ->
    stop_and_notify_waiters({shutdown, {ssl_error, Reason}}, State);

preface(info, {timeout, Timer, settings_timeout}, #state{settings_timer = Timer} = State) ->
    %% Peer didn't respond in time
    State1 = send_goaway_frame(0, settings_timeout, State),
    {next_state, closing, State1};

preface({call, From}, activate, #state{mode = Mode, transport = Transport,
                                       socket = Socket, socket_active = Active} = State) ->
    %% Socket ownership has been transferred, now we can send and receive.
    case set_active(Transport, Socket, Active) of
        ok ->
            State0 = case Mode of
                client -> send_preface(State);
                server -> send_settings_frame(State)
            end,
            State1 = grow_conn_window(State0),
            Timer = erlang:start_timer(?SETTINGS_TIMEOUT_MS, self(), settings_timeout),
            {keep_state, State1#state{settings_timer = Timer},
             [{reply, From, ok}]};
        {error, Reason} ->
            {stop_and_reply, {shutdown, {socket_error, Reason}},
             [{reply, From, {error, Reason}}], State}
    end;

preface({call, From}, Request, State) ->
    %% Queue or reject requests until connected
    handle_call_early(From, Request, preface, State);

preface(EventType, Event, State) ->
    handle_common(EventType, Event, preface, State).

%% ============================================================================
%% State: settings
%% ============================================================================

settings(enter, _OldState, State) ->
    {keep_state, State};

settings({call, From}, {respond, StreamId, Status, Headers, Body}, State) ->
    handle_respond(From, StreamId, Status, Headers, Body, State);
settings(cast, {respond_async, StreamId, Status, Headers, Body}, State) ->
    handle_respond_async(StreamId, Status, Headers, Body, State);
settings(cast, {consume_async, StreamId, ByteCount}, State) ->
    handle_consume_async(StreamId, ByteCount, State);
settings(info, flush_out_batch, State) ->
    handle_flush_out_batch(State);
settings(EventType, Event, #state{out_batch_count = N} = State) when N > 0 ->
    flush_out_batch_before_event(EventType, Event, State);

settings(info, {tcp, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(settings, Data, State);
settings(info, {ssl, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(settings, Data, State);

settings(info, {tcp_closed, Socket}, #state{socket = Socket} = State) ->
    stop_and_notify_waiters({shutdown, tcp_closed}, State);
settings(info, {ssl_closed, Socket}, #state{socket = Socket} = State) ->
    stop_and_notify_waiters({shutdown, ssl_closed}, State);

settings(info, {timeout, Timer, settings_timeout}, #state{settings_timer = Timer} = State) ->
    State1 = send_goaway_frame(0, settings_timeout, State),
    {next_state, closing, State1};

settings({call, From}, activate, State) ->
    %% Already activated on transition out of preface; idempotent.
    {keep_state, State, [{reply, From, ok}]};

%% A server may send response frames before the peer ACKs the server's SETTINGS:
%% it has already sent its own SETTINGS and received the client preface, so it is
%% allowed to respond. Clients pipeline requests right after the preface
%% (RFC 9113 §3.4); the per-request handler must not have its response dropped
%% just because the SETTINGS-ACK has not arrived yet. Handle the response-side
%% calls here exactly as `connected` does (the connection stays in `settings`
%% until the ACK arrives, then transitions normally).
%% RFC 9113 §6.8: GOAWAY may be sent at any time, and our own SETTINGS are
%% already out. A server handler can ask for it here, because requests are
%% dispatched before the client acknowledges our SETTINGS. The connection will
%% never report `connected', so wait_connected callers are released and the
%% SETTINGS timer is dropped; the drain is bounded by goaway_timeout instead.
settings({call, From}, {send_goaway, ErrorCode, Timeout},
         #state{settings_timer = Timer, waiters = Waiters} = State) ->
    ok = cancel_timer(Timer),
    Replies = [{reply, Waiter, {error, goaway_sent}} || Waiter <- Waiters],
    State1 = State#state{settings_timer = undefined, waiters = [],
                         connected_notified = true},
    {next_state, goaway_sent, State2, Actions} =
        handle_send_goaway(From, ErrorCode, Timeout, State1),
    {next_state, goaway_sent, State2, Replies ++ Actions};

settings({call, From}, Request, State) ->
    case handle_stream_call(From, Request, State) of
        false  -> handle_call_early(From, Request, settings, State);
        Result -> Result
    end;

settings(EventType, Event, State) ->
    handle_common(EventType, Event, settings, State).

%% ============================================================================
%% State: connected
%% ============================================================================

connected(enter, _OldState, #state{settings_timer = Timer, waiters = Waiters,
                                    connected_notified = Notified} = State) ->
    %% Cancel settings timer (and flush its message if it already fired).
    ok = cancel_timer(Timer),
    case Notified of
        true ->
            %% notify_connected/1 already fired inline from handle_frame
            {keep_state, State#state{settings_timer = undefined}};
        false ->
            notify_owner({h2, self(), connected}, State),
            Replies = [{reply, From, ok} || From <- Waiters],
            {keep_state, State#state{settings_timer = undefined, waiters = [],
                                      connected_notified = true}, Replies}
    end;

connected({call, From}, {respond, StreamId, Status, Headers, Body}, State) ->
    handle_respond(From, StreamId, Status, Headers, Body, State);
connected(cast, {respond_async, StreamId, Status, Headers, Body}, State) ->
    handle_respond_async(StreamId, Status, Headers, Body, State);
connected(cast, {consume_async, StreamId, ByteCount}, State) ->
    handle_consume_async(StreamId, ByteCount, State);
connected(info, flush_out_batch, State) ->
    handle_flush_out_batch(State);
connected(EventType, Event, #state{out_batch_count = N} = State) when N > 0 ->
    flush_out_batch_before_event(EventType, Event, State);

connected(info, {tcp, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(connected, Data, State);
connected(info, {ssl, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(connected, Data, State);

connected(info, {tcp_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, tcp_closed}, State};
connected(info, {ssl_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, ssl_closed}, State};

connected({call, From}, {send_request, Method, Path, Headers, EndStream}, State) ->
    handle_send_request(From, Method, Path, Headers, EndStream, State);

connected({call, From}, {send_request_headers, Headers, EndStream, Opts}, State) ->
    handle_send_request_headers(From, Headers, EndStream, Opts, State);

connected({call, From}, {send_goaway, ErrorCode, Timeout}, State) ->
    handle_send_goaway(From, ErrorCode, Timeout, State);

connected({call, From}, wait_connected, State) ->
    %% Already connected, reply immediately
    {keep_state, State, [{reply, From, ok}]};

connected({call, From}, Request, State) ->
    case handle_stream_call(From, Request, State) of
        false  -> handle_call_common(From, Request, connected, State);
        Result -> Result
    end;

connected(EventType, Event, State) ->
    %% Routes cast {flush_stream, _} (send_data continuation) through
    %% handle_common so it's handled uniformly across all live states.
    handle_common(EventType, Event, connected, State).

%% ============================================================================
%% State: goaway_sent
%% ============================================================================

goaway_sent(enter, _OldState, #state{close_timer = Timer} = State) when Timer =/= undefined ->
    %% Drain timer already armed by handle_send_goaway.
    {keep_state, State};
goaway_sent(enter, _OldState, State) ->
    %% No drain timer (e.g. internally-triggered error GOAWAY) — close soon.
    Timer = erlang:start_timer(?CLOSE_TIMEOUT_MS, self(), close_timeout),
    {keep_state, State#state{close_timer = Timer}};

goaway_sent({call, From}, {respond, StreamId, Status, Headers, Body}, State) ->
    handle_respond(From, StreamId, Status, Headers, Body, State);
goaway_sent(cast, {respond_async, StreamId, Status, Headers, Body}, State) ->
    handle_respond_async(StreamId, Status, Headers, Body, State);
goaway_sent(cast, {consume_async, StreamId, ByteCount}, State) ->
    handle_consume_async(StreamId, ByteCount, State);
goaway_sent(info, flush_out_batch, State) ->
    handle_flush_out_batch(State);
goaway_sent(EventType, Event, #state{out_batch_count = N} = State) when N > 0 ->
    flush_out_batch_before_event(EventType, Event, State);

goaway_sent(info, {tcp, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(goaway_sent, Data, State);
goaway_sent(info, {ssl, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(goaway_sent, Data, State);

goaway_sent(info, {tcp_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, tcp_closed}, State};
goaway_sent(info, {ssl_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, ssl_closed}, State};

goaway_sent(info, {timeout, Timer, goaway_drain},
            #state{close_timer = Timer, goaway_error = ErrorCode} = State) ->
    %% Drain window elapsed: send the real GOAWAY with the last peer stream
    %% id. RFC 9113 §6.8: streams at or below it may still complete, so a
    %% graceful shutdown closes once they have; an error one closes now.
    State1 = send_goaway_frame(final_goaway_last_id(State), ErrorCode,
                               State#state{close_timer = undefined}),
    case ErrorCode =:= no_error andalso count_active_streams(State1) > 0 of
        true ->
            Timer1 = start_goaway_timer(State1#state.goaway_timeout),
            {keep_state, State1#state{goaway_draining = true, close_timer = Timer1}};
        false ->
            {stop, {shutdown, goaway_drained}, State1}
    end;

goaway_sent(info, goaway_complete, #state{goaway_draining = true} = State) ->
    %% Posted by maybe_drained/1 when the last stream closed.
    case count_active_streams(State) of
        0 -> {stop, {shutdown, goaway_drained}, State};
        _ -> keep_state_and_data
    end;

goaway_sent(info, {timeout, Timer, goaway_timeout}, #state{close_timer = Timer} = State) ->
    {stop, {shutdown, goaway_timeout}, State};

goaway_sent(info, {timeout, Timer, close_timeout}, #state{close_timer = Timer} = State) ->
    {stop, {shutdown, close_timeout}, State};

goaway_sent({call, From}, {send_request, _, _, _, _}, State) ->
    {keep_state, State, [{reply, From, {error, goaway_sent}}]};
goaway_sent({call, From}, {send_request_headers, _, _, _}, State) ->
    {keep_state, State, [{reply, From, {error, goaway_sent}}]};

goaway_sent({call, From}, wait_connected, State) ->
    {keep_state, State, [{reply, From, ok}]};

goaway_sent({call, From}, {send_goaway, _ErrorCode, _Timeout}, State) ->
    %% Shutdown already under way; a second GOAWAY adds nothing.
    {keep_state, State, [{reply, From, ok}]};

goaway_sent({call, From}, Request, State) ->
    %% Existing streams stay valid after a GOAWAY (RFC 9113 6.8): every
    %% per-stream operation keeps working, only new streams are refused.
    case handle_stream_call(From, Request, State) of
        false  -> handle_call_common(From, Request, goaway_sent, State);
        Result -> Result
    end;

goaway_sent(EventType, Event, State) ->
    handle_common(EventType, Event, goaway_sent, State).

%% ============================================================================
%% State: goaway_received
%% ============================================================================

goaway_received(enter, _OldState, State) ->
    {keep_state, State};

goaway_received({call, From}, {respond, StreamId, Status, Headers, Body}, State) ->
    handle_respond(From, StreamId, Status, Headers, Body, State);
goaway_received(cast, {respond_async, StreamId, Status, Headers, Body}, State) ->
    handle_respond_async(StreamId, Status, Headers, Body, State);
goaway_received(cast, {consume_async, StreamId, ByteCount}, State) ->
    handle_consume_async(StreamId, ByteCount, State);
goaway_received(info, flush_out_batch, State) ->
    handle_flush_out_batch(State);
goaway_received(EventType, Event, #state{out_batch_count = N} = State) when N > 0 ->
    flush_out_batch_before_event(EventType, Event, State);

goaway_received(info, {tcp, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(goaway_received, Data, State);
goaway_received(info, {ssl, Socket, Data}, #state{socket = Socket} = State) ->
    handle_data(goaway_received, Data, State);

goaway_received(info, {tcp_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, tcp_closed}, State};
goaway_received(info, {ssl_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, ssl_closed}, State};

goaway_received({call, From}, {send_request, _, _, _, _}, State) ->
    {keep_state, State, [{reply, From, {error, goaway_received}}]};
goaway_received({call, From}, {send_request_headers, _, _, _}, State) ->
    {keep_state, State, [{reply, From, {error, goaway_received}}]};

goaway_received({call, From}, {send_goaway, ErrorCode, Timeout}, State) ->
    handle_send_goaway(From, ErrorCode, Timeout, State);

goaway_received({call, From}, wait_connected, State) ->
    {keep_state, State, [{reply, From, ok}]};

goaway_received({call, From}, Request, State) ->
    %% Existing streams stay valid after a GOAWAY (RFC 9113 6.8): every
    %% per-stream operation keeps working, and a stream the peer refused
    %% (id above last_stream_id) needs cancel_stream to be dropped.
    case handle_stream_call(From, Request, State) of
        false  -> handle_call_common(From, Request, goaway_received, State);
        Result -> Result
    end;

goaway_received(EventType, Event, State) ->
    handle_common(EventType, Event, goaway_received, State).

%% ============================================================================
%% State: closing
%% ============================================================================

closing(enter, _OldState, #state{socket = Socket, transport = Transport,
                                 waiters = Waiters, goaway_error = ErrorCode} = State) ->
    %% We entered `closing` after sending GOAWAY for a connection error
    %% (RFC 9113 §5.4.1, §6.8). Half-close the write side so the queued GOAWAY
    %% is flushed and the peer observes a clean FIN; then keep reading to drain
    %% any in-flight payload still sitting in the kernel recv buffer. A full
    %% close() with unread data is what makes Linux send RST instead of FIN,
    %% and that is what was masking our GOAWAY on the h2spec oversized-frame
    %% case (RFC 9113 §4.2, §5.4). terminate/3 does the final close once the
    %% peer closes its end or the safety timer fires.
    _ = shutdown_write(Transport, Socket),
    Replies = [{reply, From, {error, ErrorCode}} || From <- Waiters],
    State1 = State#state{waiters = []},
    case set_active(Transport, Socket, once) of
        ok ->
            Timer = erlang:start_timer(?CLOSE_TIMEOUT_MS, self(), close_timeout),
            {keep_state, State1#state{close_timer = Timer}, Replies};
        {error, _} ->
            %% Peer already closed (or the socket is gone): no tcp_closed /
            %% ssl_closed message will arrive, so stop immediately instead of
            %% parking for ?CLOSE_TIMEOUT_MS.
            case Replies of
                [] -> {stop, {shutdown, closed}, State1};
                _  -> {stop_and_reply, {shutdown, closed}, Replies, State1}
            end
    end;

closing(info, {tcp_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, tcp_closed}, State};
closing(info, {ssl_closed, Socket}, #state{socket = Socket} = State) ->
    {stop, {shutdown, ssl_closed}, State};

closing(info, {timeout, Timer, close_timeout}, #state{close_timer = Timer} = State) ->
    {stop, {shutdown, close_timeout}, State};

closing(info, {tcp, Socket, _Data}, #state{socket = Socket} = State) ->
    %% Drop incoming data, but keep reading: the socket is {active, once},
    %% so without re-arming it the peer's close would never be seen and the
    %% connection would wait for close_timeout. If re-arming fails, the
    %% socket is already gone and no tcp_closed will arrive.
    case set_active(gen_tcp, Socket, once) of
        ok -> {keep_state, State};
        {error, _} -> {stop, {shutdown, closed}, State}
    end;
closing(info, {ssl, Socket, _Data}, #state{socket = Socket} = State) ->
    case set_active(ssl, Socket, once) of
        ok -> {keep_state, State};
        {error, _} -> {stop, {shutdown, closed}, State}
    end;
closing(info, {tcp, _Socket, _Data}, State) ->
    {keep_state, State};
closing(info, {ssl, _Socket, _Data}, State) ->
    {keep_state, State};

closing({call, From}, peername, #state{peer = Peer}) ->
    {keep_state_and_data, [{reply, From, Peer}]};
closing({call, From}, peercert, #state{peercert = Cert}) ->
    {keep_state_and_data, [{reply, From, Cert}]};
closing({call, From}, connection_info, #state{conn_info = Info}) ->
    {keep_state_and_data, [{reply, From, Info}]};
closing({call, From}, _, State) ->
    {keep_state, State, [{reply, From, {error, closing}}]};

closing(EventType, Event, State) ->
    handle_common(EventType, Event, closing, State).

%% ============================================================================
%% Internal: Data Handling
%% ============================================================================

handle_data(StateName, Data, #state{buffer = Buffer, mode = Mode, preface_received = PrefaceReceived} = State) ->
    DataBin = iolist_to_binary(Data),
    NewBuffer = <<Buffer/binary, DataBin/binary>>,
    State1 = State#state{buffer = NewBuffer},

    %% Check for preface if server and not yet received
    case Mode of
        server when not PrefaceReceived ->
            case check_preface(NewBuffer) of
                {ok, Rest} ->
                    State2 = State1#state{buffer = Rest, preface_received = true},
                    process_frames(StateName, State2);
                need_more ->
                    case rearm_after_data(State1) of
                        ok ->
                            {keep_state, State1};
                        {error, Reason} ->
                            stop_and_notify_waiters({shutdown, {socket_error, Reason}}, State1)
                    end;
                {error, Reason} ->
                    State2 = send_goaway_frame(0, protocol_error, State1),
                    {stop, {shutdown, {preface_error, Reason}}, State2}
            end;
        _ ->
            process_frames(StateName, State1)
    end.

check_preface(Buffer) when byte_size(Buffer) < ?H2_PREFACE_SIZE ->
    need_more;
check_preface(Buffer) ->
    case Buffer of
        <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Rest/binary>> ->
            {ok, Rest};
        _ ->
            {error, invalid_preface}
    end.

process_frames(StateName, State) ->
    %% MadeYouReset (CVE-2025-8671): if the peer has driven us past the
    %% per-second reset budget, the connection is abusive — drop it before
    %% handling any further frame.
    case over_sent_rst_budget(State) of
        true ->
            State1 = send_goaway_frame(State#state.last_peer_stream_id,
                                       enhance_your_calm, State),
            {next_state, closing, State1};
        false ->
            process_frames_1(StateName, State)
    end.

process_frames_1(StateName, #state{buffer = Buffer, local_max_frame_size = MaxFrameSize} = State) ->
    case h2_frame:decode(Buffer, MaxFrameSize) of
        {ok, Frame, Rest} ->
            case handle_frame(StateName, Frame, State#state{buffer = Rest}) of
                {ok, NewStateName, NewState} ->
                    process_frames(next_frame_state(StateName, NewStateName), NewState);
                {stop, Reason, NewState} ->
                    {stop, Reason, NewState};
                {error, ErrorCode, NewState} ->
                    NewState1 = send_goaway_frame(NewState#state.last_peer_stream_id, ErrorCode, NewState),
                    {next_state, closing, NewState1}
            end;
        {more, _Needed} ->
            case rearm_after_data(State) of
                ok ->
                    %% Determine the correct state based on connection conditions
                    determine_state_transition(StateName, State);
                {error, Reason} ->
                    stop_and_notify_waiters({shutdown, {socket_error, Reason}}, State)
            end;
        {error, {stream_error, StreamId, ErrorCode}, Rest} ->
            %% Frame-level decode error scoped to a single stream
            %% (e.g. WINDOW_UPDATE 0 on a non-zero stream id).
            State1 = reset_stream(StreamId, ErrorCode, State),
            process_frames(StateName, State1#state{buffer = Rest});
        {error, Reason} ->
            State1 = send_goaway_frame(State#state.last_peer_stream_id, Reason, State),
            {next_state, closing, State1}
    end.

%% Most frame handlers report `connected' whatever state they ran in. Once a
%% GOAWAY has been sent or received the connection must stay in that state,
%% so a frame handled there cannot move it back to `connected'.
next_frame_state(goaway_sent, _NewStateName) -> goaway_sent;
next_frame_state(goaway_received, _NewStateName) -> goaway_received;
next_frame_state(_StateName, NewStateName) -> NewStateName.

%% Determine the correct state based on connection conditions
determine_state_transition(goaway_sent, State) ->
    {next_state, goaway_sent, State};
determine_state_transition(goaway_received, State) ->
    {next_state, goaway_received, State};
determine_state_transition(_StateName, #state{mode = Mode, preface_received = PrefaceReceived,
                                               settings_acked = SettingsAcked} = State) ->
    %% For client: connected when we've received and acked peer's settings,
    %% and received ack for our settings
    %% For server: connected when preface received, settings exchanged
    case Mode of
        client ->
            case SettingsAcked of
                true -> {next_state, connected, State};
                false -> {next_state, settings, State}
            end;
        server ->
            case {PrefaceReceived, SettingsAcked} of
                {true, true} -> {next_state, connected, State};
                {true, false} -> {next_state, settings, State};
                {false, _} -> {keep_state, State}
            end
    end.

%% ============================================================================
%% Internal: Frame Handling
%% ============================================================================

%% RFC 7540 §6.10: while awaiting CONTINUATION, only a CONTINUATION on the
%% same stream is allowed. Anything else is a connection PROTOCOL_ERROR.
handle_frame(_StateName, Frame, #state{expecting_continuation = {_StreamId, _}} = State)
  when element(1, Frame) =/= continuation ->
    {error, protocol_error, State};
handle_frame(_StateName, {continuation, StreamId, _, _}, #state{expecting_continuation = {Expected, _}} = State)
  when StreamId =/= Expected ->
    {error, protocol_error, State};

handle_frame(_StateName, {settings, Settings}, State) ->
    case bump_flood_counter(settings, State) of
        {ok, State1} -> handle_settings(Settings, State1);
        flood        -> {error, enhance_your_calm, State}
    end;

handle_frame(_StateName, {settings_ack}, #state{pending_settings = [Pending|Rest]} = State) ->
    %% Apply our pending settings
    State1 = apply_local_settings(Pending, State),
    State2 = State1#state{pending_settings = Rest, settings_acked = true},
    NewStateName = case State2#state.preface_received orelse State2#state.mode =:= client of
        true -> connected;
        false -> settings
    end,
    State3 = case NewStateName of
        connected -> notify_connected(State2);
        _ -> State2
    end,
    {ok, NewStateName, State3};
handle_frame(StateName, {settings_ack}, State) ->
    %% Unsolicited SETTINGS ACK with no pending settings. RFC 9113 §6.5.3
    %% technically calls this a PROTOCOL_ERROR; we stay lenient and ignore
    %% it, but preserve the current state instead of forcing `connected'
    %% (which would short-circuit the preface state machine server-side).
    {ok, StateName, State};

handle_frame(_StateName, {ping, Data}, State) ->
    case bump_flood_counter(ping, State) of
        {ok, State1} ->
            Frame = h2_frame:ping_ack(Data),
            case send_frame(Frame, State1) of
                ok -> {ok, connected, State1};
                {error, Reason} ->
                    {stop, {shutdown, {send_failed, Reason}},
                     fail_all_send_waiters(Reason, State1)}
            end;
        flood ->
            {error, enhance_your_calm, State}
    end;

handle_frame(_StateName, {ping_ack, _Data}, State) ->
    %% PING response received
    {ok, connected, State};

handle_frame(StateName, {goaway, LastStreamId, ErrorCodeInt, _DebugData}, State) ->
    ErrorCode = h2_error:name(ErrorCodeInt),
    notify_owner({h2, self(), {goaway, LastStreamId, ErrorCode}}, State),
    %% Also tell each per-stream handler so a bidi call process (which owns its
    %% stream's events but not the connection) learns the connection is going away.
    notify_all_handlers({goaway, LastStreamId, ErrorCode}, State),
    State1 = State#state{goaway_received = true, last_stream_id = LastStreamId},
    case StateName of
        goaway_sent ->
            %% Both sides are shutting down. Streams still open may finish
            %% (RFC 9113 §6.8); our own drain closes the connection after.
            case count_active_streams(State1) of
                0 -> {stop, {shutdown, goaway_exchange}, State1};
                _ -> {ok, goaway_sent, State1}
            end;
        _ -> {ok, goaway_received, State1}
    end;

handle_frame(_StateName, {window_update, 0, Increment}, #state{conn_window_size = Window} = State) ->
    NewWindow = Window + Increment,
    if
        NewWindow > ?MAX_WINDOW_SIZE ->
            {error, flow_control_error, State};
        true ->
            %% Try to send buffered data
            State1 = State#state{conn_window_size = NewWindow},
            case flush_send_buffers(State1) of
                {ok, State2} ->
                    {ok, connected, State2};
                {error, Reason, State2} ->
                    {stop, {shutdown, {send_failed, Reason}}, State2}
            end
    end;

handle_frame(_StateName, {window_update, StreamId, Increment}, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = closed}} ->
            %% RFC 9113 §5.1: ignore WINDOW_UPDATE frames received on a closed stream.
            {ok, connected, State};
        {ok, #stream{state = SState, window_size = Window} = Stream} ->
            NewWindow = Window + Increment,
            if
                NewWindow > ?MAX_WINDOW_SIZE ->
                    {ok, connected,
                     reset_stream(StreamId, flow_control_error, State)};
                SState =:= open; SState =:= half_closed_remote ->
                    Stream1 = Stream#stream{window_size = NewWindow},
                    State1 = State#state{streams = maps:put(StreamId, Stream1, Streams)},
                    case flush_stream(StreamId, State1) of
                        {ok, State2} ->
                            {ok, connected, State2};
                        {error, Reason, State2} ->
                            {stop, {shutdown, {send_failed, Reason}},
                             fail_all_send_waiters(Reason, State2)}
                    end;
                true ->
                    Stream1 = Stream#stream{window_size = NewWindow},
                    {ok, connected, State#state{streams = maps:put(StreamId, Stream1, Streams)}}
            end;
        error ->
            %% RFC 9113 §5.1: a frame other than HEADERS/PRIORITY on an idle
            %% stream is a connection PROTOCOL_ERROR. An "evicted closed"
            %% stream just gets ignored (loose end-of-lifecycle), as is a
            %% stream refused by our GOAWAY.
            case in_closed_stream_range(StreamId, State)
                 orelse above_goaway(StreamId, State) of
                true  -> {ok, connected, State};
                false -> {error, protocol_error, State}
            end
    end;

handle_frame(_StateName, {headers, StreamId, HeaderBlock, EndStream, EndHeaders}, State) ->
    handle_headers(StreamId, HeaderBlock, EndStream, EndHeaders, undefined, State);

%% RFC 9113 §5.3.1: HEADERS with inline priority cannot depend on itself.
handle_frame(_StateName, {headers, StreamId, HeaderBlock, _EndStream, EndHeaders,
                           {_Exclusive, StreamId, _Weight}}, State) ->
    reject_header_block(StreamId, protocol_error, HeaderBlock, EndHeaders, State);
handle_frame(_StateName, {headers, StreamId, HeaderBlock, EndStream, EndHeaders, Priority}, State) ->
    handle_headers(StreamId, HeaderBlock, EndStream, EndHeaders, Priority, State);

handle_frame(_StateName, {continuation, StreamId, HeaderBlock, EndHeaders}, State) ->
    handle_continuation(StreamId, HeaderBlock, EndHeaders, State);

handle_frame(_StateName, {data, StreamId, Data, EndStream, FlowControlled}, State) ->
    handle_data_frame(StreamId, Data, EndStream, FlowControlled, State);

handle_frame(_StateName, {rst_stream, StreamId, ErrorCode},
             #state{streams = Streams} = State) ->
    case bump_flood_counter(rst, State) of
        flood ->
            {error, enhance_your_calm, State};
        {ok, State0} ->
            %% RFC 7540 §6.4 / §5.1: RST_STREAM on an "idle" stream (one that was
            %% never opened by either side) is a connection PROTOCOL_ERROR.
            WasSeen = maps:is_key(StreamId, Streams)
                 orelse recently_closed_reason(StreamId, State0) =/= unknown
                 orelse in_closed_stream_range(StreamId, State0),
            case WasSeen of
                true ->
                    State0a = dispatch_stream_event(StreamId, {stream_reset, StreamId,
                                             h2_error:name(ErrorCode)}, State0),
                    State1 = close_stream(StreamId, rst, State0a),
                    {ok, connected, State1};
                false ->
                    %% RFC 9113 §6.8: a stream our GOAWAY refused is
                    %% discarded, not an idle stream.
                    case above_goaway(StreamId, State0) of
                        true  -> {ok, connected, State0};
                        false -> {error, protocol_error, State0}
                    end
            end
    end;

%% RFC 9113 §5.3.1: a stream cannot depend on itself — stream PROTOCOL_ERROR.
handle_frame(_StateName, {priority, StreamId, _Exclusive, StreamId, _Weight}, State) ->
    {ok, connected, reset_stream(StreamId, protocol_error, State)};
handle_frame(_StateName, {priority, _StreamId, _Exclusive, _DependsOn, _Weight}, State) ->
    %% Priority is advisory, ignore
    {ok, connected, State};

%% RFC 9113 §8.4: PUSH_PROMISE MUST only be sent by a server — a server
%% receiving it is a connection PROTOCOL_ERROR. On the client side we
%% advertise SETTINGS_ENABLE_PUSH=0, so the peer MUST NOT send
%% PUSH_PROMISE at all; if it does, §6.5.2 requires a connection
%% PROTOCOL_ERROR.
handle_frame(_StateName, {push_promise, _, _, _, _}, State) ->
    {error, protocol_error, State};

%% RFC 9113 §4.1: frames of unknown type MUST be ignored and discarded.
handle_frame(_StateName, {unknown_frame, _Type, _Flags, _StreamId, _Payload}, State) ->
    {ok, connected, State}.

%% ============================================================================
%% Internal: Settings Handling
%% ============================================================================

handle_settings(Settings, #state{mode = Mode, peer_settings = OldSettings} = State) ->
    %% Decode and validate settings. Validation is mode-aware so a client
    %% receiving SETTINGS_ENABLE_PUSH=1 can reject per RFC 9113 §6.5.2.
    case h2_settings:decode(encode_settings_list(Settings)) of
        {ok, NewSettings} ->
            case h2_settings:validate(NewSettings, Mode) of
                ok ->
                    %% Merge and apply
                    MergedSettings = h2_settings:merge(OldSettings, NewSettings),
                    case apply_peer_settings(MergedSettings, State) of
                        {ok, State1} ->
                            case send_frame(h2_frame:settings_ack(), State1) of
                                ok ->
                                    NewStateName = case State1#state.settings_acked of
                                        true -> connected;
                                        false -> settings
                                    end,
                                    %% RFC 9113 §6.9.2: a larger initial window
                                    %% can unblock data already buffered on
                                    %% open streams, and no WINDOW_UPDATE will
                                    %% come to drain it.
                                    FlushRes = case window_grew(OldSettings, MergedSettings) of
                                        true  -> flush_send_buffers(State1);
                                        false -> {ok, State1}
                                    end,
                                    case FlushRes of
                                        {ok, State2} ->
                                            notify_peer_settings(MergedSettings, State2),
                                            %% RFC 9113 §6.5.2: a raised
                                            %% SETTINGS_MAX_CONCURRENT_STREAMS can
                                            %% free a slot for a refused request.
                                            State3 = maybe_stream_available(State2),
                                            {ok, NewStateName, State3};
                                        {error, Reason, State2} ->
                                            {stop, {shutdown, {send_failed, Reason}}, State2}
                                    end;
                                {error, Reason} ->
                                    {stop, {shutdown, {send_failed, Reason}},
                                     fail_all_send_waiters(Reason, State1)}
                            end;
                        {error, ErrCode} ->
                            {error, ErrCode, State}
                    end;
                %% RFC 9113 §6.9.2: IWS above 2^31-1 is FLOW_CONTROL_ERROR,
                %% not PROTOCOL_ERROR.
                {error, {initial_window_size, _}} ->
                    {error, flow_control_error, State};
                {error, _Reason} ->
                    {error, protocol_error, State}
            end;
        {error, _Reason} ->
            {error, protocol_error, State}
    end.

%% draft-ietf-webtrans-http2 §3.1: SETTINGS_WT_ENABLED and the other
%% extension settings can change during the connection, so an owner that
%% opted in is told each time a peer SETTINGS frame has been applied and acked.
notify_peer_settings(Settings, #state{notify_peer_settings = true} = State) ->
    notify_owner({h2, self(), {peer_settings, Settings}}, State);
notify_peer_settings(_Settings, _State) ->
    ok.

window_grew(OldSettings, NewSettings) ->
    h2_settings:get(initial_window_size, NewSettings) >
        h2_settings:get(initial_window_size, OldSettings).

encode_settings_list(Settings) ->
    lists:foldl(fun({Id, Value}, Acc) ->
        <<Acc/binary, Id:16, Value:32>>
    end, <<>>, Settings).

apply_peer_settings(Settings, #state{encode_context = EncCtx, streams = Streams,
                                      peer_settings = OldSettings} = State) ->
    PeerTableSize = h2_settings:get(header_table_size, Settings),
    AppliedTableSize = min(PeerTableSize, ?MAX_PEER_HEADER_TABLE_SIZE),
    EncCtx1 = h2_hpack:set_max_table_size(AppliedTableSize, EncCtx),

    OldWindow = h2_settings:get(initial_window_size, OldSettings),
    NewWindow = h2_settings:get(initial_window_size, Settings),
    Delta = NewWindow - OldWindow,
    %% RFC 7540 §6.9.2: if the change makes any stream's flow-control window
    %% exceed 2^31-1, treat as connection FLOW_CONTROL_ERROR.
    Overflow = maps:fold(fun(_Id, #stream{window_size = W}, Acc) ->
        Acc orelse (W + Delta) > ?MAX_WINDOW_SIZE
    end, false, Streams),
    case Overflow of
        true ->
            {error, flow_control_error};
        false ->
            Streams1 = maps:map(fun(_Id, #stream{window_size = W} = S) ->
                S#stream{window_size = W + Delta}
            end, Streams),
            {ok, State#state{
                peer_settings = Settings,
                peer_max_frame_size = h2_settings:get(max_frame_size, Settings),
                peer_initial_window_size = NewWindow,
                peer_max_concurrent_streams = h2_settings:get(max_concurrent_streams, Settings),
                peer_max_header_list_size = h2_settings:get(max_header_list_size, Settings),
                encode_context = EncCtx1,
                streams = Streams1
            }}
    end.

apply_local_settings(Settings, #state{decode_context = DecCtx, local_settings = Prev} = State) ->
    %% Update HPACK decoder table size
    NewTableSize = h2_settings:get(header_table_size, Settings),
    OldTableSize = h2_settings:get(header_table_size, Prev),
    DecCtx1 = h2_hpack:set_max_table_size(NewTableSize, DecCtx),
    %% RFC 7541 §6.3: peer-advertised limit (= our SETTINGS_HEADER_TABLE_SIZE)
    %% caps any size update the peer's encoder may send.
    DecCtx1a = h2_hpack:set_peer_max_table_size(NewTableSize, DecCtx1),
    %% RFC 7541 §4.2: when we reduce HEADER_TABLE_SIZE, the peer's next
    %% header block MUST start with a size update at or below the new max.
    DecCtx2 = case NewTableSize < OldTableSize of
        true -> h2_hpack:mark_pending_size_update(DecCtx1a);
        false -> DecCtx1a
    end,
    State#state{
        local_settings = Settings,
        local_max_frame_size = h2_settings:get(max_frame_size, Settings),
        local_initial_window_size = h2_settings:get(initial_window_size, Settings),
        local_max_concurrent_streams = h2_settings:get(max_concurrent_streams, Settings),
        local_max_header_list_size = h2_settings:get(max_header_list_size, Settings),
        decode_context = DecCtx2
    }.

%% ============================================================================
%% Internal: Headers Handling
%% ============================================================================

handle_headers(StreamId, HeaderBlock, EndStream, EndHeaders, _Priority, #state{mode = Mode, streams = Streams} = State) ->
    %% Check if this is a response on an existing stream or a new stream
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState} = Stream}
          when StreamState =:= open; StreamState =:= half_closed_local ->
            %% Existing stream — response (client) or trailers
            case EndHeaders of
                true ->
                    decode_and_process_headers(StreamId, HeaderBlock, EndStream, State);
                false ->
                    Stream1 = Stream#stream{header_buffer = HeaderBlock,
                                            header_buffer_size = byte_size(HeaderBlock)},
                    State1 = put_stream(StreamId, Stream1, State),
                    State2 = State1#state{expecting_continuation = {StreamId, EndStream}},
                    {ok, connected, State2}
            end;
        {ok, #stream{state = closed, closed_reason = end_stream}} ->
            %% RFC 9113 §5.1: a stream closed via END_STREAM accepts only
            %% PRIORITY; HEADERS arriving on it is a CONNECTION error
            %% STREAM_CLOSED.
            {error, stream_closed, State};
        {ok, #stream{state = closed, closed_reason = rst}} ->
            %% RFC 9113 §5.1: after the peer's RST_STREAM, further HEADERS is a
            %% stream error STREAM_CLOSED. After ours, bounded in-flight HEADERS
            %% are HPACK-decoded and discarded without a duplicate reset (§5.4.2).
            discard_headers_after_reset(StreamId, HeaderBlock, EndStream,
                                        EndHeaders, State);
        {ok, _Stream} ->
            %% RFC 9113 §5.1 (half_closed_remote): HEADERS in this state is a
            %% stream error STREAM_CLOSED.
            reject_header_block(StreamId, stream_closed, HeaderBlock, EndHeaders, State);
        error ->
            %% No active record. If the id was closed recently (record
            %% evicted but reason retained), apply the spec-correct
            %% classification before treating it as a new stream.
            case recently_closed_reason(StreamId, State) of
                end_stream ->
                    {error, stream_closed, State};
                rst ->
                    discard_headers_after_reset(StreamId, HeaderBlock, EndStream,
                                                EndHeaders, State);
                unknown ->
                    case above_goaway(StreamId, State) of
                        true ->
                            %% RFC 9113 §6.8: a new stream after our final
                            %% GOAWAY is not processed (the peer may retry
                            %% it elsewhere), but its field block is still
                            %% decoded to keep HPACK state in step.
                            discard_header_block(StreamId, HeaderBlock,
                                                 EndHeaders, State);
                        false ->
                            handle_headers_new(StreamId, HeaderBlock, EndStream,
                                               EndHeaders, Mode, State)
                    end
            end
    end.

handle_headers_new(StreamId, HeaderBlock, EndStream, EndHeaders, Mode, State) ->
            case validate_stream_id(StreamId, Mode, State) of
                ok ->
                    %% RFC 9113 §5.1.2: reject peer-initiated streams that
                    %% would exceed our advertised SETTINGS_MAX_CONCURRENT_STREAMS.
                    case peer_stream_limit_exceeded(Mode, State) of
                        true ->
                            reject_header_block(StreamId, refused_stream,
                                                HeaderBlock, EndHeaders, State);
                        false ->
                            case EndHeaders of
                                true ->
                                    decode_and_process_headers(StreamId, HeaderBlock, EndStream, State);
                                false ->
                                    Stream = get_or_create_stream(StreamId, State),
                                    Stream1 = Stream#stream{header_buffer = HeaderBlock,
                                                            header_buffer_size = byte_size(HeaderBlock)},
                                    State1 = put_stream(StreamId, Stream1, State),
                                    State2 = State1#state{expecting_continuation = {StreamId, EndStream}},
                                    {ok, connected, State2}
                            end
                    end;
                {error, ErrorCode} ->
                    {error, ErrorCode, State}
            end.

%% RFC 9113 §5.1.2: counts streams this endpoint accepted from the peer that
%% are still in open / half_closed_* (the three states that count toward the
%% limit). Idle, reserved, and closed do not count. We only check the local
%% setting because exceeding it is what the spec scopes to REFUSED_STREAM.
peer_stream_limit_exceeded(_Mode, #state{local_max_concurrent_streams = unlimited}) ->
    false;
peer_stream_limit_exceeded(Mode, #state{local_max_concurrent_streams = N} = State) ->
    count_peer_active_streams(Mode, State) >= N.

%% O(1): peer_active_stream_count is kept in sync by put_stream/3. Mode is
%% already baked into the counter (the connection's mode is fixed).
count_peer_active_streams(_Mode, #state{peer_active_stream_count = N}) ->
    N.

%% RFC 9113 §6.10: CONTINUATION is only valid immediately after a
%% HEADERS/PUSH_PROMISE/CONTINUATION without END_HEADERS on the same stream.
%% Anything else is a connection PROTOCOL_ERROR, including CONTINUATION on a
%% closed stream.
handle_continuation(_StreamId, _HeaderBlock, _EndHeaders,
                    #state{expecting_continuation = undefined} = State) ->
    {error, protocol_error, State};
handle_continuation(StreamId, HeaderBlock, EndHeaders,
                    #state{discarded_block = {StreamId, Buffer, Size}} = State) ->
    NewSize = Size + byte_size(HeaderBlock),
    case NewSize > ?MAX_HEADER_BLOCK_BYTES of
        true ->
            {error, enhance_your_calm, State};
        false ->
            NewBuffer = [Buffer, HeaderBlock],
            case EndHeaders of
                true ->
                    decode_discarded_block(
                      iolist_to_binary(NewBuffer),
                      State#state{expecting_continuation = undefined,
                                  discarded_block = undefined});
                false ->
                    {ok, connected,
                     State#state{discarded_block = {StreamId, NewBuffer, NewSize}}}
            end
    end;
handle_continuation(StreamId, HeaderBlock, EndHeaders,
                    #state{streams = Streams,
                           expecting_continuation = Expecting} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = closed}} ->
            {error, protocol_error, State};
        {ok, #stream{header_buffer = Buffer,
                     header_buffer_size = OldSize} = Stream} ->
            NewSize = OldSize + byte_size(HeaderBlock),
            case NewSize > ?MAX_HEADER_BLOCK_BYTES of
                true ->
                    {error, enhance_your_calm, State};
                false ->
                    NewBuffer = [Buffer, HeaderBlock],
                    case EndHeaders of
                        true ->
                            Stream1 = Stream#stream{header_buffer = [],
                                                    header_buffer_size = 0},
                            State1 = put_stream(StreamId, Stream1, State),
                            %% Restore the original END_STREAM flag captured when
                            %% HEADERS arrived; clear expecting_continuation.
                            {_, EndStream} = Expecting,
                            State2 = State1#state{expecting_continuation = undefined},
                            decode_and_process_headers(StreamId, iolist_to_binary(NewBuffer), EndStream, State2);
                        false ->
                            Stream1 = Stream#stream{header_buffer = NewBuffer,
                                                    header_buffer_size = NewSize},
                            State1 = put_stream(StreamId, Stream1, State),
                            {ok, connected, State1}
                    end
            end;
        error ->
            {error, protocol_error, State}
    end.

%% RFC 9113 §4.3: every field block updates the HPACK decoding context, so a
%% block must be decoded even when its stream is refused or already reset.
%% Skipping it leaves our dynamic table behind the peer's, and the next block
%% that references the missing entries fails with COMPRESSION_ERROR, taking
%% the connection down. Answer the stream error, then decode the block
%% (buffering any CONTINUATION frames) and drop the headers.
reject_header_block(StreamId, ErrorCode, HeaderBlock, EndHeaders, State0) ->
    %% REFUSED_STREAM for exceeding MAX_CONCURRENT_STREAMS is pre-admission:
    %% no backend work starts, so it is not a MadeYouReset vector and must not
    %% count against the reset budget, or a bursty-but-legitimate client would
    %% be dropped. Every other reset here is a peer protocol error and counts.
    State = case ErrorCode of
        refused_stream -> _ = send_rst_stream(StreamId, ErrorCode, State0), State0;
        _              -> reset_stream(StreamId, ErrorCode, State0)
    end,
    discard_header_block(StreamId, HeaderBlock, EndHeaders, State).

%% Decode a field block whose headers are dropped (buffering any CONTINUATION
%% frames), so the HPACK dynamic table stays in step with the peer.
discard_header_block(StreamId, HeaderBlock, EndHeaders, State) ->
    case EndHeaders of
        true ->
            decode_discarded_block(HeaderBlock, State);
        false ->
            {ok, connected,
             State#state{expecting_continuation = {StreamId, false},
                         discarded_block = {StreamId, HeaderBlock,
                                            byte_size(HeaderBlock)}}}
    end.

decode_discarded_block(HeaderBlock, #state{decode_context = DecCtx} = State) ->
    case h2_hpack:decode(HeaderBlock, DecCtx) of
        {ok, _Headers, DecCtx1} ->
            {ok, connected, State#state{decode_context = DecCtx1}};
        {error, _Reason} ->
            logger:error("h2: HPACK decode error", #{}),
            {error, compression_error, State}
    end.

decode_and_process_headers(StreamId, HeaderBlock, EndStream, #state{decode_context = DecCtx, mode = Mode} = State) ->
    case h2_hpack:decode(HeaderBlock, DecCtx) of
        {ok, Headers, DecCtx1} ->
            State1 = State#state{decode_context = DecCtx1},
            %% RFC 9113 §6.5.2: enforce our advertised MAX_HEADER_LIST_SIZE.
            case check_local_max_header_list_size(Headers, State1) of
                {error, _} ->
                    {ok, connected,
                     reset_stream(StreamId, protocol_error, State1)};
                ok ->
                    decode_and_process_headers_validated(Mode, StreamId, Headers, EndStream, State1)
            end;
        {error, _Reason} ->
            %% Reason can echo attacker-supplied header bytes; keep the log
            %% line bounded and tagged. Use modern OTP logger; error_logger
            %% is deprecated.
            logger:error("h2: HPACK decode error", #{}),
            {error, compression_error, State}
    end.

decode_and_process_headers_validated(Mode, StreamId, Headers, EndStream, State1) ->
            %% Determine role of this HEADERS block:
            %%   initial  — first HEADERS on the stream (request or response).
            %%   interim  — 1xx response (client only), more HEADERS to follow.
            %%   trailers — after initial request body or after final response.
            Kind = classify_headers(Mode, StreamId, Headers, State1),
            IsTunnel = case maps:find(StreamId, State1#state.streams) of
                {ok, #stream{tunnel = T}} -> T;
                _ -> false
            end,
            Validation = case {Kind, IsTunnel} of
                {trailers, true} -> {error, protocol_error};  %% §8.3
                {trailers, false} -> h2_headers:validate_trailers(Headers, EndStream);
                {_, _} -> h2_headers:validate_initial_headers(Mode, Headers)
            end,
            case Validation of
                ok ->
                    decode_and_process_headers_cont(Kind, StreamId, Headers, EndStream, State1);
                {error, ValidErr} ->
                    {ok, connected, reset_stream(StreamId, ValidErr, State1)}
            end.

classify_headers(server, StreamId, _Headers, State) ->
    case maps:find(StreamId, State#state.streams) of
        {ok, #stream{request_method = undefined}} -> initial;
        error -> initial;
        {ok, _} -> trailers
    end;
classify_headers(client, StreamId, Headers, State) ->
    case maps:find(StreamId, State#state.streams) of
        {ok, #stream{response_seen_final = true}} -> trailers;
        {ok, _} ->
            case h2_headers:parse_status(Headers) of
                {ok, S} when S >= 100, S =< 199 -> interim;
                _ -> initial
            end;
        error -> initial
    end.

decode_and_process_headers_cont(Kind, StreamId, Headers, EndStream, #state{mode = Mode} = State) ->
    Stream = get_or_create_stream(StreamId, State),
    dispatch_headers(Mode, Kind, StreamId, Stream, Headers, EndStream, State).

%% Server receives the initial request HEADERS on a new stream.
dispatch_headers(server, initial, StreamId, Stream, Headers, EndStream, State) ->
    Protocol = proplists:get_value(<<":protocol">>, Headers),
    case extended_connect_allowed(Protocol, State) of
        false -> stream_reject(StreamId, protocol_error, State);
        true  -> handle_server_initial(StreamId, Stream, Headers, Protocol, EndStream, State)
    end;

%% Server receives trailing HEADERS closing a request body.
dispatch_headers(server, trailers, StreamId, _Stream, _Headers, false, State) ->
    %% RFC 9113 §8.1: trailers MUST carry END_STREAM.
    stream_reject(StreamId, protocol_error, State);
dispatch_headers(server, trailers, StreamId, Stream, Headers, true, State) ->
    deliver_trailers(StreamId, Stream, Headers, State);

%% Client receives a 1xx informational response. Stream stays open.
%% RFC 9113 §8.1 / RFC 9110 §15.2: interim responses MUST NOT carry END_STREAM
%% and MUST NOT carry content (Content-Length is meaningless).
dispatch_headers(client, interim, StreamId, _Stream, _Headers, true, State) ->
    stream_reject(StreamId, protocol_error, State);
dispatch_headers(client, interim, StreamId, _Stream, Headers, false, State) ->
    case proplists:is_defined(<<"content-length">>, Headers) of
        true ->
            stream_reject(StreamId, protocol_error, State);
        false ->
            {ok, Status} = h2_headers:parse_status(Headers),
            State1 = dispatch_stream_event(StreamId,
                        {informational, StreamId, Status, h2_headers:strip_pseudo(Headers)}, State),
            {ok, connected, State1}
    end;

%% Client receives the final response HEADERS.
dispatch_headers(client, initial, StreamId, Stream, Headers, EndStream, State) ->
    case h2_headers:parse_status(Headers) of
        malformed    -> stream_reject(StreamId, protocol_error, State);
        {ok, Status} -> handle_client_initial(StreamId, Stream, Headers, Status, EndStream, State)
    end;

%% Client receives trailing HEADERS closing a response body.
dispatch_headers(client, trailers, StreamId, Stream, Headers, _EndStream, State) ->
    deliver_trailers(StreamId, Stream, Headers, State).

%% ---- Initial-HEADERS handlers ------------------------------------------------

handle_server_initial(StreamId, Stream, Headers, Protocol, EndStream, State) ->
    case h2_headers:parse_content_length(Headers) of
        {error, Err} ->
            stream_reject(StreamId, Err, State);
        {ok, ExpectedCL} when is_integer(ExpectedCL),
                              ExpectedCL > State#state.max_body_size ->
            %% Declared too large: answered before the owner ever sees it.
            %% Record the remote end-of-stream state so END_STREAM=true gets
            %% zero in-flight discard allowance.
            Stream1 = Stream#stream{state = stream_state_after_end(EndStream)},
            {ok, connected, too_large(StreamId, Stream1, false, State)};
        {ok, ExpectedCL} ->
            case h2_headers:end_stream_body_mismatch(ExpectedCL, EndStream) of
                true ->
                    %% RFC 9113 §8.1: END_STREAM + CL>0 is malformed.
                    stream_reject(StreamId, protocol_error, State);
                false ->
                    commit_server_initial(StreamId, Stream, Headers, Protocol,
                                          ExpectedCL, EndStream, State)
            end
    end.

commit_server_initial(StreamId, Stream, Headers, Protocol, ExpectedCL, EndStream,
                      #state{default_stream_handler = DefaultHandler,
                             request_end_stream = ReqEndStream} = State) ->
    {Method, Path, OtherHeaders} = h2_headers:extract_request_headers(Headers),
    %% END_STREAM on the request HEADERS means the request has no body. Unless
    %% `request_end_stream => true' carries EndStream inline on the `request'
    %% event, emit the trailing empty DATA event (buffered until a stream
    %% handler registers, or sent to default_stream_handler if configured) so
    %% handlers waiting on end-of-stream don't hang. Mirrors
    %% finalize_client_initial and quic_h3.
    EmitSyntheticEnd = EndStream andalso not ReqEndStream,
    RecvBuf = case EmitSyntheticEnd andalso DefaultHandler =:= undefined of
        true  -> [{data, StreamId, <<>>, true} | Stream#stream.recv_buffer];
        false -> Stream#stream.recv_buffer
    end,
    %% RFC 7540 §8.3: a CONNECT stream becomes a tunnel only once the 2xx
    %% response is sent. Keep tunnel=false here; handle_send_response flips it.
    Stream1 = Stream#stream{
        state = stream_state_after_end(EndStream),
        request_headers = Headers,
        request_method = Method,
        tunnel = false,
        protocol = Protocol,
        expected_body_length = ExpectedCL,
        body_forbidden = Method =:= <<"HEAD">>,
        recv_buffer = RecvBuf
    },
    State1 = put_stream(StreamId, Stream1, State),
    State2 = State1#state{last_peer_stream_id =
                            max(StreamId, State1#state.last_peer_stream_id)},
    ReqEvent = case ReqEndStream of
        true  -> {request, StreamId, Method, Path, OtherHeaders, EndStream};
        false -> {request, StreamId, Method, Path, OtherHeaders}
    end,
    notify_owner({h2, self(), ReqEvent}, State2),
    case EmitSyntheticEnd andalso is_pid(DefaultHandler) of
        true ->
            _ = DefaultHandler ! {h2, self(), {data, StreamId, <<>>, true}},
            {ok, connected, State2};
        false ->
            {ok, connected, State2}
    end.

handle_client_initial(StreamId, Stream, Headers, Status, EndStream, State) ->
    case h2_headers:parse_content_length(Headers) of
        {error, Err} ->
            stream_reject(StreamId, Err, State);
        {ok, ExpectedCL} when is_integer(ExpectedCL),
                              ExpectedCL > State#state.max_body_size ->
            {ok, connected, too_large(StreamId, Stream, true, State)};
        {ok, ExpectedCL} ->
            BodyForbidden = Stream#stream.request_method =:= <<"HEAD">>
                            orelse Status =:= 204 orelse Status =:= 304,
            %% RFC 7540 §8.3: stream becomes a tunnel only on a 2xx response
            %% to a CONNECT request.
            IsTunnel = Stream#stream.request_method =:= <<"CONNECT">>
                       andalso Status >= 200 andalso Status < 300,
            Stream1 = Stream#stream{
                %% Apply the remote END_STREAM (or its absence) to the stream's
                %% *current* state. A client stream is already half_closed_local
                %% after sending its request; response HEADERS without END_STREAM
                %% must not reset it to `open` (that would leave the stream stuck
                %% in half_closed_remote after the final DATA, never reaching
                %% closed). Mirrors handle_data_frame's transition.
                state = apply_remote_end(Stream#stream.state, EndStream),
                response_headers = Headers,
                response_seen_final = true,
                tunnel = IsTunnel,
                expected_body_length = ExpectedCL,
                body_forbidden = BodyForbidden
            },
            State1 = put_stream(StreamId, Stream1, State),
            State2 = dispatch_stream_event(StreamId,
                        {response, StreamId, Status, h2_headers:strip_pseudo(Headers)}, State1),
            finalize_client_initial(StreamId, EndStream, ExpectedCL, BodyForbidden, State2)
    end.

%% RFC 9110 §9.3.2 / §15.4: HEAD, 204, 304 responses have no body — any
%% DATA frames after the header block are a protocol violation. If
%% END_STREAM is absent on the header block, the response is malformed
%% and the stream must not be left open for later frames.
finalize_client_initial(StreamId, false, _ExpectedCL, true, State) ->
    stream_reject(StreamId, protocol_error, State);
%% Body-less response with END_STREAM — the response is complete. A
%% non-zero content-length on HEAD is allowed (RFC 9110 §9.3.2, it
%% indicates what the GET response size would be) — do not reject it.
finalize_client_initial(StreamId, true, _ExpectedCL, true, State) ->
    State1 = dispatch_stream_event(StreamId, {data, StreamId, <<>>, true}, State),
    {ok, connected, close_stream(StreamId, end_stream, State1)};
%% Body-allowed response: body continues arriving as DATA frames.
finalize_client_initial(_StreamId, false, _ExpectedCL, false, State) ->
    {ok, connected, State};
%% Body-allowed response with END_STREAM and a declared content-length > 0
%% is malformed: the body can't be both empty and non-empty.
finalize_client_initial(StreamId, true, ExpectedCL, false, State)
  when ExpectedCL =/= undefined, ExpectedCL > 0 ->
    stream_reject(StreamId, protocol_error, State);
%% Body-allowed response with END_STREAM and either no content-length or
%% content-length=0: emit the trailing empty DATA event so owners waiting
%% on end-of-stream don't hang. Matches quic_h3.
finalize_client_initial(StreamId, true, _ExpectedCL, false, State) ->
    State1 = dispatch_stream_event(StreamId, {data, StreamId, <<>>, true}, State),
    {ok, connected, close_stream(StreamId, end_stream, State1)}.

%% ---- Shared helpers ---------------------------------------------------------

%% RFC 9113 §5.1: trailers carry END_STREAM from the peer. That half-closes
%% the peer's side — the new state depends on whether we've already sent
%% END_STREAM ourselves:
%%   open              → half_closed_remote
%%   half_closed_local → closed
%% Closing prematurely (as we used to) makes the owner's reply on a still-
%% open server stream fail with invalid_stream_state.
deliver_trailers(StreamId, #stream{state = StreamState} = Stream, Headers, State) ->
    NewState = case StreamState of
        open              -> half_closed_remote;
        half_closed_local -> closed;
        _                 -> closed
    end,
    Stream1 = Stream#stream{state = NewState},
    State1  = put_stream(StreamId, Stream1, State),
    State2  = dispatch_stream_event(StreamId, {trailers, StreamId, Headers}, State1),
    case NewState of
        closed -> {ok, connected, close_stream(StreamId, end_stream, State2)};
        _      -> {ok, connected, State2}
    end.

%% RFC 8441 §4: a server that has not advertised SETTINGS_ENABLE_CONNECT_PROTOCOL=1
%% MUST treat a request carrying `:protocol` as malformed.
extended_connect_allowed(undefined, _State) -> true;
extended_connect_allowed(_Proto, #state{enable_connect_protocol = Flag}) -> Flag.

stream_state_after_end(true)  -> half_closed_remote;
stream_state_after_end(false) -> open.

%% Transition a stream on a received END_STREAM (or its absence), preserving any
%% prior local half-close. Same rule as handle_data_frame's end-of-stream block.
apply_remote_end(StreamState, false) -> StreamState;
apply_remote_end(open, true)              -> half_closed_remote;
apply_remote_end(half_closed_local, true) -> closed;
apply_remote_end(Other, true)             -> Other.

stream_reject(StreamId, ErrorCode, State) ->
    {ok, connected, reset_stream(StreamId, ErrorCode, State)}.

%% A stream whose body is over `max_body_size`.
%%
%% Server: answered 413 (RFC 9110 §15.5.14) if no response has started, then
%% reset with NO_ERROR, which RFC 9113 §8.1 provides for a server that has
%% responded before the request ended; with a response already under way,
%% reset with CANCEL. Client: reset with CANCEL. `Notify` says whether the
%% owner has already seen the stream and must be told.
%%
%% Each reset is a `sent_rst/3` and so counts against the per-second budget of
%% resets this peer has caused (MadeYouReset): a peer cannot use oversized
%% bodies to make the connection send resets without limit.
too_large(StreamId, Stream, Notify, #state{mode = Mode} = State0) ->
    State1 = case Notify of
                 true -> dispatch_stream_event(
                           StreamId, {stream_reset, StreamId, body_too_large},
                           State0);
                 false -> State0
             end,
    State2 = put_stream(StreamId, Stream, State1),
    Code = case Mode =:= server andalso
                Stream#stream.response_headers =:= [] of
               true ->
                   case answer_413(StreamId, State2) of
                       {ok, S} -> {no_error, S};
                       error -> {cancel, State2}
                   end;
               false -> {cancel, State2}
           end,
    {ErrorCode, State3} = Code,
    close_stream(StreamId, rst_sent, sent_rst(StreamId, ErrorCode, State3)).

answer_413(StreamId, #state{encode_context = EncCtx} = State) ->
    Headers = [{<<":status">>, <<"413">>}, {<<"content-length">>, <<"0">>}],
    {Block, EncCtx1} = h2_hpack:encode(Headers, EncCtx),
    case send_header_block(StreamId, Block, true, State) of
        ok -> {ok, State#state{encode_context = EncCtx1}};
        {error, _} -> error
    end.

max_body_size(Opts) ->
    case maps:get(max_body_size, Opts, infinity) of
        infinity -> infinity;
        N when is_integer(N), N > 0 -> N;
        Other -> error({badarg, {max_body_size, Other}})
    end.

goaway_timeout(infinity) -> infinity;
goaway_timeout(Ms) when is_integer(Ms), Ms >= 0 -> Ms;
goaway_timeout(Other) -> error({badarg, {goaway_timeout, Other}}).

%% Enforce peer-advertised SETTINGS_MAX_HEADER_LIST_SIZE before encoding.
check_peer_max_header_list_size(_Headers, #state{peer_max_header_list_size = unlimited}) ->
    ok;
check_peer_max_header_list_size(Headers, #state{peer_max_header_list_size = Max}) ->
    case h2_headers:header_list_size(Headers) > Max of
        true  -> {error, header_list_too_large};
        false -> ok
    end.

%% Enforce our SETTINGS_MAX_HEADER_LIST_SIZE on received decoded headers.
check_local_max_header_list_size(_Headers, #state{local_max_header_list_size = unlimited}) ->
    ok;
check_local_max_header_list_size(Headers, #state{local_max_header_list_size = Max}) ->
    case h2_headers:header_list_size(Headers) > Max of
        true  -> {error, protocol_error};
        false -> ok
    end.

%% ============================================================================
%% Internal: Data Frame Handling
%% ============================================================================

%% RFC 9113 §6.1: the receiver MUST count the full DATA payload (including
%% the pad length byte and any padding) against the connection-level flow
%% control window — *regardless* of stream state. Failing to consume post-
%% reset DATA desynchronizes the peer's accounting and lets it overshoot the
%% advertised receive window.
handle_data_frame(StreamId, Data, EndStream, FlowControlled,
                  #state{streams = Streams, recv_conn_window_size = ConnWindow} = State) ->
    if
        FlowControlled > ConnWindow ->
            %% Peer violated our advertised connection window.
            {error, flow_control_error, State};
        true ->
            State0 = State#state{recv_conn_window_size = ConnWindow - FlowControlled},
            State0a = maybe_send_conn_window_update(FlowControlled, State0),
            case maps:find(StreamId, Streams) of
                {ok, #stream{state = StreamState, recv_window_size = StreamWindow,
                             body_forbidden = BodyForbidden,
                             expected_body_length = ExpectedCL,
                             received_body_length = ReceivedSoFar,
                             tunnel = IsTunnel} = Stream} when StreamState == open; StreamState == half_closed_local ->
                    DataSize = byte_size(Data),
                    %% §8.1.1 body enforcement (not applicable to tunnels).
                    BodyViolation =
                        (not IsTunnel) andalso
                        ((BodyForbidden andalso DataSize > 0)
                         orelse (ExpectedCL =/= undefined andalso ReceivedSoFar + DataSize > ExpectedCL)
                         orelse (EndStream andalso ExpectedCL =/= undefined
                                 andalso ReceivedSoFar + DataSize =/= ExpectedCL)),
                    TooLarge = (not IsTunnel) andalso
                        ReceivedSoFar + DataSize > State#state.max_body_size,
                    if
                        FlowControlled > StreamWindow ->
                            {ok, connected,
                             reset_stream(StreamId, flow_control_error, State0a)};
                        TooLarge ->
                            {ok, connected,
                             too_large(StreamId, Stream, true, State0a)};
                        BodyViolation ->
                            %% RFC 9113 §8.1.1: malformed message. The bytes
                            %% are never delivered; the owner (or stream
                            %% handler), which has seen the request or
                            %% response, is told the stream failed.
                            {ok, connected,
                             reset_stream(StreamId, protocol_error, State0a)};
                        true ->
                            NewStreamWindow = StreamWindow - FlowControlled,
                            Stream1 = Stream#stream{
                                recv_window_size = NewStreamWindow,
                                received_body_length = ReceivedSoFar + DataSize
                            },

                            Stream2 = case EndStream of
                                true ->
                                    case StreamState of
                                        open -> Stream1#stream{state = half_closed_remote};
                                        half_closed_local -> Stream1#stream{state = closed}
                                    end;
                                false ->
                                    Stream1
                            end,

                            {Stream3, State1} = dispatch_data(StreamId, Stream2, Data, EndStream, State0a),
                            State2 = put_stream(StreamId, Stream3, State1),

                            PadBytes = FlowControlled - DataSize,
                            State3 = maybe_send_window_update(StreamId, DataSize, PadBytes, State2),

                            case EndStream andalso Stream2#stream.state == closed of
                                true ->
                                    State4 = close_stream(StreamId, end_stream, State3),
                                    {ok, connected, State4};
                                false ->
                                    {ok, connected, State3}
                            end
                    end;
                {ok, #stream{state = closed, closed_reason = end_stream}} ->
                    %% RFC 9113 §5.1: DATA on a stream closed via END_STREAM
                    %% is a CONNECTION error STREAM_CLOSED.
                    {error, stream_closed, State0a};
                {ok, #stream{state = closed, closed_reason = rst}} ->
                    %% RFC 9113 §5.1: after the peer's RST_STREAM, further
                    %% DATA is a stream error STREAM_CLOSED. After ours, what
                    %% was already in flight is discarded.
                    {ok, connected,
                     discard_data_after_reset(StreamId, FlowControlled, EndStream, State0a)};
                {ok, _} ->
                    %% half_closed_remote etc.: stream-scoped STREAM_CLOSED.
                    {ok, connected, reset_stream(StreamId, stream_closed, State0a)};
                error ->
                    case recently_closed_reason(StreamId, State0a) of
                        end_stream ->
                            %% Exact: peer END_STREAM then more DATA → conn error.
                            {error, stream_closed, State0a};
                        rst ->
                            {ok, connected,
                             discard_data_after_reset(StreamId, FlowControlled, EndStream, State0a)};
                        unknown ->
                            case in_closed_stream_range(StreamId, State0a) of
                                true ->
                                    {ok, connected, sent_rst(StreamId, stream_closed, State0a)};
                                false ->
                                    %% RFC 9113 §6.8: DATA on a stream our
                                    %% GOAWAY refused is dropped once counted
                                    %% against the connection window (above).
                                    case above_goaway(StreamId, State0a) of
                                        true  -> {ok, connected, State0a};
                                        false -> {error, protocol_error, State0a}
                                    end
                            end
                    end
            end
    end.

%% Exact lookup for recently-closed streams. Returns `unknown` for ids
%% beyond the h2_closed_streams retention window; callers fall back to
%% `in_closed_stream_range/2`.
recently_closed_reason(StreamId, #state{closed = Closed}) ->
    h2_closed_streams:reason(StreamId, Closed).

%% True when StreamId was closed after a no-content response was sent and its
%% record has since been evicted from the streams map.
closed_no_content(StreamId, #state{closed = Closed}) ->
    h2_closed_streams:no_content(StreamId, Closed).

%% Fallback heuristic for stream ids evicted from the closed-streams FIFO.
%% Treats both peer-initiated ids (up to last_peer_stream_id) and our own
%% ids (strictly below next_stream_id) as "was opened at some point" —
%% symmetric for client and server modes.
%% RFC 9113 §10.5: per-connection flood counters. Bucket-per-second; when
%% the count within the current second exceeds the limit, the caller emits
%% GOAWAY(ENHANCE_YOUR_CALM).
bump_flood_counter(Kind, State) ->
    Now = erlang:monotonic_time(second),
    {Bucket, Count} = case Kind of
        ping     -> State#state.ping_flood;
        rst      -> State#state.rst_flood;
        settings -> State#state.settings_flood
    end,
    {NewBucket, NewCount} = case Bucket =:= Now of
        true  -> {Bucket, Count + 1};
        false -> {Now, 1}
    end,
    Limit = case Kind of
        ping     -> ?PING_FLOOD_LIMIT_PER_SEC;
        rst      -> ?RST_FLOOD_LIMIT_PER_SEC;
        settings -> ?SETTINGS_FLOOD_LIMIT_PER_SEC
    end,
    case NewCount > Limit of
        true  -> flood;
        false ->
            State1 = case Kind of
                ping     -> State#state{ping_flood = {NewBucket, NewCount}};
                rst      -> State#state{rst_flood  = {NewBucket, NewCount}};
                settings -> State#state{settings_flood = {NewBucket, NewCount}}
            end,
            {ok, State1}
    end.

in_closed_stream_range(StreamId, #state{mode = Mode, last_peer_stream_id = LastPeer,
                                         next_stream_id = NextLocal}) ->
    {PeerParity, LocalParity} = case Mode of
        client -> {0, 1};  %% peer (server) = even; we = odd
        server -> {1, 0}   %% peer (client) = odd;  we = even
    end,
    (StreamId rem 2 =:= PeerParity andalso StreamId =< LastPeer)
    orelse (StreamId rem 2 =:= LocalParity andalso StreamId < NextLocal).

%% Connection-level WINDOW_UPDATE refill. Called for every DATA frame,
%% including those on closed/unknown streams — per RFC 9113 §5.1 the
%% connection window is consumed regardless of stream state. The refill
%% target is the connection_window_size option (65535 by default), not
%% SETTINGS_INITIAL_WINDOW_SIZE, which only adjusts stream windows
%% (RFC 9113 §6.9.2).
maybe_send_conn_window_update(_DataSize, #state{recv_conn_window_size = ConnWindow,
                                                recv_conn_window_target = Target} = State) ->
    Threshold = Target div 2,
    case ConnWindow < Threshold of
        true ->
            ConnIncrement = Target - ConnWindow,
            %% Best-effort: a dead socket will surface via {tcp_closed,_} /
            %% {ssl_closed,_} momentarily and terminate the connection.
            _ = send_frame(h2_frame:window_update(0, ConnIncrement), State),
            State#state{recv_conn_window_size = ConnWindow + ConnIncrement};
        false ->
            State
    end.

maybe_send_window_update(StreamId, AppBytes, PadBytes,
                         #state{local_initial_window_size = InitialWindow,
                                streams = Streams} = State) ->
    Threshold = InitialWindow div 2,
    case maps:find(StreamId, Streams) of
        %% Manual flow control (RFC 9113 §6.1, §6.9): hold back receive credit
        %% for delivered application bytes (`unacked') until consume/3, while
        %% accounting for discarded DATA padding (`unacked_padding') internally
        %% so padding never permanently reduces the stream window or deadlocks
        %% padding-only frames.
        {ok, #stream{flow_control = manual, state = SState,
                     recv_window_size = StreamWindow,
                     unacked = Unacked, unacked_padding = UnackedPad} = Stream}
          when SState =:= open; SState =:= half_closed_local ->
            NewUnacked = Unacked + AppBytes,
            NewPad = UnackedPad + PadBytes,
            case NewPad > 0 andalso (NewPad >= Threshold orelse StreamWindow =:= 0) of
                true ->
                    _ = send_frame(h2_frame:window_update(StreamId, NewPad), State),
                    Stream1 = Stream#stream{recv_window_size = StreamWindow + NewPad,
                                            unacked = NewUnacked,
                                            unacked_padding = 0},
                    State#state{streams = maps:put(StreamId, Stream1, Streams)};
                false ->
                    Stream1 = Stream#stream{unacked = NewUnacked,
                                            unacked_padding = NewPad},
                    State#state{streams = maps:put(StreamId, Stream1, Streams)}
            end;
        {ok, #stream{flow_control = manual, unacked = Unacked} = Stream} ->
            %% Remote side already ended (half_closed_remote/closed): no stream
            %% WINDOW_UPDATE is needed; discard padding credit and keep unacked
            %% app bytes so a trailing consume/3 remains a clean no-op.
            Stream1 = Stream#stream{unacked = Unacked + AppBytes,
                                    unacked_padding = 0},
            State#state{streams = maps:put(StreamId, Stream1, Streams)};
        %% RFC 9113 §5.1: only replenish an auto stream whose remote side can
        %% still send DATA (open or half_closed_local).
        {ok, #stream{state = SState, recv_window_size = StreamWindow} = Stream}
          when (SState =:= open orelse SState =:= half_closed_local),
               StreamWindow < Threshold ->
            StreamIncrement = InitialWindow - StreamWindow,
            %% Best-effort: dead socket surfaces via {tcp_closed,_} / {ssl_closed,_}.
            _ = send_frame(h2_frame:window_update(StreamId, StreamIncrement), State),
            Stream1 = Stream#stream{recv_window_size = StreamWindow + StreamIncrement},
            State#state{streams = maps:put(StreamId, Stream1, Streams)};
        _ ->
            State
    end.

%% Handle an explicit consume/3 call: replenish the stream receive window by up
%% to the unacked application byte count plus any internally discarded DATA
%% padding credit via WINDOW_UPDATE. No-op (but still `ok') for auto streams —
%% auto windows are managed by maybe_send_window_update/4.
handle_consume(From, StreamId, ByteCount, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{flow_control = manual, state = StreamState,
                     recv_window_size = StreamWindow,
                     unacked = Unacked, unacked_padding = UnackedPad} = Stream}
          when StreamState =:= open; StreamState =:= half_closed_local ->
            AppAck = min(ByteCount, Unacked),
            TotalAck = AppAck + UnackedPad,
            case TotalAck > 0 of
                true ->
                    _ = send_frame(h2_frame:window_update(StreamId, TotalAck), State),
                    Stream1 = Stream#stream{recv_window_size = StreamWindow + TotalAck,
                                            unacked = Unacked - AppAck,
                                            unacked_padding = 0},
                    State1 = State#state{streams = maps:put(StreamId, Stream1, Streams)},
                    {keep_state, State1, [{reply, From, ok}]};
                false ->
                    {keep_state, State, [{reply, From, ok}]}
            end;
        {ok, #stream{flow_control = manual, unacked = Unacked,
                     unacked_padding = UnackedPad} = Stream}
          when Unacked > 0; UnackedPad > 0 ->
            %% Peer already sent END_STREAM (half_closed_remote or closed):
            %% no more DATA can arrive on this stream (RFC 9113 §5.1), so avoid
            %% emitting a dead stream-level WINDOW_UPDATE.
            Ack = min(ByteCount, Unacked),
            Stream1 = Stream#stream{unacked = Unacked - Ack, unacked_padding = 0},
            State1 = State#state{streams = maps:put(StreamId, Stream1, Streams)},
            {keep_state, State1, [{reply, From, ok}]};
        {ok, _} ->
            %% auto-mode stream or nothing unacked.
            {keep_state, State, [{reply, From, ok}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end.

%% Handle a fire-and-forget consume_async/3 cast: replenishes the stream
%% receive window on manual-flow streams just like handle_consume/4 (including
%% piggybacking discarded DATA padding credit per RFC 9113 §6.1, §6.9), while
%% silently ignoring auto-mode, closed, or unknown streams. Emitted 13-byte
%% WINDOW_UPDATE frames stage into #state.out_batch_* in strict FIFO order so
%% consecutive consume_async casts (and adjacent respond/5 calls) coalesce into
%% a single sock_send with zero timer delay.
handle_consume_async(StreamId, ByteCount, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{flow_control = manual, state = StreamState,
                     recv_window_size = StreamWindow,
                     unacked = Unacked, unacked_padding = UnackedPad} = Stream}
          when StreamState =:= open; StreamState =:= half_closed_local ->
            AppAck = min(ByteCount, Unacked),
            TotalAck = AppAck + UnackedPad,
            case TotalAck > 0 of
                true ->
                    enqueue_window_update_out_batch(
                        StreamId, Stream, StreamWindow, Unacked, AppAck,
                        TotalAck, State);
                false ->
                    {keep_state, State}
            end;
        {ok, #stream{flow_control = manual, unacked = Unacked,
                     unacked_padding = UnackedPad} = Stream}
          when Unacked > 0; UnackedPad > 0 ->
            %% Peer already sent END_STREAM (half_closed_remote or closed):
            %% no more DATA can arrive on this stream (RFC 9113 §5.1), so avoid
            %% emitting a dead stream-level WINDOW_UPDATE.
            Ack = min(ByteCount, Unacked),
            Stream1 = Stream#stream{unacked = Unacked - Ack, unacked_padding = 0},
            {keep_state, State#state{streams = maps:put(StreamId, Stream1, Streams)}};
        _ ->
            %% auto-mode stream, nothing unacked, or unknown stream.
            {keep_state, State}
    end.

enqueue_window_update_out_batch(StreamId, Stream, StreamWindow, Unacked, AppAck,
                                TotalAck,
                                #state{out_batch_count = Count,
                                       out_batch_bytes = Bytes} = OrigState)
  when Count > 0, Bytes + ?WINDOW_UPDATE_WIRE_BYTES > ?GATHER_MAX_BYTES ->
    case flush_out_batch(OrigState) of
        {ok, FlushedState, PrevReplies} ->
            State1 = stage_window_update(StreamId, Stream, StreamWindow, Unacked,
                                         AppAck, TotalAck, FlushedState),
            {keep_state, schedule_out_flush(State1), PrevReplies};
        {error, Reason, ErrReplies, StateErr} ->
            stop_with_replies({shutdown, {send_failed, Reason}}, ErrReplies, StateErr)
    end;
enqueue_window_update_out_batch(StreamId, Stream, StreamWindow, Unacked, AppAck,
                                TotalAck, State) ->
    State1 = stage_window_update(StreamId, Stream, StreamWindow, Unacked,
                                 AppAck, TotalAck, State),
    case should_flush_now(State1) of
        true ->
            case flush_out_batch(State1) of
                {ok, State2, Replies} ->
                    {keep_state, State2, Replies};
                {error, Reason, ErrReplies, State2} ->
                    stop_with_replies({shutdown, {send_failed, Reason}}, ErrReplies, State2)
            end;
        false ->
            {keep_state, schedule_out_flush(State1)}
    end.

stage_window_update(StreamId, Stream, StreamWindow, Unacked, AppAck, TotalAck,
                    #state{streams = Streams, out_batch_io = IoAcc,
                           out_batch_bytes = Bytes,
                           out_batch_count = Count} = State) ->
    IoData = h2_frame:encode_iodata(h2_frame:window_update(StreamId, TotalAck)),
    Stream1 = Stream#stream{recv_window_size = StreamWindow + TotalAck,
                            unacked = Unacked - AppAck,
                            unacked_padding = 0},
    State#state{
        streams = maps:put(StreamId, Stream1, Streams),
        out_batch_io = [IoData | IoAcc],
        out_batch_bytes = Bytes + ?WINDOW_UPDATE_WIRE_BYTES,
        out_batch_count = Count + 1
    }.

%% ============================================================================
%% Internal: Send Operations
%% ============================================================================

handle_send_request(From, Method, Path, Headers, EndStream,
                    #state{mode = client, next_stream_id = StreamId,
                           scheme = Scheme} = State) ->
    case client_stream_slot(State) of
        full ->
            {keep_state, mark_stream_blocked(State),
             [{reply, From, {error, max_streams_exceeded}}]};
        ok ->
            case extract_request_host(Headers) of
                {error, _} = HostErr ->
                    {keep_state, State, [{reply, From, HostErr}]};
                {ok, undefined, _} when Method =:= <<"CONNECT">> ->
                    %% RFC 7540 §8.3: CONNECT carries :authority.
                    {keep_state, State, [{reply, From, {error, missing_authority}}]};
                {ok, Host, RestHeaders} ->
                    AllHeaders = request_pseudo_headers(Method, Path, Scheme, Host)
                                 ++ RestHeaders,
                    case check_outbound(request, AllHeaders, State) of
                        {error, _} = Err ->
                            {keep_state, State, [{reply, From, Err}]};
                        ok ->
                            Stream = new_client_stream(Method, EndStream, State),
                            open_client_stream(From, Stream, AllHeaders, EndStream,
                                               {ok, StreamId}, State)
                    end
            end
    end;
handle_send_request(From, _Method, _Path, _Headers, _EndStream, State) ->
    {keep_state, State, [{reply, From, {error, not_client}}]}.

%% Extract at most one `host' header for translation into `:authority'.
%% RFC 9110 §5.2, §7.2 / RFC 9113 §8.3.1: duplicate or conflicting Host fields
%% are malformed and must not be silently dropped.
extract_request_host(Headers) ->
    extract_request_host(Headers, undefined, []).

extract_request_host([], Host, Acc) ->
    {ok, Host, lists:reverse(Acc)};
extract_request_host([{<<"host">>, V} | Rest], undefined, Acc) ->
    extract_request_host(Rest, V, Acc);
extract_request_host([{<<"host">>, _} | _], _Host, _Acc) ->
    {error, protocol_error};
extract_request_host([H | Rest], Host, Acc) ->
    extract_request_host(Rest, Host, [H | Acc]).

%% Pseudo-headers of a request built from method, path and the `host' header.
%% RFC 7540 §8.3: CONNECT omits :scheme and :path. For the other methods
%% RFC 9113 §8.3.1 makes :authority optional, so it is left out rather than
%% sent empty when there is no host.
request_pseudo_headers(Method, Path, Scheme, Host) ->
    Base = case Method of
        <<"CONNECT">> -> [{<<":method">>, Method}];
        _ -> [{<<":method">>, Method}, {<<":path">>, Path}, {<<":scheme">>, Scheme}]
    end,
    case Host of
        undefined -> Base;
        _         -> Base ++ [{<<":authority">>, Host}]
    end.

handle_send_request_headers(From, Headers, EndStream, Opts,
                            #state{mode = client, next_stream_id = StreamId,
                                   peer_settings = PeerSettings} = State) ->
    case client_stream_slot(State) of
        full ->
            {keep_state, mark_stream_blocked(State),
             [{reply, From, {error, max_streams_exceeded}}]};
        ok ->
            Method = proplists:get_value(<<":method">>, Headers),
            Protocol = proplists:get_value(<<":protocol">>, Headers),
            Checked = case extended_connect_guard(Method, Protocol, PeerSettings) of
                ok -> check_outbound(request, Headers, State);
                {error, _} = GuardErr -> GuardErr
            end,
            case Checked of
                {error, _} = Err ->
                    {keep_state, State, [{reply, From, Err}]};
                ok ->
                    {Handler, DispatchMode, FlowControl} = stream_opts(Opts),
                    Stream0 = new_client_stream(Method, EndStream, State),
                    Stream = Stream0#stream{protocol = Protocol,
                                            handler = Handler,
                                            dispatch_mode = DispatchMode,
                                            flow_control = FlowControl},
                    Reply = case report_peer_settings(Opts) of
                        true  -> {ok, StreamId, PeerSettings};
                        false -> {ok, StreamId}
                    end,
                    open_client_stream(From, Stream, Headers, EndStream, Reply, State)
            end
    end;
handle_send_request_headers(From, _Headers, _EndStream, _Opts, State) ->
    {keep_state, State, [{reply, From, {error, not_client}}]}.

%% RFC 8441: a client MUST NOT send Extended CONNECT until the peer has
%% advertised SETTINGS_ENABLE_CONNECT_PROTOCOL=1, and the method MUST be
%% CONNECT when `:protocol' is present.
extended_connect_guard(_Method, undefined, _PeerSettings) ->
    ok;
extended_connect_guard(Method, _Protocol, _PeerSettings) when Method =/= <<"CONNECT">> ->
    {error, extended_connect_method};
extended_connect_guard(_Method, _Protocol, PeerSettings) ->
    case h2_settings:get(enable_connect_protocol, PeerSettings) of
        1 -> ok;
        _ -> {error, extended_connect_disabled}
    end.

%% RFC 9113 §5.1.2: may this client open one more stream under the peer's
%% SETTINGS_MAX_CONCURRENT_STREAMS?
client_stream_slot(#state{peer_max_concurrent_streams = Max} = State)
  when is_integer(Max) ->
    case count_active_streams(State) >= Max of
        true  -> full;
        false -> ok
    end;
client_stream_slot(_State) ->
    ok.

%% The record of the stream the next request opens. RFC 7540 §8.3: the stream
%% is not a tunnel yet; handle_client_initial sets that on the 2xx response.
new_client_stream(Method, EndStream,
                  #state{next_stream_id = StreamId,
                         peer_initial_window_size = InitialWindow,
                         local_initial_window_size = RecvWindow}) ->
    #stream{
        id = StreamId,
        state = case EndStream of
                    true  -> half_closed_local;
                    false -> open
                end,
        window_size = InitialWindow,
        recv_window_size = RecvWindow,
        tunnel = false,
        request_method = Method
    }.

%% Encode and write the request HEADERS (already checked with
%% check_outbound/3), then store the stream and take its id.
open_client_stream(From, #stream{id = StreamId} = Stream, Headers, EndStream, Reply,
                   #state{encode_context = EncCtx} = State) ->
    {HeaderBlock, EncCtx1} = h2_hpack:encode(Headers, EncCtx),
    case send_header_block(StreamId, HeaderBlock, EndStream, State) of
        ok ->
            State1 = put_stream(StreamId, Stream, State),
            {keep_state,
             State1#state{encode_context = EncCtx1, next_stream_id = StreamId + 2},
             [{reply, From, Reply}]};
        {error, Reason} ->
            send_failed(From, Reason, State)
    end.

%% RFC 9113 §8.2, §6.5.2: a header block we are about to send must be well
%% formed and fit the peer's SETTINGS_MAX_HEADER_LIST_SIZE. Validation comes
%% first. `request' and `response' take the full list, pseudo-headers included.
check_outbound(Kind, Headers, State) ->
    case validate_outbound(Kind, Headers) of
        ok -> check_peer_max_header_list_size(Headers, State);
        {error, _} = Err -> Err
    end.

validate_outbound(request, Headers)  -> h2_headers:validate_outbound_request(Headers);
validate_outbound(response, Headers) -> h2_headers:validate_outbound_response(Headers);
validate_outbound(trailers, Headers) -> h2_headers:validate_trailers(Headers, true).

%% A socket write failed: the connection is over. Answer the caller (and any
%% parked blocking send_data/5 callers) with the reason and stop.
send_failed(From, Reason, State) ->
    State1 = fail_all_send_waiters(Reason, State),
    {stop_and_reply, {shutdown, {send_failed, Reason}},
     [{reply, From, {error, Reason}}], State1}.

%% Stream state once our END_STREAM has gone out (RFC 9113 §5.1).
after_local_end(open)               -> half_closed_local;
after_local_end(half_closed_remote) -> closed;
after_local_end(StreamState)        -> StreamState.

%% Close the stream when both sides have ended.
close_if_ended(StreamId, closed, State) -> close_stream(StreamId, end_stream, State);
close_if_ended(_StreamId, _StreamState, State) -> State.

%% Resolve per-stream creation options into {Handler, DispatchMode, FlowControl}.
%% `handler' takes priority (events route to the pid from creation, race-free);
%% `defer => true' buffers events for a later set_stream_handler; otherwise the
%% legacy owner-dispatch default applies.
stream_opts(Opts) ->
    Handler = case maps:get(handler, Opts, undefined) of
        P when is_pid(P) -> P;
        _                -> undefined
    end,
    DispatchMode = case {Handler, maps:get(defer, Opts, false)} of
        {H, _} when is_pid(H) -> owner;   %% handler set: mode is irrelevant
        {_, true}             -> buffer;
        _                     -> owner
    end,
    FlowControl = case maps:get(flow_control, Opts, auto) of
        manual -> manual;
        _      -> auto
    end,
    {Handler, DispatchMode, FlowControl}.

handle_send_response(From, StreamId, Status, Headers, State) ->
    handle_send_response(From, StreamId, Status, Headers, #{}, State).

handle_send_response(From, StreamId, Status, Headers, Opts,
                     #state{mode = server, streams = Streams,
                            encode_context = EncCtx} = State) ->
    case maps:find(StreamId, Streams) of
        _ when Status =:= 101 ->
            %% RFC 9113 §8.6: HTTP/2 MUST NOT generate 101 Switching Protocols.
            {keep_state, State, [{reply, From, {error, status_101_forbidden}}]};
        {ok, #stream{response_seen_final = true}} when Status < 200 ->
            %% RFC 9110 §15.2: interim responses precede the final one.
            {keep_state, State, [{reply, From, {error, final_response_sent}}]};
        {ok, #stream{state = StreamState, response_seen_final = true}}
          when StreamState == open; StreamState == half_closed_remote ->
            %% RFC 9113 §8.1: once a final (>= 200) response has been sent on a
            %% stream, a second final response is forbidden while the stream is
            %% still open or half_closed_remote.
            {keep_state, State, [{reply, From, {error, final_response_sent}}]};
        {ok, #stream{state = StreamState, request_method = ReqMethod} = Stream}
          when StreamState == open; StreamState == half_closed_remote ->
            %% RFC 7540 §8.3: a CONNECT 2xx response MUST NOT carry
            %% Content-Length or Transfer-Encoding; the stream becomes a
            %% tunnel only when the 2xx goes out, never before.
            IsTunnel = ReqMethod =:= <<"CONNECT">>
                       andalso Status >= 200 andalso Status < 300,
            AllHeaders = [{<<":status">>, integer_to_binary(Status)}
                          | h2_headers:outbound_response_headers(Status, Headers)],
            Checked = case IsTunnel andalso
                           h2_headers:has_banned_tunnel_header(Headers) of
                true  -> {error, banned_header_in_tunnel_response};
                false -> check_outbound(response, AllHeaders, State)
            end,
            case Checked of
                {error, _} = Err ->
                    {keep_state, State, [{reply, From, Err}]};
                ok ->
                    {HeaderBlock, EncCtx1} = h2_hpack:encode(AllHeaders, EncCtx),
                    %% RFC 9110 §6.4.1: a final response with no content
                    %% (HEAD / 204 / 304) terminates at the header block.
                    %% End the stream here; later send_data and send_trailers
                    %% then succeed without touching the wire. A 1xx never
                    %% ends the stream, even on HEAD.
                    NoContent = h2_headers:no_content_status(ReqMethod, Status),
                    case send_header_block(StreamId, HeaderBlock, NoContent, State) of
                        ok ->
                            NewState = case NoContent of
                                true  -> after_local_end(StreamState);
                                false -> StreamState
                            end,
                            %% body_forbidden is left alone: it guards the
                            %% inbound request body, which an early 204 does
                            %% not forbid.
                            Stream1 = Stream#stream{response_headers = AllHeaders,
                                                    tunnel = IsTunnel,
                                                    response_seen_final = Status >= 200,
                                                    no_content_sent = NoContent,
                                                    state = NewState},
                            State0 = put_stream(StreamId, Stream1, State),
                            State1 = State0#state{encode_context = EncCtx1},
                            Reply = case report_peer_settings(Opts) of
                                true  -> {ok, State#state.peer_settings};
                                false -> ok
                            end,
                            {keep_state, close_if_ended(StreamId, NewState, State1),
                             [{reply, From, Reply}]};
                        {error, SendReason} ->
                            send_failed(From, SendReason, State)
                    end
            end;
        {ok, _} ->
            {keep_state, State, [{reply, From, {error, invalid_stream_state}}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end;

handle_send_response(From, _StreamId, _Status, _Headers, _Opts, State) ->
    {keep_state, State, [{reply, From, {error, not_server}}]}.

%% draft-ietf-webtrans-http2 §4.3.1: the CONNECT request and the response
%% accepting a session must use the peer SETTINGS acknowledged at that moment.
%% peer_settings only changes when a SETTINGS frame is applied and acked, so
%% its value while the HEADERS are written is exactly that set.
report_peer_settings(Opts) ->
    maps:get(report_peer_settings, Opts, false) =:= true.

%% Combined response: status + headers + full body in one gen_statem call and a
%% single socket write (HEADERS coalesced with DATA). Consecutive compatible
%% `{respond, ...}' calls accumulate in #state.out_batch_* in exact FIFO order
%% (no selective receive) and flush in one sock_send when the batch reaches
%% ?GATHER_MAX_RESPONSES / ?GATHER_MAX_BYTES, when any non-respond event
%% arrives, or when the mailbox-tail `flush_out_batch' message is processed.
%% Callers receive `ok' only after sock_send succeeds. Anything the fast path
%% cannot cover replies `need_fallback' and h2:respond/5 retries via the
%% granular API. Validation mirrors handle_send_response exactly.
handle_respond(From, StreamId, Status, Headers, Body, #state{mode = server} = State) ->
    case stage_respond(StreamId, Status, Headers, Body, State) of
        {staged, IoData, WireBytes, ClosedSid, State1} ->
            enqueue_out_batch(From, StreamId, Status, Headers, Body,
                              IoData, WireBytes, ClosedSid, State, State1);
        {reply_only, Reply} ->
            case flush_out_batch(State) of
                {ok, State1, BatchReplies} ->
                    {keep_state, State1, BatchReplies ++ [{reply, From, Reply}]};
                {error, Reason, ErrReplies, State1} ->
                    %% Never hand `need_fallback' back when the connection is
                    %% stopping: h2:respond/5 would retry against the dying
                    %% gen_statem instead of returning the transport failure.
                    CallerReply = case Reply of
                        need_fallback -> {error, Reason};
                        _             -> Reply
                    end,
                    {stop_and_reply, {shutdown, {send_failed, Reason}},
                     ErrReplies ++ [{reply, From, CallerReply}], State1}
            end
    end;
handle_respond(From, _StreamId, _Status, _Headers, _Body, State) ->
    case flush_out_batch(State) of
        {ok, State1, BatchReplies} ->
            {keep_state, State1, BatchReplies ++ [{reply, From, {error, not_server}}]};
        {error, Reason, ErrReplies, State1} ->
            {stop_and_reply, {shutdown, {send_failed, Reason}},
             ErrReplies ++ [{reply, From, {error, not_server}}], State1}
    end.

%% Fire-and-forget combined response (status + headers + full body). Reuses
%% stage_respond/5 and #state.out_batch_* coalescing without adding a caller
%% reply entry. Handles `need_fallback' (oversized headers needing CONTINUATION
%% frames, or CONNECT streams) inside h2_connection after flushing out_batch so
%% responses are never dropped. On outbound validation or send-buffer cap
%% errors against an open/half_closed_remote stream that has not yet sent a
%% final response, flushes out_batch and resets the stream with
%% RST_STREAM(INTERNAL_ERROR) without counting against the MadeYouReset
%% peer-abuse budget (CVE-2025-8671). Closed/unknown/already-responded streams
%% and non-server connections are silently ignored.
handle_respond_async(StreamId, Status, Headers, Body, #state{mode = server} = State) ->
    case stage_respond(StreamId, Status, Headers, Body, State) of
        {staged, IoData, WireBytes, ClosedSid, State1} ->
            enqueue_out_batch_async(StreamId, Status, Headers, Body,
                                    IoData, WireBytes, ClosedSid, State, State1);
        {reply_only, Reply} ->
            handle_respond_async_reply_only(Reply, StreamId, Status, Headers,
                                            Body, State, [])
    end;
handle_respond_async(_StreamId, _Status, _Headers, _Body, State) ->
    {keep_state, State}.

enqueue_out_batch_async(StreamId, Status, Headers, Body,
                        _IoData, WireBytes, _ClosedSid,
                        #state{out_batch_count = Count,
                               out_batch_bytes = Bytes} = OrigState,
                        _State1)
  when Count > 0, Bytes + WireBytes > ?GATHER_MAX_BYTES ->
    case flush_out_batch(OrigState) of
        {ok, FlushedState, PrevReplies} ->
            case stage_respond(StreamId, Status, Headers, Body, FlushedState) of
                {staged, Io2, Wire2, Closed2, State2} ->
                    State3 = append_out_batch_async(Io2, Wire2, Closed2, State2),
                    case should_flush_now(State3) of
                        true ->
                            case flush_out_batch(State3) of
                                {ok, State4, MoreReplies} ->
                                    keep_state_with_replies(
                                        State4, PrevReplies ++ MoreReplies);
                                {error, Reason, ErrReplies, State4} ->
                                    stop_with_replies(
                                        {shutdown, {send_failed, Reason}},
                                        PrevReplies ++ ErrReplies, State4)
                            end;
                        false ->
                            keep_state_with_replies(
                                schedule_out_flush(State3), PrevReplies)
                    end;
                {reply_only, Reply} ->
                    handle_respond_async_reply_only(Reply, StreamId, Status,
                                                    Headers, Body,
                                                    FlushedState, PrevReplies)
            end;
        {error, Reason, ErrReplies, StateErr} ->
            stop_with_replies({shutdown, {send_failed, Reason}},
                              ErrReplies, StateErr)
    end;
enqueue_out_batch_async(_StreamId, _Status, _Headers, _Body,
                        IoData, WireBytes, ClosedSid, _OrigState, State1) ->
    State2 = append_out_batch_async(IoData, WireBytes, ClosedSid, State1),
    case should_flush_now(State2) of
        true ->
            case flush_out_batch(State2) of
                {ok, State3, Replies} ->
                    keep_state_with_replies(State3, Replies);
                {error, Reason, ErrReplies, State3} ->
                    stop_with_replies({shutdown, {send_failed, Reason}},
                                      ErrReplies, State3)
            end;
        false ->
            {keep_state, schedule_out_flush(State2)}
    end.

append_out_batch_async(IoData, WireBytes, ClosedSid,
                       #state{out_batch_io = IoAcc, out_batch_bytes = Bytes,
                              out_batch_count = Count,
                              out_batch_close_ids = CloseIds} = State) ->
    CloseIds1 = case ClosedSid of
        undefined -> CloseIds;
        Sid       -> [Sid | CloseIds]
    end,
    State#state{
        out_batch_io = [IoData | IoAcc],
        out_batch_bytes = Bytes + WireBytes,
        out_batch_count = Count + 1,
        out_batch_close_ids = CloseIds1
    }.

keep_state_with_replies(State, []) ->
    {keep_state, State};
keep_state_with_replies(State, Replies) ->
    {keep_state, State, Replies}.

handle_respond_async_reply_only(need_fallback, StreamId, Status, Headers,
                                Body, State, PrevReplies) ->
    case flush_out_batch(State) of
        {ok, State1, BatchReplies} ->
            respond_async_fallback(StreamId, Status, Headers, Body,
                                   PrevReplies ++ BatchReplies, State1);
        {error, Reason, ErrReplies, State1} ->
            stop_with_replies({shutdown, {send_failed, Reason}},
                              PrevReplies ++ ErrReplies, State1)
    end;
handle_respond_async_reply_only({error, _Reason}, StreamId, _Status, _Headers,
                                _Body, #state{streams = Streams} = State,
                                PrevReplies) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState, response_seen_final = false}}
          when StreamState =:= open; StreamState =:= half_closed_remote ->
            case flush_out_batch(State) of
                {ok, State1, BatchReplies} ->
                    %% RFC 9113 §5.4.2 / §7: reset the open stream with
                    %% INTERNAL_ERROR so the client does not hang on a
                    %% server-side validation/cap failure. Never call
                    %% sent_rst/3 — server faults must not count toward
                    %% the peer MadeYouReset budget (CVE-2025-8671).
                    case send_frame(h2_frame:rst_stream(StreamId, internal_error),
                                    State1) of
                        ok ->
                            State2 = close_stream(StreamId, rst_sent, State1),
                            keep_state_with_replies(
                                State2, PrevReplies ++ BatchReplies);
                        {error, SendReason} ->
                            stop_with_replies(
                                {shutdown, {send_failed, SendReason}},
                                PrevReplies ++ BatchReplies,
                                fail_all_send_waiters(SendReason, State1))
                    end;
                {error, FlushReason, ErrReplies, State1} ->
                    stop_with_replies({shutdown, {send_failed, FlushReason}},
                                      PrevReplies ++ ErrReplies, State1)
            end;
        _ ->
            %% Closed/unknown stream, half_closed_local, or already responded
            %% (`final_response_sent'): silently ignore.
            keep_state_with_replies(State, PrevReplies)
    end.

%% In-connection fallback for respond_async/5 when stage_respond/5 returned
%% `need_fallback' (oversized headers needing CONTINUATION frames per RFC 9113
%% §4.2/§6.10, or a CONNECT stream per RFC 9113 §8.5). Any pending out_batch
%% has already been flushed; headers and body cap were validated by
%% stage_respond/5.
respond_async_fallback(StreamId, Status, Headers, Body, Replies,
                       #state{streams = Streams, encode_context = EncCtx} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState, request_method = ReqMethod,
                     response_seen_final = false} = Stream}
          when StreamState =:= open; StreamState =:= half_closed_remote ->
            IsTunnel = ReqMethod =:= <<"CONNECT">>
                       andalso Status >= 200 andalso Status < 300,
            AllHeaders = [{<<":status">>, integer_to_binary(Status)}
                          | h2_headers:outbound_response_headers(Status, Headers)],
            {HeaderBlock, EncCtx1} = h2_hpack:encode(AllHeaders, EncCtx),
            NoContent = h2_headers:no_content_status(ReqMethod, Status),
            case send_header_block(StreamId, HeaderBlock, NoContent, State) of
                {error, SendReason} ->
                    stop_with_replies({shutdown, {send_failed, SendReason}},
                                      Replies,
                                      fail_all_send_waiters(SendReason, State));
                ok when NoContent ->
                    NewState = after_local_end(StreamState),
                    Stream1 = Stream#stream{response_headers = AllHeaders,
                                            tunnel = IsTunnel,
                                            response_seen_final = true,
                                            no_content_sent = true,
                                            state = NewState},
                    State1 = put_stream(StreamId, Stream1,
                                        State#state{encode_context = EncCtx1}),
                    State2 = close_if_ended(StreamId, NewState, State1),
                    keep_state_with_replies(State2, Replies);
                ok ->
                    Stream1 = Stream#stream{response_headers = AllHeaders,
                                            tunnel = IsTunnel,
                                            response_seen_final = true,
                                            send_buffer = Body,
                                            pending_end_stream = true},
                    State1 = put_stream(StreamId, Stream1,
                                        State#state{encode_context = EncCtx1}),
                    case flush_stream(StreamId, State1) of
                        {ok, State2} ->
                            keep_state_with_replies(State2, Replies);
                        {error, SendReason, State2} ->
                            stop_with_replies(
                                {shutdown, {send_failed, SendReason}},
                                Replies,
                                fail_all_send_waiters(SendReason, State2))
                    end
            end;
        _ ->
            keep_state_with_replies(State, Replies)
    end.

%% Add a staged response to the pending outbound batch, enforcing both the
%% response-count cap (?GATHER_MAX_RESPONSES) and byte budget (?GATHER_MAX_BYTES).
%% If appending this response to an existing non-empty batch would exceed the
%% byte budget, flush the earlier batch first and re-stage this response on the
%% flushed state so no oversized multi-response batch is formed while an
%% individual large response still makes immediate progress.
enqueue_out_batch(From, StreamId, Status, Headers, Body,
                  _IoData, WireBytes, _ClosedSid,
                  #state{out_batch_count = Count, out_batch_bytes = Bytes} = OrigState,
                  _State1)
  when Count > 0, Bytes + WireBytes > ?GATHER_MAX_BYTES ->
    case flush_out_batch(OrigState) of
        {ok, FlushedState, PrevReplies} ->
            case stage_respond(StreamId, Status, Headers, Body, FlushedState) of
                {staged, Io2, Wire2, Closed2, State2} ->
                    State3 = append_out_batch(From, Io2, Wire2, Closed2, State2),
                    case should_flush_now(State3) of
                        true ->
                            case flush_out_batch(State3) of
                                {ok, State4, MoreReplies} ->
                                    {keep_state, State4, PrevReplies ++ MoreReplies};
                                {error, Reason, ErrReplies, State4} ->
                                    {stop_and_reply, {shutdown, {send_failed, Reason}},
                                     PrevReplies ++ ErrReplies, State4}
                            end;
                        false ->
                            {keep_state, schedule_out_flush(State3), PrevReplies}
                    end;
                {reply_only, Reply} ->
                    {keep_state, FlushedState, PrevReplies ++ [{reply, From, Reply}]}
            end;
        {error, Reason, ErrReplies, StateErr} ->
            {stop_and_reply, {shutdown, {send_failed, Reason}},
             ErrReplies ++ [{reply, From, {error, Reason}}], StateErr}
    end;
enqueue_out_batch(From, _StreamId, _Status, _Headers, _Body,
                  IoData, WireBytes, ClosedSid, _OrigState, State1) ->
    State2 = append_out_batch(From, IoData, WireBytes, ClosedSid, State1),
    case should_flush_now(State2) of
        true ->
            case flush_out_batch(State2) of
                {ok, State3, Replies} ->
                    {keep_state, State3, Replies};
                {error, Reason, ErrReplies, State3} ->
                    {stop_and_reply, {shutdown, {send_failed, Reason}}, ErrReplies, State3}
            end;
        false ->
            {keep_state, schedule_out_flush(State2)}
    end.

append_out_batch(From, IoData, WireBytes, ClosedSid,
                 #state{out_batch_io = IoAcc, out_batch_bytes = Bytes,
                        out_batch_count = Count, out_batch_replies = Replies,
                        out_batch_close_ids = CloseIds} = State) ->
    CloseIds1 = case ClosedSid of
        undefined -> CloseIds;
        Sid       -> [Sid | CloseIds]
    end,
    State#state{
        out_batch_io = [IoData | IoAcc],
        out_batch_bytes = Bytes + WireBytes,
        out_batch_count = Count + 1,
        out_batch_replies = [{reply, From, ok} | Replies],
        out_batch_close_ids = CloseIds1
    }.

should_flush_now(#state{out_batch_count = Count, out_batch_bytes = Bytes}) ->
    Count >= ?GATHER_MAX_RESPONSES orelse Bytes >= ?GATHER_MAX_BYTES.

schedule_out_flush(#state{out_flush_scheduled = true} = State) ->
    State;
schedule_out_flush(State) ->
    self() ! flush_out_batch,
    State#state{out_flush_scheduled = true}.

handle_flush_out_batch(#state{out_batch_count = 0} = State) ->
    {keep_state, State#state{out_flush_scheduled = false}};
handle_flush_out_batch(State) ->
    case flush_out_batch(State#state{out_flush_scheduled = false}) of
        {ok, State1, Replies} ->
            {keep_state, State1, Replies};
        {error, Reason, ErrReplies, State1} ->
            stop_with_replies({shutdown, {send_failed, Reason}}, ErrReplies, State1)
    end.

flush_out_batch_before_event(EventType, Event, State) ->
    case flush_out_batch(State) of
        {ok, State1, Replies} ->
            {keep_state, State1, Replies ++ [{next_event, EventType, Event}]};
        {error, Reason, ErrReplies, State1} ->
            AllReplies = case EventType of
                {call, From} -> ErrReplies ++ [{reply, From, {error, Reason}}];
                _            -> ErrReplies
            end,
            stop_with_replies({shutdown, {send_failed, Reason}}, AllReplies, State1)
    end.

stop_with_replies(Reason, [], State) ->
    {stop, Reason, State};
stop_with_replies(Reason, Replies, State) ->
    {stop_and_reply, Reason, Replies, State}.

flush_out_batch(#state{out_batch_count = 0} = State) ->
    {ok, State, []};
flush_out_batch(#state{out_batch_io = IoAcc,
                       out_batch_replies = RepliesAcc,
                       out_batch_close_ids = CloseIds} = State) ->
    BatchIo = case IoAcc of
        [Single] -> Single;
        _        -> lists:reverse(IoAcc)
    end,
    State0 = State#state{
        out_batch_io = [],
        out_batch_bytes = 0,
        out_batch_count = 0,
        out_batch_replies = [],
        out_batch_close_ids = []
    },
    case sock_send(State0, BatchIo) of
        ok ->
            State1 = lists:foldl(fun(Sid, Acc) ->
                close_stream(Sid, end_stream, Acc)
            end, State0, lists:reverse(CloseIds)),
            {ok, State1, lists:reverse(RepliesAcc)};
        {error, Reason} ->
            ErrReplies = [{reply, From, {error, Reason}}
                          || {reply, From, _} <- lists:reverse(RepliesAcc)],
            {error, Reason, ErrReplies, fail_all_send_waiters(Reason, State0)}
    end.

%% Stage one fast-path response without touching the socket yet: validate,
%% HPACK-encode (advancing encode_context in wire order), build frame iodata,
%% and advance stream/window state (deferring close_stream side effects until
%% sock_send succeeds). Returns `{staged, IoData, WireBytes, ClosedSid, State1}'
%% or `{reply_only, Reply}' (leaving State and encode_context untouched).
stage_respond(StreamId, Status, Headers, Body,
              #state{streams = Streams, encode_context = EncCtx,
                     conn_window_size = ConnWindow,
                     peer_max_frame_size = MaxFrameSize} = State) ->
    case maps:find(StreamId, Streams) of
        _ when Status =:= 101 ->
            %% RFC 9113 §8.6: HTTP/2 MUST NOT generate 101 Switching Protocols.
            {reply_only, {error, status_101_forbidden}};
        _ when Status >= 100, Status < 200 ->
            %% respond/5 sends a complete response; a 1xx is interim and
            %% goes through send_response/4 (RFC 9110 §15.2).
            {reply_only, {error, informational_status}};
        {ok, #stream{state = St, response_seen_final = true}}
          when St == open; St == half_closed_remote ->
            %% RFC 9113 §8.1: reject a second final response without touching
            %% pending body data, response state, windows, or HPACK context.
            {reply_only, {error, final_response_sent}};
        {ok, #stream{state = St, request_method = ReqMethod,
                     window_size = StreamWindow} = Stream}
          when (St == open orelse St == half_closed_remote)
               andalso ReqMethod =/= <<"CONNECT">> ->
            AllHeaders = [{<<":status">>, integer_to_binary(Status)}
                          | h2_headers:outbound_response_headers(Status, Headers)],
            case check_outbound(response, AllHeaders, State) of
                {error, _} = Err ->
                    {reply_only, Err};
                ok ->
                    NoContent = h2_headers:no_content_status(ReqMethod, Status),
                    BodySize = byte_size(Body),
                    if
                        %% Reject bodies exceeding the per-stream send buffer cap
                        %% atomically BEFORE HPACK encoding or writing HEADERS,
                        %% so no orphan 200 HEADERS leak onto the wire and the
                        %% caller can recover cleanly (e.g. granular chunking).
                        not NoContent andalso BodySize > ?MAX_SEND_BUFFER_BYTES ->
                            {reply_only, {error, send_buffer_full}};
                        true ->
                            {HeaderBlock, EncCtx1} = h2_hpack:encode(AllHeaders, EncCtx),
                            HdrLen = byte_size(HeaderBlock),
                            HeadersFit = HdrLen =< MaxFrameSize,
                            if
                                %% Headers-only end-of-stream (no-content response,
                                %% whose body is dropped, or empty body). Handles
                                %% CONTINUATION frames when HdrLen > MaxFrameSize.
                                NoContent orelse BodySize =:= 0 ->
                                    {IoData, WireBytes} =
                                        end_stream_header_block_iodata(
                                            StreamId, HeaderBlock, MaxFrameSize),
                                    {ClosedSid, State1} = stage_complete_respond(
                                        StreamId, Stream#stream{no_content_sent = NoContent},
                                        AllHeaders, EncCtx1, St, 0, State),
                                    {staged, IoData, WireBytes, ClosedSid, State1};
                                %% Coalesce HEADERS + every flow-control-ready DATA
                                %% frame into one write (up to ?MAX_COALESCED_BODY_BYTES),
                                %% and buffer any flow-control-blocked remainder right
                                %% here (bounded by ?MAX_SEND_BUFFER_BYTES) instead of
                                %% falling back to two extra calls + double HPACK encode.
                                HeadersFit ->
                                    Available = max(0, min(ConnWindow, StreamWindow)),
                                    ToSend = min(min(Available, ?MAX_COALESCED_BODY_BYTES), BodySize),
                                    HdrPrefix = <<HdrLen:24, ?HEADERS:8, ?FLAG_END_HEADERS:8,
                                                  0:1, StreamId:31>>,
                                    if
                                        ToSend =:= BodySize ->
                                            IoData = [HdrPrefix, HeaderBlock
                                                      | data_frames(StreamId, Body, MaxFrameSize, true)],
                                            {ClosedSid, State1} = stage_complete_respond(
                                                StreamId, Stream, AllHeaders, EncCtx1, St,
                                                BodySize, State),
                                            WireBytes = HdrLen + 9
                                                        + data_frames_wire_bytes(BodySize, MaxFrameSize),
                                            {staged, IoData, WireBytes, ClosedSid, State1};
                                        ToSend > 0 ->
                                            <<SendData:ToSend/binary, Remaining/binary>> = Body,
                                            IoData = [HdrPrefix, HeaderBlock
                                                      | data_frames(StreamId, SendData,
                                                                    MaxFrameSize, false)],
                                            Stream1 = Stream#stream{
                                                response_headers = AllHeaders,
                                                response_seen_final = true,
                                                window_size = StreamWindow - ToSend,
                                                send_buffer = Remaining,
                                                pending_end_stream = true
                                            },
                                            State1 = enqueue_send(
                                                StreamId, Stream1,
                                                State#state{
                                                    encode_context = EncCtx1,
                                                    conn_window_size = ConnWindow - ToSend
                                                }),
                                            WireBytes = HdrLen + 9
                                                        + data_frames_wire_bytes(ToSend, MaxFrameSize),
                                            {staged, IoData, WireBytes, undefined, State1};
                                        true ->
                                            %% Peer window is currently 0: write HEADERS now
                                            %% and queue the full body for WINDOW_UPDATE.
                                            Stream1 = Stream#stream{
                                                response_headers = AllHeaders,
                                                response_seen_final = true,
                                                send_buffer = Body,
                                                pending_end_stream = true
                                            },
                                            State1 = enqueue_send(
                                                StreamId, Stream1,
                                                State#state{encode_context = EncCtx1}),
                                            {staged, [HdrPrefix, HeaderBlock], HdrLen + 9,
                                             undefined, State1}
                                    end;
                                %% Oversized headers (>MaxFrameSize) with BodySize =<
                                %% MAX_SEND_BUFFER_BYTES: let the granular path emit
                                %% CONTINUATION frames and send Body. Drop EncCtx1 so
                                %% the dynamic table is updated once by the fallback.
                                true ->
                                    {reply_only, need_fallback}
                            end
                    end
            end;
        {ok, #stream{state = St, request_method = <<"CONNECT">>}}
          when St == open; St == half_closed_remote ->
            %% Preserve CONNECT error precedence (banned tunnel header ->
            %% check_outbound -> atomic send_buffer_full before promoting to
            %% tunnel or committing headers).
            IsTunnel = Status >= 200 andalso Status < 300,
            AllHeaders = [{<<":status">>, integer_to_binary(Status)}
                          | h2_headers:outbound_response_headers(Status, Headers)],
            Checked = case IsTunnel andalso
                           h2_headers:has_banned_tunnel_header(Headers) of
                true  -> {error, banned_header_in_tunnel_response};
                false -> check_outbound(response, AllHeaders, State)
            end,
            case Checked of
                {error, _} = Err ->
                    {reply_only, Err};
                ok ->
                    NoContent = h2_headers:no_content_status(<<"CONNECT">>, Status),
                    case not NoContent andalso byte_size(Body) > ?MAX_SEND_BUFFER_BYTES of
                        true  -> {reply_only, {error, send_buffer_full}};
                        false -> {reply_only, need_fallback}
                    end
            end;
        {ok, _} ->
            {reply_only, {error, invalid_stream_state}};
        error ->
            {reply_only, {error, unknown_stream}}
    end.

%% Exact wire byte count for DATA frames emitted by data_frames/4 for a
%% non-empty payload of Size bytes chunked at MaxFrameSize (9-byte header per
%% DATA frame).
data_frames_wire_bytes(0, _MaxFrameSize) ->
    0;
data_frames_wire_bytes(Size, MaxFrameSize) ->
    NumFrames = (Size + MaxFrameSize - 1) div MaxFrameSize,
    Size + NumFrames * 9.

%% Stage stream/window updates for a completed respond/5 without triggering
%% close_stream / maybe_drained / stream_available before sock_send succeeds.
%% Keeping the staged stream in `half_closed_local' preserves exact active
%% stream counts and rejects any duplicate respond/5 in the same batch; when
%% the stream also ended remotely (`half_closed_remote'), flush_out_batch runs
%% `close_stream(StreamId, end_stream, ...)' immediately after sock_send == ok.
stage_complete_respond(StreamId, #stream{window_size = StreamWindow} = Stream,
                       AllHeaders, EncCtx1, OldState, BodySize,
                       #state{streams = Streams, conn_window_size = ConnWindow} = State) ->
    {ClosedSid, Stream1} = case after_local_end(OldState) of
        closed ->
            %% Peer already sent END_STREAM: clear unacked credit so a trailing
            %% consume_async in the same batch does not emit a dead WINDOW_UPDATE
            %% while the stream temporarily stays `half_closed_local' until flush.
            {StreamId, Stream#stream{response_headers = AllHeaders,
                                     state = half_closed_local,
                                     response_seen_final = true,
                                     window_size = StreamWindow - BodySize,
                                     unacked = 0,
                                     unacked_padding = 0}};
        _ ->
            {undefined, Stream#stream{response_headers = AllHeaders,
                                      state = half_closed_local,
                                      response_seen_final = true,
                                      window_size = StreamWindow - BodySize}}
    end,
    State1 = State#state{
        streams = maps:put(StreamId, Stream1, Streams),
        encode_context = EncCtx1,
        conn_window_size = ConnWindow - BodySize
    },
    {ClosedSid, State1}.

end_stream_header_block_iodata(StreamId, HeaderBlock, MaxFrameSize) ->
    Len = byte_size(HeaderBlock),
    case Len =< MaxFrameSize of
        true ->
            Flags = ?FLAG_END_STREAM bor ?FLAG_END_HEADERS,
            {[<<Len:24, ?HEADERS:8, Flags:8, 0:1, StreamId:31>>, HeaderBlock], Len + 9};
        false ->
            <<First:MaxFrameSize/binary, Rest/binary>> = HeaderBlock,
            {ContIo, ContBytes} = continuation_iodata(StreamId, Rest, MaxFrameSize),
            {[<<MaxFrameSize:24, ?HEADERS:8, ?FLAG_END_STREAM:8, 0:1, StreamId:31>>, First | ContIo],
             MaxFrameSize + 9 + ContBytes}
    end.

continuation_iodata(StreamId, Rest, MaxFrameSize) when byte_size(Rest) =< MaxFrameSize ->
    Len = byte_size(Rest),
    {[<<Len:24, ?CONTINUATION:8, ?FLAG_END_HEADERS:8, 0:1, StreamId:31>>, Rest], Len + 9};
continuation_iodata(StreamId, Rest, MaxFrameSize) ->
    <<Chunk:MaxFrameSize/binary, More/binary>> = Rest,
    {TailIo, TailBytes} = continuation_iodata(StreamId, More, MaxFrameSize),
    {[<<MaxFrameSize:24, ?CONTINUATION:8, 0:8, 0:1, StreamId:31>>, Chunk | TailIo],
     MaxFrameSize + 9 + TailBytes}.

%% RFC 9113 §4.2: a HEADERS frame's payload must not exceed
%% SETTINGS_MAX_FRAME_SIZE advertised by the peer. If our encoded block is
%% larger, split it across one HEADERS frame + one or more CONTINUATION
%% frames. No other frames on this stream may interleave.
%% Returns ok | {error, Reason}.
send_header_block(StreamId, HeaderBlock, EndStream, #state{peer_max_frame_size = MaxFrameSize} = State) ->
    case byte_size(HeaderBlock) =< MaxFrameSize of
        true ->
            send_frame(h2_frame:headers(StreamId, HeaderBlock, EndStream), State);
        false ->
            <<First:MaxFrameSize/binary, Rest/binary>> = HeaderBlock,
            case send_frame(h2_frame:headers(StreamId, First, EndStream, false), State) of
                ok -> send_continuations(StreamId, Rest, MaxFrameSize, State);
                {error, _} = Err -> Err
            end
    end.

send_continuations(StreamId, Rest, MaxFrameSize, State) when byte_size(Rest) =< MaxFrameSize ->
    send_frame(h2_frame:continuation(StreamId, Rest, true), State);
send_continuations(StreamId, Rest, MaxFrameSize, State) ->
    <<Chunk:MaxFrameSize/binary, More/binary>> = Rest,
    case send_frame(h2_frame:continuation(StreamId, Chunk, false), State) of
        ok -> send_continuations(StreamId, More, MaxFrameSize, State);
        {error, _} = Err -> Err
    end.

%% Build a flat iolist of DATA frames covering Body, each at most MaxFrameSize,
%% so the whole batch goes out in one socket write with minimal iolist depth.
%% END_STREAM is set only on the final frame, and only when End is true. An
%% empty Body yields no frame unless End is set (then a single empty END_STREAM
%% frame). Pure: no socket, no state.
data_frames(_StreamId, <<>>, _MaxFrameSize, false) ->
    [];
data_frames(StreamId, <<>>, _MaxFrameSize, true) ->
    [<<0:24, ?DATA:8, ?FLAG_END_STREAM:8, 0:1, StreamId:31>>];
data_frames(StreamId, Bin, MaxFrameSize, false) when byte_size(Bin) =< MaxFrameSize ->
    Len = byte_size(Bin),
    [<<Len:24, ?DATA:8, 0:8, 0:1, StreamId:31>>, Bin];
data_frames(StreamId, Bin, MaxFrameSize, true) when byte_size(Bin) =< MaxFrameSize ->
    Len = byte_size(Bin),
    [<<Len:24, ?DATA:8, ?FLAG_END_STREAM:8, 0:1, StreamId:31>>, Bin];
data_frames(StreamId, Bin, MaxFrameSize, End) ->
    <<Chunk:MaxFrameSize/binary, Rest/binary>> = Bin,
    [<<MaxFrameSize:24, ?DATA:8, 0:8, 0:1, StreamId:31>>, Chunk
     | data_frames(StreamId, Rest, MaxFrameSize, End)].

%% Buffer the payload onto the stream's send_buffer (with cap check), then
%% drain one flow-control-ready coalesced batch of DATA frames (bounded by
%% ?MAX_COALESCED_BODY_BYTES) synchronously. If more remains and the windows
%% still allow it, flush_stream_one_chunk/2 self-casts `{flush_stream, StreamId}'
%% so the gen_statem yields between cap-sized batches — that way inbound frames
%% (PING, WINDOW_UPDATE, RST_STREAM) get processed instead of queuing up for the
%% duration of a multi-megabyte body.
handle_send_data(From, StreamId, Data, EndStream, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState, send_buffer = Buffer,
                     pending_end_stream = false,
                     pending_trailers = undefined} = Stream}
          when StreamState == open; StreamState == half_closed_remote ->
            case byte_size(Buffer) + byte_size(Data) > ?MAX_SEND_BUFFER_BYTES of
                true ->
                    {keep_state, State,
                     [{reply, From, {error, send_buffer_full}}]};
                false ->
                    NewBuffer = <<Buffer/binary, Data/binary>>,
                    Stream1 = Stream#stream{send_buffer = NewBuffer,
                                            pending_end_stream = EndStream},
                    State1 = put_stream(StreamId, Stream1, State),
                    case flush_stream(StreamId, State1) of
                        {ok, State2} ->
                            {keep_state, State2, [{reply, From, ok}]};
                        {error, Reason, State2} ->
                            send_failed(From, Reason, State2)
                    end
            end;
        {ok, _} ->
            {keep_state, State, [{reply, From, {error, invalid_stream_state}}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end.

%% Blocking send: append the data and drain one coalesced batch (up to
%% ?MAX_COALESCED_BODY_BYTES). If the window already accepted everything, reply
%% `ok'. Otherwise park the caller on the stream's send_waiters until the buffer
%% drains (flush_stream/2 releases it) or the per-call timer fires with
%% {error, timeout}. Parking the caller is what bounds buffering: it cannot
%% enqueue more until this call returns.
handle_send_data_blocking(From, StreamId, Data, EndStream, Timeout,
                          #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState, send_buffer = Buffer,
                     pending_end_stream = false,
                     pending_trailers = undefined} = Stream}
          when StreamState == open; StreamState == half_closed_remote ->
            NewBuffer = <<Buffer/binary, Data/binary>>,
            Stream1 = Stream#stream{send_buffer = NewBuffer,
                                    pending_end_stream = EndStream},
            State1 = put_stream(StreamId, Stream1, State),
            case flush_stream(StreamId, State1) of
                {ok, State2} ->
                    case stream_send_buffer_empty(StreamId, State2) of
                        true ->
                            {keep_state, State2, [{reply, From, ok}]};
                        false ->
                            TimerRef = start_send_timer(Timeout),
                            State3 = add_send_waiter(StreamId, {From, TimerRef}, State2),
                            {keep_state, State3}
                    end;
                {error, Reason, State2} ->
                    send_failed(From, Reason, State2)
            end;
        {ok, _} ->
            {keep_state, State, [{reply, From, {error, invalid_stream_state}}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end.

start_send_timer(infinity) -> undefined;
start_send_timer(Timeout) when is_integer(Timeout) ->
    erlang:start_timer(Timeout, self(), send_timeout).

stream_send_buffer_empty(StreamId, #state{streams = Streams}) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{send_buffer = <<>>, pending_end_stream = false}} -> true;
        _ -> false
    end.

add_send_waiter(StreamId, Waiter, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{send_waiters = Waiters} = Stream} ->
            put_stream(StreamId, Stream#stream{send_waiters = Waiters ++ [Waiter]}, State);
        error ->
            State
    end.

%% Reply `ok' to every parked blocking-send caller once a stream's buffer has
%% fully drained, cancelling their timers.
release_send_waiters_if_drained(StreamId, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{send_buffer = <<>>, pending_end_stream = false,
                     send_waiters = [_ | _] = Waiters} = Stream} ->
            lists:foreach(fun({From, TimerRef}) ->
                ok = cancel_timer(TimerRef),
                gen_statem:reply(From, ok)
            end, Waiters),
            put_stream(StreamId, Stream#stream{send_waiters = []}, State);
        _ ->
            State
    end.

%% Settle every parked blocking-send caller of a stream that is closing.
%% When the send buffer fully drained, their data was sent (e.g. the closing
%% END_STREAM chunk on a half_closed_remote stream reaches close_stream before
%% flush_stream gets to release them), so reply `ok'. Otherwise the data is
%% stuck in the buffer forever, reply an error mapping the close cause:
%% `rst' → {error, stream_reset}, `end_stream' → {error, stream_closed}.
settle_send_waiters(#stream{send_waiters = []}, _Reason) ->
    ok;
settle_send_waiters(#stream{send_buffer = Buffer, pending_end_stream = PendingEnd,
                            send_waiters = Waiters}, Reason) ->
    Reply = if
        Buffer =:= <<>>, PendingEnd =:= false -> ok;
        Reason =:= rst -> {error, stream_reset};
        true -> {error, stream_closed}
    end,
    lists:foreach(fun({From, TimerRef}) ->
        ok = cancel_timer(TimerRef),
        gen_statem:reply(From, Reply)
    end, Waiters).

%% Fail every parked blocking send_data/5 waiter on any stream with
%% `{error, Reason}', cancelling its timer and clearing send_waiters so no
%% waiter is ever replied twice or left indefinitely blocked on transport error.
fail_all_send_waiters(Reason, #state{streams = Streams} = State) ->
    Streams1 = maps:map(fun
        (_Id, #stream{send_waiters = []} = S) ->
            S;
        (_Id, #stream{send_waiters = Waiters} = S) ->
            lists:foreach(fun({From, TimerRef}) ->
                ok = cancel_timer(TimerRef),
                gen_statem:reply(From, {error, Reason})
            end, Waiters),
            S#stream{send_waiters = []}
    end, Streams),
    State#state{streams = Streams1}.

%% Fire {error, timeout} to the parked caller whose timer expired and drop it.
release_send_waiter_timeout(TimerRef, #state{streams = Streams} = State) ->
    maps:fold(fun(StreamId, #stream{send_waiters = Waiters} = Stream, AccState) ->
        case lists:keytake(TimerRef, 2, Waiters) of
            {value, {From, TimerRef}, Rest} ->
                gen_statem:reply(From, {error, timeout}),
                put_stream(StreamId, Stream#stream{send_waiters = Rest}, AccState);
            false ->
                AccState
        end
    end, State, Streams).

%% Drain one coalesced batch (up to ?MAX_COALESCED_BODY_BYTES), release any
%% satisfied blocking-send waiters, then emit any trailers that were queued
%% behind the buffered DATA. The single choke point used by every flush trigger.
flush_stream(StreamId, State) ->
    case flush_stream_one_chunk(StreamId, State) of
        {ok, State1, false} ->
            {ok, State1};
        {ok, State1, true} ->
            State2 = release_send_waiters_if_drained(StreamId, State1),
            maybe_flush_pending_trailers(StreamId, State2);
        {error, _Reason, _State1} = Err ->
            Err
    end.

%% Once a stream's send_buffer has fully drained, emit any trailers that were
%% deferred by handle_send_trailers so END_STREAM never overtakes the DATA.
%% RFC 9113 §5.1 / §6.4: only emit on streams still eligible to send.
maybe_flush_pending_trailers(StreamId, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = SState, send_buffer = <<>>, pending_end_stream = false,
                     pending_trailers = Trailers} = Stream}
          when (SState =:= open orelse SState =:= half_closed_remote),
               Trailers =/= undefined ->
            emit_trailers_frame(StreamId, Trailers, Stream, State);
        _ ->
            {ok, State}
    end.

handle_send_trailers(From, StreamId, Trailers, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{tunnel = true}} ->
            %% RFC 7540 §8.3: trailers are forbidden on a CONNECT tunnel.
            {keep_state, State, [{reply, From, {error, tunnel_no_trailers}}]};
        {ok, #stream{state = StreamState, send_buffer = Buffer,
                     pending_end_stream = false,
                     pending_trailers = undefined} = Stream}
          when StreamState == open; StreamState == half_closed_remote ->
            case check_outbound(trailers, Trailers, State) of
                {error, _} = Err ->
                    {keep_state, State, [{reply, From, Err}]};
                ok when Buffer =:= <<>> ->
                    %% Nothing buffered: emit the trailers (END_STREAM) now.
                    case emit_trailers_frame(StreamId, Trailers, Stream, State) of
                        {ok, State1} ->
                            {keep_state, State1, [{reply, From, ok}]};
                        {error, SendReason, State1} ->
                            send_failed(From, SendReason, State1)
                    end;
                ok ->
                    %% DATA still draining under the flow-control window: queue the
                    %% trailers so END_STREAM goes out strictly after that DATA.
                    %% flush_stream/2 emits them once the buffer empties.
                    Stream1 = Stream#stream{pending_trailers = Trailers},
                    {keep_state, put_stream(StreamId, Stream1, State),
                     [{reply, From, ok}]}
            end;
        {ok, _} ->
            {keep_state, State, [{reply, From, {error, invalid_stream_state}}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end.

%% Encode and write a trailers HEADERS frame with END_STREAM, transitioning the
%% stream and closing it when both sides are done. Shared by the immediate path
%% and the deferred (post-drain) path in maybe_flush_pending_trailers/2.
emit_trailers_frame(StreamId, Trailers,
                    #stream{state = StreamState} = Stream,
                    #state{encode_context = EncCtx} = State) ->
    {HeaderBlock, EncCtx1} = h2_hpack:encode(Trailers, EncCtx),
    case send_header_block(StreamId, HeaderBlock, true, State) of
        {error, Reason} ->
            {error, Reason, State};
        ok ->
            NewStreamState = after_local_end(StreamState),
            Stream1 = Stream#stream{state = NewStreamState,
                                    pending_trailers = undefined},
            State1 = put_stream(StreamId, Stream1,
                                State#state{encode_context = EncCtx1}),
            {ok, close_if_ended(StreamId, NewStreamState, State1)}
    end.

handle_cancel_stream(From, StreamId, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState}} when StreamState =/= closed ->
            send_rst_stream(StreamId, ErrorCode, State),
            State1 = close_stream(StreamId, rst_sent, State),
            {keep_state, State1, [{reply, From, ok}]};
        {ok, _} ->
            {keep_state, State, [{reply, From, {error, stream_closed}}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end.

%% Fire-and-forget stream cancellation (RFC 9113 §6.4). Does not count against
%% MadeYouReset peer-abuse budgets (application-initiated cancel). Silently
%% ignores already-closed or unknown streams; on transport write failure, fails
%% parked blocking senders and stops cleanly.
handle_cancel_stream_async(StreamId, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState}} when StreamState =/= closed ->
            case send_frame(h2_frame:rst_stream(StreamId, ErrorCode), State) of
                ok ->
                    State1 = close_stream(StreamId, rst_sent, State),
                    {keep_state, State1};
                {error, SendReason} ->
                    {stop, {shutdown, {send_failed, SendReason}},
                     fail_all_send_waiters(SendReason, State)}
            end;
        _ ->
            {keep_state, State}
    end.

%% Atomic recovery when a server request handler raises an unhandled exception:
%%   - Before final headers (including after 1xx only): send a 500 response
%%     ("Internal Server Error", or headers-only END_STREAM for HEAD). If the
%%     peer's max_header_list_size rejects even the 500 header block, reset
%%     with INTERNAL_ERROR so the stream does not leak.
%%   - Complete response already committed (including buffered pending_end_stream
%%     or deferred pending_trailers): leave intact so it drains cleanly.
%%   - Incomplete response with final headers already sent (open or
%%     half_closed_remote, no pending END_STREAM or trailers): emit a checked
%%     RST_STREAM(INTERNAL_ERROR) write (not counted against peer-abuse
%%     MadeYouReset budgets) and close the stream only if the write succeeds;
%%     propagate transport errors through send_failed/3.
%%   - Already closed, half_closed_local, or unknown stream: no-op.
handle_handler_crash(From, StreamId, #state{mode = server, streams = Streams,
                                            encode_context = EncCtx} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState, response_seen_final = false,
                     request_method = ReqMethod} = Stream}
          when StreamState == open; StreamState == half_closed_remote ->
            AllHeaders = [{<<":status">>, <<"500">>}],
            case check_outbound(response, AllHeaders, State) of
                {error, _} ->
                    handler_crash_reset(From, StreamId, State);
                ok ->
                    {HeaderBlock, EncCtx1} = h2_hpack:encode(AllHeaders, EncCtx),
                    NoContent = h2_headers:no_content_status(ReqMethod, 500),
                    case send_header_block(StreamId, HeaderBlock, NoContent, State) of
                        {error, SendReason} ->
                            send_failed(From, SendReason, State);
                        ok when NoContent ->
                            NewState = after_local_end(StreamState),
                            Stream1 = Stream#stream{response_headers = AllHeaders,
                                                    response_seen_final = true,
                                                    no_content_sent = true,
                                                    state = NewState},
                            State1 = put_stream(StreamId, Stream1,
                                                State#state{encode_context = EncCtx1}),
                            {keep_state, close_if_ended(StreamId, NewState, State1),
                             [{reply, From, ok}]};
                        ok ->
                            Stream1 = Stream#stream{response_headers = AllHeaders,
                                                    response_seen_final = true,
                                                    send_buffer = <<"Internal Server Error">>,
                                                    pending_end_stream = true},
                            State1 = put_stream(StreamId, Stream1,
                                                State#state{encode_context = EncCtx1}),
                            case flush_stream(StreamId, State1) of
                                {ok, State2} ->
                                    {keep_state, State2, [{reply, From, ok}]};
                                {error, SendReason, State2} ->
                                    send_failed(From, SendReason, State2)
                            end
                    end
            end;
        {ok, #stream{state = StreamState, response_seen_final = true,
                     pending_end_stream = false, pending_trailers = undefined}}
          when StreamState == open; StreamState == half_closed_remote ->
            handler_crash_reset(From, StreamId, State);
        _ ->
            {keep_state, State, [{reply, From, ok}]}
    end;
handle_handler_crash(From, _StreamId, State) ->
    {keep_state, State, [{reply, From, {error, not_server}}]}.

%% Checked RST_STREAM(INTERNAL_ERROR) write for server handler-crash recovery.
%% Does not touch sent_rst_flood (application handler crashes are not peer
%% abuse). Closes the stream only after the transport write succeeds; on write
%% error, propagates the original reason through send_failed/3 so the
%% connection stops and all parked blocking senders settle once.
handler_crash_reset(From, StreamId, State) ->
    case send_frame(h2_frame:rst_stream(StreamId, internal_error), State) of
        ok ->
            State1 = close_stream(StreamId, rst_sent, State),
            {keep_state, State1, [{reply, From, ok}]};
        {error, SendReason} ->
            send_failed(From, SendReason, State)
    end.

handle_set_stream_handler(From, StreamId, Pid, Opts, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{recv_buffer = Buf, flow_control = OldFlow,
                     unacked = Unacked, unacked_padding = UnackedPad} = Stream} ->
            %% Default: the connection replays every previously-buffered event
            %% (response/data/trailers/informational/stream_reset) to the handler
            %% pid, in arrival order, so anything that raced ahead of registration
            %% is never dropped to the owner. Opt in to `drain_buffer => true' to
            %% get the raw DATA buffer back as [{Data,Fin}] and forward it by hand
            %% (kept for the existing WebSocket/MASQUE callers).
            HandToCaller = maps:get(drain_buffer, Opts, false),
            FlowControl = case maps:get(flow_control, Opts, OldFlow) of
                manual -> manual;
                _      -> auto
            end,
            {NewUnacked, NewUnackedPad} = case FlowControl of
                auto   -> {0, 0};
                manual -> {Unacked, UnackedPad}
            end,
            Stream1 = Stream#stream{handler = Pid, recv_buffer = [],
                                    flow_control = FlowControl,
                                    unacked = NewUnacked,
                                    unacked_padding = NewUnackedPad},
            State1 = put_stream(StreamId, Stream1, State),
            %% If transitioning manual -> auto while bytes (app data or padding)
            %% were held unacked, replenish the receive window so the stream
            %% cannot stall.
            State2 = case OldFlow =:= manual andalso FlowControl =:= auto
                          andalso (Unacked > 0 orelse UnackedPad > 0) of
                true  -> maybe_send_window_update(StreamId, 0, 0, State1);
                false -> State1
            end,
            Ordered = lists:reverse(Buf),
            Reply = case HandToCaller of
                true ->
                    case [{D, Fin} || {data, _Sid, D, Fin} <- Ordered] of
                        []   -> ok;
                        Data -> {ok, Data}
                    end;
                false ->
                    lists:foreach(fun(Event) ->
                        Pid ! {h2, self(), Event},
                        ok
                    end, Ordered),
                    ok
            end,
            {keep_state, State2, [{reply, From, Reply}]};
        error ->
            {keep_state, State, [{reply, From, {error, unknown_stream}}]}
    end.

handle_unset_stream_handler(From, StreamId, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, Stream} ->
            Stream1 = Stream#stream{handler = undefined},
            State1 = put_stream(StreamId, Stream1, State),
            {keep_state, State1, [{reply, From, ok}]};
        error ->
            {keep_state, State, [{reply, From, ok}]}
    end.

%% Deliver a DATA event using the unified stream-event routing below.
dispatch_data(StreamId, Stream, Data, Fin, State) ->
    dispatch_stream_event_inflight(StreamId, Stream, {data, StreamId, Data, Fin}, State).

%% Route a stream-scoped event for an *in-flight* (not-yet-committed) #stream
%% record, returning the possibly-updated record plus state. One choke point for
%% every per-stream event (data/response/trailers/informational/stream_reset):
%%   1. per-stream handler registered -> deliver to the handler pid
%%   2. dispatch_mode = buffer        -> hold in recv_buffer for later replay
%%   3. client, no handler            -> deliver to the owner (legacy client)
%%   4. server, default_stream_handler set -> deliver to default_stream_handler
%%   5. server, no handler            -> buffer (legacy "buffer until set_stream_handler")
dispatch_stream_event_inflight(_StreamId, #stream{handler = Pid} = Stream, Event, State)
  when is_pid(Pid) ->
    _ = Pid ! {h2, self(), Event},
    {Stream, State};
dispatch_stream_event_inflight(_StreamId, #stream{dispatch_mode = buffer,
                                                  recv_buffer = Buf} = Stream, Event, State) ->
    {Stream#stream{recv_buffer = [Event | Buf]}, State};
dispatch_stream_event_inflight(_StreamId, #stream{} = Stream, Event,
                               #state{mode = client} = State) ->
    notify_owner({h2, self(), Event}, State),
    {Stream, State};
dispatch_stream_event_inflight(_StreamId, #stream{} = Stream, Event,
                               #state{default_stream_handler = Pid} = State)
  when is_pid(Pid) ->
    _ = Pid ! {h2, self(), Event},
    {Stream, State};
dispatch_stream_event_inflight(_StreamId, #stream{recv_buffer = Buf} = Stream, Event, State) ->
    {Stream#stream{recv_buffer = [Event | Buf]}, State}.

%% Route a stream-scoped event when the #stream record is already committed to
%% the streams map (response/informational/trailers/stream_reset paths). Reads
%% the record, dispatches via the in-flight router, and re-commits it so the
%% buffer case persists. Falls back to the owner for unknown streams.
dispatch_stream_event(StreamId, Event, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, Stream} ->
            {Stream1, State1} = dispatch_stream_event_inflight(StreamId, Stream, Event, State),
            put_stream(StreamId, Stream1, State1);
        error ->
            notify_owner({h2, self(), Event}, State)
    end.

handle_send_goaway(From, ErrorCode, Timeout, State) ->
    %% RFC 9113 §6.8: two-phase GOAWAY. Send a "shutdown warning" first with
    %% LastStreamID = 2^31-1 and NO_ERROR so requests already in flight are
    %% still accepted; after a brief drain, send the real GOAWAY with the
    %% actual last_peer_stream_id, then close once the open streams end
    %% (bounded by goaway_timeout).
    State1 = send_goaway_frame(?MAX_STREAM_ID, no_error, State),
    notify_owner({h2, self(), goaway_sent}, State1),
    DrainTimer = erlang:start_timer(?GOAWAY_DRAIN_MS, self(), goaway_drain),
    State2 = State1#state{
        goaway_error = ErrorCode,
        close_timer = DrainTimer,
        goaway_timeout = case Timeout of
            default -> State1#state.goaway_timeout;
            _ -> Timeout
        end
    },
    {next_state, goaway_sent, State2, [{reply, From, ok}]}.

%% Last stream id for the final GOAWAY: the highest peer stream we accepted,
%% or one whose field block is still arriving in CONTINUATION frames, since
%% it reaches the application once complete (RFC 9113 §8.7).
final_goaway_last_id(#state{last_peer_stream_id = Last, mode = Mode,
                            expecting_continuation = {StreamId, _}})
  when StreamId > Last ->
    case is_peer_initiated(StreamId, Mode) of
        true -> StreamId;
        false -> Last
    end;
final_goaway_last_id(#state{last_peer_stream_id = Last}) ->
    Last.

start_goaway_timer(infinity) -> undefined;
start_goaway_timer(Ms) -> erlang:start_timer(Ms, self(), goaway_timeout).

%% RFC 9113 §6.8: true for a peer-initiated stream above the last stream id
%% of the GOAWAY we sent. Such a stream was never processed; its frames are
%% discarded instead of being treated as frames on an idle stream.
above_goaway(StreamId, #state{goaway_last_id = Last, mode = Mode})
  when is_integer(Last), StreamId > Last ->
    is_peer_initiated(StreamId, Mode);
above_goaway(_StreamId, _State) ->
    false.

%% ============================================================================
%% Internal: Common Call Handling
%% ============================================================================

handle_call_early(From, Request, StateName, #state{waiters = Waiters} = State) ->
    case Request of
        wait_connected ->
            %% Queue this caller to be notified when connected
            {keep_state, State#state{waiters = [From | Waiters]}};
        get_settings ->
            {keep_state, State, [{reply, From, State#state.local_settings}]};
        get_peer_settings ->
            {keep_state, State, [{reply, From, State#state.peer_settings}]};
        peername ->
            {keep_state, State, [{reply, From, State#state.peer}]};
        peercert ->
            {keep_state, State, [{reply, From, State#state.peercert}]};
        connection_info ->
            {keep_state, State, [{reply, From, State#state.conn_info}]};
        {controlling_process, NewOwner} ->
            {keep_state, swap_owner_monitor(NewOwner, State),
             [{reply, From, ok}]};
        _ ->
            {keep_state, State, [{reply, From, {error, {not_ready, StateName}}}]}
    end.

%% Server-side gate for send_data and send_trailers, run before the stream
%% state checks:
%%   - after a no-content response (HEAD, 204, 304) the stream already ended on
%%     its HEADERS, so a body or trailers the caller still offers is dropped and
%%     the call returns ok (RFC 9110 §6.4.1). This holds after the stream record
%%     has been evicted, through the bounded h2_closed_streams memory;
%%   - after only a 1xx, DATA or trailers would follow an interim response,
%%     which is malformed (RFC 9110 §15.2): refused with no_final_response.
after_response_gate(From, StreamId, #state{mode = server, streams = Streams} = State,
                    Send) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{no_content_sent = true}} ->
            {keep_state, State, [{reply, From, ok}]};
        {ok, #stream{response_seen_final = false, response_headers = [_ | _]}} ->
            {keep_state, State, [{reply, From, {error, no_final_response}}]};
        {ok, _} ->
            Send();
        error ->
            case closed_no_content(StreamId, State) of
                true  -> {keep_state, State, [{reply, From, ok}]};
                false -> Send()
            end
    end;
after_response_gate(_From, _StreamId, _State, Send) ->
    Send().

%% Per-stream calls that are valid in every state where streams exist:
%% `settings' (a server may answer before the SETTINGS ack), `connected',
%% and both goaway states (RFC 9113 6.8 keeps existing streams alive after
%% a GOAWAY). Returns `false' for anything else.
handle_stream_call(From, {send_data, StreamId, Data, EndStream}, State) ->
    after_response_gate(From, StreamId, State, fun() ->
        handle_send_data(From, StreamId, Data, EndStream, State)
    end);
handle_stream_call(From, {send_data_blocking, StreamId, Data, EndStream, Timeout}, State) ->
    after_response_gate(From, StreamId, State, fun() ->
        handle_send_data_blocking(From, StreamId, Data, EndStream, Timeout, State)
    end);
handle_stream_call(From, {consume, StreamId, ByteCount}, State) ->
    handle_consume(From, StreamId, ByteCount, State);
handle_stream_call(From, {send_response, StreamId, Status, Headers}, State) ->
    handle_send_response(From, StreamId, Status, Headers, State);
handle_stream_call(From, {send_response, StreamId, Status, Headers, Opts}, State) ->
    handle_send_response(From, StreamId, Status, Headers, Opts, State);
handle_stream_call(From, {send_trailers, StreamId, Trailers}, State) ->
    after_response_gate(From, StreamId, State, fun() ->
        handle_send_trailers(From, StreamId, Trailers, State)
    end);
handle_stream_call(From, {cancel_stream, StreamId, ErrorCode}, State) ->
    handle_cancel_stream(From, StreamId, ErrorCode, State);
handle_stream_call(From, {handler_crash, StreamId}, State) ->
    handle_handler_crash(From, StreamId, State);
handle_stream_call(From, {set_stream_handler, StreamId, Pid, Opts}, State) ->
    handle_set_stream_handler(From, StreamId, Pid, Opts, State);
handle_stream_call(From, {unset_stream_handler, StreamId}, State) ->
    handle_unset_stream_handler(From, StreamId, State);
handle_stream_call(_From, _Request, _State) ->
    false.

handle_call_common(From, Request, _StateName, State) ->
    case Request of
        get_settings ->
            {keep_state, State, [{reply, From, State#state.local_settings}]};
        get_peer_settings ->
            {keep_state, State, [{reply, From, State#state.peer_settings}]};
        peername ->
            {keep_state, State, [{reply, From, State#state.peer}]};
        peercert ->
            {keep_state, State, [{reply, From, State#state.peercert}]};
        connection_info ->
            {keep_state, State, [{reply, From, State#state.conn_info}]};
        {controlling_process, NewOwner} ->
            {keep_state, swap_owner_monitor(NewOwner, State),
             [{reply, From, ok}]};
        _ ->
            {keep_state, State, [{reply, From, {error, unknown_request}}]}
    end.

%% @doc The peer address of a socket, as `peername/1' answers it.
-spec sock_peername(gen_tcp:socket() | ssl:sslsocket()) ->
    {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
sock_peername(Socket) ->
    case is_ssl_socket(Socket) of
        true  -> ssl:peername(Socket);
        false -> inet:peername(Socket)
    end.

%% @doc The peer certificate of a socket, as `peercert/1' answers it.
-spec sock_peercert(gen_tcp:socket() | ssl:sslsocket()) ->
    {ok, binary()} | {error, term()}.
sock_peercert(Socket) ->
    case is_ssl_socket(Socket) of
        true  -> ssl:peercert(Socket);
        false -> {error, no_peercert}
    end.

%% @doc What a socket runs over, as `connection_info/1' answers it.
%% draft-ietf-webtrans-http2 §7 makes WebTransport depend on the TLS version,
%% so the application needs it without getting hold of the socket.
-spec sock_connection_info(gen_tcp:socket() | ssl:sslsocket()) ->
    {ok, map()} | {error, term()}.
sock_connection_info(Socket) ->
    case is_ssl_socket(Socket) of
        true  -> ssl_connection_info(Socket);
        false -> {ok, #{transport => tcp}}
    end.

ssl_connection_info(Socket) ->
    case ssl:connection_information(Socket, [protocol, sni_hostname]) of
        {ok, Items} ->
            Info0 = #{transport => ssl},
            Info1 = case proplists:get_value(protocol, Items) of
                undefined -> Info0;
                Version   -> Info0#{tls_version => Version}
            end,
            Info2 = case proplists:get_value(sni_hostname, Items) of
                undefined -> Info1;
                Sni       -> Info1#{sni_hostname => Sni}
            end,
            Info = case ssl:negotiated_protocol(Socket) of
                {ok, Alpn} -> Info2#{alpn => Alpn};
                _          -> Info2
            end,
            {ok, Info};
        {error, _} = Err ->
            Err
    end.

handle_common(info, {'EXIT', Owner, Reason}, _StateName, #state{owner = Owner} = State) ->
    {stop, {shutdown, {owner_exit, Reason}}, State};
handle_common(info, {'DOWN', Ref, process, _Pid, Reason}, _StateName,
              #state{owner_monitor = Ref} = State) ->
    {stop, {shutdown, {owner_exit, Reason}}, State};
handle_common(info, {tcp_error, Socket, Reason}, _StateName, #state{socket = Socket} = State) ->
    {stop, {shutdown, {tcp_error, Reason}}, State};
handle_common(info, {ssl_error, Socket, Reason}, _StateName, #state{socket = Socket} = State) ->
    {stop, {shutdown, {ssl_error, Reason}}, State};
%% Bounded `{active, N}' replenishment across live states (`preface',
%% `settings', `connected', `goaway_sent', `goaway_received'). Ignored in
%% `closing', which switches back to `{active, once}' on enter.
handle_common(info, {tcp_passive, Socket}, StateName, #state{socket = Socket} = State)
  when StateName =/= closing ->
    handle_socket_passive(State);
handle_common(info, {ssl_passive, Socket}, StateName, #state{socket = Socket} = State)
  when StateName =/= closing ->
    handle_socket_passive(State);
%% Fire-and-forget stream cancellation: valid in every state where streams
%% exist (settings, connected, goaway_sent, goaway_received; RFC 9113 §6.8),
%% and ignored in preface/closing. Any pending out_batch has already been
%% flushed by the state function before this cast runs.
handle_common(cast, {cancel_stream_async, StreamId, ErrorCode}, StateName, State)
  when StateName =:= settings; StateName =:= connected;
       StateName =:= goaway_sent; StateName =:= goaway_received ->
    handle_cancel_stream_async(StreamId, ErrorCode, State);
%% Yielded send_data continuation. We accept this in any state — the
%% connection may have transitioned to goaway_sent/_received between the
%% cast being scheduled and processed; draining the buffered data is still
%% safe and lets in-flight streams complete.
handle_common(cast, {flush_stream, StreamId}, _StateName, State) ->
    case flush_stream(StreamId, State) of
        {ok, State1} -> {keep_state, State1};
        {error, Reason, State1} ->
            {stop, {shutdown, {send_failed, Reason}},
             fail_all_send_waiters(Reason, State1)}
    end;
%% A blocking send_data/5 waiter's deadline elapsed before its buffer drained.
handle_common(info, {timeout, TimerRef, send_timeout}, _StateName, State) ->
    {keep_state, release_send_waiter_timeout(TimerRef, State)};
handle_common(_EventType, _Event, _StateName, State) ->
    {keep_state, State}.

%% ============================================================================
%% Internal: Stream Management
%% ============================================================================

validate_stream_id(StreamId, client, #state{last_peer_stream_id = LastPeer}) ->
    %% Server-initiated streams must be even
    if
        StreamId rem 2 =:= 1 -> {error, protocol_error};  % Must be even
        StreamId =< LastPeer -> {error, protocol_error};  % Must be new
        true -> ok
    end;
validate_stream_id(StreamId, server, #state{last_peer_stream_id = LastPeer}) ->
    %% Client-initiated streams must be odd
    if
        StreamId rem 2 =:= 0 -> {error, protocol_error};  % Must be odd
        StreamId =< LastPeer -> {error, protocol_error};  % Must be new
        true -> ok
    end.

get_or_create_stream(StreamId, #state{streams = Streams,
                                       peer_initial_window_size = InitialWindow,
                                       local_initial_window_size = RecvWindow,
                                       default_flow_control = DefaultFlow} = _State) ->
    case maps:find(StreamId, Streams) of
        {ok, Stream} ->
            Stream;
        error ->
            #stream{
                id = StreamId,
                state = idle,
                window_size = InitialWindow,
                recv_window_size = RecvWindow,
                flow_control = DefaultFlow
            }
    end.

%% Single choke point for stream-map writes. Adjusts the maintained counters by
%% comparing the stream's old state (from the map) to its new state, so the two
%% count_* functions stay O(1). The only deletion from `streams` is closed-stream
%% eviction (count 0), so removals never need adjustment.
put_stream(StreamId, Stream, #state{streams = Streams, mode = Mode,
                                    active_stream_count = AC,
                                    peer_active_stream_count = PC} = State) ->
    OldState = case maps:find(StreamId, Streams) of
                   {ok, #stream{state = OS}} -> OS;
                   error -> undefined
               end,
    {DA, DP} = stream_count_delta(StreamId, Mode, OldState, Stream#stream.state),
    State1 = State#state{streams = maps:put(StreamId, Stream, Streams),
                         active_stream_count = AC + DA,
                         peer_active_stream_count = PC + DP},
    case DA < 0 of
        true -> maybe_drained(maybe_stream_available(State1));
        false -> State1
    end.

%% During a graceful shutdown, tell the goaway_sent state the last stream has
%% closed so it can close the connection once the current event is handled.
maybe_drained(#state{goaway_draining = true, active_stream_count = 0} = State) ->
    self() ! goaway_complete,
    State;
maybe_drained(State) ->
    State.

%% RFC 9113 §5.1.2: a request refused at the peer's concurrency limit marks
%% the connection blocked, so the owner can be told when a slot frees.
mark_stream_blocked(#state{notify_stream_available = true} = State) ->
    State#state{stream_blocked = true};
mark_stream_blocked(State) ->
    State.

%% Send `stream_available' once per refusal episode, after the state update,
%% when the active count is below the peer limit again. A peer may lower the
%% limit below the current count (RFC 9113 §6.5.2); the flag then stays set
%% until enough streams close. Nothing is sent once a GOAWAY went either way,
%% since no new stream can open.
maybe_stream_available(#state{stream_blocked = false} = State) ->
    State;
maybe_stream_available(#state{goaway_sent = true} = State) ->
    State;
maybe_stream_available(#state{goaway_received = true} = State) ->
    State;
maybe_stream_available(#state{peer_max_concurrent_streams = Max,
                              active_stream_count = Active} = State)
  when Max =:= unlimited; Active < Max ->
    notify_owner({h2, self(), stream_available}, State),
    State#state{stream_blocked = false};
maybe_stream_available(State) ->
    State.

%% Count-membership delta for a stream transitioning OldState -> NewState.
%% `undefined` OldState means the stream was absent (insert).
stream_count_delta(Id, Mode, OldState, NewState) ->
    {b2i(is_active_state(NewState)) - b2i(is_active_state(OldState)),
     b2i(is_peer_active(Id, Mode, NewState))
         - b2i(is_peer_active(Id, Mode, OldState))}.

is_active_state(closed)    -> false;
is_active_state(undefined) -> false;
is_active_state(_)         -> true.

is_peer_active(Id, Mode, S) ->
    is_peer_initiated(Id, Mode)
        andalso (S =:= open orelse S =:= half_closed_local
                 orelse S =:= half_closed_remote).

%% Stream-id parity fixes the initiator for the stream's whole life.
is_peer_initiated(Id, server) -> Id rem 2 =:= 1;   %% peer = client (odd ids)
is_peer_initiated(Id, client) -> Id rem 2 =:= 0.   %% peer = server (even ids, push)

b2i(true)  -> 1;
b2i(false) -> 0.

%% Mark a stream closed with an explicit reason and retain its record so
%% later frames can be classified correctly per RFC 9113 §5.1.
%% Reason: `end_stream` (natural close) → post-close frames are a connection
%% error; `rst` (the peer sent RST_STREAM) → post-close frames are a stream
%% error; `rst_sent` (we sent it) → the same, except that DATA the peer already
%% had in flight is discarded (see `discard_data_after_reset/3`). The FIFO is
%% capped so memory stays bounded.
close_stream(StreamId, Reason0, #state{streams = Streams} = State0) ->
    %% Both ways of ending in RST_STREAM are `rst` on the stream record and for
    %% `settle_send_waiters/2`; only h2_closed_streams tells them apart.
    Reason = case Reason0 of
        rst_sent -> rst;
        _        -> Reason0
    end,
    %% Flip state via put_stream/3 so the counters are decremented once
    %% (idempotent: a stream already closed has Old = closed, delta 0).
    %% A stream that ended on a no-content response is remembered as
    %% `no_content' in h2_closed_streams, so send_data after the record is
    %% evicted still succeeds (after_response_gate/4).
    KeptReason = case maps:find(StreamId, Streams) of
        {ok, #stream{no_content_sent = true}} when Reason =:= end_stream -> no_content;
        {ok, S0} when Reason0 =:= rst_sent ->
            {DataAllow, HdrAllow} = in_flight_allowance(S0),
            {rst_sent, DataAllow, HdrAllow};
        _ when Reason0 =:= rst_sent -> {rst_sent, 0, 0};
        _ -> Reason
    end,
    State = case maps:find(StreamId, Streams) of
        {ok, Stream} ->
            %% A blocking send_data/5 caller parked on this stream can never
            %% be satisfied once the stream closes: flush_stream/2 (the only
            %% release path besides its timeout timer) no longer runs for a
            %% closed stream, so an infinity-blocked sender would hang for
            %% the connection's lifetime. Settle the waiters instead.
            settle_send_waiters(Stream, Reason),
            {Stream0, State0a} = dequeue_send(Stream, State0),
            put_stream(StreamId,
                       Stream0#stream{state = closed, closed_reason = Reason,
                                      send_buffer = <<>>, pending_end_stream = false,
                                      pending_trailers = undefined,
                                      send_waiters = []},
                       State0a);
        error ->
            State0
    end,
    #state{streams = Streams1, closed = Closed} = State,
    {Evicted, Closed1} = h2_closed_streams:add(StreamId, KeptReason, Closed),
    State#state{streams = maps:without(Evicted, Streams1), closed = Closed1}.

%% RFC 9113 §5.1: after we reset a stream the peer can still have DATA and
%% HEADERS (response/trailers) on the way. A closed stream gets no
%% WINDOW_UPDATE, so what the peer may have in flight is what is left of the
%% stream window it was given plus a small bounded header-block allowance (2),
%% and nothing if it had already ended its side (it may not send more).
in_flight_allowance(#stream{state = half_closed_remote}) -> {0, 0};
in_flight_allowance(#stream{state = closed}) -> {0, 0};
in_flight_allowance(#stream{recv_window_size = Window}) -> {max(Window, 0), 2}.

%% DATA on a stream that was reset (RFC 9113 §5.1). One we reset ourselves may
%% have frames in flight that the peer sent before it saw the RST_STREAM: they
%% are discarded without a second reset (§5.4.2: an endpoint SHOULD NOT send
%% more than one), within what the stream window left it (see
%% h2_closed_streams:discard/4). The payload was already counted against the
%% connection window by handle_data_frame/5 (§6.9). Anything else, a stream the
%% peer reset or more than the window allowed, is a stream error
%% STREAM_CLOSED, which counts against the reset budget.
discard_data_after_reset(StreamId, FlowControlled, EndStream,
                         #state{closed = Closed} = State) ->
    case h2_closed_streams:discard(StreamId, FlowControlled, EndStream, Closed) of
        {ok, Closed1} -> State#state{closed = Closed1};
        no            -> sent_rst(StreamId, stream_closed, State)
    end.

%% HEADERS on a stream that was reset (RFC 9113 §5.1, §4.3). After our own
%% RST_STREAM, bounded in-flight HEADERS (response or trailers) are still
%% HPACK-decoded and discarded without emitting a duplicate RST_STREAM (§5.4.2);
%% anything past the bound, after remote END_STREAM, or after the peer's own
%% RST_STREAM stays a stream error STREAM_CLOSED counted against the reset budget.
discard_headers_after_reset(StreamId, HeaderBlock, EndStream, EndHeaders,
                            #state{closed = Closed} = State) ->
    case h2_closed_streams:discard_headers(StreamId, EndStream, Closed) of
        {ok, Closed1} ->
            discard_header_block(StreamId, HeaderBlock, EndHeaders,
                                 State#state{closed = Closed1});
        no ->
            reject_header_block(StreamId, stream_closed, HeaderBlock,
                                EndHeaders, State)
    end.

%% O(1): active_stream_count is kept in sync by put_stream/3.
count_active_streams(#state{active_stream_count = N}) ->
    N.

%% @doc Test/debug invariant: recompute the stream counters by folding the live
%% `streams` map and compare against the incrementally maintained fields.
%% Returns `ok' when they agree, `{mismatch, ...}' otherwise.
-spec verify_stream_counts(pid()) -> ok | {mismatch, map()}.
verify_stream_counts(Pid) ->
    {_StateName, #state{mode = Mode, streams = Streams,
                        active_stream_count = AC,
                        peer_active_stream_count = PC}} = sys:get_state(Pid),
    {RA, RP} = maps:fold(fun(Id, #stream{state = S}, {A, P}) ->
        {A + b2i(is_active_state(S)),
         P + b2i(is_peer_active(Id, Mode, S))}
    end, {0, 0}, Streams),
    case {AC, PC} of
        {RA, RP} -> ok;
        _ -> {mismatch, #{active => AC, recomputed_active => RA,
                          peer_active => PC, recomputed_peer_active => RP}}
    end.

%% Store Stream (whose `#stream.state' has NOT changed) and enqueue StreamId
%% into send_queue if not already queued. Keeps send_queue strictly bounded to
%% live streams with pending outbound DATA/END_STREAM, with no duplicates.
enqueue_send(StreamId, #stream{send_queue_key = Key} = Stream,
             #state{streams = Streams} = State) when Key =/= undefined ->
    State#state{streams = maps:put(StreamId, Stream, Streams)};
enqueue_send(StreamId, Stream,
             #state{streams = Streams, send_queue = Q, send_queue_seq = Seq} = State) ->
    Seq1 = Seq + 1,
    State#state{
        streams = maps:put(StreamId, Stream#stream{send_queue_key = Seq1}, Streams),
        send_queue = gb_trees:enter(Seq1, StreamId, Q),
        send_queue_seq = Seq1
    }.

%% Remove Stream from send_queue if queued, clearing its send_queue_key.
%% O(1) when not queued; O(log K) when queued.
dequeue_send(#stream{send_queue_key = undefined} = Stream, State) ->
    {Stream, State};
dequeue_send(#stream{send_queue_key = Key} = Stream, #state{send_queue = Q} = State) ->
    {Stream#stream{send_queue_key = undefined},
     State#state{send_queue = gb_trees:delete_any(Key, Q)}}.

%% Drain only streams with buffered outbound DATA in FIFO order, stopping
%% immediately once conn_window_size hits 0 or every queued stream has been
%% visited once (streams blocked on their own stream window stay queued for
%% their stream-level WINDOW_UPDATE). Ready frames across multiple streams are
%% staged purely first and committed (stream state, waiter release, closure,
%% self-casts, deferred trailers) only after sock_send succeeds.
%% Returns `{ok, NewState}' or `{error, Reason, NewState}' (with all parked
%% blocking send_data/5 waiters failed on transport error).
flush_send_buffers(#state{conn_window_size = W} = State) when W =< 0 ->
    {ok, State};
flush_send_buffers(#state{send_queue = Q, conn_window_size = ConnWindow,
                          send_queue_seq = Seq} = State) ->
    case gb_trees:is_empty(Q) of
        true  -> {ok, State};
        false -> flush_send_queue(gb_trees:size(Q), 0, [], [], ConnWindow, Q, Seq, State)
    end.

flush_send_queue(0, _Bytes, IoAcc, Commits, ConnWindow, Q, Seq, OrigState) ->
    commit_flush_batch(IoAcc, Commits, ConnWindow, Q, Seq, OrigState);
flush_send_queue(_N, _Bytes, IoAcc, Commits, ConnWindow, Q, Seq, OrigState)
  when ConnWindow =< 0 ->
    commit_flush_batch(IoAcc, Commits, ConnWindow, Q, Seq, OrigState);
flush_send_queue(N, Bytes, IoAcc, Commits, ConnWindow, Q, Seq, OrigState)
  when Bytes >= ?MAX_COALESCED_BODY_BYTES ->
    case commit_flush_batch(IoAcc, Commits, ConnWindow, Q, Seq, OrigState) of
        {ok, #state{conn_window_size = W1, send_queue = Q1, send_queue_seq = Seq1} = State1} ->
            flush_send_queue(N, 0, [], [], W1, Q1, Seq1, State1);
        {error, _Reason, _State1} = Err ->
            Err
    end;
flush_send_queue(N, Bytes, IoAcc, Commits, ConnWindow, Q, Seq,
                 #state{streams = Streams,
                        peer_max_frame_size = MaxFrameSize} = OrigState) ->
    case gb_trees:is_empty(Q) of
        true ->
            commit_flush_batch(IoAcc, Commits, ConnWindow, Q, Seq, OrigState);
        false ->
            {_OldKey, StreamId, Q1} = gb_trees:take_smallest(Q),
            case maps:find(StreamId, Streams) of
                {ok, #stream{send_buffer = <<>>, pending_end_stream = true,
                             state = SState}}
                  when SState =:= open; SState =:= half_closed_remote ->
                    Io = h2_frame:encode_iodata(h2_frame:data(StreamId, <<>>, true)),
                    Commit = {empty_end, StreamId},
                    flush_send_queue(N - 1, Bytes + 9, [Io | IoAcc],
                                     [Commit | Commits], ConnWindow, Q1, Seq, OrigState);
                {ok, #stream{send_buffer = <<>>, state = SState}}
                  when SState =:= open; SState =:= half_closed_remote ->
                    Commit = {drained_empty, StreamId},
                    flush_send_queue(N - 1, Bytes, IoAcc,
                                     [Commit | Commits], ConnWindow, Q1, Seq, OrigState);
                {ok, #stream{send_buffer = Buffer, window_size = StreamWindow,
                             pending_end_stream = PendingEnd,
                             state = StreamState}}
                  when StreamState =:= open; StreamState =:= half_closed_remote ->
                    Available = min(ConnWindow, StreamWindow),
                    Room = ?MAX_COALESCED_BODY_BYTES - Bytes,
                    ToSend = min(min(Available, Room), byte_size(Buffer)),
                    case ToSend =< 0 of
                        true ->
                            %% Blocked on stream window: keep queued for its WINDOW_UPDATE.
                            Seq1 = Seq + 1,
                            Q2 = gb_trees:enter(Seq1, StreamId, Q1),
                            Commit = {requeue, StreamId, Seq1},
                            flush_send_queue(N - 1, Bytes, IoAcc, [Commit | Commits],
                                             ConnWindow, Q2, Seq1, OrigState);
                        false ->
                            <<SendData:ToSend/binary, Remaining/binary>> = Buffer,
                            IsEnd = PendingEnd andalso Remaining == <<>>,
                            Io = data_frames(StreamId, SendData, MaxFrameSize, IsEnd),
                            NewConnWindow = ConnWindow - ToSend,
                            NewStreamWindow = StreamWindow - ToSend,
                            StillPending = Remaining =/= <<>>,
                            NewStreamState = case IsEnd of
                                true  -> after_local_end(StreamState);
                                false -> StreamState
                            end,
                            NeedsCast = StillPending
                                        andalso NewConnWindow > 0
                                        andalso NewStreamWindow > 0
                                        andalso NewStreamState =/= closed,
                            {Q2, Seq2, NewKey} = case StillPending
                                                      andalso NewStreamState =/= closed of
                                true ->
                                    S1 = Seq + 1,
                                    {gb_trees:enter(S1, StreamId, Q1), S1, S1};
                                false ->
                                    {Q1, Seq, undefined}
                            end,
                            Commit = {chunk, StreamId, ToSend, Remaining, IsEnd,
                                      NewKey, NeedsCast},
                            flush_send_queue(N - 1, Bytes + ToSend, [Io | IoAcc],
                                             [Commit | Commits], NewConnWindow,
                                             Q2, Seq2, OrigState)
                    end;
                _ ->
                    flush_send_queue(N - 1, Bytes, IoAcc, Commits,
                                     ConnWindow, Q1, Seq, OrigState)
            end
    end.

commit_flush_batch([], Commits, ConnWindow, Q, Seq, OrigState) ->
    State0 = OrigState#state{conn_window_size = ConnWindow,
                             send_queue = Q,
                             send_queue_seq = Seq},
    apply_flush_commits(lists:reverse(Commits), State0);
commit_flush_batch(IoAcc, Commits, ConnWindow, Q, Seq, OrigState) ->
    BatchIo = case IoAcc of
        [Single] -> Single;
        _        -> lists:reverse(IoAcc)
    end,
    case sock_send(OrigState, BatchIo) of
        {error, Reason} ->
            %% Transport write failed: do NOT commit staged stream transitions,
            %% closures, or waiter `ok' replies. Fail all parked blocking
            %% callers with `{error, Reason}' and propagate the failure so the
            %% connection terminates cleanly.
            {error, Reason, fail_all_send_waiters(Reason, OrigState)};
        ok ->
            State0 = OrigState#state{conn_window_size = ConnWindow,
                                     send_queue = Q,
                                     send_queue_seq = Seq},
            apply_flush_commits(lists:reverse(Commits), State0)
    end.

%% Two-phase commit after a successful coalesced DATA write:
%%   Phase 1 (`apply_data_commits/4'): purely commit EVERY staged DATA
%%     transition, window decrement, queue update, drained blocking-waiter
%%     `ok' reply, and stream closure (no socket I/O — cannot fail).
%%   Phase 2 (`flush_deferred_trailers/2'): emit deferred trailer HEADERS in
%%     commit order. If any trailer write fails, fail ONLY the remaining
%%     unsatisfied waiters (every waiter whose DATA already wrote was settled
%%     once in Phase 1) and propagate `{error, Reason, State}'.
apply_flush_commits(Commits, State) ->
    {State1, TrailerSidsRev, CastSidsRev} = apply_data_commits(Commits, State, [], []),
    case flush_deferred_trailers(lists:reverse(TrailerSidsRev), State1) of
        {ok, State2} ->
            lists:foreach(fun(Sid) ->
                gen_statem:cast(self(), {flush_stream, Sid})
            end, lists:reverse(CastSidsRev)),
            {ok, State2};
        {error, Reason, StateErr} ->
            {error, Reason, fail_all_send_waiters(Reason, StateErr)}
    end.

apply_data_commits([], State, TrailerSids, CastSids) ->
    {State, TrailerSids, CastSids};
apply_data_commits([Entry | Rest], State, TrailerSids, CastSids) ->
    {State1, TrailerSids1, CastSids1} =
        apply_data_commit(Entry, State, TrailerSids, CastSids),
    apply_data_commits(Rest, State1, TrailerSids1, CastSids1).

apply_data_commit({requeue, StreamId, NewKey}, #state{streams = Streams} = State,
                  TrailerSids, CastSids) ->
    case maps:find(StreamId, Streams) of
        {ok, Stream} ->
            State1 = State#state{
                streams = maps:put(StreamId, Stream#stream{send_queue_key = NewKey}, Streams)
            },
            {State1, TrailerSids, CastSids};
        error ->
            {State, TrailerSids, CastSids}
    end;
apply_data_commit({empty_end, StreamId}, #state{streams = Streams} = State,
                  TrailerSids, CastSids) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = SState, pending_trailers = Trailers} = Stream} ->
            NewStreamState = after_local_end(SState),
            Stream1 = Stream#stream{
                pending_end_stream = false,
                send_queue_key = undefined,
                state = NewStreamState
            },
            State1 = put_stream(StreamId, Stream1, State),
            State2 = release_send_waiters_if_drained(StreamId, State1),
            case NewStreamState =:= closed andalso SState =:= half_closed_remote of
                true ->
                    {close_stream(StreamId, end_stream, State2), TrailerSids, CastSids};
                false ->
                    TrailerSids1 = maybe_add_trailer_sid(StreamId, Trailers, TrailerSids),
                    {State2, TrailerSids1, CastSids}
            end;
        error ->
            {State, TrailerSids, CastSids}
    end;
apply_data_commit({drained_empty, StreamId}, #state{streams = Streams} = State,
                  TrailerSids, CastSids) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{pending_trailers = Trailers} = Stream} ->
            State1 = State#state{
                streams = maps:put(StreamId, Stream#stream{send_queue_key = undefined}, Streams)
            },
            State2 = release_send_waiters_if_drained(StreamId, State1),
            TrailerSids1 = maybe_add_trailer_sid(StreamId, Trailers, TrailerSids),
            {State2, TrailerSids1, CastSids};
        error ->
            {State, TrailerSids, CastSids}
    end;
apply_data_commit({chunk, StreamId, ToSend, Remaining, IsEnd, NewKey, NeedsCast},
                  #state{streams = Streams} = State, TrailerSids, CastSids) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState, window_size = StreamWindow,
                     pending_end_stream = PendingEnd,
                     pending_trailers = Trailers} = Stream} ->
            StillPending = Remaining =/= <<>>,
            NewStreamState = case IsEnd of
                true  -> after_local_end(StreamState);
                false -> StreamState
            end,
            Stream1 = Stream#stream{
                send_buffer = Remaining,
                window_size = StreamWindow - ToSend,
                pending_end_stream = PendingEnd andalso StillPending,
                send_queue_key = NewKey,
                state = NewStreamState
            },
            State1 = case NewStreamState =/= StreamState of
                true  -> put_stream(StreamId, Stream1, State);
                false -> State#state{streams = maps:put(StreamId, Stream1, Streams)}
            end,
            CastSids1 = case NeedsCast of
                true  -> [StreamId | CastSids];
                false -> CastSids
            end,
            case StillPending of
                true ->
                    {State1, TrailerSids, CastSids1};
                false ->
                    State2 = release_send_waiters_if_drained(StreamId, State1),
                    case NewStreamState =:= closed
                         andalso StreamState =:= half_closed_remote of
                        true ->
                            {close_stream(StreamId, end_stream, State2),
                             TrailerSids, CastSids1};
                        false ->
                            TrailerSids1 = maybe_add_trailer_sid(StreamId, Trailers, TrailerSids),
                            {State2, TrailerSids1, CastSids1}
                    end
            end;
        error ->
            {State, TrailerSids, CastSids}
    end.

maybe_add_trailer_sid(_StreamId, undefined, Acc) -> Acc;
maybe_add_trailer_sid(StreamId, _Trailers, Acc)  -> [StreamId | Acc].

flush_deferred_trailers([], State) ->
    {ok, State};
flush_deferred_trailers([StreamId | Rest], State) ->
    case maybe_flush_pending_trailers(StreamId, State) of
        {ok, State1} ->
            flush_deferred_trailers(Rest, State1);
        {error, _Reason, _State1} = Err ->
            Err
    end.

%% Send one flow-control-ready coalesced batch of DATA frames from the stream's
%% send_buffer (bounded by ?MAX_COALESCED_BODY_BYTES). If more remains and the
%% windows have room, self-cast `{flush_stream, StreamId}' so the gen_statem
%% yields between batches; if blocked on a window, keep the stream queued in
%% send_queue. Returns:
%%   {ok, NewState, NeedsPostDrain} - sent (or nothing to send); NeedsPostDrain
%%                                    is true only when send_waiters or
%%                                    pending_trailers exist and buffer drained
%%   {error, Reason, NewState}      - transport error, caller decides shutdown
flush_stream_one_chunk(StreamId, #state{streams = Streams,
                                         conn_window_size = ConnWindow,
                                         peer_max_frame_size = MaxFrameSize} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{send_buffer = <<>>, pending_end_stream = true,
                     state = SState} = Stream}
          when SState =:= open; SState =:= half_closed_remote ->
            %% Empty body with END_STREAM still needs an empty DATA frame
            %% on the wire to half-close the stream peer-side.
            case emit_end_stream_data(StreamId, Stream, State) of
                {ok, State1} ->
                    NeedsPost = Stream#stream.send_waiters =/= []
                                orelse Stream#stream.pending_trailers =/= undefined,
                    {ok, State1, NeedsPost};
                {error, _Reason, _State1} = Err ->
                    Err
            end;
        {ok, #stream{state = SState, send_buffer = <<>>, send_waiters = Waiters,
                     pending_trailers = Trailers,
                     send_queue_key = Key} = Stream}
          when SState =:= open; SState =:= half_closed_remote ->
            State1 = case Key of
                undefined -> State;
                _ ->
                    {Stream1, State0} = dequeue_send(Stream, State),
                    State0#state{streams = maps:put(StreamId, Stream1, Streams)}
            end,
            {ok, State1, Waiters =/= [] orelse Trailers =/= undefined};
        {ok, #stream{send_buffer = Buffer, window_size = StreamWindow,
                     pending_end_stream = PendingEnd, state = StreamState,
                     send_waiters = Waiters,
                     pending_trailers = Trailers} = Stream}
          when StreamState =:= open; StreamState =:= half_closed_remote ->
            Available = min(ConnWindow, StreamWindow),
            %% Stage the whole flow-control-ready batch (bounded by the coalesce
            %% cap) and write it in one go, chunked to MaxFrameSize frames.
            ToSend = min(min(Available, ?MAX_COALESCED_BODY_BYTES), byte_size(Buffer)),
            case ToSend =< 0 of
                true ->
                    %% Blocked on connection or stream window: ensure queued.
                    {ok, enqueue_send(StreamId, Stream, State), false};
                false ->
                    <<SendData:ToSend/binary, Remaining/binary>> = Buffer,
                    IsEnd = PendingEnd andalso Remaining == <<>>,
                    IoData = data_frames(StreamId, SendData, MaxFrameSize, IsEnd),
                    case sock_send(State, IoData) of
                        {error, Reason} ->
                            {error, Reason, State};
                        ok ->
                            NewStreamState = case IsEnd of
                                true  -> after_local_end(StreamState);
                                false -> StreamState
                            end,
                            NewConnWindow = ConnWindow - ToSend,
                            NewStreamWindow = StreamWindow - ToSend,
                            StillPending = Remaining =/= <<>>,
                            Stream1 = Stream#stream{
                                send_buffer = Remaining,
                                window_size = NewStreamWindow,
                                pending_end_stream = PendingEnd andalso StillPending,
                                state = NewStreamState
                            },
                            State0 = case StillPending andalso NewStreamState =/= closed of
                                true ->
                                    enqueue_send(StreamId, Stream1, State);
                                false ->
                                    {Stream2, StateA} = dequeue_send(Stream1, State),
                                    case NewStreamState =/= StreamState of
                                        true  -> put_stream(StreamId, Stream2, StateA);
                                        false -> StateA#state{streams = maps:put(StreamId, Stream2, Streams)}
                                    end
                            end,
                            State1 = State0#state{conn_window_size = NewConnWindow},
                            State2 = case NewStreamState =:= closed
                                         andalso StreamState =:= half_closed_remote of
                                true  -> close_stream(StreamId, end_stream, State1);
                                false -> State1
                            end,
                            case StillPending
                                 andalso NewConnWindow > 0
                                 andalso NewStreamWindow > 0
                                 andalso NewStreamState =/= closed of
                                true ->
                                    gen_statem:cast(self(),
                                                    {flush_stream, StreamId}),
                                    {ok, State2, false};
                                false ->
                                    NeedsPost = (not StillPending)
                                                andalso (Waiters =/= []
                                                         orelse Trailers =/= undefined),
                                    {ok, State2, NeedsPost}
                            end
                    end
            end;
        {ok, #stream{send_queue_key = Key} = Stream} when Key =/= undefined ->
            %% Stream is closed or half_closed_local: drop any stale queue entry
            %% and emit nothing (RFC 9113 §5.1 / §6.4).
            {Stream1, State0} = dequeue_send(Stream, State),
            {ok, State0#state{streams = maps:put(StreamId, Stream1, Streams)}, false};
        {ok, _} ->
            {ok, State, false};
        error ->
            {ok, State, false}
    end.

%% Emit an empty DATA frame with END_STREAM=1 to half-close the stream on
%% the wire. Used when send_data was called with empty payload + EndStream.
emit_end_stream_data(StreamId, #stream{state = StreamState} = Stream, State) ->
    Frame = h2_frame:data(StreamId, <<>>, true),
    case send_frame(Frame, State) of
        {error, Reason} ->
            {error, Reason, State};
        ok ->
            NewStreamState = after_local_end(StreamState),
            {Stream0, State0} = dequeue_send(Stream, State),
            Stream1 = Stream0#stream{pending_end_stream = false,
                                     state = NewStreamState},
            State1 = put_stream(StreamId, Stream1, State0),
            State2 = case NewStreamState =:= closed
                         andalso StreamState =:= half_closed_remote of
                true  -> close_stream(StreamId, end_stream, State1);
                false -> State1
            end,
            {ok, State2}
    end.

%% ============================================================================
%% Internal: Frame Sending
%% ============================================================================

send_preface(State) ->
    %% Send connection preface (tolerate peer-close mid-send)
    _ = sock_send(State, ?H2_PREFACE),
    send_settings_frame(State).

%% The connection window can only grow through a stream-0 WINDOW_UPDATE
%% (RFC 9113 §6.9.2), so a connection_window_size above the 65535 default is
%% granted in one frame right after our SETTINGS.
grow_conn_window(#state{recv_conn_window_size = Window,
                        recv_conn_window_target = Target} = State) when Target > Window ->
    %% Best-effort like send_settings_frame/1.
    _ = send_frame(h2_frame:window_update(0, Target - Window), State),
    State#state{recv_conn_window_size = Target};
grow_conn_window(State) ->
    State.

send_settings_frame(#state{local_settings = Settings, pending_settings = Pending} = State) ->
    Frame = h2_frame:settings(settings_to_list(Settings)),
    %% Best-effort like the preface above: if the peer has already closed,
    %% the imminent {tcp_closed,_} / {ssl_closed,_} will tear us down and
    %% reply {error, _} to any wait_connected callers.
    _ = send_frame(Frame, State),
    State#state{pending_settings = Pending ++ [Settings]}.

%% Extension settings kept under their raw 16-bit id go out unchanged, same
%% rule as h2_settings:encode/1. Unknown atoms are skipped.
settings_to_list(Settings) ->
    maps:fold(fun(Key, Value, Acc) when is_integer(Key), Key >= 0, Key =< 16#ffff ->
                      [{Key, h2_settings:encode_value(Value)} | Acc];
                 (Key, Value, Acc) ->
                      case h2_settings:setting_id(Key) of
                          undefined -> Acc;
                          Id -> [{Id, h2_settings:encode_value(Value)} | Acc]
                      end
              end, [], Settings).

%% Returns ok | {error, Reason}. Callers must handle errors so that
%% an in-flight gen_statem:call cannot reply ok to the user after the
%% socket has died.
send_frame(Frame, State) ->
    %% iodata: DATA payloads are sent without an extra body copy.
    sock_send(State, h2_frame:encode_iodata(Frame)).

%% Single socket-write choke point. Every frame and coalesced batch goes through
%% here, so one Transport:send maps to one socket write (and the test traces this
%% to count writes). Returns ok | {error, Reason} from the transport.
sock_send(#state{socket = Socket, transport = Transport}, IoData) ->
    Transport:send(Socket, IoData).

%% RFC 9113 §6.8: "Endpoints MUST NOT increase the value they send in the
%% last stream identifier", so a later GOAWAY (an error during a graceful
%% drain) is clamped to the previous one.
send_goaway_frame(LastStreamId0, ErrorCode, #state{goaway_last_id = Prev} = State) ->
    LastStreamId = case Prev of
        undefined -> LastStreamId0;
        _ -> min(Prev, LastStreamId0)
    end,
    Frame = h2_frame:goaway(LastStreamId, ErrorCode, <<>>),
    _ = sock_send(State, h2_frame:encode_iodata(Frame)),
    State#state{goaway_sent = true, goaway_error = ErrorCode,
                goaway_last_id = LastStreamId}.

send_rst_stream(StreamId, ErrorCode, State) ->
    Frame = h2_frame:rst_stream(StreamId, ErrorCode),
    _ = sock_send(State, h2_frame:encode_iodata(Frame)),
    ok.

%% Send an RST_STREAM caused by peer misbehaviour and count it against the
%% MadeYouReset budget (CVE-2025-8671). Returns the updated State; enforcement
%% happens centrally in process_frames/2 via over_sent_rst_budget/1. Use this
%% for every reset we emit for a protocol/flow-control error, but NOT for an
%% application-initiated h2:cancel (that is the caller's own doing, not abuse).
sent_rst(StreamId, ErrorCode, #state{sent_rst_flood = {Bucket, Count}} = State) ->
    _ = send_rst_stream(StreamId, ErrorCode, State),
    Now = erlang:monotonic_time(second),
    NewBC = case Bucket =:= Now of
        true  -> {Bucket, Count + 1};
        false -> {Now, 1}
    end,
    State#state{sent_rst_flood = NewBC}.

%% Reset a stream because of what the peer sent (RFC 9113 §5.4.2). A stream
%% that is still live is reported to its handler (or the owner) as
%% `stream_reset' and closed: sending RST_STREAM closes it (§5.1), and a
%% handler that is not told keeps waiting on a dead stream. An unknown or
%% already closed stream only gets the RST_STREAM. The reset counts against
%% the MadeYouReset budget either way.
reset_stream(StreamId, ErrorCode, #state{streams = Streams} = State) ->
    case maps:find(StreamId, Streams) of
        {ok, #stream{state = StreamState}} when StreamState =/= closed ->
            State1 = dispatch_stream_event(
                       StreamId, {stream_reset, StreamId, ErrorCode}, State),
            close_stream(StreamId, rst_sent, sent_rst(StreamId, ErrorCode, State1));
        _ ->
            sent_rst(StreamId, ErrorCode, State)
    end.

%% True once we have sent more than the per-second cap of peer-triggered
%% resets in the current second.
over_sent_rst_budget(#state{sent_rst_flood = {Bucket, Count}}) ->
    Count > ?SENT_RST_FLOOD_LIMIT_PER_SEC
        andalso Bucket =:= erlang:monotonic_time(second).

%% ============================================================================
%% Internal: Utilities
%% ============================================================================

set_active(gen_tcp, Socket, Active) ->
    inet:setopts(Socket, [{active, Active}]);
set_active(ssl, Socket, Active) ->
    ssl:setopts(Socket, [{active, Active}]).

rearm_after_data(#state{socket_active = once, transport = Transport,
                        socket = Socket}) ->
    set_active(Transport, Socket, once);
rearm_after_data(#state{socket_active = N}) when is_integer(N) ->
    ok.

handle_socket_passive(#state{transport = Transport, socket = Socket,
                             socket_active = Active} = State) ->
    case set_active(Transport, Socket, Active) of
        ok ->
            {keep_state, State};
        {error, Reason} ->
            stop_and_notify_waiters({shutdown, {socket_error, Reason}}, State)
    end.

shutdown_write(gen_tcp, Socket) ->
    gen_tcp:shutdown(Socket, write);
shutdown_write(ssl, Socket) ->
    ssl:shutdown(Socket, write).

%% In the server role, ssl:close/1 sends close_notify, then waits up to 5 s
%% for a silent peer to close TCP. The connection reads nothing more, so
%% shutdown/2 sends close_notify and closes both directions, and close/1 then
%% returns without waiting. gen_tcp:close/1 does not block.
close_socket(gen_tcp, Socket) ->
    _ = gen_tcp:close(Socket),
    ok;
close_socket(ssl, Socket) ->
    _ = ssl:shutdown(Socket, read_write),
    _ = ssl:close(Socket),
    ok.

%% Stop the gen_statem with Reason, replying {error, Reason} to any waiters
%% that called wait_connected before we reached the connected state.
stop_and_notify_waiters(Reason, #state{waiters = []} = State) ->
    {stop, Reason, State};
stop_and_notify_waiters(Reason, #state{waiters = Waiters} = State) ->
    Replies = [{reply, From, {error, peel_reason(Reason)}} || From <- Waiters],
    {stop_and_reply, Reason, Replies, State#state{waiters = []}}.

%% Reply `ok` to any queued wait_connected callers and fire the owner
%% notification. Called inline when a frame causes the transition to
%% `connected` so the reply isn't lost if the very next frame in the same
%% buffer triggers a connection error before gen_statem enters the state.
notify_connected(#state{connected_notified = true} = State) ->
    State;
notify_connected(#state{waiters = Waiters, settings_timer = Timer} = State) ->
    ok = cancel_timer(Timer),
    notify_owner({h2, self(), connected}, State),
    [gen_statem:reply(From, ok) || From <- Waiters],
    State#state{waiters = [], settings_timer = undefined, connected_notified = true}.

%% Strip nested `{shutdown, _}' wrappers so callers see the underlying
%% cause; `{shutdown, {shutdown, X}}' shouldn't escape to the API layer.
peel_reason({shutdown, R}) -> peel_reason(R);
peel_reason(R) -> R.

%% Cancel a timer and ensure any already-delivered {timeout, Ref, _}
%% message is flushed from the mailbox so it cannot match a future
%% timer that happens to reuse the same field name.
cancel_timer(undefined) -> ok;
cancel_timer(Ref) ->
    case erlang:cancel_timer(Ref, [{async, false}, {info, false}]) of
        _ -> ok
    end,
    receive
        {timeout, Ref, _} -> ok
    after 0 -> ok
    end.

%% Move owner liveness tracking to NewOwner: drop the monitor init/1 or an
%% earlier hand-off took, and monitor the new owner.
swap_owner_monitor(NewOwner, #state{owner_monitor = OldRef} = State) ->
    _ = erlang:demonitor(OldRef, [flush]),
    NewRef = erlang:monitor(process, NewOwner),
    State#state{owner = NewOwner, owner_monitor = NewRef}.

%% Mirror of h2:is_ssl_socket/1. Two copies for now because both modules
%% need it during their own init paths and neither exposes it publicly;
%% keep them in sync if you change one.
is_ssl_socket(Socket) when is_tuple(Socket) ->
    element(1, Socket) =:= sslsocket;
is_ssl_socket(_) ->
    false.

notify_owner(Msg, #state{owner = Owner}) ->
    Owner ! Msg,
    ok.

%% Deliver Event to every distinct registered stream handler (and any
%% connection-level default_stream_handler). Used on connection-wide teardown
%% (GOAWAY / closed) so a per-stream bidi process or embedder router is told
%% its connection is going away even though it does not own the connection.
%% The owner is excluded — it is notified separately, exactly once.
notify_all_handlers(Event, #state{streams = Streams, owner = Owner,
                                  default_stream_handler = DefaultHandler}) ->
    Pids0 = case is_pid(DefaultHandler) andalso DefaultHandler =/= Owner of
        true  -> #{DefaultHandler => true};
        false -> #{}
    end,
    Pids = maps:fold(fun(_Id, #stream{handler = Pid}, Acc)
                           when is_pid(Pid), Pid =/= Owner ->
                             Acc#{Pid => true};
                        (_Id, _Stream, Acc) ->
                             Acc
                     end, Pids0, Streams),
    _ = [Pid ! {h2, self(), Event} || Pid <- maps:keys(Pids)],
    ok.

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

%% Parse a flattened iolist of DATA frames back into [{Payload, EndStream}].
parse_data_frames(<<>>) ->
    [];
parse_data_frames(<<Len:24, 0:8, Flags:8, _R:1, _Sid:31,
                    Payload:Len/binary, Rest/binary>>) ->
    [{Payload, (Flags band 1) =:= 1} | parse_data_frames(Rest)].

data_frames_test_() ->
    Max = 16384,
    Body = binary:copy(<<"x">>, 100 * 1024),
    Frames = parse_data_frames(iolist_to_binary(data_frames(1, Body, Max, true))),
    Sizes = [byte_size(P) || {P, _} <- Frames],
    Ends  = [E || {_, E} <- Frames],
    %% Exact multiple of Max: N full frames, END_STREAM on the last only.
    Body2 = binary:copy(<<"y">>, 2 * Max),
    Frames2 = parse_data_frames(iolist_to_binary(data_frames(3, Body2, Max, true))),
    [%% 100 KiB / 16 KiB -> 7 DATA frames.
     ?_assertEqual(7, length(Frames)),
     %% Only the final frame carries END_STREAM.
     ?_assertEqual([false, false, false, false, false, false, true], Ends),
     %% Chunked to Max, last frame is the 4 KiB remainder.
     ?_assertEqual([Max, Max, Max, Max, Max, Max, 100 * 1024 - 6 * Max], Sizes),
     %% Reassembles to the original body.
     ?_assertEqual(Body, iolist_to_binary([P || {P, _} <- Frames])),
     %% Empty body without END_STREAM -> no frames.
     ?_assertEqual([], data_frames(1, <<>>, Max, false)),
     %% Empty body with END_STREAM -> a single empty END_STREAM frame.
     ?_assertEqual([{<<>>, true}],
                   parse_data_frames(iolist_to_binary(
                       data_frames(1, <<>>, Max, true)))),
     %% Exact multiple: two full frames, END_STREAM on the second.
     ?_assertEqual([Max, Max], [byte_size(P) || {P, _} <- Frames2]),
     ?_assertEqual([false, true], [E || {_, E} <- Frames2])].

%% Extension settings kept under a raw 16-bit id (e.g. SETTINGS_WT_ENABLED,
%% 0x2b67) go on the wire; ids past 16 bits and unknown atoms do not.
settings_to_list_test_() ->
    L = settings_to_list(#{16#2b67 => 1, enable_push => 0,
                           16#10000 => 1, not_a_setting => 1}),
    [?_assert(lists:member({16#2b67, 1}, L)),
     ?_assert(lists:member({?SETTINGS_ENABLE_PUSH, 0}, L)),
     ?_assertEqual(2, length(L))].

%% When a deferred trailer write fails during batched post-drain commit,
%% apply_flush_commits/2 must propagate `{error, closed, _}' and fail any
%% remaining parked send_waiters on other streams rather than swallowing it.
deferred_trailer_write_failure_propagates_test() ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(LS),
    {ok, Client} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}]),
    {ok, Sock} = gen_tcp:accept(LS, 5000),
    ok = gen_tcp:close(Sock),
    ok = gen_tcp:close(Client),
    ok = gen_tcp:close(LS),
    WaiterTag = make_ref(),
    OtherFrom = {self(), WaiterTag},
    S1 = #stream{id = 1, state = open, window_size = 65535, recv_window_size = 65535,
                 send_buffer = <<>>, pending_end_stream = false,
                 pending_trailers = [{<<"grpc-status">>, <<"0">>}]},
    S3 = #stream{id = 3, state = open, window_size = 0, recv_window_size = 65535,
                 send_buffer = <<"blocked">>, send_waiters = [{OtherFrom, undefined}]},
    State = #state{
        mode = server,
        socket = Sock,
        transport = gen_tcp,
        owner = self(),
        local_settings = h2_settings:default(),
        peer_settings = h2_settings:default(),
        encode_context = h2_hpack:new_context(),
        decode_context = h2_hpack:new_context(),
        streams = #{1 => S1, 3 => S3},
        active_stream_count = 2,
        peer_active_stream_count = 2,
        conn_window_size = 65535,
        recv_conn_window_size = 65535
    },
    ?assertMatch({error, closed, _},
                 apply_flush_commits([{drained_empty, 1}], State)),
    %% The parked waiter on stream 3 must have received `{error, closed}'.
    ?assertEqual({error, closed},
                 receive {WaiterTag, R} -> R after 1000 -> error(waiter_not_failed) end).

%% Invariant check for the bounded FIFO send_queue: every queued entry maps to
%% a distinct live stream with matching send_queue_key, and vice versa.
assert_send_queue_invariant(#state{send_queue = Q, streams = Streams,
                                   active_stream_count = AC}) ->
    Entries = gb_trees:to_list(Q),
    Ids = [Id || {_K, Id} <- Entries],
    ?assert(gb_trees:size(Q) =< AC),
    ?assertEqual(length(Ids), length(lists:usort(Ids))),
    lists:foreach(fun({K, Id}) ->
        #stream{state = S, send_queue_key = Key} = maps:get(Id, Streams),
        ?assert(S =:= open orelse S =:= half_closed_remote),
        ?assertEqual(K, Key)
    end, Entries),
    maps:foreach(fun(Id, #stream{send_queue_key = Key}) ->
        case Key of
            undefined -> ok;
            K -> ?assertEqual({value, Id}, gb_trees:lookup(K, Q))
        end
    end, Streams).

send_queue_primitives_invariant_test() ->
    S0 = #state{
        mode = server,
        socket = undefined,
        transport = gen_tcp,
        owner = self(),
        local_settings = h2_settings:default(),
        peer_settings = h2_settings:default(),
        encode_context = h2_hpack:new_context(),
        decode_context = h2_hpack:new_context(),
        streams = #{},
        conn_window_size = 0,
        recv_conn_window_size = 65535
    },
    Mk = fun(Id) -> #stream{id = Id, state = open, window_size = 65535,
                            recv_window_size = 65535, send_buffer = <<"x">>} end,
    S1 = put_stream(1, Mk(1), S0),
    S2 = put_stream(3, Mk(3), S1),
    S3 = put_stream(5, Mk(5), S2),
    %% Enqueue 1, 3, 5, plus duplicate enqueue of 3 (must keep FIFO order & no dup).
    Q1 = enqueue_send(1, maps:get(1, S3#state.streams), S3),
    Q2 = enqueue_send(3, maps:get(3, Q1#state.streams), Q1),
    Q3 = enqueue_send(5, maps:get(5, Q2#state.streams), Q2),
    Q4 = enqueue_send(3, (maps:get(3, Q3#state.streams))#stream{send_buffer = <<"xy">>}, Q3),
    assert_send_queue_invariant(Q4),
    ?assertEqual([1, 3, 5], gb_trees:values(Q4#state.send_queue)),
    %% Closing stream 3 immediately removes it from send_queue.
    Q5 = close_stream(3, rst, Q4),
    assert_send_queue_invariant(Q5),
    ?assertEqual([1, 5], gb_trees:values(Q5#state.send_queue)),
    %% Explicit dequeue of stream 1 leaves only [5].
    {S1d, Q6a} = dequeue_send(maps:get(1, Q5#state.streams), Q5),
    Q6 = Q6a#state{streams = maps:put(1, S1d, Q6a#state.streams)},
    assert_send_queue_invariant(Q6),
    ?assertEqual([5], gb_trees:values(Q6#state.send_queue)),
    %% Closing stream 5 empties send_queue completely.
    Q7 = close_stream(5, end_stream, Q6),
    assert_send_queue_invariant(Q7),
    ?assertEqual([], gb_trees:values(Q7#state.send_queue)).

%% Verify exact wire-byte accounting for DATA frame chunking and HEADERS/CONTINUATION
%% blocks used by response batch budgeting (?GATHER_MAX_BYTES).
batch_wire_bytes_accounting_test_() ->
    DataChecks =
        [?_assertEqual(
             iolist_size(data_frames(1, binary:copy(<<$a>>, Size), Mfs, End)),
             data_frames_wire_bytes(Size, Mfs))
         || Size <- [1, 100, 16383, 16384, 16385, 32740, 32741, 32768, 50000, 65535, 102400],
            Mfs <- [16384, 32768],
            End <- [false, true]],
    HdrChecks =
        [begin
             HB = binary:copy(<<$h>>, Size),
             {Io, WireBytes} = end_stream_header_block_iodata(3, HB, Mfs),
             ?_assertEqual(iolist_size(Io), WireBytes)
         end
         || Size <- [1, 128, 16383, 16384, 16385, 32768, 40000],
            Mfs <- [16384, 32768]],
    [?_assertEqual(0, data_frames_wire_bytes(0, 16384))] ++ DataChecks ++ HdrChecks.

%% Build a minimal server #state{} backed by h2_fault_transport for
%% deterministic multi-write failure-path tests (SETTINGS ACK ok -> DATA fail,
%% DATA ok -> deferred trailer fail, batch fail -> fallback reply).
fault_test_state(FaultSock, ConnWindow) ->
    #state{
        mode = server,
        socket = FaultSock,
        transport = h2_fault_transport,
        owner = self(),
        local_settings = h2_settings:default(),
        peer_settings = h2_settings:default(),
        encode_context = h2_hpack:new_context(),
        decode_context = h2_hpack:new_context(),
        streams = #{},
        conn_window_size = ConnWindow,
        recv_conn_window_size = 65535,
        preface_received = true,
        settings_acked = true
    }.

drain_tag_replies(Tag) ->
    drain_tag_replies(Tag, []).

drain_tag_replies(Tag, Acc) ->
    receive
        {Tag, Reply} -> drain_tag_replies(Tag, [Reply | Acc])
    after 20 ->
        lists:reverse(Acc)
    end.

%% Distinguish (a) SETTINGS ACK failing before flush_send_buffers from
%% (b) SETTINGS ACK succeeding followed by buffered DATA flush failing.
%% In both cases parked waiters are settled with `{error, closed}' exactly once
%% (zero duplicate replies, timers cancelled) and the connection stops.
settings_ack_ok_then_buffered_data_write_fails_test() ->
    %% (a) Write #1 (SETTINGS ACK) succeeds; write #2 (buffered DATA) fails.
    FaultSock = h2_fault_transport:start([ok, {error, closed}]),
    try
        Tag1 = make_ref(),
        Tag3 = make_ref(),
        T1 = erlang:start_timer(5000, self(), send_timeout),
        T3 = erlang:start_timer(5000, self(), send_timeout),
        S0 = fault_test_state(FaultSock, 65535),
        St1 = #stream{id = 1, state = half_closed_remote, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"after-settings">>,
                      pending_end_stream = true, response_seen_final = true,
                      send_waiters = [{{self(), Tag1}, T1}]},
        St3 = #stream{id = 3, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"s3">>,
                      pending_end_stream = false, response_seen_final = true,
                      send_waiters = [{{self(), Tag3}, T3}]},
        S1 = enqueue_send(1, St1, put_stream(1, St1, S0)),
        S2 = enqueue_send(3, St3, put_stream(3, St3, S1)),
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     handle_frame(connected, h2_frame:settings([{4, 65535 * 2}]), S2)),
        Writes = h2_fault_transport:writes(FaultSock),
        ?assertEqual(2, length(Writes)),
        [W1, W2] = Writes,
        %% Write #1: SETTINGS ACK (len=0, type=4, flags=1, sid=0).
        ?assertEqual(<<0:24, ?SETTINGS:8, ?FLAG_ACK:8, 0:1, 0:31>>, W1),
        %% Write #2: buffered DATA for stream 1 (and stream 3 in batch).
        <<_Len:24, ?DATA:8, _Flags:8, 0:1, 1:31, "after-settings", _/binary>> = W2,
        %% Both parked waiters settled exactly once with {error, closed}, timers cancelled.
        ?assertEqual([{error, closed}], drain_tag_replies(Tag1)),
        ?assertEqual([{error, closed}], drain_tag_replies(Tag3)),
        ?assertEqual(false, erlang:read_timer(T1)),
        ?assertEqual(false, erlang:read_timer(T3))
    after
        h2_fault_transport:stop(FaultSock)
    end,
    %% (b) Write #1 (SETTINGS ACK) itself fails before reaching flush_send_buffers.
    FaultSock2 = h2_fault_transport:start([{error, closed}]),
    try
        TagA = make_ref(),
        TA = erlang:start_timer(5000, self(), send_timeout),
        SA0 = fault_test_state(FaultSock2, 65535),
        StA = #stream{id = 1, state = half_closed_remote, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"x">>,
                      pending_end_stream = true, response_seen_final = true,
                      send_waiters = [{{self(), TagA}, TA}]},
        SA1 = enqueue_send(1, StA, put_stream(1, StA, SA0)),
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     handle_frame(connected, h2_frame:settings([{4, 65535 * 2}]), SA1)),
        ?assertEqual(1, length(h2_fault_transport:writes(FaultSock2))),
        ?assertEqual([{error, closed}], drain_tag_replies(TagA)),
        ?assertEqual(false, erlang:read_timer(TA))
    after
        h2_fault_transport:stop(FaultSock2)
    end.

%% Successful buffered DATA write followed by failed deferred trailer HEADERS
%% write on BOTH the connection-level WINDOW_UPDATE batch path and the
%% stream-level WINDOW_UPDATE single-stream path:
%%   - The drained stream's blocking waiter (whose DATA DID write) gets `ok'
%%     EXACTLY ONCE (never double-replied when the trailer write fails).
%%   - Any still-parked waiter on another stream gets `{error, closed}' ONCE.
%%   - The connection stops cleanly with `{shutdown, {send_failed, closed}}'.
data_write_ok_then_deferred_trailer_write_fails_test() ->
    lists:foreach(fun(WuStreamId) ->
        FaultSock = h2_fault_transport:start([ok, {error, closed}]),
        try
            Tag1 = make_ref(),
            Tag3 = make_ref(),
            T1 = erlang:start_timer(5000, self(), send_timeout),
            T3 = erlang:start_timer(5000, self(), send_timeout),
            {ConnWin, S1Win} = case WuStreamId of
                0 -> {0, 65535};
                1 -> {65535, 0}
            end,
            S0 = fault_test_state(FaultSock, ConnWin),
            St1 = #stream{id = 1, state = half_closed_remote, window_size = S1Win,
                          recv_window_size = 65535, send_buffer = <<"body">>,
                          pending_end_stream = false, response_seen_final = true,
                          pending_trailers = [{<<"grpc-status">>, <<"0">>}],
                          send_waiters = [{{self(), Tag1}, T1}]},
            St3 = #stream{id = 3, state = open, window_size = 0,
                          recv_window_size = 65535, send_buffer = <<"parked">>,
                          pending_end_stream = false, response_seen_final = true,
                          send_waiters = [{{self(), Tag3}, T3}]},
            S1 = enqueue_send(1, St1, put_stream(1, St1, S0)),
            S2 = enqueue_send(3, St3, put_stream(3, St3, S1)),
            ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                         handle_frame(connected, h2_frame:window_update(WuStreamId, 65535), S2)),
            Writes = h2_fault_transport:writes(FaultSock),
            ?assertEqual(2, length(Writes)),
            [W1, W2] = Writes,
            %% Write #1: stream 1 DATA frame without END_STREAM.
            ?assertEqual(<<4:24, ?DATA:8, 0:8, 0:1, 1:31, "body">>, W1),
            %% Write #2: stream 1 trailer HEADERS frame with END_STREAM | END_HEADERS.
            <<_Len:24, ?HEADERS:8, Flags:8, 0:1, 1:31, _/binary>> = W2,
            ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, Flags),
            %% Waiter 1 (DATA written ok) received `ok' once and NO duplicate error.
            ?assertEqual([ok], drain_tag_replies(Tag1)),
            %% Waiter 3 (unsent) received `{error, closed}' once.
            ?assertEqual([{error, closed}], drain_tag_replies(Tag3)),
            ?assertEqual(false, erlang:read_timer(T1)),
            ?assertEqual(false, erlang:read_timer(T3))
        after
            h2_fault_transport:stop(FaultSock)
        end
    end, [0, 1]).

%% Failed response batch followed by a fallback-requiring respond/5 call:
%% the pending batch caller AND the fallback caller both get `{error, closed}'
%% exactly once (never `need_fallback'), with only one transport write attempt.
failed_response_batch_followed_by_fallback_test() ->
    FaultSock = h2_fault_transport:start([{error, closed}]),
    try
        S0 = fault_test_state(FaultSock, 65535 * 4),
        St1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, request_method = <<"GET">>},
        St3 = #stream{id = 3, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, request_method = <<"GET">>},
        S1 = put_stream(3, St3, put_stream(1, St1, S0)),
        From1 = {self(), make_ref()},
        From3 = {self(), make_ref()},
        %% Stage S1 into out_batch (does not write yet).
        {keep_state, S2} = handle_respond(From1, 1, 200, [], <<"ok1">>, S1),
        ?assertEqual(1, S2#state.out_batch_count),
        ?assertEqual([], h2_fault_transport:writes(FaultSock)),
        %% Follow with an oversized header block (> peer_max_frame_size) on S3
        %% (triggers need_fallback + flush of S1's failing batch).
        BigHdr = [{<<"x-big">>, binary:copy(<<$h>>, 30000)}],
        {stop_and_reply, {shutdown, {send_failed, closed}}, Replies, _S3} =
            handle_respond(From3, 3, 200, BigHdr, <<"body">>, S2),
        ?assertEqual([{reply, From1, {error, closed}},
                      {reply, From3, {error, closed}}], Replies),
        ?assertEqual(1, length(h2_fault_transport:writes(FaultSock)))
    after
        h2_fault_transport:stop(FaultSock),
        receive flush_out_batch -> ok after 0 -> ok end
    end.

%% Issue 2(a): Two fully drained streams in ONE successful DATA batch (under
%% both SETTINGS window growth and connection-level WINDOW_UPDATE), followed by
%% the first stream's deferred trailer write failing. BOTH drained DATA waiters
%% MUST settle `ok' exactly once (neither may receive `{error, closed}').
two_drained_streams_first_trailer_fails_test() ->
    lists:foreach(fun(Trigger) ->
        Outcomes = case Trigger of
            settings -> [ok, ok, {error, closed}];
            conn_wu  -> [ok, {error, closed}]
        end,
        FaultSock = h2_fault_transport:start(Outcomes),
        try
            Tag1 = make_ref(), Tag3 = make_ref(),
            T1 = erlang:start_timer(5000, self(), send_timeout),
            T3 = erlang:start_timer(5000, self(), send_timeout),
            {ConnWin, StreamWin, Frame} = case Trigger of
                settings -> {65535, 0, h2_frame:settings([{4, 65535 * 2}])};
                conn_wu  -> {0, 65535, h2_frame:window_update(0, 65535)}
            end,
            S0 = fault_test_state(FaultSock, ConnWin),
            St1 = #stream{id = 1, state = half_closed_remote, window_size = StreamWin,
                          recv_window_size = 65535, send_buffer = <<"d1">>,
                          pending_end_stream = false, response_seen_final = true,
                          pending_trailers = [{<<"grpc-status">>, <<"0">>}],
                          send_waiters = [{{self(), Tag1}, T1}]},
            St3 = #stream{id = 3, state = half_closed_remote, window_size = StreamWin,
                          recv_window_size = 65535, send_buffer = <<"d3">>,
                          pending_end_stream = true, response_seen_final = true,
                          send_waiters = [{{self(), Tag3}, T3}]},
            S1 = enqueue_send(1, St1, put_stream(1, St1, S0)),
            S2 = enqueue_send(3, St3, put_stream(3, St3, S1)),
            ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                         handle_frame(connected, Frame, S2)),
            Writes = h2_fault_transport:writes(FaultSock),
            {DataWrite, TrWrite} = case Trigger of
                settings ->
                    [AckW, DW, TW] = Writes,
                    ?assertEqual(<<0:24, ?SETTINGS:8, ?FLAG_ACK:8, 0:1, 0:31>>, AckW),
                    {DW, TW};
                conn_wu ->
                    [DW, TW] = Writes,
                    {DW, TW}
            end,
            %% One coalesced DATA batch carrying stream 1 DATA + stream 3 DATA(FIN).
            ?assertEqual(<<2:24, ?DATA:8, 0:8, 0:1, 1:31, "d1",
                           2:24, ?DATA:8, ?FLAG_END_STREAM:8, 0:1, 3:31, "d3">>,
                         DataWrite),
            %% Next write attempted: stream 1 trailer HEADERS(END_STREAM|END_HEADERS).
            <<_Len:24, ?HEADERS:8, TFlags:8, 0:1, 1:31, _/binary>> = TrWrite,
            ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, TFlags),
            %% BOTH drained DATA waiters settled `ok' exactly once.
            ?assertEqual([ok], drain_tag_replies(Tag1)),
            ?assertEqual([ok], drain_tag_replies(Tag3)),
            ?assertEqual(false, erlang:read_timer(T1)),
            ?assertEqual(false, erlang:read_timer(T3))
        after
            h2_fault_transport:stop(FaultSock)
        end
    end, [settings, conn_wu]).

%% Issue 2(b): Two fully drained streams + a third partially buffered stream
%% in one successful DATA batch followed by stream 1's trailer failure.
%% Streams 1 & 3 settle `ok' once; stream 5 (still buffered) fails once.
two_drained_plus_third_partial_stream_trailer_fails_test() ->
    FaultSock = h2_fault_transport:start([ok, {error, closed}]),
    try
        Tag1 = make_ref(), Tag3 = make_ref(), Tag5 = make_ref(),
        T1 = erlang:start_timer(5000, self(), send_timeout),
        T3 = erlang:start_timer(5000, self(), send_timeout),
        T5 = erlang:start_timer(5000, self(), send_timeout),
        S0 = fault_test_state(FaultSock, 0),
        St1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, send_buffer = <<"d1">>,
                      pending_end_stream = false, response_seen_final = true,
                      pending_trailers = [{<<"grpc-status">>, <<"0">>}],
                      send_waiters = [{{self(), Tag1}, T1}]},
        St3 = #stream{id = 3, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, send_buffer = <<"d3">>,
                      pending_end_stream = true, response_seen_final = true,
                      send_waiters = [{{self(), Tag3}, T3}]},
        St5 = #stream{id = 5, state = open, window_size = 4,
                      recv_window_size = 65535, send_buffer = <<"abcdefgh">>,
                      pending_end_stream = true, response_seen_final = true,
                      send_waiters = [{{self(), Tag5}, T5}]},
        S1 = enqueue_send(1, St1, put_stream(1, St1, S0)),
        S2 = enqueue_send(3, St3, put_stream(3, St3, S1)),
        S3 = enqueue_send(5, St5, put_stream(5, St5, S2)),
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     handle_frame(connected, h2_frame:window_update(0, 65535), S3)),
        [DataWrite, TrWrite] = h2_fault_transport:writes(FaultSock),
        ?assertEqual(<<2:24, ?DATA:8, 0:8, 0:1, 1:31, "d1",
                       2:24, ?DATA:8, ?FLAG_END_STREAM:8, 0:1, 3:31, "d3",
                       4:24, ?DATA:8, 0:8, 0:1, 5:31, "abcd">>,
                     DataWrite),
        <<_Len:24, ?HEADERS:8, TFlags:8, 0:1, 1:31, _/binary>> = TrWrite,
        ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, TFlags),
        ?assertEqual([ok], drain_tag_replies(Tag1)),
        ?assertEqual([ok], drain_tag_replies(Tag3)),
        ?assertEqual([{error, closed}], drain_tag_replies(Tag5)),
        ?assertEqual(false, erlang:read_timer(T1)),
        ?assertEqual(false, erlang:read_timer(T3)),
        ?assertEqual(false, erlang:read_timer(T5))
    after
        h2_fault_transport:stop(FaultSock)
    end.

%% Issue 2(c): Reversed stream enqueue order ([3, 1]) where stream 3 has
%% deferred trailers that fail after the shared DATA batch succeeds.
reversed_stream_order_drained_and_trailer_fails_test() ->
    FaultSock = h2_fault_transport:start([ok, {error, closed}]),
    try
        Tag1 = make_ref(), Tag3 = make_ref(),
        T1 = erlang:start_timer(5000, self(), send_timeout),
        T3 = erlang:start_timer(5000, self(), send_timeout),
        S0 = fault_test_state(FaultSock, 0),
        St3 = #stream{id = 3, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, send_buffer = <<"s3">>,
                      pending_end_stream = false, response_seen_final = true,
                      pending_trailers = [{<<"x-ord">>, <<"first">>}],
                      send_waiters = [{{self(), Tag3}, T3}]},
        St1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, send_buffer = <<"s1">>,
                      pending_end_stream = true, response_seen_final = true,
                      send_waiters = [{{self(), Tag1}, T1}]},
        S1 = enqueue_send(3, St3, put_stream(3, St3, S0)),
        S2 = enqueue_send(1, St1, put_stream(1, St1, S1)),
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     handle_frame(connected, h2_frame:window_update(0, 65535), S2)),
        [DataWrite, TrWrite] = h2_fault_transport:writes(FaultSock),
        ?assertEqual(<<2:24, ?DATA:8, 0:8, 0:1, 3:31, "s3",
                       2:24, ?DATA:8, ?FLAG_END_STREAM:8, 0:1, 1:31, "s1">>,
                     DataWrite),
        <<_Len:24, ?HEADERS:8, TFlags:8, 0:1, 3:31, _/binary>> = TrWrite,
        ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, TFlags),
        ?assertEqual([ok], drain_tag_replies(Tag3)),
        ?assertEqual([ok], drain_tag_replies(Tag1)),
        ?assertEqual(false, erlang:read_timer(T3)),
        ?assertEqual(false, erlang:read_timer(T1))
    after
        h2_fault_transport:stop(FaultSock)
    end.

%% Issue 2(d): Multiple deferred trailers where the first trailer succeeds and
%% the second trailer fails; verifies HPACK ordering, exact wire frames, and
%% per-waiter settlement (drained streams ok, still-blocked stream fails).
multiple_deferred_trailers_later_trailer_fails_test() ->
    FaultSock = h2_fault_transport:start([ok, ok, {error, closed}]),
    try
        Tag1 = make_ref(), Tag3 = make_ref(), Tag5 = make_ref(),
        T1 = erlang:start_timer(5000, self(), send_timeout),
        T3 = erlang:start_timer(5000, self(), send_timeout),
        T5 = erlang:start_timer(5000, self(), send_timeout),
        S0 = fault_test_state(FaultSock, 0),
        St1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, send_buffer = <<"a1">>,
                      pending_end_stream = false, response_seen_final = true,
                      pending_trailers = [{<<"x-tr">>, <<"one">>}],
                      send_waiters = [{{self(), Tag1}, T1}]},
        St3 = #stream{id = 3, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, send_buffer = <<"a3">>,
                      pending_end_stream = false, response_seen_final = true,
                      pending_trailers = [{<<"x-tr">>, <<"two">>}],
                      send_waiters = [{{self(), Tag3}, T3}]},
        St5 = #stream{id = 5, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"blocked">>,
                      pending_end_stream = true, response_seen_final = true,
                      send_waiters = [{{self(), Tag5}, T5}]},
        S1 = enqueue_send(1, St1, put_stream(1, St1, S0)),
        S2 = enqueue_send(3, St3, put_stream(3, St3, S1)),
        S3 = enqueue_send(5, St5, put_stream(5, St5, S2)),
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     handle_frame(connected, h2_frame:window_update(0, 65535), S3)),
        [DataWrite, Tr1Write, Tr3Write] = h2_fault_transport:writes(FaultSock),
        ?assertEqual(<<2:24, ?DATA:8, 0:8, 0:1, 1:31, "a1",
                       2:24, ?DATA:8, 0:8, 0:1, 3:31, "a3">>,
                     DataWrite),
        <<L1:24, ?HEADERS:8, F1:8, 0:1, 1:31, HB1:L1/binary>> = Tr1Write,
        <<L3:24, ?HEADERS:8, F3:8, 0:1, 3:31, HB3:L3/binary>> = Tr3Write,
        ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, F1),
        ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, F3),
        %% Decode both trailer blocks in order with one HPACK decoder.
        Dec0 = h2_hpack:new_context(),
        {ok, H1, Dec1} = h2_hpack:decode(HB1, Dec0),
        {ok, H3, _Dec2} = h2_hpack:decode(HB3, Dec1),
        ?assertEqual([{<<"x-tr">>, <<"one">>}], H1),
        ?assertEqual([{<<"x-tr">>, <<"two">>}], H3),
        ?assertEqual([ok], drain_tag_replies(Tag1)),
        ?assertEqual([ok], drain_tag_replies(Tag3)),
        ?assertEqual([{error, closed}], drain_tag_replies(Tag5)),
        ?assertEqual(false, erlang:read_timer(T1)),
        ?assertEqual(false, erlang:read_timer(T3)),
        ?assertEqual(false, erlang:read_timer(T5))
    after
        h2_fault_transport:stop(FaultSock)
    end.

%% Issue 2(e): Successful multi-stream DATA batch + multiple deferred trailers
%% on BOTH connection-level WINDOW_UPDATE and SETTINGS window growth paths.
settings_and_conn_wu_multi_trailer_healthy_test() ->
    lists:foreach(fun(Trigger) ->
        FaultSock = h2_fault_transport:start([]),
        try
            Tag1 = make_ref(), Tag3 = make_ref(), Tag5 = make_ref(),
            T1 = erlang:start_timer(5000, self(), send_timeout),
            T3 = erlang:start_timer(5000, self(), send_timeout),
            T5 = erlang:start_timer(5000, self(), send_timeout),
            {ConnWin, StreamWin, Frame} = case Trigger of
                settings -> {65535, 0, h2_frame:settings([{4, 65535 * 2}])};
                conn_wu  -> {0, 65535, h2_frame:window_update(0, 65535)}
            end,
            S0 = fault_test_state(FaultSock, ConnWin),
            St1 = #stream{id = 1, state = half_closed_remote, window_size = StreamWin,
                          recv_window_size = 65535, send_buffer = <<"d1">>,
                          pending_end_stream = false, response_seen_final = true,
                          pending_trailers = [{<<"x-s">>, <<"1">>}],
                          send_waiters = [{{self(), Tag1}, T1}]},
            St3 = #stream{id = 3, state = half_closed_remote, window_size = StreamWin,
                          recv_window_size = 65535, send_buffer = <<"d3">>,
                          pending_end_stream = false, response_seen_final = true,
                          pending_trailers = [{<<"x-s">>, <<"3">>}],
                          send_waiters = [{{self(), Tag3}, T3}]},
            St5 = #stream{id = 5, state = half_closed_remote, window_size = StreamWin,
                          recv_window_size = 65535, send_buffer = <<"d5">>,
                          pending_end_stream = true, response_seen_final = true,
                          send_waiters = [{{self(), Tag5}, T5}]},
            S1 = enqueue_send(1, St1, put_stream(1, St1, S0)),
            S2 = enqueue_send(3, St3, put_stream(3, St3, S1)),
            S3 = enqueue_send(5, St5, put_stream(5, St5, S2)),
            {ok, connected, SOut} = handle_frame(connected, Frame, S3),
            Writes = h2_fault_transport:writes(FaultSock),
            {DataWrite, Tr1Write, Tr3Write} = case Trigger of
                settings ->
                    [AckW, DW, TW1, TW3] = Writes,
                    ?assertEqual(<<0:24, ?SETTINGS:8, ?FLAG_ACK:8, 0:1, 0:31>>, AckW),
                    {DW, TW1, TW3};
                conn_wu ->
                    [DW, TW1, TW3] = Writes,
                    {DW, TW1, TW3}
            end,
            ?assertEqual(<<2:24, ?DATA:8, 0:8, 0:1, 1:31, "d1",
                           2:24, ?DATA:8, 0:8, 0:1, 3:31, "d3",
                           2:24, ?DATA:8, ?FLAG_END_STREAM:8, 0:1, 5:31, "d5">>,
                         DataWrite),
            <<L1:24, ?HEADERS:8, F1:8, 0:1, 1:31, HB1:L1/binary>> = Tr1Write,
            <<L3:24, ?HEADERS:8, F3:8, 0:1, 3:31, HB3:L3/binary>> = Tr3Write,
            ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, F1),
            ?assertEqual(?FLAG_END_STREAM bor ?FLAG_END_HEADERS, F3),
            Dec0 = h2_hpack:new_context(),
            {ok, H1, Dec1} = h2_hpack:decode(HB1, Dec0),
            {ok, H3, _} = h2_hpack:decode(HB3, Dec1),
            ?assertEqual([{<<"x-s">>, <<"1">>}], H1),
            ?assertEqual([{<<"x-s">>, <<"3">>}], H3),
            ?assertEqual([ok], drain_tag_replies(Tag1)),
            ?assertEqual([ok], drain_tag_replies(Tag3)),
            ?assertEqual([ok], drain_tag_replies(Tag5)),
            assert_send_queue_invariant(SOut),
            ?assertEqual([], gb_trees:values(SOut#state.send_queue)),
            ?assertEqual(0, SOut#state.active_stream_count),
            ?assertEqual(0, SOut#state.peer_active_stream_count)
        after
            h2_fault_transport:stop(FaultSock)
        end
    end, [settings, conn_wu]).

%% Handler-crash recovery: checked RST_STREAM(INTERNAL_ERROR) write for both
%% reset branches (incomplete final response AND pre-headers with
%% peer_max_header_list_size = 0 preventing 500). Covers:
%%   - Transport failures (`timeout` and `closed`): stops connection via
%%     send_failed/3, replies `{error, Reason}` to caller, settles unrelated
%%     infinity-blocking waiter (and any waiter on the crashed stream) once with
%%     `{error, Reason}`, never increments MadeYouReset `sent_rst_flood`.
%%   - Successful controls (`ok`): closes crashed stream, decrements active
%%     counts, keeps unrelated parked waiter intact, does not increment
%%     `sent_rst_flood`.
handler_crash_rst_write_failure_and_success_test() ->
    ExpectedRst = <<4:24, ?RST_STREAM:8, 0:8, 0:1, 1:31, 2:32>>,
    Branches = [incomplete_response, max_header_list_zero],
    MkState = fun(FaultSock, Branch, Tag1, T1, Tag3) ->
        S0 = fault_test_state(FaultSock, 65535),
        S0a = case Branch of
            incomplete_response -> S0;
            max_header_list_zero -> S0#state{peer_max_header_list_size = 0}
        end,
        St1 = case Branch of
            incomplete_response ->
                #stream{id = 1, state = half_closed_remote, window_size = 0,
                        recv_window_size = 65535, send_buffer = <<"partial">>,
                        pending_end_stream = false, response_seen_final = true,
                        send_waiters = [{{self(), Tag1}, T1}]};
            max_header_list_zero ->
                #stream{id = 1, state = half_closed_remote, window_size = 65535,
                        recv_window_size = 65535, response_seen_final = false,
                        request_method = <<"GET">>}
        end,
        %% Unrelated stream 3 with an infinity-blocking send_data waiter.
        St3 = #stream{id = 3, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"unrelated">>,
                      pending_end_stream = false, response_seen_final = true,
                      send_waiters = [{{self(), Tag3}, undefined}]},
        S1 = case Branch of
            incomplete_response -> enqueue_send(1, St1, put_stream(1, St1, S0a));
            max_header_list_zero -> put_stream(1, St1, S0a)
        end,
        enqueue_send(3, St3, put_stream(3, St3, S1))
    end,

    %% (a) Failure cases: `{error, timeout}` and `{error, closed}` on both branches.
    lists:foreach(fun({Branch, Reason}) ->
        FaultSock = h2_fault_transport:start([{error, Reason}]),
        try
            Tag1 = make_ref(), Tag3 = make_ref(),
            T1 = erlang:start_timer(5000, self(), send_timeout),
            State = MkState(FaultSock, Branch, Tag1, T1, Tag3),
            From = {self(), make_ref()},
            {stop_and_reply, {shutdown, {send_failed, Reason}}, Replies, SOut} =
                handle_handler_crash(From, 1, State),
            ?assertEqual([{reply, From, {error, Reason}}], Replies),
            ?assertEqual([ExpectedRst], h2_fault_transport:writes(FaultSock)),
            %% Unrelated infinity-blocking waiter settled exactly once.
            ?assertEqual([{error, Reason}], drain_tag_replies(Tag3)),
            %% Crashed stream's waiter (if present) settled exactly once, timer cancelled.
            case Branch of
                incomplete_response ->
                    ?assertEqual([{error, Reason}], drain_tag_replies(Tag1)),
                    ?assertEqual(false, erlang:read_timer(T1));
                max_header_list_zero ->
                    _ = cancel_timer(T1),
                    ?assertEqual([], drain_tag_replies(Tag1))
            end,
            %% Handler crashes MUST NOT count against MadeYouReset peer-abuse budget.
            ?assertEqual({0, 0}, SOut#state.sent_rst_flood)
        after
            h2_fault_transport:stop(FaultSock)
        end
    end, [{B, R} || B <- Branches, R <- [timeout, closed]]),

    %% (b) Successful controls: RST_STREAM write returns `ok` on both branches.
    lists:foreach(fun(Branch) ->
        FaultSock = h2_fault_transport:start([ok]),
        try
            Tag1 = make_ref(), Tag3 = make_ref(),
            T1 = erlang:start_timer(5000, self(), send_timeout),
            State = MkState(FaultSock, Branch, Tag1, T1, Tag3),
            From = {self(), make_ref()},
            {keep_state, SOut, Replies} = handle_handler_crash(From, 1, State),
            ?assertEqual([{reply, From, ok}], Replies),
            ?assertEqual([ExpectedRst], h2_fault_transport:writes(FaultSock)),
            %% Stream 1 closed, concurrency slot released (2 -> 1), send_queue bounded.
            ?assertMatch(#stream{state = closed, closed_reason = rst},
                         maps:get(1, SOut#state.streams)),
            ?assertEqual(1, SOut#state.active_stream_count),
            ?assertEqual(1, SOut#state.peer_active_stream_count),
            assert_send_queue_invariant(SOut),
            ?assertEqual([3], gb_trees:values(SOut#state.send_queue)),
            %% Stream 1 waiter (if present) got stream_reset once; stream 3 still parked.
            case Branch of
                incomplete_response ->
                    ?assertEqual([{error, stream_reset}], drain_tag_replies(Tag1)),
                    ?assertEqual(false, erlang:read_timer(T1));
                max_header_list_zero ->
                    _ = cancel_timer(T1),
                    ?assertEqual([], drain_tag_replies(Tag1))
            end,
            ?assertEqual([], drain_tag_replies(Tag3)),
            ?assertEqual({0, 0}, SOut#state.sent_rst_flood)
        after
            h2_fault_transport:stop(FaultSock)
        end
    end, Branches).

%% Helper to build a connected loopback socket pair for TCP or TLS unit tests.
test_socket_pair(gen_tcp) ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}]),
    {ok, Port} = inet:port(LS),
    {ok, Client} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}], 5000),
    {ok, Server} = gen_tcp:accept(LS, 5000),
    Cleanup = fun() ->
        _ = gen_tcp:close(Server),
        _ = gen_tcp:close(Client),
        _ = gen_tcp:close(LS),
        ok
    end,
    {Client, Server, Cleanup};
test_socket_pair(ssl) ->
    {ok, _} = application:ensure_all_started(ssl),
    Dir = filename:join("/tmp", "h2_conn_closing_test_" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    Cert = filename:join(Dir, "cert.pem"),
    Key = filename:join(Dir, "key.pem"),
    case filelib:is_regular(Cert) of
        true -> ok;
        false ->
            _ = os:cmd(lists:flatten(io_lib:format(
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s -days 1 "
                "-nodes -subj '/CN=localhost' 2>/dev/null", [Key, Cert]))),
            ok
    end,
    {ok, LS} = ssl:listen(0, [binary, {active, false}, {reuseaddr, true},
                              {certfile, Cert}, {keyfile, Key},
                              {alpn_preferred_protocols, [<<"h2">>]}]),
    {ok, {_, Port}} = ssl:sockname(LS),
    Self = self(),
    spawn_link(fun() ->
        {ok, TS} = ssl:transport_accept(LS, 5000),
        {ok, S} = ssl:handshake(TS, 5000),
        ok = ssl:controlling_process(S, Self),
        Self ! {tls_srv, S}
    end),
    {ok, Client} = ssl:connect("127.0.0.1", Port,
                               [binary, {active, false}, {verify, verify_none},
                                {alpn_advertised_protocols, [<<"h2">>]}], 5000),
    Server = receive {tls_srv, S} -> S after 5000 -> error(no_tls_server) end,
    Cleanup = fun() ->
        _ = ssl:close(Server),
        _ = ssl:close(Client),
        _ = ssl:close(LS),
        ok
    end,
    {Client, Server, Cleanup}.

test_closing_state(Transport, Socket, Waiters) ->
    #state{
        mode = server,
        socket = Socket,
        transport = Transport,
        owner = self(),
        local_settings = h2_settings:default(),
        peer_settings = h2_settings:default(),
        encode_context = h2_hpack:new_context(),
        decode_context = h2_hpack:new_context(),
        streams = #{},
        conn_window_size = 65535,
        recv_conn_window_size = 65535,
        goaway_sent = true,
        goaway_error = enhance_your_calm,
        waiters = Waiters
    }.

%% When set_active/2 returns {error, _} in closing(enter, ...) or
%% closing(info, {tcp|ssl, Socket, _Data}, ...), h2_connection must stop
%% immediately instead of parking for ?CLOSE_TIMEOUT_MS (5000 ms).
%% When the socket is still open, closing(enter, ...) must still half-close
%% and arm close_timer so GOAWAY is flushed cleanly (RFC 9113 §4.2, §5.4).
closing_set_active_error_and_open_control_test() ->
    lists:foreach(fun(Transport) ->
        DataTag = case Transport of
            gen_tcp -> tcp;
            ssl -> ssl
        end,
        %% (a) Closed socket: closing(enter, ...) stops immediately without timer
        %%     (both with no waiters and with a wait_connected waiter).
        {Client1, Server1, Cleanup1} = test_socket_pair(Transport),
        try
            ok = Transport:close(Client1),
            ok = Transport:close(Server1),
            SNoWait = test_closing_state(Transport, Server1, []),
            {stop, {shutdown, closed}, SOut1} =
                closing(enter, connected, SNoWait),
            ?assertEqual(undefined, SOut1#state.close_timer),
            ?assertEqual([], SOut1#state.waiters),

            From = {self(), make_ref()},
            SWithWait = test_closing_state(Transport, Server1, [From]),
            {stop_and_reply, {shutdown, closed},
             [{reply, From, {error, enhance_your_calm}}], SOut2} =
                closing(enter, connected, SWithWait),
            ?assertEqual(undefined, SOut2#state.close_timer),
            ?assertEqual([], SOut2#state.waiters),

            %% (b) Closed socket in closing(info, {tcp|ssl, Socket, _Data}, ...):
            %%     stops immediately instead of keeping state until close_timeout.
            ?assertMatch({stop, {shutdown, closed}, _},
                         closing(info, {DataTag, Server1, <<"trailing">>}, SNoWait))
        after
            Cleanup1()
        end,

        %% (c) Open socket control: closing(enter, ...) half-closes, arms
        %%     close_timer, replies to waiters, and keeps state to drain.
        {Client2, Server2, Cleanup2} = test_socket_pair(Transport),
        try
            From2 = {self(), make_ref()},
            SOpen = test_closing_state(Transport, Server2, [From2]),
            {keep_state, SOpenOut, [{reply, From2, {error, enhance_your_calm}}]} =
                closing(enter, connected, SOpen),
            ?assert(is_reference(SOpenOut#state.close_timer)),
            ?assertEqual([], SOpenOut#state.waiters),
            ok = cancel_timer(SOpenOut#state.close_timer),
            %% Keep Client2 alive until after closing(enter, ...) ran.
            _ = Client2
        after
            Cleanup2()
        end
    end, [gen_tcp, ssl]),

    %% (d) TLS peer closes after passive delivery before closing(enter, ...):
    %%     exact OTP 29 scenario where server socket was never locally closed,
    %%     yet peer close makes ssl:shutdown(write) + ssl:setopts return {error, closed}.
    {Client3, Server3, Cleanup3} = test_socket_pair(ssl),
    try
        ok = ssl:setopts(Server3, [{active, once}]),
        ok = ssl:send(Client3, <<"ping">>),
        receive {ssl, Server3, <<"ping">>} -> ok after 5000 -> error(no_ping) end,
        ok = ssl:send(Server3, h2_frame:encode(h2_frame:goaway(0, enhance_your_calm, <<>>))),
        {ok, _} = ssl:recv(Client3, 17, 5000),
        ok = ssl:close(Client3),
        timer:sleep(50),
        S3 = test_closing_state(ssl, Server3, []),
        {stop, {shutdown, closed}, S3Out} = closing(enter, connected, S3),
        ?assertEqual(undefined, S3Out#state.close_timer)
    after
        Cleanup3()
    end.

%% When process_frames_1/2 hits {more, _} and set_active/2 fails on a dead
%% socket while a wait_connected caller is parked, the waiter is replied to
%% cleanly with {error, {socket_error, Reason}}.
process_frames_set_active_error_notifies_waiters_test() ->
    {Client, Server, Cleanup} = test_socket_pair(gen_tcp),
    try
        ok = gen_tcp:close(Client),
        ok = gen_tcp:close(Server),
        From = {self(), make_ref()},
        S0 = (test_closing_state(gen_tcp, Server, [From]))#state{
            mode = client,
            buffer = <<0, 0, 1>>,
            goaway_sent = false,
            goaway_error = undefined
        },
        {stop_and_reply, {shutdown, {socket_error, Reason}},
         [{reply, From, {error, {socket_error, Reason}}}], SOut} =
            process_frames_1(settings, S0),
        ?assertEqual([], SOut#state.waiters),
        %% Without waiters, returns plain {stop, ...}.
        ?assertMatch({stop, {shutdown, {socket_error, _}}, _},
                     process_frames_1(settings, S0#state{waiters = []}))
    after
        Cleanup()
    end.

%% White-box tests for consume_async out_batch fault handling, byte-budget
%% flush overflow, and preface/closing no-op gating.
consume_async_out_batch_fault_and_states_test() ->
    %% (a) flush_out_batch fails with ONLY consume_async in batch (no replies):
    %%     must return plain {stop, ...} (not {stop_and_reply, ..., [], _}) and
    %%     settle parked blocking waiters once.
    FaultSock = h2_fault_transport:start([{error, closed}]),
    try
        Tag3 = make_ref(),
        T3 = erlang:start_timer(5000, self(), send_timeout),
        S0 = fault_test_state(FaultSock, 65535),
        St1 = #stream{id = 1, state = open, flow_control = manual,
                      window_size = 65535, recv_window_size = 32767,
                      unacked = 32768},
        St3 = #stream{id = 3, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"parked">>,
                      response_seen_final = true,
                      send_waiters = [{{self(), Tag3}, T3}]},
        S1 = enqueue_send(3, St3, put_stream(3, St3, put_stream(1, St1, S0))),
        {keep_state, S2} = connected(cast, {consume_async, 1, 32768}, S1),
        ?assertEqual(1, S2#state.out_batch_count),
        ?assertEqual(?WINDOW_UPDATE_WIRE_BYTES, S2#state.out_batch_bytes),
        ?assertEqual([], S2#state.out_batch_replies),
        %% Drain the scheduled flush_out_batch message we posted to self().
        receive flush_out_batch -> ok after 100 -> error(no_flush_msg) end,
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     connected(info, flush_out_batch, S2)),
        ?assertEqual([{error, closed}], drain_tag_replies(Tag3)),
        ?assertEqual(false, erlang:read_timer(T3))
    after
        h2_fault_transport:stop(FaultSock)
    end,

    %% (b) flush_out_batch_before_event on a non-call event (cast) with ONLY
    %%     consume_async in batch also returns plain {stop, ...}.
    FaultSock2 = h2_fault_transport:start([{error, timeout}]),
    try
        SB0 = fault_test_state(FaultSock2, 65535),
        StB1 = #stream{id = 1, state = open, flow_control = manual,
                       window_size = 65535, recv_window_size = 32767,
                       unacked = 32768},
        SB1 = put_stream(1, StB1, SB0),
        {keep_state, SB2} = connected(cast, {consume_async, 1, 32768}, SB1),
        receive flush_out_batch -> ok after 100 -> error(no_flush_msg) end,
        ?assertMatch({stop, {shutdown, {send_failed, timeout}}, _},
                     connected(cast, {cancel_stream_async, 1, ?CANCEL}, SB2))
    after
        h2_fault_transport:stop(FaultSock2)
    end,

    %% (c) Byte-budget overflow: staged out_batch near ?GATHER_MAX_BYTES flushes
    %%     first before staging the 13-byte WINDOW_UPDATE.
    FaultSock3 = h2_fault_transport:start([ok, ok]),
    try
        FromC = {self(), make_ref()},
        SC0 = (fault_test_state(FaultSock3, 65535))#state{
            out_batch_io = [<<"prior">>],
            out_batch_bytes = ?GATHER_MAX_BYTES - 5,
            out_batch_count = 1,
            out_batch_replies = [{reply, FromC, ok}],
            out_flush_scheduled = true
        },
        StC1 = #stream{id = 1, state = open, flow_control = manual,
                       window_size = 65535, recv_window_size = 32767,
                       unacked = 32768},
        SC1 = put_stream(1, StC1, SC0),
        {keep_state, SC2, [{reply, FromC, ok}]} =
            connected(cast, {consume_async, 1, 32768}, SC1),
        ?assertEqual(1, SC2#state.out_batch_count),
        ?assertEqual(?WINDOW_UPDATE_WIRE_BYTES, SC2#state.out_batch_bytes),
        ?assertEqual([<<"prior">>], h2_fault_transport:writes(FaultSock3)),
        {keep_state, SC3, []} = connected(info, flush_out_batch, SC2),
        ?assertEqual(0, SC3#state.out_batch_count),
        ExpectedWu = h2_frame:encode(h2_frame:window_update(1, 32768)),
        ?assertEqual([<<"prior">>, ExpectedWu], h2_fault_transport:writes(FaultSock3))
    after
        h2_fault_transport:stop(FaultSock3)
    end,

    %% (d) preface and closing states ignore both async casts with zero writes.
    FaultSock4 = h2_fault_transport:start([]),
    try
        SD0 = fault_test_state(FaultSock4, 65535),
        StD1 = #stream{id = 1, state = open, flow_control = manual,
                       window_size = 65535, recv_window_size = 32767,
                       unacked = 32768},
        SD1 = put_stream(1, StD1, SD0),
        ?assertMatch({keep_state, _}, preface(cast, {consume_async, 1, 32768}, SD1)),
        ?assertMatch({keep_state, _}, preface(cast, {cancel_stream_async, 1, ?CANCEL}, SD1)),
        ?assertMatch({keep_state, _}, closing(cast, {consume_async, 1, 32768}, SD1)),
        ?assertMatch({keep_state, _}, closing(cast, {cancel_stream_async, 1, ?CANCEL}, SD1)),
        ?assertEqual([], h2_fault_transport:writes(FaultSock4))
    after
        h2_fault_transport:stop(FaultSock4)
    end.

%% White-box tests for cancel_stream_async transport failure vs success.
cancel_stream_async_fault_and_success_test() ->
    ExpectedRst = h2_frame:encode(h2_frame:rst_stream(1, ?CANCEL)),
    MkState = fun(FaultSock, Tag1, T1, Tag3) ->
        S0 = fault_test_state(FaultSock, 65535),
        St1 = #stream{id = 1, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"partial">>,
                      response_seen_final = true,
                      send_waiters = [{{self(), Tag1}, T1}]},
        St3 = #stream{id = 3, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"unrelated">>,
                      response_seen_final = true,
                      send_waiters = [{{self(), Tag3}, undefined}]},
        enqueue_send(3, St3, put_stream(3, St3,
            enqueue_send(1, St1, put_stream(1, St1, S0))))
    end,

    %% (a) Transport write failure stops cleanly and settles all parked waiters once.
    lists:foreach(fun(Reason) ->
        FaultSock = h2_fault_transport:start([{error, Reason}]),
        try
            Tag1 = make_ref(), Tag3 = make_ref(),
            T1 = erlang:start_timer(5000, self(), send_timeout),
            State = MkState(FaultSock, Tag1, T1, Tag3),
            {stop, {shutdown, {send_failed, Reason}}, SOut} =
                connected(cast, {cancel_stream_async, 1, ?CANCEL}, State),
            ?assertEqual([ExpectedRst], h2_fault_transport:writes(FaultSock)),
            ?assertEqual([{error, Reason}], drain_tag_replies(Tag1)),
            ?assertEqual([{error, Reason}], drain_tag_replies(Tag3)),
            ?assertEqual(false, erlang:read_timer(T1)),
            ?assertEqual({0, 0}, SOut#state.sent_rst_flood)
        after
            h2_fault_transport:stop(FaultSock)
        end
    end, [timeout, closed]),

    %% (b) Success closes stream 1, frees slot & send_queue, settles stream 1
    %%     waiter with stream_reset, leaves stream 3 parked, zero flood bump.
    FaultSockOk = h2_fault_transport:start([ok]),
    try
        Tag1 = make_ref(), Tag3 = make_ref(),
        T1 = erlang:start_timer(5000, self(), send_timeout),
        State = MkState(FaultSockOk, Tag1, T1, Tag3),
        {keep_state, SOut} =
            connected(cast, {cancel_stream_async, 1, ?CANCEL}, State),
        ?assertEqual([ExpectedRst], h2_fault_transport:writes(FaultSockOk)),
        ?assertMatch(#stream{state = closed, closed_reason = rst},
                     maps:get(1, SOut#state.streams)),
        ?assertEqual(1, SOut#state.active_stream_count),
        ?assertEqual(1, SOut#state.peer_active_stream_count),
        assert_send_queue_invariant(SOut),
        ?assertEqual([3], gb_trees:values(SOut#state.send_queue)),
        ?assertEqual([{error, stream_reset}], drain_tag_replies(Tag1)),
        ?assertEqual(false, erlang:read_timer(T1)),
        ?assertEqual([], drain_tag_replies(Tag3)),
        ?assertEqual({0, 0}, SOut#state.sent_rst_flood)
    after
        h2_fault_transport:stop(FaultSockOk)
    end.

%% White-box tests for respond_async out_batch fault handling, byte-budget
%% overflow, CONTINUATION fallback faults, RST_STREAM(internal_error) faults,
%% and preface/closing no-op gating.
respond_async_whitebox_faults_and_states_test() ->
    %% (a) Batch flush failure with ONLY respond_async in batch returns plain
    %%     {stop, ...} and settles parked blocking waiters once.
    FaultSock1 = h2_fault_transport:start([{error, closed}]),
    try
        Tag3 = make_ref(),
        T3 = erlang:start_timer(5000, self(), send_timeout),
        S0 = fault_test_state(FaultSock1, 65535),
        St1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                      recv_window_size = 65535, request_method = <<"GET">>},
        St3 = #stream{id = 3, state = open, window_size = 0,
                      recv_window_size = 65535, send_buffer = <<"parked">>,
                      response_seen_final = true,
                      send_waiters = [{{self(), Tag3}, T3}]},
        S1 = enqueue_send(3, St3, put_stream(3, St3, put_stream(1, St1, S0))),
        {keep_state, S2} = connected(cast, {respond_async, 1, 200, [], <<"hi">>}, S1),
        ?assertEqual(1, S2#state.out_batch_count),
        ?assertEqual([], S2#state.out_batch_replies),
        receive flush_out_batch -> ok after 100 -> error(no_flush_msg) end,
        ?assertMatch({stop, {shutdown, {send_failed, closed}}, _},
                     connected(info, flush_out_batch, S2)),
        ?assertEqual([{error, closed}], drain_tag_replies(Tag3)),
        ?assertEqual(false, erlang:read_timer(T3))
    after
        h2_fault_transport:stop(FaultSock1)
    end,

    %% (b) Byte-budget overflow flushes earlier sync respond/5 (replying ok)
    %%     before staging the new respond_async.
    FaultSock2 = h2_fault_transport:start([ok, ok]),
    try
        FromB = {self(), make_ref()},
        SB0 = (fault_test_state(FaultSock2, 65535))#state{
            out_batch_io = [<<"prior-batch">>],
            out_batch_bytes = ?GATHER_MAX_BYTES - 5,
            out_batch_count = 1,
            out_batch_replies = [{reply, FromB, ok}],
            out_flush_scheduled = true
        },
        StB1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                       recv_window_size = 65535, request_method = <<"GET">>},
        SB1 = put_stream(1, StB1, SB0),
        {keep_state, SB2, [{reply, FromB, ok}]} =
            connected(cast, {respond_async, 1, 200, [], <<"next">>}, SB1),
        ?assertEqual(1, SB2#state.out_batch_count),
        ?assertEqual([], SB2#state.out_batch_replies),
        ?assertEqual([<<"prior-batch">>], h2_fault_transport:writes(FaultSock2)),
        {keep_state, SB3, []} = connected(info, flush_out_batch, SB2),
        ?assertEqual(0, SB3#state.out_batch_count),
        ?assertEqual(2, length(h2_fault_transport:writes(FaultSock2)))
    after
        h2_fault_transport:stop(FaultSock2)
    end,

    %% (c) need_fallback (oversized headers) flushes prior sync respond/5
    %%     successfully, then if header write fails stops while STILL replying
    %%     ok to the flushed sync caller.
    FaultSock3 = h2_fault_transport:start([ok, {error, closed}]),
    try
        FromC = {self(), make_ref()},
        SC0 = fault_test_state(FaultSock3, 65535 * 4),
        StC1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                       recv_window_size = 65535, request_method = <<"GET">>},
        StC3 = #stream{id = 3, state = half_closed_remote, window_size = 65535,
                       recv_window_size = 65535, request_method = <<"GET">>},
        SC1 = put_stream(3, StC3, put_stream(1, StC1, SC0)),
        {keep_state, SC2} = connected({call, FromC}, {respond, 1, 200, [], <<"s1">>}, SC1),
        receive flush_out_batch -> ok after 100 -> error(no_flush_msg) end,
        BigHdr = [{<<"x-big">>, binary:copy(<<$h>>, 30000)}],
        {stop_and_reply, {shutdown, {send_failed, closed}},
         [{reply, FromC, ok}], _SC3} =
            connected(cast, {respond_async, 3, 200, BigHdr, <<"body">>}, SC2),
        ?assertEqual(2, length(h2_fault_transport:writes(FaultSock3)))
    after
        h2_fault_transport:stop(FaultSock3)
    end,

    %% (d) Outbound validation failure RST_STREAM(internal_error) write error
    %%     stops cleanly without bumping MadeYouReset sent_rst_flood.
    FaultSock4 = h2_fault_transport:start([{error, timeout}]),
    try
        SD0 = fault_test_state(FaultSock4, 65535),
        StD1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                       recv_window_size = 65535, request_method = <<"GET">>},
        SD1 = put_stream(1, StD1, SD0),
        {stop, {shutdown, {send_failed, timeout}}, SDOut} =
            connected(cast, {respond_async, 1, 200, [{<<"Bad">>, <<"1">>}], <<"x">>}, SD1),
        ?assertEqual([<<4:24, ?RST_STREAM:8, 0:8, 0:1, 1:31, 2:32>>],
                     h2_fault_transport:writes(FaultSock4)),
        ?assertEqual({0, 0}, SDOut#state.sent_rst_flood)
    after
        h2_fault_transport:stop(FaultSock4)
    end,

    %% (e) preface and closing ignore respond_async with zero writes.
    FaultSock5 = h2_fault_transport:start([]),
    try
        SE0 = fault_test_state(FaultSock5, 65535),
        StE1 = #stream{id = 1, state = half_closed_remote, window_size = 65535,
                       recv_window_size = 65535, request_method = <<"GET">>},
        SE1 = put_stream(1, StE1, SE0),
        ?assertMatch({keep_state, _},
                     preface(cast, {respond_async, 1, 200, [], <<"no">>}, SE1)),
        ?assertMatch({keep_state, _},
                     closing(cast, {respond_async, 1, 200, [], <<"no">>}, SE1)),
        ?assertEqual([], h2_fault_transport:writes(FaultSock5))
    after
        h2_fault_transport:stop(FaultSock5)
    end.

%% White-box tests for bounded `{active, N}` passive replenishment across live
%% states, closing ignoring stale passive messages and switching to `{active, once}`,
%% and socket error handling on passive re-arm.
socket_active_passive_and_closing_test() ->
    lists:foreach(fun(Transport) ->
        PassiveTag = case Transport of
            gen_tcp -> tcp_passive;
            ssl -> ssl_passive
        end,
        {Client, Server, Cleanup} = test_socket_pair(Transport),
        try
            S0 = (test_closing_state(Transport, Server, []))#state{
                socket_active = 16,
                goaway_sent = false,
                goaway_error = no_error
            },
            %% Live states re-arm `{active, 16}` on passive message.
            lists:foreach(fun(StateName) ->
                ?assertMatch({keep_state, _},
                             handle_common(info, {PassiveTag, Server}, StateName, S0))
            end, [preface, settings, connected, goaway_sent, goaway_received]),

            %% Entering `closing` switches back to `{active, once}` even when
            %% socket_active = 16, and stale passive messages in `closing` are ignored.
            {keep_state, SClose, []} = closing(enter, connected, S0#state{goaway_sent = true}),
            ?assert(is_reference(SClose#state.close_timer)),
            ok = cancel_timer(SClose#state.close_timer),
            ?assertMatch({keep_state, _},
                         closing(info, {PassiveTag, Server}, SClose)),

            %% On a closed socket, passive re-arm in a live state fails cleanly
            %% and notifies any wait_connected waiters.
            ok = Transport:close(Client),
            ok = Transport:close(Server),
            From = {self(), make_ref()},
            SWait = S0#state{waiters = [From]},
            ?assertMatch({stop_and_reply, {shutdown, {socket_error, _}},
                          [{reply, From, {error, {socket_error, _}}}], _},
                         handle_common(info, {PassiveTag, Server}, settings, SWait)),
            ?assertMatch({stop, {shutdown, {socket_error, _}}, _},
                         handle_common(info, {PassiveTag, Server}, connected, S0))
        after
            Cleanup()
        end
    end, [gen_tcp, ssl]).
-endif.
