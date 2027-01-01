%% @doc HTTP/2 Public API
%%
%% This module provides the public API for HTTP/2 client and server operations.
%% It wraps the h2_connection state machine with a clean interface.
%%
%% It also holds the server side of a connection's life: the accept loop the
%% listener runs and the process that owns each accepted connection and starts
%% a handler per request. That code is here, not in `h2_listener', because
%% `serve_socket/2' runs the same loop in a process the caller owns.
%%
%% == Client Usage ==
%%
%% ```
%% %% Connect to a server
%% {ok, Conn} = h2:connect("example.com", 443, #{}).
%%
%% %% Send a request
%% {ok, StreamId} = h2:request(Conn, <<"GET">>, <<"/">>, [
%%     {<<"host">>, <<"example.com">>}
%% ]).
%%
%% %% Receive response (messages sent to caller)
%% receive
%%     {h2, Conn, {response, StreamId, Status, Headers}} ->
%%         io:format("Status: ~p~n", [Status]);
%%     {h2, Conn, {data, StreamId, Data, IsFin}} ->
%%         io:format("Data: ~p~n", [Data])
%% end.
%%
%% %% Close connection
%% ok = h2:close(Conn).
%% '''
%%
%% == Server Usage ==
%%
%% ```
%% %% Start server
%% {ok, Server} = h2:start_server(8443, #{
%%     cert => "server.pem",
%%     key => "server-key.pem",
%%     handler => fun(Conn, StreamId, Method, Path, Headers) ->
%%         h2:send_response(Conn, StreamId, 200, [{<<"content-type">>, <<"text/plain">>}]),
%%         h2:send_data(Conn, StreamId, <<"Hello World!">>, true)
%%     end
%% }).
%%
%% %% Stop server
%% ok = h2:stop_server(Server).
%% '''
%%
%% == Event Messages ==
%%
%% The owner process receives the following messages:
%%
%% Client:
%% - `{h2, Conn, {response, StreamId, Status, Headers}}'
%% - `{h2, Conn, {data, StreamId, Data, IsFin}}'
%% - `{h2, Conn, {trailers, StreamId, Trailers}}'
%% - `{h2, Conn, {stream_reset, StreamId, ErrorCode}}'
%% - `{h2, Conn, {goaway, LastStreamId, ErrorCode}}'
%% - `{h2, Conn, {closed, Reason}}'
%% - `{h2, Conn, {peer_settings, Settings}}' with `notify_peer_settings => true':
%%   the merged peer settings (same map as get_peer_settings/1, extension ids as
%%   integer keys), sent after each peer SETTINGS frame is applied and
%%   acknowledged, the first one included.
%% - `{h2, Conn, stream_available}' with `notify_stream_available => true':
%%   sent once after a request was refused with `max_streams_exceeded', when a
%%   stream closes or the peer raises SETTINGS_MAX_CONCURRENT_STREAMS so a new
%%   request fits. Another caller may take the slot first, so a retry can still
%%   be refused (and re-arms the notice). Not sent after a GOAWAY.
%%
%% Server handler receives direct calls. With `notify_peer_settings => true'
%% and a module handler, `Module:handle_peer_settings(Conn, Settings)' is called
%% (if exported) after each client SETTINGS frame. It runs in the connection's
%% dispatch loop, so keep it short.
%%
%% == Bidirectional streaming (gRPC) ==
%%
%% A per-call process can own a single stream's events without owning the
%% connection, so many calls multiplex one connection. Pass `#{handler => Pid}'
%% to request/3 (or call set_stream_handler/3,4) to route every event for that
%% stream to Pid; events that arrive before registration are buffered and
%% replayed in order. send_data/4 can be called repeatedly and half-closes with
%% `send_data(Conn, Sid, <<>>, true)' while the receive side stays open. For
%% backpressure use `#{flow_control => manual}' plus consume/3 on receive, and
%% send_data/5 with `#{block => Timeout}' on send. See the README for an example.
%%
-module(h2).

-include("h2.hrl").

%% Client API
-export([connect/2, connect/3]).
-export([wait_connected/1, wait_connected/2]).
-export([request/2, request/3, request/4, request/5]).

%% Server API
-export([start_server/2, start_server/3, stop_server/1, server_port/1]).
-export([serve_socket/2]).
-export([send_response/4, send_response/5]).
-export([respond/5, respond_async/5]).

%% Common API
-export([send_data/3, send_data/4, send_data/5]).
-export([consume/3, consume_async/3]).
-export([send_trailers/3]).
-export([cancel/2, cancel/3, cancel_async/2, cancel_async/3]).
-export([cancel_stream/2, cancel_stream/3]).
-deprecated([{cancel_stream, 2, "use h2:cancel/2 instead"},
             {cancel_stream, 3, "use h2:cancel/3 instead"}]).
-export([set_stream_handler/3, set_stream_handler/4, unset_stream_handler/2]).
-export([goaway/1, goaway/2]).
-export([close/1]).
-export([get_settings/1, get_peer_settings/1, peername/1, peercert/1, connection_info/1]).
-export([controlling_process/2]).

%% Types
-type connection() :: pid().
-type stream_id() :: non_neg_integer().
-type headers() :: [{binary(), binary()}].
-type status() :: 100..599.
-type error_code() :: h2_error:error_code().
-type server_ref() :: {pid(), reference(), inet:port_number()}.
-type conn_info() :: #{
    peer := {ok, {inet:ip_address(), inet:port_number()}} | {error, term()},
    peercert := {ok, binary()} | {error, term()}
}.

-type connect_opts() :: #{
    transport => tcp | ssl,
    ssl_opts => [ssl:tls_client_option()],
    cert => binary() | string(),
    key => binary() | string(),
    cacerts => [binary()],
    verify => verify_none | verify_peer,
    settings => h2_settings:settings(),
    %% Connection-level receive window shared by all streams. Raise it with
    %% settings.initial_window_size for large downloads. Default 65535.
    connection_window_size => 65535..2147483647,
    %% Send `{h2, Conn, {peer_settings, Settings}}' to the owner after each
    %% peer SETTINGS frame is applied and acknowledged. Default false.
    notify_peer_settings => boolean(),
    %% After a request was refused with max_streams_exceeded, send
    %% `{h2, Conn, stream_available}' to the owner once, the first time a
    %% stream slot frees. Default false.
    notify_stream_available => boolean(),
    %% The most body bytes one response may carry. A response that declares
    %% or sends more is cancelled, and its stream gets
    %% `{stream_reset, StreamId, body_too_large}'. Default infinity.
    max_body_size => pos_integer() | infinity,
    %% Graceful shutdown bound: after `goaway/1' sends its final GOAWAY, the
    %% connection stays open until the streams still open have ended, or
    %% this many milliseconds have passed. Default 3000.
    goaway_timeout => timeout(),
    %% Inbound socket active mode: `once' re-arms `{active, once}' after every
    %% read; a positive integer `N' (1..32767) uses bounded `{active, N}' and
    %% re-arms on `{ssl_passive, Socket}' / `{tcp_passive, Socket}' (switching
    %% back to `{active, once}' on closing). Defaults to `16' on TLS (`ssl')
    %% and `once' on cleartext (`gen_tcp').
    socket_active => once | 1..32767,
    timeout => timeout(),
    connect_timeout => timeout(),
    sync => boolean()
}.

-type server_opts() :: #{
    transport => ssl | tcp,
    cert => binary() | string(),
    key => binary() | string(),
    cacerts => [binary()],
    %% TLS peer-cert verification policy. Defaults to verify_none. When
    %% verify_peer is requested, `cacerts' must be supplied; otherwise the
    %% listener start fails with {error, verify_peer_requires_cacerts}.
    verify => verify_none | verify_peer,
    %% Raw ssl:tls_option() overrides; merged on top of our defaults. Useful
    %% for pinning a cipher list, disabling renegotiation, etc.
    ssl_opts => [ssl:tls_option()],
    ip => inet:ip_address(),
    inet6 => boolean(),
    %% A 5-arity or 6-arity fun, or a module exporting handle_request/5 or
    %% handle_request/6 (and optionally handle_peer_settings/2). A 6-arity
    %% handler receives cached `ConnInfo = #{peer := Peer, peercert := PeerCert}'
    %% without per-request peername/peercert calls. Required unless
    %% `connection_handler' is provided.
    handler => fun((connection(), stream_id(), binary(), binary(), headers()) -> any())
             | fun((connection(), stream_id(), binary(), binary(), headers(), conn_info()) -> any())
             | module(),
    %% Optional per-connection event loop fun taking `(Conn, ConnInfo)'. When
    %% supplied, `handler' is not required (and ignored if present). The
    %% connection owner process keeps `trap_exit' enabled, auto-wires
    %% `stream_handler => self()' (unless `stream_handler' was explicitly set),
    %% activates `Conn', and invokes `ConnHandler(Conn, ConnInfo)' directly so
    %% the loop receives `{request, ...}', per-stream events (`{data, ...}',
    %% `{trailers, ...}', `{stream_reset, ...}'), connection events
    %% (`connected', `{peer_settings, ...}', `{goaway, ...}', `{closed, ...}'),
    %% and `{'EXIT', Conn, Reason}' in FIFO arrival order. Honors
    %% `flow_control => manual' from byte 0 and per-stream
    %% `set_stream_handler/3,4' overrides.
    connection_handler => fun((connection(), conn_info()) -> any()),
    %% Opt-in fast path for bodyless requests (default `false'). When `true',
    %% server `{request, StreamId, Method, Path, Headers, EndStream}' events
    %% carry `EndStream' inline and skip emitting or buffering the synthetic
    %% trailing `{data, StreamId, <<>>, true}' when `EndStream =:= true'.
    request_end_stream => boolean(),
    %% How the server connection owner loop invokes `handler'. `spawn'
    %% (default) runs each request in a new unlinked process; `inline' invokes
    %% the handler directly in the owner loop without spawning an extra process
    %% (must not block, or request dispatch, peer_settings, and goaway handling
    %% on that connection will stall).
    handler_mode => spawn | inline,
    %% Default receive-side flow-control mode for accepted server streams.
    %% `auto' (default) auto-replenishes stream windows; `manual' gates
    %% stream WINDOW_UPDATE on `consume/3' from the moment a stream opens
    %% (discarded DATA padding is accounted for internally).
    flow_control => auto | manual,
    %% Optional default receiver pid for server stream events (`data',
    %% `trailers', `stream_reset') when no per-stream handler is registered,
    %% plus connection-wide `goaway' and `closed' events. Overridable per
    %% stream via `set_stream_handler/3,4'. When omitted, server stream events
    %% buffer until `set_stream_handler/3,4'.
    stream_handler => pid(),
    settings => h2_settings:settings(),
    %% Connection-level receive window shared by all streams. Default 65535.
    connection_window_size => 65535..2147483647,
    %% The most body bytes one request may carry. A request that declares
    %% more is answered 413 before the handler sees it; one that sends more
    %% is answered 413 if no response has started, and its handler gets
    %% `{stream_reset, StreamId, body_too_large}'. Default infinity.
    max_body_size => pos_integer() | infinity,
    %% Graceful shutdown bound: after `goaway/1' sends its final GOAWAY, the
    %% connection stays open until the streams still open have ended, or
    %% this many milliseconds have passed. Default 3000.
    goaway_timeout => timeout(),
    %% Inbound socket active mode: `once' re-arms `{active, once}' after every
    %% read; a positive integer `N' (1..32767) uses bounded `{active, N}' and
    %% re-arms on `{ssl_passive, Socket}' / `{tcp_passive, Socket}' (switching
    %% back to `{active, once}' on closing). Defaults to `16' on TLS (`ssl')
    %% and `once' on cleartext (`gen_tcp').
    socket_active => once | 1..32767,
    acceptors => pos_integer(),
    %% RFC 8441: when true, advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1 and
    %% accept Extended CONNECT requests carrying the `:protocol` pseudo-header.
    enable_connect_protocol => boolean(),
    %% When true and `handler' is a module exporting handle_peer_settings/2,
    %% it is called as `Module:handle_peer_settings(Conn, Settings)' after each
    %% client SETTINGS frame is applied and acknowledged. Default false.
    notify_peer_settings => boolean()
}.

-export_type([connection/0, stream_id/0, headers/0, status/0, error_code/0]).
-export_type([connect_opts/0, server_opts/0, server_ref/0, conn_info/0]).

%% ============================================================================
%% Client API
%% ============================================================================

%% @doc Connect to an HTTP/2 server.
%% Uses TLS by default on port 443.
-spec connect(string() | binary(), inet:port_number()) ->
    {ok, connection()} | {error, term()}.
connect(Host, Port) ->
    connect(Host, Port, #{}).

%% @doc Connect to an HTTP/2 server with options.
%% The connection is not linked to the caller, its owner: it monitors the
%% owner, stops when the owner exits, and reports every close, the server's
%% included, with `{h2, Conn, {closed, Reason}}'.
%%
%% Over TLS, a `Host' that is an IP address is sent as no server name (SNI),
%% and the server certificate is checked against the address. A
%% `server_name_indication' in `ssl_opts' still takes precedence.
-spec connect(string() | binary(), inet:port_number(), connect_opts()) ->
    {ok, connection()} | {error, term()}.
connect(Host, Port, Opts) when is_binary(Host) ->
    connect(binary_to_list(Host), Port, Opts);
connect(Host, Port, Opts) ->
    Transport = maps:get(transport, Opts, ssl),
    Timeout = maps:get(timeout, Opts, ?DEFAULT_TIMEOUT_MS),
    %% A bad option is the caller's error: report it before dialing.
    case h2_connection:check_opts(Opts) of
        ok when Transport =:= ssl ->
            connect_ssl(Host, Port, Opts, Timeout);
        ok when Transport =:= tcp ->
            connect_tcp(Host, Port, Opts, Timeout);
        {error, _} = Error ->
            Error
    end.

connect_ssl(Host, Port, Opts, Timeout) ->
    DefaultSSLOpts = [
        {active, false},
        {mode, binary},
        {alpn_advertised_protocols, [<<"h2">>]},
        {versions, ['tlsv1.2', 'tlsv1.3']}
    ],
    %% Honor top-level verify and cacerts from connect_opts(), merged with
    %% any explicit ssl_opts (ssl_opts takes precedence).
    TopLevel = [{verify, V} || V <- [maps:get(verify, Opts, undefined)], V =/= undefined]
               ++ [{cacerts, C} || C <- [maps:get(cacerts, Opts, undefined)], C =/= undefined],
    SSLOpts0 = maps:get(ssl_opts, Opts, []),
    SSLOpts = merge_opts(merge_opts(DefaultSSLOpts, TopLevel), SSLOpts0),

    case ssl:connect(connect_host(Host), Port, SSLOpts, Timeout) of
        {ok, Socket} ->
            %% Verify ALPN negotiated h2
            case ssl:negotiated_protocol(Socket) of
                {ok, <<"h2">>} ->
                    start_connection(client, Socket, Opts);
                {ok, Other} ->
                    _ = ssl:close(Socket),
                    {error, {alpn_mismatch, Other}};
                {error, protocol_not_negotiated} ->
                    %% RFC 9113 §3.3: TLS endpoints MUST use ALPN to
                    %% negotiate "h2". Don't fall back to assuming HTTP/2.
                    _ = ssl:close(Socket),
                    {error, alpn_not_negotiated};
                {error, Reason} ->
                    _ = ssl:close(Socket),
                    {error, {alpn_error, Reason}}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% A host that is an IP address is passed on as a tuple. Over TLS, RFC 6066
%% §3: an IP literal is not a server name. OTP sends the host string as SNI
%% by default, IP or not; given the address as a tuple it sends none and
%% still checks the certificate against that address. Turning SNI off with
%% `disable' instead would turn off that check too. On both transports a
%% tuple also lets an IPv6 address connect: as a string it is resolved as an
%% IPv4 name and fails.
connect_host(Host) ->
    case inet:parse_address(Host) of
        {ok, Addr} -> Addr;
        {error, _} -> Host
    end.

connect_tcp(Host, Port, Opts, Timeout) ->
    TCPOpts = [
        {active, false},
        {mode, binary},
        {packet, raw}
    ],
    case gen_tcp:connect(connect_host(Host), Port, TCPOpts, Timeout) of
        {ok, Socket} ->
            start_connection(client, Socket, Opts);
        {error, Reason} ->
            {error, Reason}
    end.

start_connection(Mode, Socket, Opts) ->
    ConnOpts = maps:with([settings, connection_window_size, notify_peer_settings,
                          notify_stream_available, max_body_size,
                          goaway_timeout, socket_active], Opts),
    Timeout = maps:get(timeout, Opts, ?DEFAULT_TIMEOUT_MS),
    %% Not linked: the connection monitors us and reports every close with
    %% `{closed, Reason}', so a server closing it does not kill the caller.
    %% Without the link, each failure below must stop the connection.
    Transport = case is_ssl_socket(Socket) of
        true -> ssl;
        false -> gen_tcp
    end,
    case h2_connection:start(Mode, Socket, self(), ConnOpts) of
        {ok, Pid} ->
            %% Transfer socket ownership to connection process
            TransferResult = case Transport of
                ssl -> ssl:controlling_process(Socket, Pid);
                gen_tcp -> gen_tcp:controlling_process(Socket, Pid)
            end,
            case TransferResult of
                ok ->
                    case activate(Pid, Timeout) of
                        ok ->
                            {ok, Pid};
                        {error, Reason} ->
                            ignore_errors(fun() -> h2_connection:close(Pid) end),
                            {error, Reason}
                    end;
                {error, TransferReason} ->
                    ignore_errors(fun() -> h2_connection:close(Pid) end),
                    ignore_errors(fun() -> close_socket(Transport, Socket) end),
                    {error, {controlling_process_failed, TransferReason}}
            end;
        {error, Reason} ->
            ignore_errors(fun() -> close_socket(Transport, Socket) end),
            {error, Reason}
    end.

%% activate/1 is a call, which exits when the connection is gone. Return an
%% error instead, so the caller stops the connection rather than leaving it
%% running. wait_connected/2 already turns its own exits into errors.
activate(Pid, Timeout) ->
    try
        _ = h2_connection:activate(Pid),
        h2_connection:wait_connected(Pid, Timeout)
    catch
        exit:{Reason, {gen_statem, call, _}} -> {error, Reason}
    end.

close_socket(ssl, Socket) -> ssl:close(Socket);
close_socket(gen_tcp, Socket) -> gen_tcp:close(Socket).

-spec ignore_errors(fun(() -> any())) -> ok.
ignore_errors(Fun) ->
    try Fun() of
        _ -> ok
    catch
        _:_ -> ok
    end.

is_ssl_socket(Socket) when is_tuple(Socket) ->
    element(1, Socket) =:= sslsocket;
is_ssl_socket(_) ->
    false.

%% @doc Wait for a client connection to reach the connected state.
-spec wait_connected(connection()) -> ok | {error, term()}.
wait_connected(Conn) ->
    h2_connection:wait_connected(Conn).

-spec wait_connected(connection(), timeout()) -> ok | {error, term()}.
wait_connected(Conn, Timeout) ->
    h2_connection:wait_connected(Conn, Timeout).

%% @doc Send an HTTP/2 request with pre-built headers (matches quic_h3:request/2).
%% Headers should include pseudo-headers (:method, :path, :scheme, :authority).
-spec request(connection(), headers()) ->
    {ok, stream_id()} | {error, term()}.
request(Conn, Headers) ->
    request(Conn, Headers, #{}).

%% Opts may carry per-stream routing/backpressure options for gRPC-style use:
%%   handler      => pid()           route this stream's events to pid from
%%                                   creation (race-free; recommended for bidi)
%%   defer        => true            buffer events until a later
%%                                   set_stream_handler/3 replays them
%%   flow_control => manual | auto   manual = receive-side backpressure (consume/3)
%%   end_stream   => boolean()       half-close the send side immediately
%%   protocol     => binary()        RFC 8441 Extended CONNECT
%%   report_peer_settings => true    return `{ok, StreamId, PeerSettings}' with
%%                                   the peer settings in effect when the
%%                                   HEADERS were written (WebTransport §4.3.1)
-spec request(connection(), headers(), map()) ->
    {ok, stream_id()} | {ok, stream_id(), h2_settings:settings()} | {error, term()}.
request(Conn, Headers, Opts) ->
    StreamOpts = stream_opts(Opts),
    %% RFC 8441 Extended CONNECT: when `protocol` is supplied, inject the
    %% `:protocol` pseudo-header (unless caller already included it) and
    %% default end_stream to false (the stream stays open as a tunnel).
    case maps:get(protocol, Opts, undefined) of
        undefined ->
            EndStream = maps:get(end_stream, Opts, true),
            h2_connection:send_request_headers(Conn, Headers, EndStream, StreamOpts);
        Protocol when is_binary(Protocol) ->
            Headers1 = case proplists:is_defined(<<":protocol">>, Headers) of
                true  -> Headers;
                false -> inject_protocol_pseudo(Headers, Protocol)
            end,
            EndStream = maps:get(end_stream, Opts, false),
            h2_connection:send_request_headers(Conn, Headers1, EndStream, StreamOpts)
    end.

%% Project the per-stream creation options out of the user opts map.
stream_opts(Opts) ->
    lists:foldl(fun(Key, Acc) ->
        case maps:find(Key, Opts) of
            {ok, Value} -> Acc#{Key => Value};
            error       -> Acc
        end
    end, #{}, [handler, defer, flow_control, report_peer_settings]).

%% Insert `:protocol` after the trailing pseudo-header so the block stays
%% well-ordered (RFC 9113 §8.3: pseudo-headers must precede regular ones).
inject_protocol_pseudo(Headers, Protocol) ->
    {Pseudos, Regular} = lists:splitwith(
        fun({<<$:, _/binary>>, _}) -> true; (_) -> false end, Headers),
    Pseudos ++ [{<<":protocol">>, Protocol} | Regular].

%% @doc Send an HTTP/2 request.
%% For body-less requests (GET, HEAD, etc.), sends HEADERS with END_STREAM.
%% For CONNECT (RFC 7540 §8.3) leaves the stream open so the caller can
%% send tunnel bytes via send_data.
-spec request(connection(), binary(), binary(), headers()) ->
    {ok, stream_id()} | {error, term()}.
request(Conn, <<"CONNECT">> = Method, Path, Headers) ->
    h2_connection:send_request(Conn, Method, Path, Headers, false);
request(Conn, Method, Path, Headers) ->
    h2_connection:send_request(Conn, Method, Path, Headers, true).

%% @doc Send an HTTP/2 request with body.
%% Sends HEADERS without END_STREAM, then sends DATA with END_STREAM.
-spec request(connection(), binary(), binary(), headers(), binary()) ->
    {ok, stream_id()} | {error, term()}.
request(Conn, Method, Path, Headers, Body) ->
    case h2_connection:send_request(Conn, Method, Path, Headers, false) of
        {ok, StreamId} ->
            case h2_connection:send_data(Conn, StreamId, Body, true) of
                ok -> {ok, StreamId};
                {error, Reason} -> {error, Reason}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% ============================================================================
%% Server API
%% ============================================================================

%% @doc Start a named HTTP/2 server (matches quic_h3:start_server/3).
-spec start_server(atom(), inet:port_number(), server_opts()) ->
    {ok, server_ref()} | {error, term()}.
start_server(Name, Port, Opts) when is_atom(Name) ->
    case start_server(Port, Opts) of
        {ok, Ref} ->
            persistent_term:put({?MODULE, server, Name}, Ref),
            {ok, Ref};
        Other ->
            Other
    end.

%% @doc Start an HTTP/2 server.
-spec start_server(inet:port_number(), server_opts()) ->
    {ok, server_ref()} | {error, term()}.
start_server(Port, Opts) ->
    Transport = maps:get(transport, Opts, ssl),
    %% Checked here, not when a connection starts: a bad option would let the
    %% server listen and then drop every connection it accepts.
    case check_server_opts(Opts) of
        ok when Transport =:= ssl -> start_server_ssl(Port, Opts);
        ok when Transport =:= tcp -> start_server_tcp(Port, Opts);
        {error, _} = Error -> Error
    end.

check_server_opts(Opts) ->
    case h2_connection:check_opts(Opts) of
        ok ->
            case maps:get(handler_mode, Opts, spawn) of
                spawn  -> check_connection_handler_opt(Opts);
                inline -> check_connection_handler_opt(Opts);
                Bad    -> {error, {invalid_option, {handler_mode, Bad}}}
            end;
        {error, _} = Error ->
            Error
    end.

check_connection_handler_opt(Opts) ->
    case maps:find(connection_handler, Opts) of
        error -> ok;
        {ok, Fun} when is_function(Fun, 2) -> ok;
        {ok, Bad} -> {error, {invalid_option, {connection_handler, Bad}}}
    end.

resolve_server_handler(Opts) ->
    case maps:find(connection_handler, Opts) of
        {ok, ConnHandler} -> {ok, {connection_handler, ConnHandler}};
        error ->
            case maps:find(handler, Opts) of
                {ok, Handler} -> {ok, {request_handler, Handler}};
                error -> error
            end
    end.

start_server_ssl(Port, Opts) ->
    case {maps:find(cert, Opts), maps:find(key, Opts), resolve_server_handler(Opts)} of
        {{ok, Cert}, {ok, Key}, {ok, ServerHandler}} ->
            case build_server_ssl_opts(Cert, Key, Opts) of
                {error, _} = OptsErr -> OptsErr;
                {ok, SSLOpts} ->
            NumAcceptors = maps:get(acceptors, Opts, erlang:system_info(schedulers)),
            case ssl:listen(Port, SSLOpts) of
                {ok, ListenSocket} ->
                    {ok, {_, BoundPort}} = ssl:sockname(ListenSocket),
                    Ref = make_ref(),
                    ServerState = #{
                        listen_socket => ListenSocket,
                        handler => ServerHandler,
                        handler_mode => maps:get(handler_mode, Opts, spawn),
                        conn_opts => conn_opts(Opts),
                        ref => Ref
                    },
                    start_listener(ssl, ListenSocket, BoundPort, Ref, #{
                        transport => ssl,
                        listen_socket => ListenSocket,
                        acceptor_count => NumAcceptors,
                        ref => Ref,
                        acceptor_fun => fun(S) -> acceptor_loop(S) end,
                        server_state => ServerState
                    });
                {error, Reason} ->
                    {error, {listen_failed, Reason}}
            end
            end;
        _ ->
            {error, {missing_required_option, [cert, key, handler]}}
    end.

%% Build the final ssl:listen/2 option list from the user-supplied map.
%% Honors `verify' (default verify_none), `cacerts', and `ssl_opts' as a
%% raw override. Rejects verify_peer without cacerts so a misconfigured
%% server fails closed instead of silently accepting unauthenticated peers.
build_server_ssl_opts(Cert, Key, Opts) ->
    CertFile = load_file(Cert),
    KeyFile  = load_file(Key),
    Verify   = maps:get(verify, Opts, verify_none),
    CACerts  = maps:get(cacerts, Opts, []),
    UserOpts = maps:get(ssl_opts, Opts, []),
    case Verify of
        verify_peer when CACerts =:= [] ->
            {error, verify_peer_requires_cacerts};
        _ ->
            Base = [
                {certfile, CertFile},
                {keyfile, KeyFile},
                {alpn_preferred_protocols, [<<"h2">>]},
                {versions, ['tlsv1.2', 'tlsv1.3']},
                {honor_cipher_order, true},
                {reuseaddr, true},
                {nodelay, true},
                {active, false},
                {mode, binary},
                {backlog, maps:get(backlog, Opts, 1024)},
                {verify, Verify}
            ],
            Auth = case CACerts of
                []  -> [];
                _   -> [{cacerts, CACerts}]
            end,
            Addr = socket_addr_opts(Opts),
            {ok, Addr ++ merge_opts(merge_opts(Base, Auth), UserOpts)}
    end.

%% Cleartext (h2c over TCP, prior-knowledge) server listener.
start_server_tcp(Port, Opts) ->
    case resolve_server_handler(Opts) of
        {ok, ServerHandler} ->
            NumAcceptors = maps:get(acceptors, Opts, erlang:system_info(schedulers)),
            TCPOpts = [
                {reuseaddr, true},
                {nodelay, true},
                {active, false},
                {mode, binary},
                {packet, raw},
                {backlog, maps:get(backlog, Opts, 1024)}
            ] ++ socket_addr_opts(Opts),
            case gen_tcp:listen(Port, TCPOpts) of
                {ok, ListenSocket} ->
                    {ok, {_, BoundPort}} = inet:sockname(ListenSocket),
                    Ref = make_ref(),
                    ServerState = #{
                        listen_socket => ListenSocket,
                        handler => ServerHandler,
                        handler_mode => maps:get(handler_mode, Opts, spawn),
                        conn_opts => conn_opts(Opts),
                        ref => Ref
                    },
                    start_listener(tcp, ListenSocket, BoundPort, Ref, #{
                        transport => tcp,
                        listen_socket => ListenSocket,
                        acceptor_count => NumAcceptors,
                        ref => Ref,
                        acceptor_fun => fun(S) -> tcp_acceptor_loop(S) end,
                        server_state => ServerState
                    });
                {error, Reason} ->
                    {error, {listen_failed, Reason}}
            end;
        _ ->
            {error, {missing_required_option, [handler]}}
    end.

%% Start the listener under h2_sup and hand it the listen socket. The socket
%% is opened in the caller, so without the transfer it would close as soon as
%% the caller exits and the server would refuse every new connection.
start_listener(Transport, ListenSocket, BoundPort, Ref, ListenerArgs) ->
    case h2_sup:start_listener(ListenerArgs) of
        {ok, ListenerPid} ->
            case listen_controlling_process(Transport, ListenSocket, ListenerPid) of
                ok ->
                    {ok, {ListenerPid, Ref, BoundPort}};
                {error, Reason} ->
                    ok = h2_listener:stop(ListenerPid, Ref),
                    close_listen_socket(Transport, ListenSocket),
                    {error, {controlling_process_failed, Reason}}
            end;
        {error, StartReason} ->
            close_listen_socket(Transport, ListenSocket),
            {error, StartReason}
    end.

listen_controlling_process(ssl, Socket, Pid) -> ssl:controlling_process(Socket, Pid);
listen_controlling_process(tcp, Socket, Pid) -> gen_tcp:controlling_process(Socket, Pid).

close_listen_socket(ssl, Socket) -> _ = ssl:close(Socket), ok;
close_listen_socket(tcp, Socket) -> _ = gen_tcp:close(Socket), ok.

%% @doc Stop an HTTP/2 server.
%%
%% Closes the listen socket and the server's connections, from any process,
%% and returns once the listener is gone.
-spec stop_server(server_ref()) -> ok.
stop_server({ListenerPid, Ref, _Port}) ->
    h2_listener:stop(ListenerPid, Ref).

%% @doc Return the TCP port the server is actually listening on.
-spec server_port(server_ref()) -> inet:port_number().
server_port({_, _, Port}) -> Port.

%% @doc Serve HTTP/2 over a socket the caller already accepted and handshook.
%%
%% This is the entry point for embedders that own their own listener: accept a
%% TLS connection yourself, complete the handshake, resolve ALPN, and hand the
%% `h2' connections here while dispatching `http/1.1' to your own stack. One
%% port, one certificate, one acceptor pool, both protocols. `Opts' is the same
%% `server_opts()' map `start_server/2' takes. It reads `handler',
%% `connection_handler', `handler_mode', and the connection options (`settings',
%% `enable_connect_protocol', `connection_window_size',
%% `notify_peer_settings', `max_body_size', `goaway_timeout', `socket_active',
%% `flow_control', `stream_handler', `request_end_stream'), derived through the
%% same code the built-in acceptor uses; the listener keys are the caller's
%% business.
%%
%% ```
%% {ok, Sock}   = ssl:transport_accept(Listen),
%% {ok, TLS}    = ssl:handshake(Sock, 30000),
%% case ssl:negotiated_protocol(TLS) of
%%     {ok, <<"h2">>}       -> h2:serve_socket(TLS, #{handler => Handler});
%%     {ok, <<"http/1.1">>} -> my_http1:serve(TLS);
%%     _                    -> ssl:close(TLS)
%% end.
%% '''
%%
%% Accepts a TLS socket or a plain `gen_tcp' socket; the transport is inferred
%% from the socket, and with it the request scheme (`https' vs `http'). A
%% cleartext socket is served as prior-knowledge h2c.
%%
%% == Socket ownership ==
%%
%% The caller must be the socket's current controlling process, the socket must
%% be in binary mode, and nothing may have been read from it beyond the TLS
%% handshake. The socket is forced to `{active, false}' before it is handed on.
%%
%% On `{ok, Pid}' ownership has transferred: the caller must not read from,
%% write to, or close the socket afterwards. On `{error, _}' the socket is
%% untouched and still belongs to the caller, who decides whether to close it.
%%
%% == Linking and connection death ==
%%
%% `Pid' is spawned linked to the caller. A clean peer disconnect or GOAWAY
%% exits it with `normal', which a caller that does not trap exits can ignore;
%% an abnormal connection failure propagates to the caller unless it traps
%% exits. If the caller dies, the connection is torn down with it. Call
%% `serve_socket/2' from the per-connection process you are happy to tie the
%% connection's lifetime to, not from a long-lived accept loop.
%%
%% `Pid' is the connection loop process, not the `h2_connection' pid. The
%% handler is passed the connection pid as its first argument, exactly as under
%% `start_server/2'.
%%
%% ALPN is not re-validated: the caller has already resolved it.
-spec serve_socket(ssl:sslsocket() | gen_tcp:socket(), server_opts()) ->
    {ok, pid()} | {error, term()}.
serve_socket(Socket, Opts) ->
    %% A bad option is refused before the socket is touched, so it stays the
    %% caller's, as for any other error.
    case {check_server_opts(Opts), resolve_server_handler(Opts)} of
        {{error, _} = Error, _} ->
            Error;
        {ok, {ok, ServerHandler}} ->
            Transport = case is_ssl_socket(Socket) of
                true -> ssl;
                false -> gen_tcp
            end,
            ConnOpts = conn_opts(Opts),
            HandlerMode = maps:get(handler_mode, Opts, spawn),
            _ = set_passive(Transport, Socket),
            Pid = spawn_link(fun() ->
                receive
                    {socket_ready, Sock} ->
                        handle_server_connection(Sock, ServerHandler, ConnOpts,
                                                 Transport, HandlerMode);
                    {socket_transfer_failed, _} ->
                        ok
                end
            end),
            TransferResult = case Transport of
                ssl -> ssl:controlling_process(Socket, Pid);
                gen_tcp -> gen_tcp:controlling_process(Socket, Pid)
            end,
            case TransferResult of
                ok ->
                    Pid ! {socket_ready, Socket},
                    {ok, Pid};
                {error, TransferReason} ->
                    %% The wrapper exits `normal'; the socket stays the
                    %% caller's, so we deliberately don't close it here.
                    Pid ! {socket_transfer_failed, TransferReason},
                    {error, {controlling_process_failed, TransferReason}}
            end;
        {ok, error} ->
            {error, {missing_required_option, [handler]}}
    end.

set_passive(ssl, Socket)     -> ssl:setopts(Socket, [{active, false}]);
set_passive(gen_tcp, Socket) -> inet:setopts(Socket, [{active, false}]).

acceptor_loop(State) ->
    process_flag(trap_exit, true),
    acceptor_loop_inner(State).

%% Each accepted connection spawns a linked wrapper; when the wrapper
%% exits the acceptor (trap_exit) receives `{'EXIT', _, _}'. The accept
%% loop never reads its mailbox, so without a drain these queue up until
%% the node runs out of memory.
drain_child_exits() ->
    receive
        {'EXIT', _Pid, _Reason} -> drain_child_exits()
    after 0 -> ok
    end.

acceptor_loop_inner(#{listen_socket := ListenSocket, handler := Handler,
                      handler_mode := HandlerMode, conn_opts := ConnOpts} = State) ->
    drain_child_exits(),
    case ssl:transport_accept(ListenSocket, infinity) of
        {ok, Socket} ->
            %% The TLS handshake runs in the spawned connection process, not
            %% here: a slow or stalled peer would otherwise hold up this
            %% acceptor's whole accept queue for up to ?DEFAULT_TIMEOUT_MS.
            Pid = spawn_link(fun() ->
                receive
                    {socket_ready, Sock} ->
                        accept_handshake(Sock, Handler, ConnOpts, HandlerMode);
                    {socket_transfer_failed, _} ->
                        ok
                end
            end),
            case ssl:controlling_process(Socket, Pid) of
                ok ->
                    Pid ! {socket_ready, Socket},
                    ok;
                {error, TransferReason} ->
                    Pid ! {socket_transfer_failed, TransferReason},
                    _ = ssl:close(Socket),
                    ok
            end,
            acceptor_loop_inner(State);
        {error, closed} ->
            %% Listen socket closed (server shutdown). Exit with `shutdown`
            %% so any wrapper/connection processes still spawn_link'd to us
            %% (in-flight connections) tear down too.
            exit(shutdown);
        {error, _Reason} ->
            acceptor_loop_inner(State)
    end.

%% TLS handshake + ALPN gate for a socket handed over by the acceptor. Runs in
%% the connection process. Anything the peer did not negotiate as `h2' is
%% closed here; callers who want to dispatch non-h2 themselves own the
%% handshake and use serve_socket/2 instead.
accept_handshake(Socket, Handler, ConnOpts, HandlerMode) ->
    case ssl:handshake(Socket, ?DEFAULT_TIMEOUT_MS) of
        {ok, SSLSocket} ->
            case ssl:negotiated_protocol(SSLSocket) of
                {ok, <<"h2">>} ->
                    %% Ensure socket is in passive mode before transfer
                    _ = ssl:setopts(SSLSocket, [{active, false}]),
                    handle_server_connection(SSLSocket, Handler, ConnOpts,
                                             ssl, HandlerMode);
                _ ->
                    _ = ssl:close(SSLSocket),
                    ok
            end;
        {error, _} ->
            ignore_errors(fun() -> ssl:close(Socket) end)
    end.

%% Derive the h2_connection options from a server_opts() map. Single source of
%% truth for both the built-in acceptor path and serve_socket/2, so the two
%% cannot drift.
conn_opts(Opts) ->
    maps:merge(maps:with([connection_window_size, notify_peer_settings,
                          max_body_size, goaway_timeout, socket_active,
                          flow_control, stream_handler,
                          request_end_stream], Opts),
               #{settings => maps:get(settings, Opts, #{}),
                 enable_connect_protocol => maps:get(enable_connect_protocol, Opts, false)}).

handle_server_connection(Socket, ServerHandler, ConnOpts0, Transport, HandlerMode) ->
    TransferFn = case Transport of
        ssl -> fun ssl:controlling_process/2;
        gen_tcp -> fun gen_tcp:controlling_process/2
    end,
    {ConnOpts, Dispatch} = case ServerHandler of
        {connection_handler, CFun} ->
            Opts1 = case maps:is_key(stream_handler, ConnOpts0) of
                true  -> ConnOpts0;
                false -> ConnOpts0#{stream_handler => self()}
            end,
            {Opts1, {connection_handler, CFun}};
        {request_handler, RHandler} ->
            {ConnOpts0, {request_handler, resolve_handler_kind(RHandler), RHandler}}
    end,
    %% Trap exits so the connection's own exit arrives as a message: a clean
    %% end (peer close, drained GOAWAY) ends this process `normal', as
    %% serve_socket/2 documents, and an abnormal one is passed on.
    process_flag(trap_exit, true),
    case h2_connection:start_link(server, Socket, self(), ConnOpts) of
        {ok, Conn} ->
            case TransferFn(Socket, Conn) of
                ok ->
                    ConnInfo = #{
                        peer => h2_connection:peername(Conn),
                        peercert => h2_connection:peercert(Conn)
                    },
                    _ = h2_connection:activate(Conn),
                    case Dispatch of
                        {connection_handler, ConnHandler} ->
                            ConnHandler(Conn, ConnInfo);
                        {request_handler, HandlerKind, Handler} ->
                            server_connection_loop(Conn, HandlerKind, Handler,
                                                   HandlerMode, ConnInfo)
                    end;
                {error, _} ->
                    ignore_errors(fun() -> h2_connection:close(Conn) end),
                    ignore_errors(fun() -> close_socket(Transport, Socket) end)
            end;
        {error, _Reason} ->
            ignore_errors(fun() -> close_socket(Transport, Socket) end)
    end.

tcp_acceptor_loop(State) ->
    process_flag(trap_exit, true),
    tcp_acceptor_loop_inner(State).

tcp_acceptor_loop_inner(#{listen_socket := ListenSocket, handler := Handler,
                          handler_mode := HandlerMode, conn_opts := ConnOpts} = State) ->
    drain_child_exits(),
    case gen_tcp:accept(ListenSocket, infinity) of
        {ok, Socket} ->
            _ = inet:setopts(Socket, [{active, false}]),
            Pid = spawn_link(fun() ->
                receive
                    {socket_ready, Sock} ->
                        handle_server_connection(Sock, Handler, ConnOpts,
                                                 gen_tcp, HandlerMode);
                    {socket_transfer_failed, _} ->
                        ok
                end
            end),
            case gen_tcp:controlling_process(Socket, Pid) of
                ok ->
                    Pid ! {socket_ready, Socket},
                    ok;
                {error, TransferReason} ->
                    Pid ! {socket_transfer_failed, TransferReason},
                    _ = gen_tcp:close(Socket),
                    ok
            end,
            tcp_acceptor_loop_inner(State);
        {error, closed} ->
            exit(shutdown);
        {error, _Reason} ->
            tcp_acceptor_loop_inner(State)
    end.

server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo) ->
    receive
        {h2, Conn, {request, StreamId, Method, Path, Headers}} ->
            dispatch_request(HandlerMode, HandlerKind, Handler, Conn,
                             StreamId, Method, Path, Headers, ConnInfo),
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo);
        {h2, Conn, {request, StreamId, Method, Path, Headers, _EndStream}} ->
            dispatch_request(HandlerMode, HandlerKind, Handler, Conn,
                             StreamId, Method, Path, Headers, ConnInfo),
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo);
        {h2, Conn, {data, _StreamId, _Data, _IsFin}} ->
            %% Data received (for POST/PUT bodies)
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo);
        {h2, Conn, {peer_settings, Settings}} ->
            %% Only sent with notify_peer_settings => true. Run inline so
            %% successive notifications reach the handler in order.
            invoke_peer_settings(Handler, Conn, Settings),
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo);
        {h2, Conn, {closed, _Reason}} ->
            ok;
        {h2, Conn, {goaway, _LastStreamId, _ErrorCode}} ->
            %% The client is leaving. Requests it already sent may still
            %% complete (RFC 9113 §6.8), so answer with a graceful GOAWAY:
            %% the connection closes once they have ended.
            _ = ignore_errors(fun() -> h2:goaway(Conn) end),
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo);
        {'EXIT', Conn, Reason} ->
            exit(clean_exit(Reason));
        {'EXIT', _From, normal} ->
            %% A linked caller ending normally leaves the connection up,
            %% as it did before exits were trapped.
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo);
        {'EXIT', _From, Reason} ->
            exit(Reason);
        Other ->
            logger:debug("h2 server_connection_loop: unexpected message ~tp",
                         [Other]),
            server_connection_loop(Conn, HandlerKind, Handler, HandlerMode, ConnInfo)
    end.

dispatch_request(inline, HandlerKind, Handler, Conn, StreamId, Method, Path,
                 Headers, ConnInfo) ->
    run_handler(HandlerKind, Handler, Conn, StreamId, Method, Path, Headers, ConnInfo);
dispatch_request(spawn, HandlerKind, Handler, Conn, StreamId, Method, Path,
                 Headers, ConnInfo) ->
    spawn(fun() ->
        run_handler(HandlerKind, Handler, Conn, StreamId, Method, Path, Headers, ConnInfo)
    end),
    ok.

run_handler(HandlerKind, Handler, Conn, StreamId, Method, Path, Headers, ConnInfo) ->
    try
        invoke_handler(HandlerKind, Handler, Conn, StreamId, Method, Path, Headers, ConnInfo)
    catch
        Class:Reason:Stack ->
            logger:error("h2 handler crash: ~ts:~tp~n~tp",
                         [Class, Reason, Stack]),
            ignore_errors(fun() ->
                h2_connection:handler_crash(Conn, StreamId)
            end)
    end.

clean_exit(normal) -> normal;
clean_exit(shutdown) -> normal;
clean_exit({shutdown, _}) -> normal;
clean_exit(Reason) -> Reason.

invoke_peer_settings(Module, Conn, Settings) when is_atom(Module) ->
    _ = code:ensure_loaded(Module),
    case erlang:function_exported(Module, handle_peer_settings, 2) of
        true ->
            try
                Module:handle_peer_settings(Conn, Settings)
            catch
                Class:Reason:Stack ->
                    logger:error("h2 handle_peer_settings crash: ~ts:~tp~n~tp",
                                 [Class, Reason, Stack])
            end,
            ok;
        false ->
            ok
    end;
invoke_peer_settings(_Handler, _Conn, _Settings) ->
    ok.

resolve_handler_kind(Handler) when is_function(Handler, 6) -> fun6;
resolve_handler_kind(Handler) when is_function(Handler, 5) -> fun5;
resolve_handler_kind(Module) when is_atom(Module) ->
    _ = code:ensure_loaded(Module),
    case erlang:function_exported(Module, handle_request, 6) of
        true  -> mod6;
        false -> mod5
    end.

invoke_handler(fun6, Handler, Conn, StreamId, Method, Path, Headers, ConnInfo) ->
    Handler(Conn, StreamId, Method, Path, Headers, ConnInfo);
invoke_handler(fun5, Handler, Conn, StreamId, Method, Path, Headers, _ConnInfo) ->
    Handler(Conn, StreamId, Method, Path, Headers);
invoke_handler(mod6, Module, Conn, StreamId, Method, Path, Headers, ConnInfo) ->
    Module:handle_request(Conn, StreamId, Method, Path, Headers, ConnInfo);
invoke_handler(mod5, Module, Conn, StreamId, Method, Path, Headers, _ConnInfo) ->
    Module:handle_request(Conn, StreamId, Method, Path, Headers).

%% @doc Send an HTTP/2 response (server mode).
-spec send_response(connection(), stream_id(), status(), headers()) ->
    ok | {error, term()}.
send_response(Conn, StreamId, Status, Headers) ->
    h2_connection:send_response(Conn, StreamId, Status, Headers).

%% @doc Send an HTTP/2 response with options (server mode).
%%
%% With `#{report_peer_settings => true}' it returns `{ok, PeerSettings}': the
%% client settings in effect when the HEADERS frame was written. A server that
%% accepts a WebTransport session must use exactly those (draft-ietf-webtrans-
%% http2 §4.3.1); reading them with get_peer_settings/1 in a separate call can
%% race a SETTINGS frame. With an empty map it behaves like send_response/4.
%%
%% ```
%% {ok, PeerSettings} = h2:send_response(Conn, StreamId, 200, [],
%%                                       #{report_peer_settings => true}).
%% '''
-spec send_response(connection(), stream_id(), status(), headers(), map()) ->
    ok | {ok, h2_settings:settings()} | {error, term()}.
send_response(Conn, StreamId, Status, Headers, Opts) when is_map(Opts) ->
    h2_connection:send_response(Conn, StreamId, Status, Headers, Opts).

%% @doc Send a complete response (headers + full body) in a single call. This is
%% the fast path for the common request/response case: one message to the
%% connection, coalescing HEADERS with flow-control-ready DATA frames (and
%% batching consecutive compatible responses), versus the two round-trips of
%% send_response/4 followed by send_data/4. Falls back to the granular path
%% transparently for oversized header blocks (CONTINUATION) and CONNECT tunnels.
%% Non-empty bodies exceeding the 1 MiB per-stream send buffer cap are rejected
%% atomically with `{error, send_buffer_full}' before encoding or writing
%% headers so the stream stays clean for chunked recovery via send_response/4 +
%% send_data/4,5 (no-content responses drop the body and succeed).
-spec respond(connection(), stream_id(), status(), headers(), binary()) ->
    ok | {error, term()}.
respond(Conn, StreamId, Status, Headers, Body) ->
    case h2_connection:respond(Conn, StreamId, Status, Headers, Body) of
        need_fallback ->
            case h2_connection:send_response(Conn, StreamId, Status, Headers) of
                ok  -> h2_connection:send_data(Conn, StreamId, Body, true);
                Err -> Err
            end;
        Result ->
            Result
    end.

%% @doc Fire-and-forget variant of {@link respond/5}.
%% Checks whether `Conn' is alive up front and returns `{error, closed}'
%% immediately when the connection is gone; otherwise sends an asynchronous
%% cast without waiting for a reply or socket write. Consecutive
%% `respond_async/5', `respond/5', and `consume_async/3' operations coalesce in
%% the connection's strict-FIFO outbound batch (capped at 64 items and 64 KiB
%% wire bytes). Oversized header blocks (CONTINUATION) and CONNECT responses
%% are handled inside the connection after flushing any pending batch. Outbound
%% validation or send-buffer cap errors on an open stream that has not yet sent
%% a final response reset that stream with `INTERNAL_ERROR' so the peer does
%% not hang; closed, unknown, or already-responded streams and
%% `preface'/`closing' states are silently ignored.
-spec respond_async(connection(), stream_id(), status(), headers(), binary()) ->
    ok | {error, closed}.
respond_async(Conn, StreamId, Status, Headers, Body) ->
    h2_connection:respond_async(Conn, StreamId, Status, Headers, Body).

%% ============================================================================
%% Common API
%% ============================================================================

%% @doc Send data on a stream.
-spec send_data(connection(), stream_id(), binary()) -> ok | {error, term()}.
send_data(Conn, StreamId, Data) ->
    h2_connection:send_data(Conn, StreamId, Data).

%% @doc Send data on a stream with end_stream flag.
%%
%% Non-blocking backpressure: when the peer's send window is exhausted the data
%% is buffered, and `{error, send_buffer_full}' is returned once the buffer would
%% exceed the per-stream cap, so the caller backs off instead of growing memory
%% without bound. For a blocking variant see send_data/5.
-spec send_data(connection(), stream_id(), binary(), boolean()) -> ok | {error, term()}.
send_data(Conn, StreamId, Data, EndStream) ->
    h2_connection:send_data(Conn, StreamId, Data, EndStream).

%% @doc Send data with per-call options. Pass `#{block => Timeout}' (ms or
%% `infinity') to block until the peer's window accepts the data, returning `ok',
%% or `{error, timeout}' if the window does not open in time (the data may still
%% be queued; the caller should slow down or cancel the stream).
-spec send_data(connection(), stream_id(), binary(), boolean(), map()) ->
    ok | {error, term()}.
send_data(Conn, StreamId, Data, EndStream, Opts) ->
    h2_connection:send_data(Conn, StreamId, Data, EndStream, Opts).

%% @doc Acknowledge consumption of ByteCount received bytes on a manual
%% flow-control stream, replenishing its receive window. Receive-side
%% backpressure: a handler calls this only after processing data, gating the
%% peer's WINDOW_UPDATE on consumer progress. No-op on auto-mode streams.
-spec consume(connection(), stream_id(), non_neg_integer()) -> ok | {error, term()}.
consume(Conn, StreamId, ByteCount) ->
    h2_connection:consume(Conn, StreamId, ByteCount).

%% @doc Fire-and-forget variant of {@link consume/3}.
%% Sends an asynchronous cast to the connection process without waiting for a
%% reply or socket write, coalescing consecutive WINDOW_UPDATE frames in the
%% connection's outbound batch. Silently ignores auto-mode, closed, or unknown
%% streams (and dead connections).
-spec consume_async(connection(), stream_id(), non_neg_integer()) -> ok.
consume_async(Conn, StreamId, ByteCount) ->
    h2_connection:consume_async(Conn, StreamId, ByteCount).

%% @doc Send trailers on a stream.
-spec send_trailers(connection(), stream_id(), headers()) -> ok | {error, term()}.
send_trailers(Conn, StreamId, Trailers) ->
    h2_connection:send_trailers(Conn, StreamId, Trailers).

%% @doc Cancel a stream.
-spec cancel(connection(), stream_id()) -> ok | {error, term()}.
cancel(Conn, StreamId) ->
    h2_connection:cancel_stream(Conn, StreamId).

%% @doc Cancel a stream with a specific error code.
-spec cancel(connection(), stream_id(), error_code()) -> ok | {error, term()}.
cancel(Conn, StreamId, ErrorCode) ->
    h2_connection:cancel_stream(Conn, StreamId, ErrorCode).

%% @doc Fire-and-forget variant of {@link cancel/2}.
%% Sends an asynchronous cast to reset the stream with error code `cancel'
%% without waiting for a reply or socket write. Silently ignores closed or
%% unknown streams (and dead connections).
-spec cancel_async(connection(), stream_id()) -> ok.
cancel_async(Conn, StreamId) ->
    h2_connection:cancel_stream_async(Conn, StreamId).

%% @doc Fire-and-forget variant of {@link cancel/3}.
%% Sends an asynchronous cast to reset the stream with `ErrorCode' without
%% waiting for a reply or socket write. Silently ignores closed or unknown
%% streams (and dead connections).
-spec cancel_async(connection(), stream_id(), error_code()) -> ok.
cancel_async(Conn, StreamId, ErrorCode) ->
    h2_connection:cancel_stream_async(Conn, StreamId, ErrorCode).

%% @deprecated Use {@link cancel/2} instead.
-spec cancel_stream(connection(), stream_id()) -> ok | {error, term()}.
cancel_stream(Conn, StreamId) ->
    cancel(Conn, StreamId).

%% @deprecated Use {@link cancel/3} instead.
-spec cancel_stream(connection(), stream_id(), error_code()) -> ok | {error, term()}.
cancel_stream(Conn, StreamId, ErrorCode) ->
    cancel(Conn, StreamId, ErrorCode).

%% @doc Register a pid to receive a stream's events.
%% Routes every event for the stream — `{response,...}', `{data,...}',
%% `{trailers,...}', `{informational,...}', `{stream_reset,...}' — to the
%% handler pid as `{h2, Conn, Event}'. By default the connection replays any
%% events buffered before the handler was registered, in arrival order, so a
%% response/trailers that raced ahead of registration is never dropped to the
%% owner. The call returns `ok'. Pass `#{drain_buffer => true}' to instead get
%% the buffered DATA back in the reply (`{ok, [{Data, Fin}, ...]}') and forward
%% it yourself (kept for the WebSocket/MASQUE tunnel callers).
%%
%% To avoid the registration race entirely, set the handler at stream creation
%% with `h2:request(Conn, Headers, #{handler => Pid})'.
%%
%% Backpressure: by default incoming DATA replenishes the receive window on
%% dispatch, so a slow handler's mailbox can grow unbounded. Pass
%% `#{flow_control => manual}' (here or at request time) to gate window
%% replenishment on consume/3 — the handler calls `h2:consume(Conn, StreamId, N)'
%% after processing N bytes, bounding in-flight data to one window.
-spec set_stream_handler(connection(), stream_id(), pid()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, Pid) ->
    h2_connection:set_stream_handler(Conn, StreamId, Pid).

-spec set_stream_handler(connection(), stream_id(), pid(), map()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
set_stream_handler(Conn, StreamId, Pid, Opts) ->
    h2_connection:set_stream_handler(Conn, StreamId, Pid, Opts).

-spec unset_stream_handler(connection(), stream_id()) -> ok.
unset_stream_handler(Conn, StreamId) ->
    h2_connection:unset_stream_handler(Conn, StreamId).

%% @doc Initiate graceful connection shutdown.
%%
%% Sends GOAWAY so the peer opens no new streams, lets the streams already
%% open finish, then closes the connection. The owner gets
%% `{h2, Conn, {closed, goaway_drained}}' once they have all ended, or
%% `{closed, goaway_timeout}' if the `goaway_timeout' option ran out first.
-spec goaway(connection()) -> ok | {error, term()}.
goaway(Conn) ->
    h2_connection:send_goaway(Conn).

%% @doc Initiate connection shutdown with an error code, or with options.
%%
%% With an error code other than `no_error' the connection closes right after
%% the final GOAWAY. With a map, `error' sets the code (default `no_error')
%% and `timeout' overrides the connection's `goaway_timeout' for this
%% shutdown.
-spec goaway(connection(), error_code() | #{error => error_code(),
                                            timeout => timeout()}) ->
    ok | {error, term()}.
goaway(Conn, ErrorCodeOrOpts) ->
    h2_connection:send_goaway(Conn, ErrorCodeOrOpts).

%% @doc Close the connection immediately.
-spec close(connection()) -> ok.
close(Conn) ->
    h2_connection:close(Conn).

%% @doc Get local settings.
-spec get_settings(connection()) -> h2_settings:settings().
get_settings(Conn) ->
    h2_connection:get_settings(Conn).

%% @doc Get peer settings.
-spec get_peer_settings(connection()) -> h2_settings:settings().
get_peer_settings(Conn) ->
    h2_connection:get_peer_settings(Conn).

%% @doc Return the address of the connection's peer.
%%
%% A connection reads the peer address once, when it starts, so repeated calls
%% do not query the underlying socket and it still answers while it closes;
%% once it is gone the call returns `{error, closed}'.
-spec peername(connection()) ->
    {ok, {inet:ip_address(), inet:port_number()}} | {error, term()}.
peername(Conn) ->
    h2_connection:peername(Conn).

%% @doc Return the peer's TLS certificate, DER-encoded.
%%
%% On a server connection this is the client certificate, which is only
%% present when the server asked for one: start it with
%% `verify => verify_peer' and the `cacerts' that sign client certificates.
%% OTP then refuses clients without one; add
%% `ssl_opts => [{fail_if_no_peer_cert, false}]' to let them in.
%% Returns `{error, no_peercert}' when the peer sent no certificate or the
%% connection is cleartext.
%%
%% `Conn' is a connection pid or a socket (`ssl' or `gen_tcp'), as for
%% `h1:peercert/1'. A connection reads the certificate once, when it starts,
%% so it still answers while it closes; once it is gone the call returns
%% `{error, closed}'.
%%
%% ```
%% case h2:peercert(Conn) of
%%     {ok, Der}               -> public_key:pkix_decode_cert(Der, otp);
%%     {error, no_peercert}    -> anonymous
%% end.
%% '''
-spec peercert(connection() | ssl:sslsocket() | gen_tcp:socket()) ->
    {ok, binary()} | {error, term()}.
peercert(Conn) when is_pid(Conn) ->
    h2_connection:peercert(Conn);
peercert(Socket) ->
    h2_connection:sock_peercert(Socket).

%% @doc Return what the connection runs over.
%%
%% `Info' always has `transport => tcp | ssl'. Over TLS it also has
%% `tls_version' (for example `` 'tlsv1.3' ''), `alpn' when a protocol was
%% negotiated, and `sni_hostname' when the client sent one. Only a server
%% connection has `sni_hostname'. Use it to apply transport requirements such
%% as draft-ietf-webtrans-http2 §7, which only allows WebTransport over TLS 1.3
%% on OTP, or to answer 421 when a request's host is not the SNI name.
%%
%% `Conn' is a connection pid or a socket (`ssl' or `gen_tcp'). The keys and
%% the answers are those of `h1:connection_info/1', so you can treat both
%% alike. A connection reads the values once, when it starts, so it still
%% answers while it closes; once it is gone the call returns
%% `{error, closed}'.
%%
%% ```
%% case h2:connection_info(Conn) of
%%     {ok, #{tls_version := 'tlsv1.3'}} -> accept;
%%     {ok, _}                          -> reject
%% end.
%% '''
-spec connection_info(connection() | ssl:sslsocket() | gen_tcp:socket()) ->
    {ok, #{transport := tcp | ssl,
           tls_version => ssl:protocol_version(),
           alpn => binary(),
           sni_hostname => string()}} | {error, term()}.
connection_info(Conn) when is_pid(Conn) ->
    h2_connection:connection_info(Conn);
connection_info(Socket) ->
    h2_connection:sock_connection_info(Socket).

%% @doc Transfer connection ownership.
-spec controlling_process(connection(), pid()) -> ok | {error, term()}.
controlling_process(Conn, NewOwner) ->
    h2_connection:controlling_process(Conn, NewOwner).

%% ============================================================================
%% Internal Functions
%% ============================================================================

merge_opts(Default, Override) ->
    lists:ukeymerge(1,
        lists:ukeysort(1, Override),
        lists:ukeysort(1, Default)).

%% Build inet listen options from the `ip'/`inet6' server opts. An IPv6
%% `ip' tuple (or `inet6 => true') selects the inet6 family; `ip' sets the
%% bind address. Returned as a list for the gen_tcp/ssl listen opts.
socket_addr_opts(Opts) ->
    IP = maps:get(ip, Opts, undefined),
    Family = case {IP, maps:get(inet6, Opts, false)} of
        {{_, _, _, _, _, _, _, _}, _} -> [inet6];
        {_, true} -> [inet6];
        _ -> []
    end,
    Addr = case IP of
        undefined -> [];
        _ -> [{ip, IP}]
    end,
    Family ++ Addr.

load_file(Path) when is_list(Path) -> Path;
load_file(Path) when is_binary(Path) -> binary_to_list(Path).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

%% A listen socket that cannot be handed to the listener (here: already
%% closed) fails the start and leaves no listener behind.
start_listener_transfer_failure_test() ->
    {ok, _} = application:ensure_all_started(h2),
    Before = length(supervisor:which_children(h2_sup)),
    {ok, LSock} = gen_tcp:listen(0, [binary, {active, false}]),
    ok = gen_tcp:close(LSock),
    Ref = make_ref(),
    Result = start_listener(tcp, LSock, 0, Ref, #{
        transport => tcp,
        listen_socket => LSock,
        acceptor_count => 1,
        ref => Ref,
        acceptor_fun => fun(_) -> receive after infinity -> ok end end,
        server_state => #{}
    }),
    ?assertEqual({error, {controlling_process_failed, closed}}, Result),
    ?assertEqual(Before, length(supervisor:which_children(h2_sup))).

merge_opts_test() ->
    Default = [{a, 1}, {b, 2}],
    Override = [{b, 3}, {c, 4}],
    Merged = merge_opts(Default, Override),
    ?assertEqual(1, proplists:get_value(a, Merged)),
    ?assertEqual(3, proplists:get_value(b, Merged)),
    ?assertEqual(4, proplists:get_value(c, Merged)).

build_server_ssl_opts_nodelay_test() ->
    {ok, DefaultOpts} = build_server_ssl_opts("cert.pem", "key.pem", #{}),
    ?assertEqual(true, proplists:get_value(nodelay, DefaultOpts)),
    {ok, OverrideOpts} = build_server_ssl_opts("cert.pem", "key.pem",
                                               #{ssl_opts => [{nodelay, false}]}),
    ?assertEqual(false, proplists:get_value(nodelay, OverrideOpts)).

-endif.
