%% @doc When the peer goes away, the owner and stream handlers must learn it
%% promptly. Three paths delayed {closed, _} by about 5 s:
%%
%% - On a server TLS socket, ssl:close/1 waits up to 5 s for a silent peer to
%%   close TCP, and terminate/3 closed before notifying.
%% - A connection that had sent GOAWAY for a connection error dropped bytes
%%   the peer sent afterwards without asking the socket for more, so the
%%   peer's close was never seen until the 5 s close timer fired.
%% - In closing(enter, ...) and closing(info, {tcp|ssl, Socket, _Data}, ...),
%%   ignoring {error, closed} from set_active/2 left the connection parked in
%%   closing for the full 5 s close timer when the peer closed before
%%   set_active/2 ran (notably over TLS after GOAWAY(ENHANCE_YOUR_CALM)).
-module(h2_tls_close_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(ENHANCE_YOUR_CALM, 11).
%% Well under the 5 s close timer.
-define(BOUND, 500).

close_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"TLS: handler told promptly when the server sees ssl_closed first",
       {timeout, 30, fun() -> peer_closes(ssl) end}},
      {"TCP: handler told promptly when the server sees tcp_closed first",
       {timeout, 30, fun() -> peer_closes(gen_tcp) end}},
      {"TLS: handler told promptly when a peer GOAWAY ends the connection",
       {timeout, 30, fun() -> goaway_owner_exit_first(ssl) end}},
      {"TCP: handler told promptly when a peer GOAWAY ends the connection",
       {timeout, 30, fun() -> goaway_owner_exit_first(gen_tcp) end}},
      {"TLS: peer close seen after a connection error and more data",
       {timeout, 30, fun() -> close_after_connection_error(ssl) end}},
      {"TCP: peer close seen after a connection error and more data",
       {timeout, 30, fun() -> close_after_connection_error(gen_tcp) end}},
      {"TLS: immediate teardown when peer closes right after GOAWAY(ENHANCE_YOUR_CALM)",
       {timeout, 30, fun() -> close_after_enhance_your_calm(ssl) end}},
      {"TCP: immediate teardown when peer closes right after GOAWAY(ENHANCE_YOUR_CALM)",
       {timeout, 30, fun() -> close_after_enhance_your_calm(gen_tcp) end}},
      {"TLS: immediate teardown when peer closes before closing(enter) set_active",
       {timeout, 30, fun() -> close_before_closing_enter(ssl) end}},
      {"TCP: immediate teardown when peer closes before closing(enter) set_active",
       {timeout, 30, fun() -> close_before_closing_enter(gen_tcp) end}},
      {"TLS: immediate teardown when peer closes right after trailing data in closing",
       {timeout, 30, fun() -> close_during_closing_drain(ssl) end}},
      {"TCP: immediate teardown when peer closes right after trailing data in closing",
       {timeout, 30, fun() -> close_during_closing_drain(gen_tcp) end}},
      {"client close returns promptly when the server keeps its socket",
       {timeout, 30, fun client_close/0}}]}.

%% The peer closes its socket without a GOAWAY.
peer_closes(T) ->
    {Ref, Relay, Sock, Conn} = server_with_stream(T),
    try
        T0 = now_ms(),
        ok = T:close(Sock),
        assert_closed_within(Conn, T0)
    after
        stop_relay(Relay),
        h2:stop_server(Ref)
    end.

%% The peer sends GOAWAY and keeps TCP open. The server answers with its own
%% GOAWAY and drains (RFC 9113 §6.8); with goaway_timeout 0 the open stream
%% ends the drain at once, so the connection stops while the peer is still
%% there. The relay passes the GOAWAY, then forwards nothing more with both
%% sockets open.
goaway_owner_exit_first(T) ->
    {Ref, Relay, Sock, Conn} = server_with_stream(T, #{goaway_timeout => 0}),
    try
        freeze_after_next(Relay),
        MRef = monitor(process, Conn),
        T0 = now_ms(),
        ok = T:send(Sock, h2_frame:encode(h2_frame:goaway(1, no_error, <<>>))),
        assert_closed_within(Conn, T0),
        %% The connection itself is gone too, not stuck closing the socket.
        receive {'DOWN', MRef, process, Conn, _} -> ok after ?BOUND -> error(conn_alive) end
    after
        stop_relay(Relay),
        _ = T:close(Sock),
        h2:stop_server(Ref)
    end.

%% WINDOW_UPDATE with a zero increment on stream 0 is a connection error
%% (RFC 9113 §6.9): the server sends GOAWAY, half-closes and waits for the
%% peer to close. The relay drops what the server sends, so the peer has not
%% seen the GOAWAY when, once the server is closing, it sends one more frame
%% and then closes; the server must still see the close.
close_after_connection_error(T) ->
    {Ref, Relay, Sock, Conn} = server_with_stream(T),
    try
        hold_down(Relay),
        ok = T:send(Sock, <<4:24, 8:8, 0:8, 0:1, 0:31, 0:32>>),
        ok = wait_state(Conn, closing, 100),
        ok = T:send(Sock, h2_frame:encode(h2_frame:ping(<<0:64>>))),
        timer:sleep(50),
        T0 = now_ms(),
        ok = T:close(Sock),
        assert_closed_within(Conn, T0)
    after
        stop_relay(Relay),
        h2:stop_server(Ref)
    end.

%% Peer floods PING frames (RFC 9113 §10.5), reads GOAWAY(ENHANCE_YOUR_CALM),
%% and immediately closes its socket. On TLS, the peer's close often arrives
%% before closing(enter, ...) calls set_active/2, making ssl:setopts/2 return
%% {error, closed} with no {ssl_closed, Socket} ever delivered. Run a small
%% concurrent wave so the race is hit reliably on both transports and every
%% connection (h2_connection + owner) tears down well under ?CLOSE_TIMEOUT_MS.
close_after_enhance_your_calm(T) ->
    Parent = self(),
    Handler = fun(Conn, StreamId, _M, _P, _H) ->
                      ok = h2:set_stream_handler(Conn, StreamId, Parent),
                      Parent ! {conn_ready, Conn}
              end,
    {ok, Ref} = start_server(T, Handler, #{}),
    Port = h2:server_port(Ref),
    Workers = 16,
    PingFlood = lists:duplicate(45, h2_frame:encode(h2_frame:ping(<<0:64>>))),
    try
        Pids = [spawn_link(fun() ->
                    calm_worker(T, Port, PingFlood, Parent)
                end) || _ <- lists:seq(1, Workers)],
        Conns = [receive {conn_ready, C} -> C after 5000 -> error(no_request) end
                 || _ <- lists:seq(1, Workers)],
        Monitors = [monitor_conn_and_owner(C) || C <- Conns],
        lists:foreach(fun(P) -> P ! go end, Pids),
        %% Wait for every worker to observe GOAWAY(ENHANCE_YOUR_CALM) and close.
        lists:foreach(fun(P) ->
            receive
                {worker_done, P, ok} -> ok;
                {worker_done, P, Err} -> error(Err)
            after 10000 ->
                error(worker_timeout)
            end
        end, Pids),
        T0 = now_ms(),
        %% Every connection (and its linked server_connection_loop owner) must
        %% notify {closed, _} and exit promptly, never parking for 5000 ms.
        lists:foreach(fun({C, ConnRef, OwnerRefs}) ->
            receive
                {h2, C, {closed, _}} -> ok
            after ?BOUND ->
                error({conn_parked_in_closing, C, now_ms() - T0})
            end,
            await_down(ConnRef, C, T0),
            lists:foreach(fun({OPid, ORef}) ->
                await_down(ORef, OPid, T0)
            end, OwnerRefs)
        end, Monitors),
        ?assert(now_ms() - T0 < ?BOUND)
    after
        h2:stop_server(Ref)
    end.

calm_worker(T, Port, PingFlood, Parent) ->
    {ok, Sock} = connect(T, Port),
    Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>},
               {<<":scheme">>, <<"https">>}, {<<":authority">>, <<"localhost">>}],
    {Block, _} = h2_hpack:encode(Headers, h2_hpack:new_context()),
    ok = T:send(Sock, [?PREFACE,
                       h2_frame:encode(h2_frame:settings([])),
                       h2_frame:encode(h2_frame:settings_ack()),
                       h2_frame:encode(h2_frame:headers(1, Block, false))]),
    receive go -> ok after 5000 -> error(no_go) end,
    ok = T:send(Sock, PingFlood),
    Result = case read_goaway_code(T, Sock, <<>>, now_ms() + 5000) of
        {ok, ?ENHANCE_YOUR_CALM} -> ok;
        Other -> {unexpected_goaway, Other}
    end,
    _ = T:close(Sock),
    Parent ! {worker_done, self(), Result}.

read_goaway_code(T, Sock, Buf, Deadline) ->
    case h2_frame:decode(Buf) of
        {ok, {goaway, _LastId, Code, _Debug}, _Rest} ->
            {ok, Code};
        {ok, _OtherFrame, Rest} ->
            read_goaway_code(T, Sock, Rest, Deadline);
        {more, _} ->
            Rem = Deadline - now_ms(),
            case Rem > 0 andalso T:recv(Sock, 0, Rem) of
                {ok, Data} ->
                    read_goaway_code(T, Sock, <<Buf/binary, Data/binary>>, Deadline);
                Err ->
                    {recv_error, Err}
            end;
        {error, Reason} ->
            {decode_error, Reason}
    end.

%% Peer triggers GOAWAY(ENHANCE_YOUR_CALM) via an RST_STREAM flood (zero prior
%% server writes) and closes immediately without waiting for GOAWAY, so the
%% peer close arrives before closing(enter, ...) calls set_active/2.
close_before_closing_enter(T) ->
    Self = self(),
    Handler = fun(Conn, StreamId, _M, _P, _H) ->
                      ok = h2:set_stream_handler(Conn, StreamId, Self),
                      Self ! {conn_ready, Conn}
              end,
    {ok, Ref} = start_server(T, Handler, #{}),
    Port = h2:server_port(Ref),
    %% 205 RST_STREAM frames exceed the 100/s limit even across a 1 s tick.
    RstFlood = lists:duplicate(205, h2_frame:encode(h2_frame:rst_stream(1, cancel))),
    try
        lists:foreach(fun(_) ->
            {ok, Sock} = connect(T, Port),
            Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>},
                       {<<":scheme">>, <<"https">>}, {<<":authority">>, <<"localhost">>}],
            {Block, _} = h2_hpack:encode(Headers, h2_hpack:new_context()),
            ok = T:send(Sock, [?PREFACE,
                               h2_frame:encode(h2_frame:settings([])),
                               h2_frame:encode(h2_frame:settings_ack()),
                               h2_frame:encode(h2_frame:headers(1, Block, false))]),
            Conn = receive {conn_ready, C} -> C after 5000 -> error(no_request) end,
            {Conn, ConnRef, OwnerRefs} = monitor_conn_and_owner(Conn),
            ok = T:send(Sock, RstFlood),
            T0 = now_ms(),
            ok = T:close(Sock),
            assert_closed_within(Conn, T0),
            await_down(ConnRef, Conn, T0),
            lists:foreach(fun({OPid, ORef}) ->
                await_down(ORef, OPid, T0)
            end, OwnerRefs)
        end, lists:seq(1, 5))
    after
        h2:stop_server(Ref)
    end.

%% Peer sends trailing data while the server is in closing and immediately
%% closes its socket (without waiting for the server to finish draining), so
%% closing(info, {tcp|ssl, Socket, _Data}, State) sees set_active/2 fail.
close_during_closing_drain(T) ->
    lists:foreach(fun(_) ->
        {Ref, Relay, Sock, Conn} = server_with_stream(T),
        try
            {Conn, ConnRef, OwnerRefs} = monitor_conn_and_owner(Conn),
            hold_down(Relay),
            ok = T:send(Sock, <<4:24, 8:8, 0:8, 0:1, 0:31, 0:32>>),
            ok = wait_state(Conn, closing, 100),
            %% Send trailing frames and close immediately back-to-back.
            ok = T:send(Sock, lists:duplicate(4, h2_frame:encode(h2_frame:ping(<<0:64>>)))),
            T0 = now_ms(),
            ok = T:close(Sock),
            assert_closed_within(Conn, T0),
            await_down(ConnRef, Conn, T0),
            lists:foreach(fun({OPid, ORef}) ->
                await_down(ORef, OPid, T0)
            end, OwnerRefs)
        after
            stop_relay(Relay),
            h2:stop_server(Ref)
        end
    end, lists:seq(1, 5)).

monitor_conn_and_owner(Conn) ->
    ConnRef = monitor(process, Conn),
    Owners = case process_info(Conn, links) of
        {links, Links} -> [P || P <- Links, is_pid(P)];
        undefined -> []
    end,
    ?assertNotEqual([], Owners),
    OwnerRefs = [{P, monitor(process, P)} || P <- Owners],
    {Conn, ConnRef, OwnerRefs}.

await_down(MRef, Pid, T0) ->
    receive
        {'DOWN', MRef, process, Pid, _} ->
            ?assert(now_ms() - T0 < ?BOUND)
    after ?BOUND ->
        error({process_still_alive, Pid, now_ms() - T0})
    end.

%% A raw TLS server that completes the h2 handshake, behind a relay that then
%% forwards nothing more with both sockets open, so the client's close is
%% never answered. OTP's ssl only waits for the peer in the server role, so
%% this guards the client side rather than reproducing a stall.
client_close() ->
    #{server := {Cert, Key}} = certs(),
    {ok, LSock} = ssl:listen(0, [binary, {active, false}, {reuseaddr, true},
                                 {certfile, Cert}, {keyfile, Key},
                                 {alpn_preferred_protocols, [<<"h2">>]}]),
    {ok, {_, Port}} = ssl:sockname(LSock),
    Self = self(),
    Peer = spawn_link(fun() ->
                              {ok, TS} = ssl:transport_accept(LSock, 5000),
                              {ok, S} = ssl:handshake(TS, 5000),
                              ok = ssl:send(S, [h2_frame:encode(h2_frame:settings([])),
                                                h2_frame:encode(h2_frame:settings_ack())]),
                              Self ! peer_ready,
                              receive stop -> ssl:close(S) end
                      end),
    {Relay, RelayPort} = relay(Port),
    try
        {ok, Conn} = h2:connect("localhost", RelayPort,
                                #{ssl_opts => [{verify, verify_none}]}),
        receive peer_ready -> ok after 5000 -> error(no_peer) end,
        freeze(Relay),
        T0 = now_ms(),
        ok = h2:close(Conn),
        ?assert(now_ms() - T0 < ?BOUND),
        receive {h2, Conn, {closed, _}} -> ok
        after 1000 -> error(no_closed)
        end
    after
        stop_relay(Relay),
        Peer ! stop,
        ssl:close(LSock)
    end.

%% ---------------------------------------------------------------------------

%% A server whose handler makes the test process the request stream's handler
%% and answers nothing; a raw client, through a relay, opens one stream on it.
server_with_stream(T) ->
    server_with_stream(T, #{}).

server_with_stream(T, Opts) ->
    Self = self(),
    Handler = fun(Conn, StreamId, _M, _P, _H) ->
                      ok = h2:set_stream_handler(Conn, StreamId, Self),
                      Self ! {registered, Conn}
              end,
    {ok, Ref} = start_server(T, Handler, Opts),
    {Relay, RelayPort} = relay(h2:server_port(Ref)),
    {ok, Sock} = connect(T, RelayPort),
    Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>},
               {<<":scheme">>, <<"https">>}, {<<":authority">>, <<"localhost">>}],
    {Block, _} = h2_hpack:encode(Headers, h2_hpack:new_context()),
    ok = T:send(Sock, [?PREFACE,
                       h2_frame:encode(h2_frame:settings([])),
                       h2_frame:encode(h2_frame:settings_ack()),
                       h2_frame:encode(h2_frame:headers(1, Block, false))]),
    Conn = receive {registered, C} -> C after 5000 -> error(no_request) end,
    {Ref, Relay, Sock, Conn}.

start_server(ssl, Handler, Opts) ->
    #{server := {Cert, Key}} = certs(),
    h2:start_server(0, Opts#{cert => Cert, key => Key, handler => Handler});
start_server(gen_tcp, Handler, Opts) ->
    h2:start_server(0, Opts#{transport => tcp, handler => Handler}).

connect(ssl, Port) ->
    ssl:connect("localhost", Port, [binary, {active, false}, {verify, verify_none},
                                    {alpn_advertised_protocols, [<<"h2">>]}], 5000);
connect(gen_tcp, Port) ->
    gen_tcp:connect("localhost", Port, [binary, {active, false}], 5000).

%% A TCP relay to Port. Once frozen it forwards nothing more but keeps both
%% sockets open, like a peer that has gone silent. In hold mode it keeps
%% forwarding client-to-server but drops what the server sends.
relay(Port) ->
    {ok, L} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}]),
    {ok, LPort} = inet:port(L),
    Pid = spawn(fun() ->
                        {ok, A} = gen_tcp:accept(L, 5000),
                        %% exit_on_close false: the server's half-close
                        %% must not close this end on its own.
                        {ok, B} = gen_tcp:connect("localhost", Port,
                                                  [binary, {active, false},
                                                   {exit_on_close, false}], 5000),
                        ok = inet:setopts(A, [{active, true}]),
                        ok = inet:setopts(B, [{active, true}]),
                        relay_loop(A, B, forward)
                end),
    ok = gen_tcp:controlling_process(L, Pid),
    {Pid, LPort}.

relay_loop(A, B, Mode) ->
    receive
        {tcp, A, Data} when Mode =/= frozen ->
            _ = gen_tcp:send(B, Data),
            relay_loop(A, B, case Mode of once -> frozen; _ -> Mode end);
        {tcp, B, _Data} when Mode =:= hold ->
            relay_loop(A, B, Mode);
        {tcp_closed, B} when Mode =:= hold ->
            %% The server's half-close: keep the client side open.
            relay_loop(A, B, Mode);
        {tcp, B, Data} when Mode =/= frozen ->
            _ = gen_tcp:send(A, Data),
            relay_loop(A, B, Mode);
        {tcp_closed, A} when Mode =/= frozen ->
            _ = gen_tcp:close(B),
            relay_loop(A, B, Mode);
        {tcp_closed, B} when Mode =/= frozen ->
            _ = gen_tcp:close(A),
            relay_loop(A, B, Mode);
        {freeze, From} ->
            From ! {frozen, self()},
            relay_loop(A, B, frozen);
        {freeze_after_next, From} ->
            From ! {frozen, self()},
            relay_loop(A, B, once);
        {hold_down, From} ->
            From ! {frozen, self()},
            relay_loop(A, B, hold);
        stop ->
            ok;
        _ ->
            relay_loop(A, B, Mode)
    end.

freeze(Relay) -> relay_call(Relay, freeze).

%% Forward the next client-to-server chunk, then freeze.
freeze_after_next(Relay) -> relay_call(Relay, freeze_after_next).

relay_call(Relay, Msg) ->
    Relay ! {Msg, self()},
    receive {frozen, Relay} -> ok after 5000 -> error(relay) end.

wait_state(Conn, Name, 0) ->
    error({not_in_state, Name, sys:get_state(Conn)});
wait_state(Conn, Name, N) ->
    case sys:get_state(Conn) of
        {Name, _} -> ok;
        _ -> timer:sleep(10), wait_state(Conn, Name, N - 1)
    end.

%% Drop server-to-client bytes from now on.
hold_down(Relay) -> relay_call(Relay, hold_down).

stop_relay(Relay) -> Relay ! stop.

assert_closed_within(Conn, T0) ->
    receive
        {h2, Conn, {closed, _}} ->
            ?assert(now_ms() - T0 < ?BOUND)
    after 10000 ->
        error(no_closed)
    end.

now_ms() -> erlang:monotonic_time(millisecond).

certs() ->
    Dir = filename:join("/tmp", "h2_tls_close_" ++ os:getpid()),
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
    #{server => {Cert, Key}}.

-endif.
