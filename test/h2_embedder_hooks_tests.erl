%% @doc Tests for opt-in embedder dispatch hooks:
%%   * 6-arity handler (fun/6 and Module:handle_request/6) receiving cached
%%     `ConnInfo = #{peer := Peer, peercert := PeerCert}'
%%   * `handler_mode => inline' vs default `spawn' (including crash isolation)
%%   * connection-level `flow_control => manual' (race-free from byte 0,
%%     buffered replay, and manual->auto handoff flush)
%%   * connection-level `stream_handler => Pid' (direct routing, per-stream
%%     override, teardown notification)
%%   * option validation in start_server/2 and serve_socket/2
%%   * h2spec conformance under inline + 6-arity mode
-module(h2_embedder_hooks_tests).

-export([handle_request/6]).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

embedder_hooks_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"6-arity fun handler gets cached peer and peercert over TCP and mTLS",
       {timeout, 30, fun arity6_fun_tcp_and_mtls/0}},
      {"6-arity module handler receives ConnInfo",
       {timeout, 30, fun arity6_module_handler/0}},
      {"handler_mode inline runs in connection loop without spawning and isolates crashes",
       {timeout, 30, fun handler_mode_inline_and_spawn/0}},
      {"connection-level flow_control => manual gates WINDOW_UPDATE from byte 0 and replays",
       {timeout, 30, fun conn_level_manual_flow_control/0}},
      {"switching manual -> auto via set_stream_handler flushes unacked window",
       {timeout, 30, fun manual_to_auto_handoff_flushes_window/0}},
      {"connection-level stream_handler routes events directly and supports per-stream override",
       {timeout, 30, fun conn_level_stream_handler/0}},
      {"invalid embedder options are refused before listening or taking a socket",
       {timeout, 30, fun invalid_embedder_opts_refused/0}},
      {"inline 6-arity server passes h2spec generic suite over h2c",
       {timeout, 60, fun h2spec_inline_arity6/0}}]}.

%% Module callback for handle_request/6 test.
handle_request(Conn, Sid, Method, Path, _Headers, ConnInfo) ->
    case persistent_term:get({?MODULE, test_pid}, undefined) of
        undefined -> ok;
        Pid -> Pid ! {mod6_called, Method, Path, ConnInfo}
    end,
    h2:respond(Conn, Sid, 200, [], <<"mod6">>).

arity6_fun_tcp_and_mtls() ->
    %% Cleartext h2c: peer is {ok, {{127,0,0,1}, _}}, peercert is {error, no_peercert}
    Self = self(),
    TcpHandler = fun(Conn, Sid, _M, _P, _H, ConnInfo) ->
        Self ! {tcp_info, Conn, ConnInfo},
        h2:respond(Conn, Sid, 200, [], <<"ok">>)
    end,
    {ok, TcpSrv} = h2:start_server(0, #{transport => tcp, handler => TcpHandler}),
    TcpPort = h2:server_port(TcpSrv),
    {ok, TcpClient} = h2:connect("127.0.0.1", TcpPort, #{transport => tcp}),
    try
        ok = h2:wait_connected(TcpClient),
        {ok, Sid1} = h2:request(TcpClient, <<"GET">>, <<"/">>,
                                [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"ok">>, collect_body(TcpClient, Sid1, <<>>)),
        {TcpConn, TcpInfo} = receive {tcp_info, C, I} -> {C, I}
                             after 5000 -> error(no_tcp_info) end,
        ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}},
                       peercert := {error, no_peercert}}, TcpInfo),
        ?assertEqual(h2:peername(TcpConn), maps:get(peer, TcpInfo)),
        ?assertEqual(h2:peercert(TcpConn), maps:get(peercert, TcpInfo))
    after
        _ = h2:close(TcpClient),
        ok = h2:stop_server(TcpSrv)
    end,

    %% mTLS: peercert carries the DER client cert
    #{server := {SCert, SKey}, client := {CCert, CKey}, ca := CA} = certs(),
    TlsHandler = fun(Conn, Sid, _M, _P, _H, ConnInfo) ->
        Self ! {tls_info, Conn, ConnInfo},
        h2:respond(Conn, Sid, 200, [], <<"mtls">>)
    end,
    {ok, TlsSrv} = h2:start_server(0, #{cert => SCert, key => SKey,
                                        verify => verify_peer,
                                        cacerts => [der(CA)],
                                        handler => TlsHandler}),
    TlsPort = h2:server_port(TlsSrv),
    {ok, TlsClient} = h2:connect("localhost", TlsPort,
                                 #{ssl_opts => [{verify, verify_none},
                                                {certfile, CCert},
                                                {keyfile, CKey}]}),
    try
        ok = h2:wait_connected(TlsClient),
        {ok, Sid2} = h2:request(TlsClient, <<"GET">>, <<"/">>,
                                [{<<"host">>, <<"localhost">>}]),
        ?assertEqual(<<"mtls">>, collect_body(TlsClient, Sid2, <<>>)),
        {_TlsConn, TlsInfo} = receive {tls_info, C2, I2} -> {C2, I2}
                              after 5000 -> error(no_tls_info) end,
        ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}}}, TlsInfo),
        ?assertEqual({ok, der(CCert)}, maps:get(peercert, TlsInfo))
    after
        _ = h2:close(TlsClient),
        ok = h2:stop_server(TlsSrv)
    end.

arity6_module_handler() ->
    persistent_term:put({?MODULE, test_pid}, self()),
    {ok, Srv} = h2:start_server(0, #{transport => tcp, handler => ?MODULE}),
    Port = h2:server_port(Srv),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        {ok, Sid} = h2:request(Client, <<"GET">>, <<"/mod6">>,
                               [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"mod6">>, collect_body(Client, Sid, <<>>)),
        receive
            {mod6_called, <<"GET">>, <<"/mod6">>, Info} ->
                ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}},
                               peercert := {error, no_peercert}}, Info)
        after 5000 ->
            error(mod6_not_called)
        end
    after
        persistent_term:erase({?MODULE, test_pid}),
        _ = h2:close(Client),
        ok = h2:stop_server(Srv)
    end.

handler_mode_inline_and_spawn() ->
    %% Use serve_socket/2 so we know the exact server_connection_loop pid.
    %% 1) handler_mode => inline: handler runs IN ServePid; crash returns 500
    %%    and leaves the connection alive for the next request.
    Self = self(),
    InlineHandler = fun(_Conn, _Sid, _M, <<"/crash">>, _H, _Info) ->
        Self ! {ran_in, self()},
        error(boom_inline);
       (Conn, Sid, _M, _Path, _H, _Info) ->
        Self ! {ran_in, self()},
        h2:respond(Conn, Sid, 200, [], <<"inline_ok">>)
    end,
    {LS1, Port1, Acc1} = serve_one(#{handler => InlineHandler, handler_mode => inline}),
    {ok, C1} = h2:connect("127.0.0.1", Port1, #{transport => tcp}),
    try
        ok = h2:wait_connected(C1),
        ServePid1 = receive {serve_pid, P} -> P after 5000 -> error(no_serve_pid) end,
        {ok, S1} = h2:request(C1, <<"GET">>, <<"/ok">>, [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"inline_ok">>, collect_body(C1, S1, <<>>)),
        ?assertEqual(ServePid1, receive {ran_in, P1} -> P1 after 5000 -> error(no_ran_in) end),

        %% Crashing inline handler must return 500 and NOT kill ServePid1.
        {ok, S2} = h2:request(C1, <<"GET">>, <<"/crash">>, [{<<"host">>, <<"127.0.0.1">>}]),
        {Status2, _Body2} = collect_status_and_body(C1, S2),
        ?assertEqual(500, Status2),
        ?assertEqual(ServePid1, receive {ran_in, P2} -> P2 after 5000 -> error(no_ran_in2) end),
        ?assert(is_process_alive(ServePid1)),

        %% Next request on the same connection still succeeds.
        {ok, S3} = h2:request(C1, <<"GET">>, <<"/after">>, [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"inline_ok">>, collect_body(C1, S3, <<>>)),
        ?assertEqual(ServePid1, receive {ran_in, P3} -> P3 after 5000 -> error(no_ran_in3) end)
    after
        _ = h2:close(C1),
        Acc1 ! stop,
        gen_tcp:close(LS1)
    end,

    %% 2) Default (spawn): handler runs in a DIFFERENT pid from ServePid.
    SpawnHandler = fun(Conn, Sid, _M, _P, _H) ->
        Self ! {spawned_in, self()},
        h2:respond(Conn, Sid, 200, [], <<"spawn_ok">>)
    end,
    {LS2, Port2, Acc2} = serve_one(#{handler => SpawnHandler}),
    {ok, C2} = h2:connect("127.0.0.1", Port2, #{transport => tcp}),
    try
        ok = h2:wait_connected(C2),
        ServePid2 = receive {serve_pid, SP2} -> SP2 after 5000 -> error(no_serve_pid) end,
        {ok, S4} = h2:request(C2, <<"GET">>, <<"/">>, [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"spawn_ok">>, collect_body(C2, S4, <<>>)),
        RanPid = receive {spawned_in, P4} -> P4 after 5000 -> error(no_spawned_in) end,
        ?assertNotEqual(ServePid2, RanPid)
    after
        _ = h2:close(C2),
        Acc2 ! stop,
        gen_tcp:close(LS2)
    end.

%% With connection-level `flow_control => manual', incoming DATA frames that
%% arrive BEFORE set_stream_handler must NOT trigger an automatic stream
%% WINDOW_UPDATE (no race window!). Once set_stream_handler registers, buffered
%% DATA is replayed in order and WINDOW_UPDATE goes out only after consume/3.
conn_level_manual_flow_control() ->
    Self = self(),
    Handler = fun(Conn, Sid, <<"GET">>, <<"/bodyless">>, _H, _Info) ->
        %% Bodyless GET: never calls set_stream_handler, still responds cleanly.
        h2:respond(Conn, Sid, 200, [], <<"fast">>);
       (Conn, Sid, <<"POST">>, <<"/upload">>, _H, _Info) ->
        %% Delay registration deliberately until the test has pushed data and
        %% checked that no automatic stream WINDOW_UPDATE was sent.
        Self ! {upload_ready, Conn, Sid, self()},
        receive register_now -> ok after 5000 -> error(no_register_now) end,
        ok = h2:set_stream_handler(Conn, Sid, self()),
        Body = read_manual_body(Conn, Sid, <<>>),
        h2:respond(Conn, Sid, 200, [], integer_to_binary(byte_size(Body)))
    end,
    %% Small stream initial_window_size (20000) so a 16000-byte chunk crosses
    %% the half-window threshold (10000) immediately.
    {ok, Srv} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler,
        handler_mode => spawn,
        flow_control => manual,
        settings => #{initial_window_size => 20000}
    }),
    Port = h2:server_port(Srv),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        Enc0 = h2_hpack:new_context(),

        %% 1) Bodyless GET completes with zero set_stream_handler calls.
        {B0, Enc1} = h2_hpack:encode(
            [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/bodyless">>}], Enc0),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(1, B0, true))),
        {GetBody, Buf1} = raw_read_body(Sock, 1, <<>>, <<>>),
        ?assertEqual(<<"fast">>, GetBody),

        %% 2) POST /upload: send HEADERS + 16000 bytes (over half of 20000)
        %%    BEFORE handler calls set_stream_handler.
        {B1, _Enc2} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/upload">>}], Enc1),
        Chunk1 = binary:copy(<<"a">>, 16000),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(3, B1, false)),
            h2_frame:encode(h2_frame:data(3, Chunk1, false))
        ]),
        {_Conn, 3, HandlerPid} = receive {upload_ready, C, 3, HP} -> {C, 3, HP}
                                 after 5000 -> error(no_upload_ready) end,

        %% Wait briefly and verify NO stream-3 WINDOW_UPDATE was sent automatically.
        {EarlyFrames, Buf2} = raw_drain_frames(Sock, Buf1, 200),
        EarlyStream3WU = [Inc || {window_update, 3, Inc} <- EarlyFrames],
        ?assertEqual([], EarlyStream3WU),

        %% Now let the handler register (without passing flow_control option —
        %% it must inherit manual!) and consume the replayed 16000 bytes.
        HandlerPid ! register_now,
        {WUInc, Buf3} = raw_wait_window_update(Sock, 3, Buf2, 5000),
        ?assertEqual(16000, WUInc),

        %% Send second chunk + END_STREAM; response must report total 20000 bytes.
        Chunk2 = binary:copy(<<"b">>, 4000),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:data(3, Chunk2, true))),
        {RespBody, _Buf4} = raw_read_body(Sock, 3, Buf3, <<>>),
        ?assertEqual(<<"20000">>, RespBody)
    after
        gen_tcp:close(Sock),
        ok = h2:stop_server(Srv)
    end.

%% Switching a stream from manual -> auto via set_stream_handler must flush
%% any already-unacked window bytes so the peer can continue sending.
manual_to_auto_handoff_flushes_window() ->
    Self = self(),
    Handler = fun(Conn, Sid, <<"POST">>, <<"/handoff">>, _H, _Info) ->
        Self ! {handoff_ready, Conn, Sid, self()},
        receive switch_to_auto -> ok after 5000 -> error(no_switch) end,
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => auto}),
        Body = read_auto_body(Conn, Sid, <<>>),
        h2:respond(Conn, Sid, 200, [], integer_to_binary(byte_size(Body)))
    end,
    {ok, Srv} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler,
        flow_control => manual,
        settings => #{initial_window_size => 20000}
    }),
    Port = h2:server_port(Srv),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        {B1, _} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/handoff">>}],
            h2_hpack:new_context()),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(1, B1, false)),
            h2_frame:encode(h2_frame:data(1, binary:copy(<<"z">>, 16000), false))
        ]),
        {_Conn, 1, HP} = receive {handoff_ready, C, 1, P} -> {C, 1, P}
                         after 5000 -> error(no_handoff_ready) end,
        {EarlyFrames, Buf1} = raw_drain_frames(Sock, <<>>, 150),
        ?assertEqual([], [Inc || {window_update, 1, Inc} <- EarlyFrames]),

        %% Switch to auto: connection must immediately send WINDOW_UPDATE(1, 16000).
        HP ! switch_to_auto,
        {WUInc, Buf2} = raw_wait_window_update(Sock, 1, Buf1, 5000),
        ?assertEqual(16000, WUInc),

        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:data(1, binary:copy(<<"q">>, 10000), true))),
        {RespBody, _} = raw_read_body(Sock, 1, Buf2, <<>>),
        ?assertEqual(<<"26000">>, RespBody)
    after
        gen_tcp:close(Sock),
        ok = h2:stop_server(Srv)
    end.

%% Connection-level `stream_handler => RouterPid' routes per-stream events
%% directly without calling set_stream_handler, still allows per-stream
%% override, and receives `{closed, _}' on teardown.
conn_level_stream_handler() ->
    Test = self(),
    Router = spawn_link(fun() -> router_loop(Test) end),
    Handler = fun(Conn, Sid, <<"POST">>, <<"/override">>, _H, _Info) ->
        %% Override per-stream handler for this stream only
        spawn(fun() ->
            ok = h2:set_stream_handler(Conn, Sid, self()),
            Test ! {override_registered, Sid},
            Body = read_auto_body(Conn, Sid, <<>>),
            h2:respond(Conn, Sid, 200, [], <<"over:", Body/binary>>)
        end);
       (Conn, Sid, <<"POST">>, <<"/routed">>, _H, _Info) ->
        %% Wait for router to report the full body delivered directly to it
        spawn(fun() ->
            Test ! {routed_req, Sid, self()},
            Body = receive {routed_body, Sid, B} -> B after 5000 -> error(no_routed_body) end,
            h2:respond(Conn, Sid, 200, [], <<"route:", Body/binary>>)
        end)
    end,
    {ok, Srv} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler,
        handler_mode => inline,
        stream_handler => Router
    }),
    Port = h2:server_port(Srv),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% 1) Routed stream: Router gets DATA directly without set_stream_handler.
        {ok, Sid1} = h2:request(Client, <<"POST">>, <<"/routed">>,
                                [{<<"host">>, <<"127.0.0.1">>}], <<"hello-router">>),
        HandlerPid1 = receive {routed_req, Sid1, HP} -> HP
                      after 5000 -> error(no_routed_req) end,
        RoutedData = collect_router_data(Sid1, <<>>),
        HandlerPid1 ! {routed_body, Sid1, RoutedData},
        ?assertEqual(<<"route:hello-router">>, collect_body(Client, Sid1, <<>>)),

        %% 2) Per-stream override: send HEADERS first, wait for set_stream_handler,
        %%    then send DATA; DATA must go to override handler, NOT Router.
        {ok, Sid2} = h2:request(Client,
                                [{<<":method">>, <<"POST">>},
                                 {<<":scheme">>, <<"http">>},
                                 {<<":authority">>, <<"127.0.0.1">>},
                                 {<<":path">>, <<"/override">>}],
                                #{end_stream => false}),
        receive {override_registered, Sid2} -> ok after 5000 -> error(no_override) end,
        ok = h2:send_data(Client, Sid2, <<"mine">>, true),
        ?assertEqual(<<"over:mine">>, collect_body(Client, Sid2, <<>>)),
        %% Confirm Router did NOT receive Sid2's DATA
        receive
            {router_event, {data, Sid2, _, _}} -> error(router_got_overridden_stream)
        after 100 -> ok
        end,

        %% 3) Close client: Router receives `{closed, _}'
        _ = h2:close(Client),
        receive
            {router_event, {closed, _}} -> ok
        after 5000 ->
            error(router_missed_closed)
        end
    after
        unlink(Router),
        exit(Router, kill),
        ok = h2:stop_server(Srv)
    end.

router_loop(Test) ->
    receive
        {h2, _Conn, Event} ->
            Test ! {router_event, Event},
            router_loop(Test)
    end.

collect_router_data(Sid, Acc) ->
    receive
        {router_event, {data, Sid, Chunk, true}} -> <<Acc/binary, Chunk/binary>>;
        {router_event, {data, Sid, Chunk, false}} ->
            collect_router_data(Sid, <<Acc/binary, Chunk/binary>>)
    after 5000 ->
        error({router_timeout, Sid, Acc})
    end.

invalid_embedder_opts_refused() ->
    BadCases = [
        {#{handler_mode => bogus}, {invalid_option, {handler_mode, bogus}}},
        {#{flow_control => bogus}, {invalid_option, {flow_control, bogus}}},
        {#{stream_handler => not_a_pid}, {invalid_option, {stream_handler, not_a_pid}}}
    ],
    DummyHandler = fun(C, S, _, _, _) -> h2:respond(C, S, 200, [], <<"ok">>) end,
    Before = supervisor:which_children(h2_sup),
    lists:foreach(fun({Bad, Reason}) ->
        ?assertEqual({error, Reason},
                     h2:start_server(0, Bad#{transport => tcp, handler => DummyHandler})),
        ?assertEqual(Before, supervisor:which_children(h2_sup))
    end, BadCases),

    %% serve_socket/2 refuses invalid options without taking or closing the socket
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(LS),
    {ok, Client} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}]),
    {ok, Sock} = gen_tcp:accept(LS, 5000),
    try
        lists:foreach(fun({Bad, Reason}) ->
            ?assertEqual({error, Reason},
                         h2:serve_socket(Sock, Bad#{handler => DummyHandler})),
            ?assertEqual(ok, gen_tcp:controlling_process(Sock, self())),
            ok = gen_tcp:send(Sock, <<"x">>),
            ?assertEqual({ok, <<"x">>}, gen_tcp:recv(Client, 1, 1000))
        end, BadCases)
    after
        gen_tcp:close(Client),
        gen_tcp:close(Sock),
        gen_tcp:close(LS)
    end.

%% Verify h2spec generic suite passes cleanly against an inline + 6-arity server.
h2spec_inline_arity6() ->
    case os:find_executable("h2spec") of
        false ->
            ok;
        H2Spec ->
            Handler = fun(Conn, Sid, <<"HEAD">>, _Path, _Headers, _ConnInfo) ->
                h2:respond(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}], <<>>);
               (Conn, Sid, _Method, _Path, _Headers, _ConnInfo) ->
                h2:respond(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}], <<"ok">>)
            end,
            {ok, Srv} = h2:start_server(0, #{
                transport => tcp,
                handler => Handler,
                handler_mode => inline
            }),
            Port = h2:server_port(Srv),
            try
                Cmd = io_lib:format("~s -h 127.0.0.1 -p ~p -o 5 ; echo __EXIT__=$?",
                                    [H2Spec, Port]),
                Out = unicode:characters_to_binary(os:cmd(lists:flatten(Cmd))),
                ?assertMatch({match, [<<"0">>]},
                             re:run(Out, "(\\d+)\\s+failed", [{capture, [1], binary}])),
                ?assertMatch({match, [<<"0">>]},
                             re:run(Out, "__EXIT__=(\\d+)", [{capture, [1], binary}]))
            after
                ok = h2:stop_server(Srv)
            end
    end.

%% ---- helpers ----

serve_one(Opts) ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}]),
    {ok, Port} = inet:port(LS),
    Parent = self(),
    Acc = spawn(fun() ->
        {ok, S} = gen_tcp:accept(LS, 10000),
        {ok, ServePid} = h2:serve_socket(S, Opts),
        Parent ! {serve_pid, ServePid},
        receive stop -> ok end
    end),
    {LS, Port, Acc}.

read_manual_body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Chunk, true}} ->
            case byte_size(Chunk) of
                0 -> ok;
                N -> ok = h2:consume(Conn, Sid, N)
            end,
            <<Acc/binary, Chunk/binary>>;
        {h2, Conn, {data, Sid, Chunk, false}} ->
            case byte_size(Chunk) of
                0 -> ok;
                N -> ok = h2:consume(Conn, Sid, N)
            end,
            read_manual_body(Conn, Sid, <<Acc/binary, Chunk/binary>>)
    after 5000 ->
        error({manual_body_timeout, Acc})
    end.

read_auto_body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Chunk, true}} -> <<Acc/binary, Chunk/binary>>;
        {h2, Conn, {data, Sid, Chunk, false}} ->
            read_auto_body(Conn, Sid, <<Acc/binary, Chunk/binary>>)
    after 5000 ->
        error({auto_body_timeout, Acc})
    end.

collect_body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, D, true}}  -> <<Acc/binary, D/binary>>;
        {h2, Conn, {data, Sid, D, false}} -> collect_body(Conn, Sid, <<Acc/binary, D/binary>>);
        {h2, Conn, _Other}                -> collect_body(Conn, Sid, Acc)
    after 5000 ->
        error({timeout, Sid, Acc})
    end.

collect_status_and_body(Conn, Sid) ->
    collect_status_and_body(Conn, Sid, undefined, <<>>).

collect_status_and_body(Conn, Sid, Status, Acc) ->
    receive
        {h2, Conn, {response, Sid, S, _}} ->
            collect_status_and_body(Conn, Sid, S, Acc);
        {h2, Conn, {data, Sid, D, true}} ->
            {Status, <<Acc/binary, D/binary>>};
        {h2, Conn, {data, Sid, D, false}} ->
            collect_status_and_body(Conn, Sid, Status, <<Acc/binary, D/binary>>);
        {h2, Conn, _} ->
            collect_status_and_body(Conn, Sid, Status, Acc)
    after 5000 ->
        error({timeout, Sid, Status, Acc})
    end.

raw_read_body(Sock, Sid, Buf, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Data, true, _}, Rest} ->
            {<<Acc/binary, Data/binary>>, Rest};
        {ok, {data, Sid, Data, false, _}, Rest} ->
            raw_read_body(Sock, Sid, Rest, <<Acc/binary, Data/binary>>);
        {ok, _Other, Rest} ->
            raw_read_body(Sock, Sid, Rest, Acc);
        {more, _} ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            raw_read_body(Sock, Sid, <<Buf/binary, Data/binary>>, Acc)
    end.

raw_drain_frames(Sock, Buf, Ms) ->
    raw_drain_frames(Sock, Buf, erlang:monotonic_time(millisecond) + Ms, []).

raw_drain_frames(Sock, Buf, Deadline, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, Frame, Rest} ->
            raw_drain_frames(Sock, Rest, Deadline, [Frame | Acc]);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 andalso gen_tcp:recv(Sock, 0, Left) of
                {ok, Data} ->
                    raw_drain_frames(Sock, <<Buf/binary, Data/binary>>, Deadline, Acc);
                _ ->
                    {lists:reverse(Acc), Buf}
            end
    end.

raw_wait_window_update(Sock, Sid, Buf, Ms) ->
    raw_wait_window_update(Sock, Sid, Buf, erlang:monotonic_time(millisecond) + Ms, 0).

raw_wait_window_update(Sock, Sid, Buf, Deadline, _Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {window_update, Sid, Inc}, Rest} ->
            {Inc, Rest};
        {ok, _Other, Rest} ->
            raw_wait_window_update(Sock, Sid, Rest, Deadline, 0);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 of
                true ->
                    {ok, Data} = gen_tcp:recv(Sock, 0, Left),
                    raw_wait_window_update(Sock, Sid, <<Buf/binary, Data/binary>>, Deadline, 0);
                false ->
                    error({no_window_update, Sid})
            end
    end.

der(PemFile) ->
    {ok, Pem} = file:read_file(PemFile),
    [{'Certificate', Der, not_encrypted}] = public_key:pem_decode(Pem),
    Der.

certs() ->
    Dir = filename:join("/tmp", "h2_embedder_" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    F = fun(N) -> filename:join(Dir, N) end,
    case filelib:is_regular(F("client-cert.pem")) of
        true -> ok;
        false ->
            Cmds = [
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s -days 1 "
                "-nodes -subj '/CN=localhost'",
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s -days 1 "
                "-nodes -subj '/CN=test-ca'",
                "openssl req -newkey rsa:2048 -keyout ~s -out ~s -nodes "
                "-subj '/CN=client'",
                "openssl x509 -req -in ~s -CA ~s -CAkey ~s -CAcreateserial "
                "-out ~s -days 1"],
            Args = [[F("server-key.pem"), F("server-cert.pem")],
                    [F("ca-key.pem"), F("ca-cert.pem")],
                    [F("client-key.pem"), F("client.csr")],
                    [F("client.csr"), F("ca-cert.pem"), F("ca-key.pem"),
                     F("client-cert.pem")]],
            [os:cmd(lists:flatten(io_lib:format(C ++ " 2>/dev/null", A)))
             || {C, A} <- lists:zip(Cmds, Args)],
            ok
    end,
    #{server => {F("server-cert.pem"), F("server-key.pem")},
      client => {F("client-cert.pem"), F("client-key.pem")},
      ca => F("ca-cert.pem")}.

-endif.
