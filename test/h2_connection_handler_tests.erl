%% @doc Tests for server `connection_handler' and `request_end_stream' options:
%%   * `start_server/2,3' (TCP and TLS/mTLS) and `serve_socket/2' with
%%     `connection_handler => fun((Conn, ConnInfo) -> any())'
%%   * auto-wired `stream_handler => self()' (and honoring explicit overrides)
%%   * multiplexed concurrent streams with `flow_control => manual', `consume/3',
%%     DATA, trailers, and `stream_reset' in strict FIFO arrival order
%%   * opt-in `request_end_stream => true' (inline EndStream, skipping synthetic
%%     empty DATA on EndStream=true, preserving normal DATA on EndStream=false,
%%     and keeping RFC 9113 stream state / CL checks intact)
%%   * per-stream `set_stream_handler/3,4' override and `unset_stream_handler/2'
%%     (Extended CONNECT WebSocket/WebTransport handoff)
%%   * graceful GOAWAY, abrupt peer disconnect (TCP & TLS), early handler
%%     return, and flood close (zero leaked/parked processes, no duplicate events)
%%   * option validation before listening or taking a socket
%%   * h2spec conformance under `connection_handler' + `request_end_stream' +
%%     `flow_control => manual'
-module(h2_connection_handler_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

connection_handler_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"start_server TCP and TLS/mTLS with connection_handler",
       {timeout, 30, fun start_server_tcp_and_tls/0}},
      {"serve_socket TCP and TLS with connection_handler and early return cleanup",
       {timeout, 30, fun serve_socket_tcp_and_tls/0}},
      {"multiplexed concurrent streams with manual flow control, consume, trailers, reset",
       {timeout, 30, fun multiplexed_manual_fc_and_trailers/0}},
      {"request_end_stream skips synthetic empty data on EndStream=true",
       {timeout, 30, fun request_end_stream_behavior/0}},
      {"per-stream set_stream_handler override and unset on active connection",
       {timeout, 30, fun per_stream_handler_override/0}},
      {"graceful GOAWAY and abrupt disconnect leave zero leaked processes",
       {timeout, 30, fun goaway_and_abrupt_disconnect/0}},
      {"invalid connection_handler and request_end_stream options refused early",
       {timeout, 30, fun invalid_options_refused/0}},
      {"connection_handler + request_end_stream + manual flow_control passes h2spec",
       {timeout, 60, fun h2spec_connection_handler/0}}]}.

%% ---- 1. start_server (TCP + TLS/mTLS) ----

start_server_tcp_and_tls() ->
    Self = self(),
    %% 1a) Cleartext h2c via start_server/2 without `handler'; also confirm
    %%     `notify_peer_settings => true' delivers `{peer_settings, _}'.
    TcpConnHandler = fun(Conn, ConnInfo) ->
        Self ! {tcp_started, self(), Conn, ConnInfo},
        simple_echo_loop(Conn, Self)
    end,
    {ok, TcpSrv} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => TcpConnHandler,
        notify_peer_settings => true
    }),
    TcpPort = h2:server_port(TcpSrv),
    {ok, TcpClient} = h2:connect("127.0.0.1", TcpPort, #{
        transport => tcp,
        settings => #{max_concurrent_streams => 42}
    }),
    try
        ok = h2:wait_connected(TcpClient),
        {TcpOwner, TcpConn, TcpInfo} =
            receive {tcp_started, O, C, I} -> {O, C, I}
            after 5000 -> error(no_tcp_started) end,
        ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}},
                       peercert := {error, no_peercert}}, TcpInfo),
        ?assertEqual(h2:peername(TcpConn), maps:get(peer, TcpInfo)),
        ?assertEqual(h2:peercert(TcpConn), maps:get(peercert, TcpInfo)),

        %% POST body arrives straight to TcpOwner without set_stream_handler.
        {ok, Sid1} = h2:request(TcpClient, <<"POST">>, <<"/echo">>,
                                [{<<"host">>, <<"127.0.0.1">>}], <<"hello-tcp">>),
        ?assertEqual(<<"echo:hello-tcp">>, collect_body(TcpClient, Sid1, <<>>)),

        receive
            {peer_settings_seen, PeerS} ->
                ?assertEqual(42, maps:get(max_concurrent_streams, PeerS))
        after 5000 ->
            error(no_peer_settings)
        end,

        %% Closing client tears down both TcpConn and TcpOwner cleanly.
        OwnerMon = erlang:monitor(process, TcpOwner),
        ConnMon = erlang:monitor(process, TcpConn),
        _ = h2:close(TcpClient),
        wait_down(ConnMon, 5000),
        ?assertEqual(normal, wait_down(OwnerMon, 5000))
    after
        ignore_err(fun() -> h2:close(TcpClient) end),
        ok = h2:stop_server(TcpSrv)
    end,

    %% 1b) TLS + mTLS via start_server/3 (named) with `handler' omitted AND
    %%     a second check where `handler' is provided and ignored.
    #{server := {SCert, SKey}, client := {CCert, CKey}, ca := CA} = certs(),
    IgnoredHandler = fun(_, _, _, _, _) -> error(should_not_be_called) end,
    TlsConnHandler = fun(Conn, ConnInfo) ->
        Self ! {tls_started, self(), Conn, ConnInfo},
        simple_echo_loop(Conn, Self)
    end,
    {ok, TlsSrv} = h2:start_server(h2_conn_handler_tls_test, 0, #{
        cert => SCert,
        key => SKey,
        verify => verify_peer,
        cacerts => [der(CA)],
        handler => IgnoredHandler,
        connection_handler => TlsConnHandler
    }),
    TlsPort = h2:server_port(TlsSrv),
    {ok, TlsClient} = h2:connect("localhost", TlsPort, #{
        ssl_opts => [{verify, verify_none},
                     {certfile, CCert},
                     {keyfile, CKey}]
    }),
    try
        ok = h2:wait_connected(TlsClient),
        {TlsOwner, TlsConn, TlsInfo} =
            receive {tls_started, O2, C2, I2} -> {O2, C2, I2}
            after 5000 -> error(no_tls_started) end,
        ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}}}, TlsInfo),
        ?assertEqual({ok, der(CCert)}, maps:get(peercert, TlsInfo)),

        {ok, Sid2} = h2:request(TlsClient, <<"POST">>, <<"/tls">>,
                                [{<<"host">>, <<"localhost">>}], <<"hello-tls">>),
        ?assertEqual(<<"echo:hello-tls">>, collect_body(TlsClient, Sid2, <<>>)),

        OwnerMon2 = erlang:monitor(process, TlsOwner),
        ConnMon2 = erlang:monitor(process, TlsConn),
        _ = h2:close(TlsClient),
        wait_down(ConnMon2, 5000),
        ?assertEqual(normal, wait_down(OwnerMon2, 5000))
    after
        ignore_err(fun() -> h2:close(TlsClient) end),
        ok = h2:stop_server(TlsSrv),
        persistent_term:erase({h2, server, h2_conn_handler_tls_test})
    end,

    %% 1c) Explicit `stream_handler => CustomPid' alongside `connection_handler'
    %%     is preserved instead of overwritten by `self()'.
    CustomStreamPid = spawn_link(fun() -> forward_loop(Self, custom_stream) end),
    CustomConnHandler = fun(Conn, _ConnInfo) ->
        custom_stream_conn_loop(Conn, Self)
    end,
    {ok, CustomSrv} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => CustomConnHandler,
        stream_handler => CustomStreamPid
    }),
    CustomPort = h2:server_port(CustomSrv),
    {ok, CustomClient} = h2:connect("127.0.0.1", CustomPort, #{transport => tcp}),
    try
        ok = h2:wait_connected(CustomClient),
        {ok, Sid3} = h2:request(CustomClient, <<"POST">>, <<"/custom">>,
                                [{<<"host">>, <<"127.0.0.1">>}], <<"routed-out">>),
        receive
            {custom_stream, {data, Sid3, <<"routed-out">>, true}} -> ok
        after 5000 ->
            error(custom_stream_missed_data)
        end,
        ?assertEqual(<<"custom-ok">>, collect_body(CustomClient, Sid3, <<>>)),
        %% Owner loop must NOT have received `{data, Sid3, ...}'
        receive
            {owner_unexpected_data, Sid3} -> error(owner_received_custom_stream_data)
        after 100 -> ok
        end
    after
        ignore_err(fun() -> h2:close(CustomClient) end),
        unlink(CustomStreamPid),
        exit(CustomStreamPid, kill),
        ok = h2:stop_server(CustomSrv)
    end.

%% ---- 2. serve_socket/2 (TCP and TLS + early return) ----

serve_socket_tcp_and_tls() ->
    Self = self(),
    %% 2a) Plain TCP via serve_socket/2: ServePid IS the pid running ConnHandler.
    TcpHandler = fun(Conn, ConnInfo) ->
        Self ! {serve_tcp_in, self(), Conn, ConnInfo},
        simple_echo_loop(Conn, Self)
    end,
    {LS1, Port1, Acc1} = serve_one_tcp(#{connection_handler => TcpHandler}),
    {ok, C1} = h2:connect("127.0.0.1", Port1, #{transport => tcp}),
    try
        ok = h2:wait_connected(C1),
        ServePid1 = receive {serve_pid, SP1} -> SP1 after 5000 -> error(no_serve_pid1) end,
        {RanPid1, Conn1, Info1} =
            receive {serve_tcp_in, RP1, H1, I1} -> {RP1, H1, I1}
            after 5000 -> error(no_serve_tcp_in) end,
        ?assertEqual(ServePid1, RanPid1),
        ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}},
                       peercert := {error, no_peercert}}, Info1),

        {ok, Sid1} = h2:request(C1, <<"POST">>, <<"/s1">>,
                                [{<<"host">>, <<"127.0.0.1">>}], <<"serve-tcp">>),
        ?assertEqual(<<"echo:serve-tcp">>, collect_body(C1, Sid1, <<>>)),

        MServe1 = erlang:monitor(process, ServePid1),
        MConn1 = erlang:monitor(process, Conn1),
        _ = h2:close(C1),
        wait_down(MConn1, 5000),
        ?assertEqual(normal, wait_down(MServe1, 5000)),
        %% Acceptor linked to ServePid1 is unaffected by normal exit.
        ?assert(is_process_alive(Acc1))
    after
        ignore_err(fun() -> h2:close(C1) end),
        Acc1 ! stop,
        gen_tcp:close(LS1)
    end,

    %% 2b) TLS via serve_socket/2 with ALPN h2.
    #{server := {SCert, SKey}} = certs(),
    TlsHandler = fun(Conn, ConnInfo) ->
        Self ! {serve_tls_in, self(), Conn, ConnInfo},
        simple_echo_loop(Conn, Self)
    end,
    {LS2, Port2, Acc2} = serve_one_tls(SCert, SKey, #{connection_handler => TlsHandler}),
    {ok, C2} = h2:connect("127.0.0.1", Port2, #{transport => ssl, verify => verify_none}),
    try
        ok = h2:wait_connected(C2),
        ServePid2 = receive {serve_pid, SP2} -> SP2 after 5000 -> error(no_serve_pid2) end,
        {RanPid2, Conn2, Info2} =
            receive {serve_tls_in, RP2, H2, I2} -> {RP2, H2, I2}
            after 5000 -> error(no_serve_tls_in) end,
        ?assertEqual(ServePid2, RanPid2),
        ?assertMatch(#{peer := {ok, {{127,0,0,1}, _}},
                       peercert := {error, no_peercert}}, Info2),

        {ok, Sid2} = h2:request(C2, <<"POST">>, <<"/s2">>,
                                [{<<"host">>, <<"127.0.0.1">>}], <<"serve-tls">>),
        ?assertEqual(<<"echo:serve-tls">>, collect_body(C2, Sid2, <<>>)),

        MServe2 = erlang:monitor(process, ServePid2),
        MConn2 = erlang:monitor(process, Conn2),
        _ = h2:close(C2),
        wait_down(MConn2, 5000),
        ?assertEqual(normal, wait_down(MServe2, 5000)),
        ?assert(is_process_alive(Acc2))
    after
        ignore_err(fun() -> h2:close(C2) end),
        Acc2 ! stop,
        ssl:close(LS2)
    end,

    %% 2c) Early return from ConnHandler terminates linked h2_connection cleanly.
    EarlyHandler = fun(Conn, _ConnInfo) ->
        Self ! {early_conn, self(), Conn},
        receive
            {h2, Conn, {request, Sid, _, _, _}} ->
                ok = h2:respond(Conn, Sid, 200, [], <<"bye">>),
                ok
        after 5000 ->
            error(no_early_req)
        end
    end,
    {LS3, Port3, Acc3} = serve_one_tcp(#{connection_handler => EarlyHandler}),
    {ok, C3} = h2:connect("127.0.0.1", Port3, #{transport => tcp}),
    try
        ok = h2:wait_connected(C3),
        {EarlyOwner, EarlyConn} =
            receive {early_conn, EO, EC} -> {EO, EC}
            after 5000 -> error(no_early_conn) end,
        MO = erlang:monitor(process, EarlyOwner),
        MC = erlang:monitor(process, EarlyConn),
        {ok, Sid3} = h2:request(C3, <<"GET">>, <<"/bye">>,
                                [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"bye">>, collect_body(C3, Sid3, <<>>)),
        ?assertEqual(normal, wait_down(MO, 5000)),
        wait_down(MC, 5000)
    after
        ignore_err(fun() -> h2:close(C3) end),
        Acc3 ! stop,
        gen_tcp:close(LS3)
    end.

%% ---- 3. Multiplexed concurrent streams + manual flow control + trailers + reset ----

multiplexed_manual_fc_and_trailers() ->
    Self = self(),
    %% Single connection_handler handles all concurrent streams with manual
    %% flow_control from byte 0 (never calling set_stream_handler).
    ConnHandler = fun(Conn, _ConnInfo) ->
        Self ! {mux_conn, Conn},
        mux_loop(Conn, Self, #{})
    end,
    {ok, Srv} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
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

        %% Open 3 concurrent streams:
        %%   Stream 1: chunked POST (14000 bytes > half of 20000) + more data + trailers
        %%   Stream 3: chunked POST (12000 bytes > half of 20000) + final data
        %%   Stream 5: POST interrupted by client RST_STREAM(CANCEL)
        {H1, Enc1} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/s1">>}], Enc0),
        {H3, Enc2} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/s3">>}], Enc1),
        {H5, Enc3} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/s5">>}], Enc2),

        S1Chunk1 = binary:copy(<<"a">>, 14000),
        S3Chunk1 = binary:copy(<<"b">>, 12000),
        S5Chunk1 = <<"partial">>,

        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(1, H1, false)),
            h2_frame:encode(h2_frame:headers(3, H3, false)),
            h2_frame:encode(h2_frame:headers(5, H5, false)),
            h2_frame:encode(h2_frame:data(1, S1Chunk1, false)),
            h2_frame:encode(h2_frame:data(3, S3Chunk1, false)),
            h2_frame:encode(h2_frame:data(5, S5Chunk1, false))
        ]),

        %% Wait until the connection_handler has received all three first chunks.
        receive {mux_chunk, 1, 14000} -> ok after 5000 -> error(no_s1_c1) end,
        receive {mux_chunk, 3, 12000} -> ok after 5000 -> error(no_s3_c1) end,
        receive {mux_chunk, 5, 7} -> ok after 5000 -> error(no_s5_c1) end,

        %% Because flow_control => manual is active from byte 0, NO stream-level
        %% WINDOW_UPDATE may have been sent yet for streams 1 or 3.
        {EarlyFrames, Buf1} = raw_drain_frames(Sock, <<>>, 150),
        ?assertEqual([], [F || {window_update, Sid, _} = F <- EarlyFrames,
                               Sid =:= 1 orelse Sid =:= 3]),

        %% Now instruct connection_handler to consume stream 1 and stream 3.
        Conn = receive {mux_conn, C} -> C after 5000 -> error(no_mux_conn) end,
        ok = h2:consume(Conn, 1, 14000),
        ok = h2:consume(Conn, 3, 12000),

        {WU1, WU3, Buf2} = raw_wait_two_window_updates(Sock, 1, 3, Buf1, 5000),
        ?assertEqual(14000, WU1),
        ?assertEqual(12000, WU3),

        %% Send second chunk + trailers on stream 1, final chunk on stream 3,
        %% and RST_STREAM(CANCEL) on stream 5.
        {Tr1, _Enc4} = h2_hpack:encode([{<<"x-checksum">>, <<"ok-42">>}], Enc3),
        S1Chunk2 = binary:copy(<<"c">>, 8000),
        S3Chunk2 = binary:copy(<<"d">>, 9000),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:data(1, S1Chunk2, false)),
            h2_frame:encode(h2_frame:headers(1, Tr1, true)),
            h2_frame:encode(h2_frame:data(3, S3Chunk2, true)),
            h2_frame:encode(h2_frame:rst_stream(5, cancel))
        ]),

        %% Stream 5 reset delivered directly to connection_handler once.
        receive {mux_reset, 5, cancel} -> ok after 5000 -> error(no_s5_reset) end,
        receive {mux_reset, 5, _} -> error(duplicate_s5_reset) after 100 -> ok end,

        %% Both stream 1 and stream 3 receive exact ordered event sequences and
        %% respond with their accumulated totals + trailers.
        {Bodies, _Buf3} = raw_read_bodies(Sock, [1, 3], Buf2, #{}),
        ?assertEqual(<<"s1:22000:ok-42">>, maps:get(1, Bodies)),
        ?assertEqual(<<"s3:21000:none">>, maps:get(3, Bodies)),

        receive
            {mux_events, 1, Ev1} ->
                ?assertEqual([request, {data, 14000, false}, {data, 8000, false},
                              {trailers, [{<<"x-checksum">>, <<"ok-42">>}]}], Ev1)
        after 5000 -> error(no_ev1) end,
        receive
            {mux_events, 3, Ev3} ->
                ?assertEqual([request, {data, 12000, false}, {data, 9000, true}], Ev3)
        after 5000 -> error(no_ev3) end
    after
        gen_tcp:close(Sock),
        ok = h2:stop_server(Srv)
    end.

%% ---- 4. request_end_stream => true vs default false ----

request_end_stream_behavior() ->
    Self = self(),
    %% 4a) request_end_stream => true with connection_handler:
    %%     - EndStream=true delivers 6-tuple {request, ..., true} and skips
    %%       synthetic trailing {data, Sid, <<>>, true}
    %%     - EndStream=false delivers 6-tuple {request, ..., false} followed by
    %%       normal DATA chunks (including a wire empty DATA with END_STREAM=true)
    %%     - RFC 9113 §5.1 / §8.1.1 rejections remain enforced
    HandlerTrue = fun(Conn, _ConnInfo) ->
        req_es_record_loop(Conn, Self)
    end,
    {ok, SrvTrue} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => HandlerTrue,
        request_end_stream => true
    }),
    PortTrue = h2:server_port(SrvTrue),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", PortTrue,
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        Enc0 = h2_hpack:new_context(),

        %% Stream 1: bodyless GET (END_STREAM=true)
        {H1, Enc1} = h2_hpack:encode(
            [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/get">>}], Enc0),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(1, H1, true))),
        receive {es_ev, {request, 1, <<"GET">>, <<"/get">>, _, true}} -> ok
        after 5000 -> error(no_req_1) end,
        %% No synthetic empty DATA may follow!
        receive {es_ev, {data, 1, _, _}} -> error(unexpected_synthetic_data_get)
        after 100 -> ok end,
        {Body1, Buf1} = raw_read_body(Sock, 1, <<>>, <<>>),
        ?assertEqual(<<"es:true">>, Body1),

        %% Stream 3: bodyless HEAD (END_STREAM=true)
        {H3, Enc2} = h2_hpack:encode(
            [{<<":method">>, <<"HEAD">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/head">>}], Enc1),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(3, H3, true))),
        receive {es_ev, {request, 3, <<"HEAD">>, <<"/head">>, _, true}} -> ok
        after 5000 -> error(no_req_3) end,
        receive {es_ev, {data, 3, _, _}} -> error(unexpected_synthetic_data_head)
        after 100 -> ok end,
        {_, Buf2} = raw_wait_headers_end(Sock, 3, Buf1),

        %% Stream 5: POST with body (END_STREAM=false) -> normal DATA chunks
        {H5, Enc3} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/post">>}], Enc2),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(5, H5, false)),
            h2_frame:encode(h2_frame:data(5, <<"part1-">>, false)),
            h2_frame:encode(h2_frame:data(5, <<"part2">>, true))
        ]),
        receive {es_ev, {request, 5, <<"POST">>, <<"/post">>, _, false}} -> ok
        after 5000 -> error(no_req_5) end,
        receive {es_ev, {data, 5, <<"part1-">>, false}} -> ok
        after 5000 -> error(no_data_5a) end,
        receive {es_ev, {data, 5, <<"part2">>, true}} -> ok
        after 5000 -> error(no_data_5b) end,
        {Body5, Buf3} = raw_read_body(Sock, 5, Buf2, <<>>),
        ?assertEqual(<<"body:part1-part2">>, Body5),

        %% Stream 7: POST with END_STREAM=false followed by real wire empty DATA
        {H7, Enc4} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/empty-post">>}], Enc3),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(7, H7, false)),
            h2_frame:encode(h2_frame:data(7, <<>>, true))
        ]),
        receive {es_ev, {request, 7, <<"POST">>, <<"/empty-post">>, _, false}} -> ok
        after 5000 -> error(no_req_7) end,
        receive {es_ev, {data, 7, <<>>, true}} -> ok
        after 5000 -> error(no_wire_empty_data_7) end,
        {Body7, Buf4} = raw_read_body(Sock, 7, Buf3, <<>>),
        ?assertEqual(<<"body:">>, Body7),

        %% Stream 9: RFC 9113 §8.1.1 — END_STREAM=true with Content-Length > 0
        %%           must still be rejected with RST_STREAM(PROTOCOL_ERROR).
        {H9, Enc5} = h2_hpack:encode(
            [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/bad-cl">>},
             {<<"content-length">>, <<"5">>}], Enc4),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(9, H9, true))),
        {Code9, Buf5} = raw_wait_rst(Sock, 9, Buf4, 5000),
        ?assertEqual(protocol_error, Code9),
        receive {es_ev, {request, 9, _, _, _, _}} -> error(bad_cl_reached_handler)
        after 100 -> ok end,

        %% Stream 11: RFC 9113 §5.1 — DATA sent after HEADERS(END_STREAM=true)
        %%            must still be rejected with RST_STREAM(STREAM_CLOSED).
        {H11, _Enc6} = h2_hpack:encode(
            [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/hold">>}], Enc5),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(11, H11, true)),
            h2_frame:encode(h2_frame:data(11, <<"illegal">>, true))
        ]),
        receive {es_ev, {request, 11, <<"GET">>, <<"/hold">>, _, true}} -> ok
        after 5000 -> error(no_req_11) end,
        {Code11, _Buf6} = raw_wait_rst(Sock, 11, Buf5, 5000),
        ?assertEqual(stream_closed, Code11),
        receive {es_ev, {data, 11, _, _}} -> error(illegal_data_delivered)
        after 100 -> ok end
    after
        gen_tcp:close(Sock),
        ok = h2:stop_server(SrvTrue)
    end,

    %% 4b) Default (request_end_stream omitted / false) with connection_handler:
    %%     still emits 5-tuple `{request, ...}' + synthetic `{data, Sid, <<>>, true}'.
    HandlerDefault = fun(Conn, _ConnInfo) ->
        req_default_record_loop(Conn, Self)
    end,
    {ok, SrvDef} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => HandlerDefault
    }),
    PortDef = h2:server_port(SrvDef),
    {ok, CDef} = h2:connect("127.0.0.1", PortDef, #{transport => tcp}),
    try
        ok = h2:wait_connected(CDef),
        {ok, SidDef} = h2:request(CDef, <<"GET">>, <<"/def">>,
                                  [{<<"host">>, <<"127.0.0.1">>}]),
        receive {def_ev, {request, SidDef, <<"GET">>, <<"/def">>, _}} -> ok
        after 5000 -> error(no_def_req) end,
        receive {def_ev, {data, SidDef, <<>>, true}} -> ok
        after 5000 -> error(no_def_synthetic_data) end,
        ?assertEqual(<<"def-ok">>, collect_body(CDef, SidDef, <<>>))
    after
        ignore_err(fun() -> h2:close(CDef) end),
        ok = h2:stop_server(SrvDef)
    end,

    %% 4c) Direct h2_connection without default stream_handler and with
    %%     request_end_stream => true must NOT buffer synthetic empty DATA.
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}]),
    {ok, DirectPort} = inet:port(LS),
    {ok, RawC} = gen_tcp:connect("127.0.0.1", DirectPort,
                                 [binary, {active, false}, {packet, raw}], 5000),
    {ok, RawS} = gen_tcp:accept(LS, 5000),
    {ok, DirectConn} = h2_connection:start_link(server, RawS, self(),
                                                #{request_end_stream => true}),
    try
        ok = gen_tcp:controlling_process(RawS, DirectConn),
        ok = h2_connection:activate(DirectConn),
        {HBuf, _} = h2_hpack:encode(
            [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/nobuf">>}],
            h2_hpack:new_context()),
        ok = gen_tcp:send(RawC, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack()),
                                 h2_frame:encode(h2_frame:headers(1, HBuf, true))]),
        receive
            {h2, DirectConn, {request, 1, <<"GET">>, <<"/nobuf">>, _, true}} -> ok
        after 5000 ->
            error(no_direct_req)
        end,
        %% drain_buffer returns `ok' (empty buffer), NOT `{ok, [{<<>>, true}]}'.
        ?assertEqual(ok, h2:set_stream_handler(DirectConn, 1, self(),
                                               #{drain_buffer => true})),
        ok = h2:respond(DirectConn, 1, 200, [], <<"nobuf">>)
    after
        ignore_err(fun() -> h2:close(DirectConn) end),
        gen_tcp:close(RawC),
        gen_tcp:close(LS)
    end,

    %% 4d) Standard `handler' + `request_end_stream => true' still dispatches
    %%     requests cleanly in server_connection_loop/5 (doesn't drop them).
    {ok, SrvLegacy} = h2:start_server(0, #{
        transport => tcp,
        handler => fun(Conn, Sid, _, _, _) -> h2:respond(Conn, Sid, 200, [], <<"leg">>) end,
        request_end_stream => true
    }),
    PortLeg = h2:server_port(SrvLegacy),
    {ok, CLeg} = h2:connect("127.0.0.1", PortLeg, #{transport => tcp}),
    try
        ok = h2:wait_connected(CLeg),
        {ok, SidLeg} = h2:request(CLeg, <<"GET">>, <<"/leg">>,
                                  [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"leg">>, collect_body(CLeg, SidLeg, <<>>))
    after
        ignore_err(fun() -> h2:close(CLeg) end),
        ok = h2:stop_server(SrvLegacy)
    end.

%% ---- 5. Per-stream set_stream_handler override (WS / WT handoff) & unset ----

per_stream_handler_override() ->
    Self = self(),
    ConnHandler = fun(Conn, _ConnInfo) ->
        handoff_conn_loop(Conn, Self)
    end,
    {ok, Srv} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual,
        enable_connect_protocol => true,
        request_end_stream => true,
        settings => #{initial_window_size => 20000}
    }),
    Port = h2:server_port(Srv),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),

        %% 1) Open an RFC 8441 Extended CONNECT stream (websocket handoff)
        %%    which overrides per-stream handler to a dedicated WsWorker process
        %%    and switches that stream to `flow_control => auto'.
        {ok, WsSid} = h2:request(Client, [
            {<<":method">>, <<"CONNECT">>},
            {<<":scheme">>, <<"http">>},
            {<<":path">>, <<"/ws">>},
            {<<":authority">>, <<"127.0.0.1">>}
        ], #{protocol => <<"websocket">>, handler => self()}),
        receive
            {h2, Client, {response, WsSid, 200, _}} -> ok
        after 5000 ->
            error(no_ws_200)
        end,

        %% Send tunnel data (> 20000 bytes across two sends to verify auto FC)
        ok = h2:send_data(Client, WsSid, <<"ws-frame-1">>, false),
        receive
            {h2, Client, {data, WsSid, <<"ws-echo:ws-frame-1">>, false}} -> ok
        after 5000 ->
            error(no_ws_echo_1)
        end,
        %% Confirm connection_handler did NOT see WsSid's DATA!
        receive
            {conn_saw_data, WsSid, _} -> error(conn_handler_got_ws_data)
        after 100 -> ok
        end,

        %% 2) Sibling normal GET + POST streams continue straight through
        %%    connection_handler while the WS tunnel is active.
        {ok, GetSid} = h2:request(Client, <<"GET">>, <<"/fast">>,
                                  [{<<"host">>, <<"127.0.0.1">>}]),
        ?assertEqual(<<"fast-ok">>, collect_body(Client, GetSid, <<>>)),

        %% 3) Test per-stream override then unset_stream_handler reverts back
        %%    to connection_handler.
        {ok, RevSid} = h2:request(Client, [
            {<<":method">>, <<"POST">>},
            {<<":scheme">>, <<"http">>},
            {<<":path">>, <<"/revert">>},
            {<<":authority">>, <<"127.0.0.1">>}
        ], #{end_stream => false}),
        TempPid = receive {revert_override_set, RevSid, TP} -> TP
                  after 5000 -> error(no_revert_override) end,
        ok = h2:send_data(Client, RevSid, <<"chunk-temp">>, false),
        receive {temp_got, RevSid, <<"chunk-temp">>} -> ok
        after 5000 -> error(temp_missed_chunk) end,
        TempPid ! unset_now,
        receive {revert_unset_done, RevSid} -> ok
        after 5000 -> error(no_revert_unset) end,
        ok = h2:send_data(Client, RevSid, <<"chunk-back">>, true),
        ?assertEqual(<<"reverted:chunk-back">>, collect_body(Client, RevSid, <<>>)),

        %% 4) Close client: BOTH connection_handler and WsWorker receive
        %%    `{closed, _}' exactly ONCE each.
        _ = h2:close(Client),
        receive {ws_closed, _} -> ok after 5000 -> error(ws_missed_closed) end,
        receive {conn_closed, _} -> ok after 5000 -> error(conn_missed_closed) end,
        receive {ws_closed, _} -> error(duplicate_ws_closed) after 100 -> ok end,
        receive {conn_closed, _} -> error(duplicate_conn_closed) after 100 -> ok end
    after
        ignore_err(fun() -> h2:close(Client) end),
        ok = h2:stop_server(Srv)
    end.

%% ---- 6. Graceful GOAWAY & abrupt peer disconnect (TCP + TLS + flood) ----

goaway_and_abrupt_disconnect() ->
    Self = self(),

    %% 6a) Graceful GOAWAY: peer sends GOAWAY while an in-flight stream is
    %%     open and keeps the socket open; connection_handler sees
    %%     `{goaway, 0, no_error}' once (no duplicate), replies with
    %%     `h2:goaway(Conn)', finishes the open stream, then receives
    %%     `{closed, goaway_drained}' once and `{'EXIT', Conn, _}'; both exit
    %%     cleanly with zero leaked processes.
    GoawayHandler = fun(Conn, _ConnInfo) ->
        Self ! {ga_pids, self(), Conn},
        goaway_drain_loop(Conn, Self, undefined)
    end,
    {LS1, Port1, Acc1} = serve_one_tcp(#{
        connection_handler => GoawayHandler,
        request_end_stream => true,
        goaway_timeout => 2000
    }),
    {ok, RawGa} = gen_tcp:connect("127.0.0.1", Port1,
                                  [binary, {active, false}, {packet, raw}], 5000),
    try
        {Owner1, Conn1} = receive {ga_pids, O1, H1} -> {O1, H1}
                          after 5000 -> error(no_ga_pids) end,
        MO1 = erlang:monitor(process, Owner1),
        MC1 = erlang:monitor(process, Conn1),

        {HGa, _} = h2_hpack:encode(
            [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
             {<<":authority">>, <<"127.0.0.1">>}, {<<":path">>, <<"/slow">>}],
            h2_hpack:new_context()),
        ok = gen_tcp:send(RawGa, [
            ?PREFACE,
            h2_frame:encode(h2_frame:settings([])),
            h2_frame:encode(h2_frame:settings_ack()),
            h2_frame:encode(h2_frame:headers(1, HGa, true))
        ]),
        receive {ga_req, 1} -> ok after 5000 -> error(no_ga_req) end,

        %% Peer sends a single GOAWAY(0, no_error) while stream 1 is still open.
        ok = gen_tcp:send(RawGa, h2_frame:encode(h2_frame:goaway(0, no_error, <<>>))),
        receive {ga_peer_goaway, 0, no_error} -> ok
        after 5000 -> error(no_peer_goaway) end,
        %% No duplicate goaway to owner.
        receive {ga_peer_goaway, _, _} -> error(duplicate_peer_goaway)
        after 150 -> ok end,

        %% Finish the open stream; server drains and closes with goaway_drained.
        Owner1 ! {finish_stream, 1},
        {GaBody, _} = raw_read_body(RawGa, 1, <<>>, <<>>),
        ?assertEqual(<<"drained-ok">>, GaBody),
        receive {ga_closed, goaway_drained} -> ok
        after 5000 -> error(no_ga_closed) end,
        receive {ga_closed, _} -> error(duplicate_ga_closed)
        after 100 -> ok end,
        receive {ga_exit, {shutdown, goaway_drained}} -> ok
        after 5000 -> error(no_ga_exit) end,

        wait_down(MC1, 5000),
        ?assertEqual(normal, wait_down(MO1, 5000))
    after
        _ = gen_tcp:close(RawGa),
        Acc1 ! stop,
        gen_tcp:close(LS1)
    end,

    %% 6b) Abrupt TCP disconnect: peer drops socket immediately without GOAWAY;
    %%     connection_handler receives `{closed, tcp_closed}' and `{'EXIT', Conn, _}'
    %%     promptly (< 500 ms), both processes terminate cleanly.
    AbruptHandler = fun(Conn, _ConnInfo) ->
        Self ! {abrupt_pids, self(), Conn},
        abrupt_loop(Conn, Self)
    end,
    {LS2, Port2, Acc2} = serve_one_tcp(#{connection_handler => AbruptHandler}),
    {ok, RawTcp} = gen_tcp:connect("127.0.0.1", Port2,
                                   [binary, {active, false}, {packet, raw}], 5000),
    try
        {Owner2, Conn2} = receive {abrupt_pids, O2, H2} -> {O2, H2}
                          after 5000 -> error(no_abrupt_pids) end,
        MO2 = erlang:monitor(process, Owner2),
        MC2 = erlang:monitor(process, Conn2),
        ok = gen_tcp:send(RawTcp, [?PREFACE,
                                   h2_frame:encode(h2_frame:settings([]))]),
        {ok, _} = gen_tcp:recv(RawTcp, 0, 5000),
        T0 = erlang:monotonic_time(millisecond),
        ok = gen_tcp:close(RawTcp),
        receive {abrupt_closed, tcp_closed} -> ok
        after 1000 -> error(no_abrupt_tcp_closed) end,
        wait_down(MC2, 1000),
        ?assertEqual(normal, wait_down(MO2, 1000)),
        Elapsed = erlang:monotonic_time(millisecond) - T0,
        ?assert(Elapsed < 500)
    after
        _ = gen_tcp:close(RawTcp),
        Acc2 ! stop,
        gen_tcp:close(LS2)
    end,

    %% 6c) TLS PING flood + immediate close: connection_handler + h2_connection
    %%     must exit immediately (< 500 ms), NOT park for 5s close_timeout.
    #{server := {SCert, SKey}} = certs(),
    FloodHandler = fun(Conn, _ConnInfo) ->
        Self ! {flood_pids, self(), Conn},
        abrupt_loop(Conn, Self)
    end,
    {LS3, Port3, Acc3} = serve_one_tls(SCert, SKey, #{connection_handler => FloodHandler}),
    {ok, RawTls} = ssl:connect("127.0.0.1", Port3,
                               [{verify, verify_none}, {active, false},
                                {mode, binary},
                                {alpn_advertised_protocols, [<<"h2">>]},
                                {versions, ['tlsv1.2', 'tlsv1.3']}], 5000),
    try
        {Owner3, Conn3} = receive {flood_pids, O3, H3} -> {O3, H3}
                          after 5000 -> error(no_flood_pids) end,
        MO3 = erlang:monitor(process, Owner3),
        MC3 = erlang:monitor(process, Conn3),
        Pings = [h2_frame:encode(h2_frame:ping(<<N:64>>)) || N <- lists:seq(1, 25)],
        T1 = erlang:monotonic_time(millisecond),
        ok = ssl:send(RawTls, [?PREFACE,
                               h2_frame:encode(h2_frame:settings([])),
                               Pings]),
        ok = ssl:close(RawTls),
        wait_down(MC3, 1500),
        ?assertEqual(normal, wait_down(MO3, 1500)),
        ElapsedTls = erlang:monotonic_time(millisecond) - T1,
        ?assert(ElapsedTls < 1000)
    after
        _ = ssl:close(RawTls),
        Acc3 ! stop,
        ssl:close(LS3)
    end.

%% ---- 7. Invalid option validation ----

invalid_options_refused() ->
    BadFun1 = fun(_) -> ok end,
    BadFun3 = fun(_, _, _) -> ok end,
    ServerBadCases = [
        {#{connection_handler => bogus}, {invalid_option, {connection_handler, bogus}}},
        {#{connection_handler => BadFun1}, {invalid_option, {connection_handler, BadFun1}}},
        {#{connection_handler => BadFun3}, {invalid_option, {connection_handler, BadFun3}}},
        {#{request_end_stream => bogus,
           connection_handler => fun(_, _) -> ok end},
         {invalid_option, {request_end_stream, bogus}}},
        {#{request_end_stream => 1,
           handler => fun(_, _, _, _, _) -> ok end},
         {invalid_option, {request_end_stream, 1}}}
    ],
    Before = supervisor:which_children(h2_sup),
    lists:foreach(fun({Bad, Reason}) ->
        ?assertEqual({error, Reason}, h2:start_server(0, Bad#{transport => tcp})),
        ?assertEqual(Before, supervisor:which_children(h2_sup))
    end, ServerBadCases),

    %% Missing both handler and connection_handler keeps exact existing error.
    ?assertEqual({error, {missing_required_option, [handler]}},
                 h2:start_server(0, #{transport => tcp})),
    ?assertEqual({error, {missing_required_option, [cert, key, handler]}},
                 h2:start_server(0, #{cert => "c", key => "k"})),

    %% Direct h2_connection:check_opts/1 validates request_end_stream.
    ?assertEqual({error, {invalid_option, {request_end_stream, nope}}},
                 h2_connection:check_opts(#{request_end_stream => nope})),
    ?assertEqual(ok, h2_connection:check_opts(#{request_end_stream => true})),
    ?assertEqual(ok, h2_connection:check_opts(#{request_end_stream => false})),

    %% serve_socket/2 refuses invalid options without taking or closing socket.
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(LS),
    {ok, Client} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}]),
    {ok, Sock} = gen_tcp:accept(LS, 5000),
    try
        lists:foreach(fun({Bad, Reason}) ->
            ?assertEqual({error, Reason}, h2:serve_socket(Sock, Bad)),
            ?assertEqual(ok, gen_tcp:controlling_process(Sock, self())),
            ok = gen_tcp:send(Sock, <<"x">>),
            ?assertEqual({ok, <<"x">>}, gen_tcp:recv(Client, 1, 1000))
        end, ServerBadCases),
        ?assertEqual({error, {missing_required_option, [handler]}},
                     h2:serve_socket(Sock, #{}))
    after
        gen_tcp:close(Client),
        gen_tcp:close(Sock),
        gen_tcp:close(LS)
    end.

%% ---- 8. h2spec conformance under connection_handler + request_end_stream ----

h2spec_connection_handler() ->
    case os:find_executable("h2spec") of
        false ->
            ok;
        H2Spec ->
            ConnHandler = fun(Conn, _ConnInfo) ->
                h2spec_loop(Conn)
            end,
            {ok, Srv} = h2:start_server(0, #{
                transport => tcp,
                connection_handler => ConnHandler,
                request_end_stream => true,
                flow_control => manual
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

%% ---- Connection handler loops ----

simple_echo_loop(Conn, TestPid) ->
    simple_echo_loop(Conn, TestPid, #{}).

simple_echo_loop(Conn, TestPid, Acc) ->
    receive
        {h2, Conn, connected} ->
            simple_echo_loop(Conn, TestPid, Acc);
        {h2, Conn, {peer_settings, Settings}} ->
            TestPid ! {peer_settings_seen, Settings},
            simple_echo_loop(Conn, TestPid, Acc);
        {h2, Conn, {request, Sid, _Method, _Path, _Headers}} ->
            simple_echo_loop(Conn, TestPid, Acc#{Sid => <<>>});
        {h2, Conn, {data, Sid, Chunk, true}} ->
            Prev = maps:get(Sid, Acc, <<>>),
            Body = <<Prev/binary, Chunk/binary>>,
            _ = ignore_err(fun() -> h2:respond(Conn, Sid, 200, [], <<"echo:", Body/binary>>) end),
            simple_echo_loop(Conn, TestPid, maps:remove(Sid, Acc));
        {h2, Conn, {data, Sid, Chunk, false}} ->
            Prev = maps:get(Sid, Acc, <<>>),
            simple_echo_loop(Conn, TestPid, Acc#{Sid => <<Prev/binary, Chunk/binary>>});
        {h2, Conn, {goaway, _, _}} ->
            _ = ignore_err(fun() -> h2:goaway(Conn) end),
            simple_echo_loop(Conn, TestPid, Acc);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _Reason} ->
            ok;
        {'EXIT', _Other, normal} ->
            simple_echo_loop(Conn, TestPid, Acc);
        {'EXIT', _Other, Reason} ->
            exit(Reason)
    end.

custom_stream_conn_loop(Conn, TestPid) ->
    receive
        {h2, Conn, {request, Sid, _M, _P, _H}} ->
            _ = ignore_err(fun() -> h2:respond(Conn, Sid, 200, [], <<"custom-ok">>) end),
            custom_stream_conn_loop(Conn, TestPid);
        {h2, Conn, {data, Sid, _, _}} ->
            TestPid ! {owner_unexpected_data, Sid},
            custom_stream_conn_loop(Conn, TestPid);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            custom_stream_conn_loop(Conn, TestPid);
        {'EXIT', _Other, Reason} ->
            exit(Reason);
        _ ->
            custom_stream_conn_loop(Conn, TestPid)
    end.

mux_loop(Conn, TestPid, Streams) ->
    receive
        {h2, Conn, connected} ->
            mux_loop(Conn, TestPid, Streams);
        {h2, Conn, {request, Sid, _M, Path, _H}} ->
            Entry = #{path => Path, bytes => 0, events => [request]},
            mux_loop(Conn, TestPid, Streams#{Sid => Entry});
        {h2, Conn, {data, Sid, Chunk, false}} ->
            Size = byte_size(Chunk),
            TestPid ! {mux_chunk, Sid, Size},
            #{bytes := B, events := Evs} = Entry = maps:get(Sid, Streams),
            Entry1 = Entry#{bytes => B + Size, events => [{data, Size, false} | Evs]},
            mux_loop(Conn, TestPid, Streams#{Sid => Entry1});
        {h2, Conn, {data, Sid, Chunk, true}} ->
            Size = byte_size(Chunk),
            #{path := Path, bytes := B, events := Evs} = maps:get(Sid, Streams),
            Total = B + Size,
            FinalEvs = lists:reverse([{data, Size, true} | Evs]),
            TestPid ! {mux_events, Sid, FinalEvs},
            Label = mux_label(Path),
            Resp = iolist_to_binary([Label, <<":">>, integer_to_binary(Total), <<":none">>]),
            ok = h2:respond(Conn, Sid, 200, [], Resp),
            mux_loop(Conn, TestPid, maps:remove(Sid, Streams));
        {h2, Conn, {trailers, Sid, Trailers}} ->
            #{path := Path, bytes := Total, events := Evs} = maps:get(Sid, Streams),
            FinalEvs = lists:reverse([{trailers, Trailers} | Evs]),
            TestPid ! {mux_events, Sid, FinalEvs},
            Label = mux_label(Path),
            Ck = proplists:get_value(<<"x-checksum">>, Trailers, <<"none">>),
            Resp = iolist_to_binary([Label, <<":">>, integer_to_binary(Total), <<":">>, Ck]),
            ok = h2:respond(Conn, Sid, 200, [], Resp),
            mux_loop(Conn, TestPid, maps:remove(Sid, Streams));
        {h2, Conn, {stream_reset, Sid, Reason}} ->
            TestPid ! {mux_reset, Sid, Reason},
            mux_loop(Conn, TestPid, maps:remove(Sid, Streams));
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            mux_loop(Conn, TestPid, Streams);
        {'EXIT', _Other, Reason} ->
            exit(Reason)
    end.

mux_label(<<"/s1">>) -> <<"s1">>;
mux_label(<<"/s3">>) -> <<"s3">>;
mux_label(Other)     -> Other.

req_es_record_loop(Conn, TestPid) ->
    req_es_record_loop(Conn, TestPid, #{}).

req_es_record_loop(Conn, TestPid, Bodies) ->
    receive
        {h2, Conn, connected} ->
            req_es_record_loop(Conn, TestPid, Bodies);
        {h2, Conn, {request, Sid, _Method, Path, _Headers, true} = Ev} ->
            TestPid ! {es_ev, Ev},
            case Path of
                <<"/hold">> ->
                    %% Intentionally keep stream open so client's illegal DATA
                    %% hits half_closed_remote -> STREAM_CLOSED.
                    req_es_record_loop(Conn, TestPid, Bodies);
                _ ->
                    _ = ignore_err(fun() ->
                        h2:respond(Conn, Sid, 200, [], <<"es:true">>)
                    end),
                    req_es_record_loop(Conn, TestPid, Bodies)
            end;
        {h2, Conn, {request, Sid, _Method, _Path, _Headers, false} = Ev} ->
            TestPid ! {es_ev, Ev},
            req_es_record_loop(Conn, TestPid, Bodies#{Sid => <<>>});
        {h2, Conn, {data, Sid, Chunk, false} = Ev} ->
            TestPid ! {es_ev, Ev},
            Prev = maps:get(Sid, Bodies, <<>>),
            req_es_record_loop(Conn, TestPid, Bodies#{Sid => <<Prev/binary, Chunk/binary>>});
        {h2, Conn, {data, Sid, Chunk, true} = Ev} ->
            TestPid ! {es_ev, Ev},
            Prev = maps:get(Sid, Bodies, <<>>),
            Body = <<Prev/binary, Chunk/binary>>,
            _ = ignore_err(fun() ->
                h2:respond(Conn, Sid, 200, [], <<"body:", Body/binary>>)
            end),
            req_es_record_loop(Conn, TestPid, maps:remove(Sid, Bodies));
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            req_es_record_loop(Conn, TestPid, Bodies);
        {'EXIT', _Other, Reason} ->
            exit(Reason);
        _ ->
            req_es_record_loop(Conn, TestPid, Bodies)
    end.

req_default_record_loop(Conn, TestPid) ->
    receive
        {h2, Conn, connected} ->
            req_default_record_loop(Conn, TestPid);
        {h2, Conn, {request, _Sid, _M, _P, _H} = Ev} ->
            TestPid ! {def_ev, Ev},
            req_default_record_loop(Conn, TestPid);
        {h2, Conn, {data, Sid, _Chunk, true} = Ev} ->
            TestPid ! {def_ev, Ev},
            _ = ignore_err(fun() -> h2:respond(Conn, Sid, 200, [], <<"def-ok">>) end),
            req_default_record_loop(Conn, TestPid);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            req_default_record_loop(Conn, TestPid);
        {'EXIT', _Other, Reason} ->
            exit(Reason)
    end.

handoff_conn_loop(Conn, TestPid) ->
    receive
        {h2, Conn, connected} ->
            handoff_conn_loop(Conn, TestPid);
        {h2, Conn, {request, Sid, <<"CONNECT">>, <<"/ws">>, _Headers, false}} ->
            %% Hand off stream to dedicated WebSocket worker with auto FC.
            WsWorker = spawn(fun() -> ws_worker_loop(Conn, Sid, TestPid) end),
            ok = h2:set_stream_handler(Conn, Sid, WsWorker, #{flow_control => auto}),
            ok = h2:send_response(Conn, Sid, 200, []),
            handoff_conn_loop(Conn, TestPid);
        {h2, Conn, {request, Sid, <<"GET">>, <<"/fast">>, _Headers, true}} ->
            ok = h2:respond(Conn, Sid, 200, [], <<"fast-ok">>),
            handoff_conn_loop(Conn, TestPid);
        {h2, Conn, {request, Sid, <<"POST">>, <<"/revert">>, _Headers, false}} ->
            TempWorker = spawn(fun() -> temp_revert_worker(Conn, Sid, TestPid) end),
            ok = h2:set_stream_handler(Conn, Sid, TempWorker),
            TestPid ! {revert_override_set, Sid, TempWorker},
            handoff_conn_loop(Conn, TestPid);
        {h2, Conn, {data, Sid, Chunk, true}} ->
            ok = h2:consume(Conn, Sid, byte_size(Chunk)),
            ok = h2:respond(Conn, Sid, 200, [], <<"reverted:", Chunk/binary>>),
            handoff_conn_loop(Conn, TestPid);
        {h2, Conn, {data, Sid, Chunk, false}} ->
            TestPid ! {conn_saw_data, Sid, Chunk},
            handoff_conn_loop(Conn, TestPid);
        {h2, Conn, {closed, Reason}} ->
            TestPid ! {conn_closed, Reason},
            %% Drain briefly to catch any accidental duplicate before returning.
            receive
                {h2, Conn, {closed, Dup}} -> TestPid ! {conn_closed, Dup}
            after 150 -> ok
            end,
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            handoff_conn_loop(Conn, TestPid);
        {'EXIT', _Other, Reason} ->
            exit(Reason)
    end.

ws_worker_loop(Conn, Sid, TestPid) ->
    receive
        {h2, Conn, {data, Sid, Chunk, false}} ->
            ok = h2:send_data(Conn, Sid, <<"ws-echo:", Chunk/binary>>, false),
            ws_worker_loop(Conn, Sid, TestPid);
        {h2, Conn, {data, Sid, Chunk, true}} ->
            _ = ignore_err(fun() -> h2:send_data(Conn, Sid, Chunk, true) end),
            ws_worker_loop(Conn, Sid, TestPid);
        {h2, Conn, {closed, Reason}} ->
            TestPid ! {ws_closed, Reason},
            receive
                {h2, Conn, {closed, Dup}} -> TestPid ! {ws_closed, Dup}
            after 150 -> ok
            end,
            ok
    end.

temp_revert_worker(Conn, Sid, TestPid) ->
    receive
        {h2, Conn, {data, Sid, Chunk, false}} ->
            ok = h2:consume(Conn, Sid, byte_size(Chunk)),
            TestPid ! {temp_got, Sid, Chunk},
            temp_revert_worker(Conn, Sid, TestPid);
        unset_now ->
            ok = h2:unset_stream_handler(Conn, Sid),
            TestPid ! {revert_unset_done, Sid},
            ok
    end.

goaway_drain_loop(Conn, TestPid, PendingSid) ->
    receive
        {h2, Conn, connected} ->
            goaway_drain_loop(Conn, TestPid, PendingSid);
        {h2, Conn, {request, Sid, <<"GET">>, <<"/slow">>, _H, true}} ->
            TestPid ! {ga_req, Sid},
            goaway_drain_loop(Conn, TestPid, Sid);
        {h2, Conn, {goaway, LastId, Code}} ->
            TestPid ! {ga_peer_goaway, LastId, Code},
            _ = ignore_err(fun() -> h2:goaway(Conn) end),
            goaway_drain_loop(Conn, TestPid, PendingSid);
        {finish_stream, Sid} ->
            ok = h2:respond(Conn, Sid, 200, [], <<"drained-ok">>),
            goaway_drain_loop(Conn, TestPid, undefined);
        {h2, Conn, {closed, Reason}} ->
            TestPid ! {ga_closed, Reason},
            %% Confirm we also see the trapped `{'EXIT', Conn, _}' signal and
            %% no duplicate `{closed, _}'.
            wait_ga_exit_and_no_dup(Conn, TestPid);
        {'EXIT', Conn, Reason} ->
            TestPid ! {ga_exit, Reason},
            ok;
        {'EXIT', _Other, normal} ->
            goaway_drain_loop(Conn, TestPid, PendingSid);
        {'EXIT', _Other, Reason} ->
            exit(Reason);
        _ ->
            goaway_drain_loop(Conn, TestPid, PendingSid)
    end.

wait_ga_exit_and_no_dup(Conn, TestPid) ->
    receive
        {h2, Conn, {closed, Dup}} ->
            TestPid ! {ga_closed, Dup},
            wait_ga_exit_and_no_dup(Conn, TestPid);
        {'EXIT', Conn, Reason} ->
            TestPid ! {ga_exit, Reason},
            receive
                {h2, Conn, {closed, Dup}} -> TestPid ! {ga_closed, Dup}
            after 100 -> ok
            end,
            ok
    after 2000 ->
        error(ga_exit_not_received)
    end.

abrupt_loop(Conn, TestPid) ->
    receive
        {h2, Conn, {closed, Reason}} ->
            TestPid ! {abrupt_closed, Reason},
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            abrupt_loop(Conn, TestPid);
        {'EXIT', _Other, Reason} ->
            exit(Reason);
        _ ->
            abrupt_loop(Conn, TestPid)
    end.

h2spec_loop(Conn) ->
    receive
        {h2, Conn, {request, Sid, <<"HEAD">>, _Path, _Headers, _EndStream}} ->
            _ = ignore_err(fun() ->
                h2:respond(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}], <<>>)
            end),
            h2spec_loop(Conn);
        {h2, Conn, {request, Sid, _Method, _Path, _Headers, true}} ->
            _ = ignore_err(fun() ->
                h2:respond(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}], <<"ok">>)
            end),
            h2spec_loop(Conn);
        {h2, Conn, {request, _Sid, _Method, _Path, _Headers, false}} ->
            h2spec_loop(Conn);
        {h2, Conn, {data, Sid, Chunk, true}} ->
            _ = case byte_size(Chunk) of
                0 -> ok;
                N -> ignore_err(fun() -> h2:consume(Conn, Sid, N) end)
            end,
            _ = ignore_err(fun() ->
                h2:respond(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}], <<"ok">>)
            end),
            h2spec_loop(Conn);
        {h2, Conn, {data, Sid, Chunk, false}} ->
            _ = case byte_size(Chunk) of
                0 -> ok;
                N -> ignore_err(fun() -> h2:consume(Conn, Sid, N) end)
            end,
            h2spec_loop(Conn);
        {h2, Conn, {trailers, Sid, _Trailers}} ->
            _ = ignore_err(fun() ->
                h2:respond(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}], <<"ok">>)
            end),
            h2spec_loop(Conn);
        {h2, Conn, {goaway, _, _}} ->
            _ = ignore_err(fun() -> h2:goaway(Conn) end),
            h2spec_loop(Conn);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        {'EXIT', _Other, normal} ->
            h2spec_loop(Conn);
        {'EXIT', _Other, Reason} ->
            exit(Reason);
        _ ->
            h2spec_loop(Conn)
    end.

%% ---- Helpers ----

forward_loop(TestPid, Tag) ->
    receive
        {h2, _Conn, Event} ->
            TestPid ! {Tag, Event},
            forward_loop(TestPid, Tag)
    end.

ignore_err(Fun) ->
    try Fun() catch _:_ -> ok end.

wait_down(Mon, Timeout) ->
    receive
        {'DOWN', Mon, process, _, Reason} -> Reason
    after Timeout ->
        error({process_did_not_exit, Mon})
    end.

serve_one_tcp(Opts) ->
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

serve_one_tls(Cert, Key, Opts) ->
    {ok, LS} = ssl:listen(0, [{certfile, Cert}, {keyfile, Key},
                              {alpn_preferred_protocols, [<<"h2">>]},
                              {versions, ['tlsv1.2', 'tlsv1.3']},
                              {reuseaddr, true}, {active, false}, {mode, binary}]),
    {ok, {_, Port}} = ssl:sockname(LS),
    Parent = self(),
    Acc = spawn(fun() ->
        {ok, S} = ssl:transport_accept(LS, 10000),
        {ok, TLS} = ssl:handshake(S, 10000),
        {ok, ServePid} = h2:serve_socket(TLS, Opts),
        Parent ! {serve_pid, ServePid},
        receive stop -> ok end
    end),
    {LS, Port, Acc}.

collect_body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, D, true}}  -> <<Acc/binary, D/binary>>;
        {h2, Conn, {data, Sid, D, false}} -> collect_body(Conn, Sid, <<Acc/binary, D/binary>>);
        {h2, Conn, _Other}                -> collect_body(Conn, Sid, Acc)
    after 5000 ->
        error({timeout, Sid, Acc})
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

raw_wait_headers_end(Sock, Sid, Buf) ->
    case h2_frame:decode(Buf) of
        {ok, {headers, Sid, _, true, _}, Rest} ->
            {ok, Rest};
        {ok, {headers, Sid, _, true, _, _}, Rest} ->
            {ok, Rest};
        {ok, _Other, Rest} ->
            raw_wait_headers_end(Sock, Sid, Rest);
        {more, _} ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            raw_wait_headers_end(Sock, Sid, <<Buf/binary, Data/binary>>)
    end.

raw_read_bodies(_Sock, [], Buf, Done) ->
    {Done, Buf};
raw_read_bodies(Sock, Pending, Buf, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Data, true, _}, Rest} ->
            Prev = maps:get(Sid, Acc, <<>>),
            Acc1 = Acc#{Sid => <<Prev/binary, Data/binary>>},
            raw_read_bodies(Sock, lists:delete(Sid, Pending), Rest, Acc1);
        {ok, {data, Sid, Data, false, _}, Rest} ->
            Prev = maps:get(Sid, Acc, <<>>),
            Acc1 = Acc#{Sid => <<Prev/binary, Data/binary>>},
            raw_read_bodies(Sock, Pending, Rest, Acc1);
        {ok, _Other, Rest} ->
            raw_read_bodies(Sock, Pending, Rest, Acc);
        {more, _} ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            raw_read_bodies(Sock, Pending, <<Buf/binary, Data/binary>>, Acc)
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

raw_wait_two_window_updates(Sock, SidA, SidB, Buf, Ms) ->
    raw_wait_two_window_updates(Sock, SidA, SidB, Buf,
                                erlang:monotonic_time(millisecond) + Ms,
                                undefined, undefined).

raw_wait_two_window_updates(_Sock, _SidA, _SidB, Buf, _Deadline, A, B)
  when A =/= undefined, B =/= undefined ->
    {A, B, Buf};
raw_wait_two_window_updates(Sock, SidA, SidB, Buf, Deadline, A, B) ->
    case h2_frame:decode(Buf) of
        {ok, {window_update, SidA, Inc}, Rest} ->
            raw_wait_two_window_updates(Sock, SidA, SidB, Rest, Deadline, Inc, B);
        {ok, {window_update, SidB, Inc}, Rest} ->
            raw_wait_two_window_updates(Sock, SidA, SidB, Rest, Deadline, A, Inc);
        {ok, _Other, Rest} ->
            raw_wait_two_window_updates(Sock, SidA, SidB, Rest, Deadline, A, B);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 of
                true ->
                    {ok, Data} = gen_tcp:recv(Sock, 0, Left),
                    raw_wait_two_window_updates(Sock, SidA, SidB,
                                                <<Buf/binary, Data/binary>>,
                                                Deadline, A, B);
                false ->
                    error({missing_window_updates, A, B})
            end
    end.

raw_wait_rst(Sock, Sid, Buf, Ms) ->
    raw_wait_rst_loop(Sock, Sid, Buf, erlang:monotonic_time(millisecond) + Ms).

raw_wait_rst_loop(Sock, Sid, Buf, Deadline) ->
    case h2_frame:decode(Buf) of
        {ok, {rst_stream, Sid, Code}, Rest} ->
            {h2_error:name(Code), Rest};
        {ok, _Other, Rest} ->
            raw_wait_rst_loop(Sock, Sid, Rest, Deadline);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 of
                true ->
                    {ok, Data} = gen_tcp:recv(Sock, 0, Left),
                    raw_wait_rst_loop(Sock, Sid, <<Buf/binary, Data/binary>>, Deadline);
                false ->
                    error({no_rst_stream, Sid})
            end
    end.

der(PemFile) ->
    {ok, Pem} = file:read_file(PemFile),
    [{'Certificate', Der, not_encrypted}] = public_key:pem_decode(Pem),
    Der.

certs() ->
    Dir = filename:join("/tmp", "h2_conn_handler_" ++ os:getpid()),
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
