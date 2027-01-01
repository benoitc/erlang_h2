%% @doc Behavioural and wire-level tests for:
%%   * h2:respond_async/5 — fire-and-forget combined responses reusing
%%     stage_respond/5 and strict-FIFO #state.out_batch_* coalescing:
%%       - happy path (full body, multi-frame body, empty body, 204/304/HEAD
%%         no-content, TCP and TLS),
%%       - coalescing bursts of 16 concurrent respond_async/5 calls and mixed
%%         respond_async/5 + respond/5 + consume_async/3 into fewer sock_send
%%         writes (respecting ?GATHER_MAX_RESPONSES and skipping closed streams),
%%       - oversized headers (> peer_max_frame_size) CONTINUATION fallback and
%%         CONNECT stream fallback handled inside h2_connection after flushing
%%         out_batch,
%%       - flow-control-blocked bodies (SETTINGS_INITIAL_WINDOW_SIZE = 0)
%%         queuing and draining on WINDOW_UPDATE (fast path and CONTINUATION
%%         fallback),
%%       - outbound validation / cap errors (invalid headers, 101, 1xx,
%%         body > MAX_SEND_BUFFER_BYTES, banned tunnel header) resetting open
%%         streams with RST_STREAM(INTERNAL_ERROR) without counting toward
%%         MadeYouReset peer-abuse budgets,
%%       - dead connection returning `{error, closed}`, and silent no-ops for
%%         closed, unknown, already-responded (`final_response_sent`), client
%%         (`not_server`), and `settings`/`goaway_sent`/`goaway_received`
%%         handling.
%%   * Bounded `{active, N}` (`socket_active => once | 1..32767`):
%%       - option validation and transport defaults (`16` on TLS, `once` on TCP),
%%       - bounded passive replenishment reducing `setopts` calls on TLS and TCP,
%%       - clean switching back to `{active, once}` on `closing`.
-module(h2_respond_async_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(TYPE_DATA, 0).
-define(TYPE_HEADERS, 1).
-define(TYPE_RST, 3).
-define(TYPE_SETTINGS, 4).
-define(TYPE_WINDOW_UPDATE, 8).
-define(TYPE_CONTINUATION, 9).
-define(FLAG_END_STREAM, 16#1).
-define(FLAG_END_HEADERS, 16#4).
-define(INTERNAL_ERROR, 16#2).
-define(MAX_SEND_BUFFER_BYTES, 1024 * 1024).

respond_async_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"respond_async/5 happy path: full, multi-frame, empty, 204/304/HEAD (TCP & TLS)",
       {timeout, 30, fun happy_path_all_variants/0}},
      {"burst of 16 concurrent respond_async/5 calls coalesces into one sock_send",
       {timeout, 30, fun coalescing_burst_16/0}},
      {"mixed respond_async/5, respond/5, and consume_async/3 coalesce in FIFO order",
       {timeout, 30, fun coalescing_mixed_with_consume_async/0}},
      {"oversized headers (> MaxFrameSize) CONTINUATION fallback succeeds via respond_async/5",
       {timeout, 30, fun oversized_headers_continuation_fallback/0}},
      {"CONNECT stream fallback succeeds and banned tunnel header resets with INTERNAL_ERROR",
       {timeout, 30, fun connect_stream_fallback_and_validation/0}},
      {"flow-control-blocked body (IWS=0) queues and drains on WINDOW_UPDATE",
       {timeout, 30, fun flow_control_blocked_body_drains/0}},
      {"invalid headers, 101, 1xx, and body > 1 MiB reset open stream with INTERNAL_ERROR",
       {timeout, 30, fun invalid_outbound_resets_with_internal_error/0}},
      {"server-side respond_async errors do not trip MadeYouReset budget",
       {timeout, 30, fun respond_async_errors_do_not_trip_madeyoureset/0}},
      {"dead conn returns {error, closed}; closed/unknown/already-responded/client are no-ops",
       {timeout, 30, fun dead_closed_unknown_and_already_responded/0}},
      {"respond_async/5 works in settings, goaway_sent (draining), and goaway_received",
       {timeout, 30, fun respond_async_in_settings_and_goaway_states/0}},
      {"socket_active option validation, defaults (TLS=16, TCP=once), and bounded replenishment",
       {timeout, 30, fun socket_active_option_and_replenishment/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Happy path: full body, multi-frame body, empty body, 204/304/HEAD
%% ---------------------------------------------------------------------------

happy_path_all_variants() ->
    BigBody = crypto:strong_rand_bytes(50 * 1024),
    Handler = fun(Conn, Sid, Method, Path, _Hdrs) ->
        case {Method, Path} of
            {<<"GET">>, <<"/small">>} ->
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"content-type">>, <<"text/plain">>}],
                                      <<"hello async">>);
            {<<"GET">>, <<"/big">>} ->
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"content-type">>, <<"application/octet-stream">>}],
                                      BigBody);
            {<<"GET">>, <<"/empty">>} ->
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"x-empty">>, <<"yes">>}], <<>>);
            {<<"GET">>, <<"/204">>} ->
                ok = h2:respond_async(Conn, Sid, 204,
                                      [{<<"content-length">>, <<"99">>}],
                                      <<"dropped">>);
            {<<"GET">>, <<"/304">>} ->
                ok = h2:respond_async(Conn, Sid, 304,
                                      [{<<"etag">>, <<"\"v1\"">>}],
                                      <<"dropped">>);
            {<<"HEAD">>, <<"/head">>} ->
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"content-length">>, <<"11">>}],
                                      <<"dropped">>)
        end
    end,
    lists:foreach(fun(Transport) ->
        {Server, Port} = start_server(Transport, Handler, #{}),
        {ok, Client} = connect(Transport, Port, #{}),
        try
            ok = h2:wait_connected(Client),
            Auth = authority(Port),
            {200, _H1, <<"hello async">>} =
                do_request(Client, <<"GET">>, <<"/small">>, Auth),
            {200, _H2, GotBig} =
                do_request(Client, <<"GET">>, <<"/big">>, Auth),
            ?assertEqual(BigBody, GotBig),
            {200, H3, <<>>} =
                do_request(Client, <<"GET">>, <<"/empty">>, Auth),
            ?assertEqual(<<"yes">>, proplists:get_value(<<"x-empty">>, H3)),
            {204, H4, <<>>} =
                do_request(Client, <<"GET">>, <<"/204">>, Auth),
            ?assertEqual(undefined, proplists:get_value(<<"content-length">>, H4)),
            {304, H5, <<>>} =
                do_request(Client, <<"GET">>, <<"/304">>, Auth),
            ?assertEqual(<<"\"v1\"">>, proplists:get_value(<<"etag">>, H5)),
            {200, H6, <<>>} =
                do_request(Client, <<"HEAD">>, <<"/head">>, Auth),
            ?assertEqual(<<"11">>, proplists:get_value(<<"content-length">>, H6))
        after
            close_quiet(Client),
            ok = h2:stop_server(Server),
            flush_msgs()
        end
    end, [tcp, ssl]).

%% ---------------------------------------------------------------------------
%% 2. Burst of 16 concurrent respond_async/5 calls coalesces into one sock_send
%% ---------------------------------------------------------------------------

coalescing_burst_16() ->
    Test = self(),
    Ref = make_ref(),
    N = 16,
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        Test ! {ready, Ref, Conn, Sid, self()},
        receive {go, Ref} -> ok after 5000 -> error(no_go) end,
        ok = h2:respond_async(Conn, Sid, 200,
                              [{<<"content-type">>, <<"text/plain">>},
                               {<<"x-path">>, Path}],
                              <<"async:", Path/binary>>)
    end,
    {Server, Port} = start_server(tcp, Handler, #{}),
    {ok, Client} = connect(tcp, Port, #{}),
    try
        ok = h2:wait_connected(Client),
        Host = [{<<"host">>, authority(Port)}],
        Sids = [begin
                    Path = <<"/a/", (integer_to_binary(I))/binary>>,
                    {ok, S} = h2:request(Client, <<"GET">>, Path, Host),
                    {S, Path}
                end || I <- lists:seq(1, N)],
        Ready = [receive {ready, Ref, C, S, HP} -> {C, S, HP}
                 after 5000 -> error(no_ready) end || _ <- lists:seq(1, N)],
        [{ServerConn, _, _} | _] = Ready,

        %% Suspend ServerConn so all 16 respond_async casts land in its mailbox
        %% together, then resume with sock_send traced.
        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        trace_on(ServerConn),
        [HP ! {go, Ref} || {_, _, HP} <- Ready],
        ok = wait_queue_len(ServerConn, BaseQ + N, 5000),
        ok = sys:resume(ServerConn),

        Pending = maps:from_list([{S, <<>>} || {S, _} <- Sids]),
        {Bodies, Writes} = collect_many_with_writes(Client, ServerConn, Pending, #{}, []),
        trace_off(ServerConn),

        lists:foreach(fun({S, Path}) ->
            ?assertEqual(<<"async:", Path/binary>>, maps:get(S, Bodies))
        end, Sids),
        RespWrites = [W || W <- Writes, has_frame_type(?TYPE_HEADERS, W)],
        ?assert(length(RespWrites) < N),
        ?assertEqual(1, length(RespWrites)),
        ?assertEqual(N, count_frame_type(?TYPE_DATA, hd(RespWrites))),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 3. Mixed respond_async/5 + respond/5 + consume_async/3 coalesce in FIFO
%% ---------------------------------------------------------------------------

coalescing_mixed_with_consume_async() ->
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        collect_chunk_loop(Conn, Test, Ref)
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% Stream 1: open POST with 2048 unacked bytes (will get consume_async).
        {ok, Sid1} = h2:request(Client, post_headers(Port),
                                #{handler => self(), end_stream => false}),
        ok = h2:send_data(Client, Sid1, binary:copy(<<$a>>, 2048), false),
        %% Stream 3: half_closed_remote POST with 1024 unacked bytes (respond_async
        %% followed by consume_async — trailing consume_async must emit nothing).
        {ok, Sid3} = h2:request(Client, post_headers(Port),
                                #{handler => self(), end_stream => false}),
        ok = h2:send_data(Client, Sid3, binary:copy(<<$b>>, 1024), true),
        %% Stream 5: bodyless GET (sync respond/5 in the same batch).
        {ok, Sid5} = h2:request(Client, get_headers(Port),
                                #{handler => self(), end_stream => true}),

        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {got_chunk, Ref, Sid1, 2048} -> ok after 5000 -> error(no_s1) end,
        receive {got_chunk, Ref, Sid3, 1024} -> ok after 5000 -> error(no_s3) end,
        receive {got_req, Ref, Sid5} -> ok after 5000 -> error(no_s5) end,

        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        ok = h2:respond_async(ServerConn, Sid3, 200, [], <<"from-async">>),
        ok = h2:consume_async(ServerConn, Sid3, 1024),
        ok = h2:consume_async(ServerConn, Sid1, 2048),
        ok = wait_queue_len(ServerConn, BaseQ + 3, 5000),
        _SyncCaller = spawn_link(fun() ->
            ok = h2:respond(ServerConn, Sid5, 200, [], <<"from-sync">>),
            Test ! {sync_done, Ref}
        end),
        ok = wait_queue_len(ServerConn, BaseQ + 4, 5000),

        trace_on(ServerConn),
        ok = sys:resume(ServerConn),
        receive {sync_done, Ref} -> ok after 5000 -> error(no_sync_done) end,
        Writes = collect_writes(ServerConn, 200, []),
        trace_off(ServerConn),

        %% All frames coalesced into ONE single sock_send in exact FIFO order:
        %% HEADERS(3), DATA(3), WINDOW_UPDATE(1, 2048), HEADERS(5), DATA(5),
        %% and ZERO WINDOW_UPDATE for Sid3.
        ?assertEqual(1, length(Writes)),
        [SingleWrite] = Writes,
        Types = [{T, S} || {T, _, S, _} <- frames(SingleWrite)],
        ?assertEqual([{?TYPE_HEADERS, Sid3}, {?TYPE_DATA, Sid3},
                      {?TYPE_WINDOW_UPDATE, Sid1},
                      {?TYPE_HEADERS, Sid5}, {?TYPE_DATA, Sid5}], Types),
        ?assertEqual(<<"from-async">>, collect_body(Client, Sid3, <<>>)),
        ?assertEqual(<<"from-sync">>, collect_body(Client, Sid5, <<>>)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 4. Oversized headers (> MaxFrameSize) CONTINUATION fallback via respond_async/5
%% ---------------------------------------------------------------------------

oversized_headers_continuation_fallback() ->
    %% Build headers whose HPACK-encoded size exceeds default max_frame_size
    %% (16384), forcing HEADERS + CONTINUATION + DATA via respond_async_fallback.
    %% Also queue a fast-path respond_async immediately ahead of it so out_batch
    %% flushing before CONTINUATION is exercised end-to-end.
    BigVal = binary:copy(<<$z>>, 25000),
    BigHdrs = [{<<"x-huge">>, BigVal}, {<<"content-type">>, <<"text/plain">>}],
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        Test ! {ready, Ref, Conn, Sid, Path, self()},
        receive {go, Ref} -> ok after 5000 -> error(no_go) end,
        case Path of
            <<"/small">> ->
                ok = h2:respond_async(Conn, Sid, 200, [], <<"small-first">>);
            <<"/big-hdrs">> ->
                ok = h2:respond_async(Conn, Sid, 200, BigHdrs, <<"after-continuation">>)
        end
    end,
    {Server, Port} = start_server(tcp, Handler, #{}),
    {ok, Client} = connect(tcp, Port, #{
        settings => #{max_header_list_size => 65536}
    }),
    try
        ok = h2:wait_connected(Client),
        Host = [{<<"host">>, authority(Port)}],
        {ok, Sid1} = h2:request(Client, <<"GET">>, <<"/small">>, Host),
        {ok, Sid3} = h2:request(Client, <<"GET">>, <<"/big-hdrs">>, Host),
        {ServerConn, P1} = receive {ready, Ref, C1, Sid1, <<"/small">>, HP1} -> {C1, HP1}
                           after 5000 -> error(no_r1) end,
        {ServerConn, P3} = receive {ready, Ref, ServerConn, Sid3, <<"/big-hdrs">>, HP3} -> {ServerConn, HP3}
                           after 5000 -> error(no_r3) end,

        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        P1 ! {go, Ref},
        ok = wait_queue_len(ServerConn, BaseQ + 1, 5000),
        P3 ! {go, Ref},
        ok = wait_queue_len(ServerConn, BaseQ + 2, 5000),
        trace_on(ServerConn),
        ok = sys:resume(ServerConn),

        {200, _H1, Body1} = await_response(Client, Sid1),
        {200, H3, Body3} = await_response(Client, Sid3),
        Writes = collect_writes(ServerConn, 200, []),
        trace_off(ServerConn),

        ?assertEqual(<<"small-first">>, Body1),
        ?assertEqual(BigVal, proplists:get_value(<<"x-huge">>, H3)),
        ?assertEqual(<<"after-continuation">>, Body3),
        AllFrames = lists:flatmap(fun frames/1, Writes),
        ?assert(lists:any(fun({T, _, S, _}) ->
            T =:= ?TYPE_CONTINUATION andalso S =:= Sid3
        end, AllFrames)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 5. CONNECT stream fallback + banned tunnel header -> RST_STREAM(INTERNAL_ERROR)
%% ---------------------------------------------------------------------------

connect_stream_fallback_and_validation() ->
    Handler = fun(Conn, Sid, <<"CONNECT">>, _Path, Hdrs) ->
        case proplists:get_value(<<"x-case">>, Hdrs) of
            <<"ok">> ->
                ok = h2:respond_async(Conn, Sid, 200, [], <<"tunnel-data">>);
            <<"reject">> ->
                ok = h2:respond_async(Conn, Sid, 403, [], <<"forbidden">>);
            <<"banned">> ->
                %% RFC 9113 §8.5: Content-Length is banned on 2xx CONNECT response.
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"content-length">>, <<"4">>}], <<"bad!">>)
        end
    end,
    {Server, Port} = start_server(tcp, Handler, #{}),
    {ok, Client} = connect(tcp, Port, #{}),
    try
        ok = h2:wait_connected(Client),
        Auth = authority(Port),

        %% (a) CONNECT 200 tunnel + body via respond_async fallback
        {ok, S1} = h2:request(Client,
                              [{<<":method">>, <<"CONNECT">>},
                               {<<":authority">>, Auth},
                               {<<"x-case">>, <<"ok">>}],
                              #{end_stream => false}),
        {200, _, <<"tunnel-data">>} = await_response(Client, S1),
        ok = h2:send_data(Client, S1, <<>>, true),

        %% (b) CONNECT 403 rejection via respond_async fallback
        {ok, S3} = h2:request(Client,
                              [{<<":method">>, <<"CONNECT">>},
                               {<<":authority">>, Auth},
                               {<<"x-case">>, <<"reject">>}],
                              #{end_stream => false}),
        {403, _, <<"forbidden">>} = await_response(Client, S3),

        %% (c) CONNECT 200 with banned Content-Length -> RST_STREAM(internal_error)
        {ok, S5} = h2:request(Client,
                              [{<<":method">>, <<"CONNECT">>},
                               {<<":authority">>, Auth},
                               {<<"x-case">>, <<"banned">>}],
                              #{end_stream => false}),
        receive
            {h2, Client, {stream_reset, S5, internal_error}} -> ok
        after 5000 ->
            error(no_connect_internal_error_reset)
        end
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 6. Flow-control-blocked body (SETTINGS_INITIAL_WINDOW_SIZE = 0) drains on WU
%% ---------------------------------------------------------------------------

flow_control_blocked_body_drains() ->
    BigVal = binary:copy(<<$q>>, 20000),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/fast">> ->
                ok = h2:respond_async(Conn, Sid, 200, [], <<"blocked-body-fast">>);
            <<"/cont">> ->
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"x-huge">>, BigVal}],
                                      <<"blocked-body-cont">>)
        end
    end,
    {Server, Port} = start_server(tcp, Handler, #{}),
    {ok, Sock} = raw_connect(Port),
    try
        %% Advertise SETTINGS_INITIAL_WINDOW_SIZE = 0 and max_header_list_size = 65536.
        ok = gen_tcp:send(Sock, [
            ?PREFACE,
            h2_frame:encode(h2_frame:settings([{4, 0}, {6, 65536}]))
        ]),
        ok = raw_finish_handshake(Sock),

        Enc0 = h2_hpack:new_context(),
        {HB1, Enc1} = h2_hpack:encode(req_headers(Port, <<"/fast">>), Enc0),
        {HB3, _} = h2_hpack:encode(req_headers(Port, <<"/cont">>), Enc1),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(1, HB1, true, true)),
            h2_frame:encode(h2_frame:headers(3, HB3, true, true))
        ]),

        %% Receive HEADERS (+ CONTINUATION for stream 3), confirm ZERO DATA
        %% arrives while both stream windows are 0.
        {Dec1, GotHdrs} = raw_recv_until_headers(Sock, #{1 => false, 3 => false},
                                                 h2_hpack:new_context(), 5000),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, maps:get(1, GotHdrs))),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, maps:get(3, GotHdrs))),
        ?assertEqual(BigVal, proplists:get_value(<<"x-huge">>, maps:get(3, GotHdrs))),
        ?assertEqual({error, timeout}, gen_tcp:recv(Sock, 0, 150)),

        %% Open stream 1 and stream 3 windows via WINDOW_UPDATE -> both bodies drain!
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:window_update(1, 1024)),
            h2_frame:encode(h2_frame:window_update(3, 1024))
        ]),
        Bodies = raw_recv_bodies(Sock, #{1 => {<<>>, false}, 3 => {<<>>, false}}, 5000),
        _ = Dec1,
        ?assertEqual(<<"blocked-body-fast">>, element(1, maps:get(1, Bodies))),
        ?assertEqual(<<"blocked-body-cont">>, element(1, maps:get(3, Bodies)))
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 7. Invalid outbound headers / 101 / 1xx / body > 1 MiB -> RST_STREAM(INTERNAL_ERROR)
%% ---------------------------------------------------------------------------

invalid_outbound_resets_with_internal_error() ->
    HugeBody = binary:copy(<<$x>>, ?MAX_SEND_BUFFER_BYTES + 1),
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        Test ! {server_conn, Ref, Conn},
        case Path of
            <<"/bad-hdr">> ->
                %% Uppercase header name fails outbound validation.
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"X-Bad-Upper">>, <<"1">>}], <<"body">>);
            <<"/status-101">> ->
                ok = h2:respond_async(Conn, Sid, 101, [], <<>>);
            <<"/status-100">> ->
                ok = h2:respond_async(Conn, Sid, 100, [], <<>>);
            <<"/too-big">> ->
                ok = h2:respond_async(Conn, Sid, 200, [], HugeBody);
            <<"/ok">> ->
                ok = h2:respond_async(Conn, Sid, 200, [], <<"still-alive">>)
        end
    end,
    {Server, Port} = start_server(tcp, Handler, #{}),
    {ok, Client} = connect(tcp, Port, #{}),
    try
        ok = h2:wait_connected(Client),
        Host = [{<<"host">>, authority(Port)}],
        BadPaths = [<<"/bad-hdr">>, <<"/status-101">>, <<"/status-100">>, <<"/too-big">>],
        lists:foreach(fun(Path) ->
            {ok, Sid} = h2:request(Client, <<"GET">>, Path, Host),
            receive
                {h2, Client, {stream_reset, Sid, internal_error}} -> ok
            after 5000 ->
                error({expected_internal_error_reset, Path, Sid})
            end
        end, BadPaths),
        %% Connection remains healthy and answers subsequent valid requests.
        {200, _, <<"still-alive">>} =
            do_request(Client, <<"GET">>, <<"/ok">>, authority(Port)),
        ServerConn = receive {server_conn, Ref, C} -> C after 5000 -> error(no_conn) end,
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 8. >100 respond_async validation errors do NOT trip MadeYouReset budget
%% ---------------------------------------------------------------------------

respond_async_errors_do_not_trip_madeyoureset() ->
    %% MadeYouReset budget is 100 resets/sec for peer abuse. Drive 120
    %% server-side respond_async validation errors from a raw client (avoiding
    %% the h2 client's own inbound RST flood detector); the server must NOT
    %% emit GOAWAY(ENHANCE_YOUR_CALM) and must serve request #121 cleanly.
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/ok">> ->
                ok = h2:respond_async(Conn, Sid, 200, [], <<"alive">>);
            _ ->
                ok = h2:respond_async(Conn, Sid, 200,
                                      [{<<"Bad-Header">>, <<"x">>}], <<"nope">>)
        end
    end,
    {Server, Port} = start_server(tcp, Handler, #{
        settings => #{max_concurrent_streams => 200}
    }),
    {ok, Sock} = raw_connect(Port),
    try
        ok = gen_tcp:send(Sock, [?PREFACE, h2_frame:encode(h2_frame:settings([]))]),
        ok = raw_finish_handshake(Sock),
        Enc0 = h2_hpack:new_context(),
        {Enc1, _} = lists:foldl(fun(I, {EncAcc, _}) ->
            Sid = 2 * I - 1,
            {HB, EncNext} = h2_hpack:encode(req_headers(Port, <<"/bad">>), EncAcc),
            ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, HB, true, true))),
            {EncNext, ok}
        end, {Enc0, ok}, lists:seq(1, 120)),
        FinalSid = 241,
        {OkHB, _} = h2_hpack:encode(req_headers(Port, <<"/ok">>), Enc1),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(FinalSid, OkHB, true, true))),
        {RstCount, FinalBody} = raw_recv_resets_and_final(Sock, FinalSid, 5000),
        ?assertEqual(120, RstCount),
        ?assertEqual(<<"alive">>, FinalBody)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

raw_recv_resets_and_final(Sock, FinalSid, Timeout) ->
    raw_recv_resets_and_final(Sock, <<>>, FinalSid, 0, <<>>, false,
                              erlang:monotonic_time(millisecond) + Timeout).

raw_recv_resets_and_final(_Sock, _Buf, _FinalSid, 120, BodyAcc, true, _Deadline) ->
    {120, BodyAcc};
raw_recv_resets_and_final(Sock, Buf, FinalSid, RstCount, BodyAcc, FinalDone, Deadline) ->
    case h2_frame:decode(Buf) of
        {ok, {goaway, _, Code, _}, _Rest} ->
            error({unexpected_goaway, Code});
        {ok, {rst_stream, _Sid, ?INTERNAL_ERROR}, Rest} ->
            raw_recv_resets_and_final(Sock, Rest, FinalSid, RstCount + 1,
                                      BodyAcc, FinalDone, Deadline);
        {ok, {data, FinalSid, Data, EndStream, _FC}, Rest} ->
            raw_recv_resets_and_final(Sock, Rest, FinalSid, RstCount,
                                      <<BodyAcc/binary, Data/binary>>,
                                      FinalDone orelse EndStream, Deadline);
        {ok, _Other, Rest} ->
            raw_recv_resets_and_final(Sock, Rest, FinalSid, RstCount,
                                      BodyAcc, FinalDone, Deadline);
        {more, _} ->
            Rem = max(1, Deadline - erlang:monotonic_time(millisecond)),
            {ok, Data} = gen_tcp:recv(Sock, 0, Rem),
            raw_recv_resets_and_final(Sock, <<Buf/binary, Data/binary>>,
                                      FinalSid, RstCount, BodyAcc, FinalDone, Deadline)
    end.

%% ---------------------------------------------------------------------------
%% 9. Dead conn -> {error, closed}; closed/unknown/already-responded/client no-ops
%% ---------------------------------------------------------------------------

dead_closed_unknown_and_already_responded() ->
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        receive
            {h2, Conn, {request, Sid1, <<"GET">>, <<"/open">>, _}} ->
                Test ! {got_open, Ref, Sid1},
                receive {stop_loop, Ref} -> ok after 10000 -> ok end
        after 5000 -> ok end
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% (a) Client connection (`not_server`) silently ignores respond_async.
        trace_on(Client),
        ?assertEqual(ok, h2:respond_async(Client, 1, 200, [], <<"ignored">>)),
        ?assertEqual([], collect_frames(Client, 100)),
        trace_off(Client),

        %% Open stream 1, send partial response (final headers without END_STREAM).
        {ok, Sid1} = h2:request(Client, req_headers(Port, <<"/open">>),
                                #{handler => self(), end_stream => true}),
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {got_open, Ref, Sid1} -> ok after 5000 -> error(no_got_open) end,
        ok = h2:send_response(ServerConn, Sid1, 200, []),
        receive {h2, Client, {response, Sid1, 200, _}} -> ok
        after 5000 -> error(no_resp) end,

        %% (b) Already-responded stream (`response_seen_final = true`), unknown
        %% stream, and even status 101/100 on unknown/already-responded streams
        %% must be silent no-ops (ZERO frames emitted, stream stays open!).
        trace_on(ServerConn),
        ?assertEqual(ok, h2:respond_async(ServerConn, Sid1, 200, [], <<"dup">>)),
        ?assertEqual(ok, h2:respond_async(ServerConn, Sid1, 101, [], <<>>)),
        ?assertEqual(ok, h2:respond_async(ServerConn, 999, 200, [], <<"unknown">>)),
        ?assertEqual(ok, h2:respond_async(ServerConn, 999, 101, [], <<>>)),
        ?assertEqual([], collect_frames(ServerConn, 100)),
        trace_off(ServerConn),

        %% Finish stream 1 cleanly, then verify closed stream is also a no-op.
        ok = h2:send_data(ServerConn, Sid1, <<"finished">>, true),
        ?assertEqual(<<"finished">>, collect_body(Client, Sid1, <<>>)),
        trace_on(ServerConn),
        ?assertEqual(ok, h2:respond_async(ServerConn, Sid1, 200, [], <<"after-close">>)),
        ?assertEqual(ok, h2:respond_async(ServerConn, Sid1, 200,
                                          [{<<"Bad">>, <<"1">>}], <<"after-close">>)),
        ?assertEqual([], collect_frames(ServerConn, 100)),
        trace_off(ServerConn),

        %% (c) Dead connection returns `{error, closed}` immediately.
        ok = h2:close(Client),
        ?assertEqual({error, closed}, h2:respond_async(Client, 1, 200, [], <<"dead">>)),
        DeadPid = spawn(fun() -> ok end),
        Mon = monitor(process, DeadPid),
        receive {'DOWN', Mon, process, DeadPid, _} -> ok after 1000 -> error(still_alive) end,
        ?assertEqual({error, closed}, h2:respond_async(DeadPid, 1, 200, [], <<"dead">>))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 10. respond_async/5 works in settings, goaway_sent (draining), goaway_received
%% ---------------------------------------------------------------------------

respond_async_in_settings_and_goaway_states() ->
    %% (a) `settings` state: raw client pipelines GET without ACKing server SETTINGS.
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        settings_goaway_loop(Conn, Test, Ref)
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        goaway_timeout => 5000
    }),
    Port = h2:server_port(Server),
    {ok, Sock} = raw_connect(Port),
    try
        ok = gen_tcp:send(Sock, [?PREFACE, h2_frame:encode(h2_frame:settings([]))]),
        Enc0 = h2_hpack:new_context(),
        {HB1, Enc1} = h2_hpack:encode(req_headers(Port, <<"/in-settings">>), Enc0),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(1, HB1, true, true))),
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {req, Ref, 1} -> ok after 5000 -> error(no_req_1) end,
        {settings, _} = sys:get_state(ServerConn),
        ok = h2:respond_async(ServerConn, 1, 200, [], <<"from-settings">>),
        Bodies1 = raw_recv_bodies(Sock, #{1 => {<<>>, false}}, 5000),
        ?assertEqual(<<"from-settings">>, element(1, maps:get(1, Bodies1))),

        %% Complete handshake to `connected`, open stream 3, then test `goaway_received`.
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings_ack())),
        {HB3, Enc2} = h2_hpack:encode(req_headers(Port, <<"/in-goaway-recv">>), Enc1),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(3, HB3, true, true))),
        receive {req, Ref, 3} -> ok after 5000 -> error(no_req_3) end,
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:goaway(3, no_error, <<>>))),
        ok = wait_state(ServerConn, goaway_received, 100),
        ok = h2:respond_async(ServerConn, 3, 200, [], <<"from-goaway-recv">>),
        Bodies3 = raw_recv_bodies(Sock, #{3 => {<<>>, false}}, 5000),
        ?assertEqual(<<"from-goaway-recv">>, element(1, maps:get(3, Bodies3))),
        _ = Enc2
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server),
        flush_msgs()
    end,

    %% (b) `goaway_sent` (draining): server initiates graceful GOAWAY while stream 1
    %%     is open, then answers with respond_async -> response delivered & drains!
    {ok, Server2} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => fun(Conn, _Info) ->
            Test ! {server_conn2, Ref, Conn},
            settings_goaway_loop(Conn, Test, Ref)
        end,
        goaway_timeout => 5000
    }),
    Port2 = h2:server_port(Server2),
    {ok, Client2} = h2:connect("127.0.0.1", Port2, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client2),
        {ok, Sid} = h2:request(Client2, req_headers(Port2, <<"/drain">>),
                               #{handler => self(), end_stream => true}),
        ServerConn2 = receive {server_conn2, Ref, C2} -> C2
                      after 5000 -> error(no_server_conn2) end,
        receive {req, Ref, Sid} -> ok after 5000 -> error(no_req_drain) end,
        MRef = monitor(process, ServerConn2),
        ok = h2:goaway(ServerConn2),
        %% Wait past the 100 ms drain gap so ServerConn2 is in goaway_sent draining.
        timer:sleep(150),
        {goaway_sent, _} = sys:get_state(ServerConn2),
        ok = h2:respond_async(ServerConn2, Sid, 200, [], <<"drained-async">>),
        {200, _, <<"drained-async">>} = await_response(Client2, Sid),
        receive {'DOWN', MRef, process, ServerConn2, {shutdown, goaway_drained}} -> ok
        after 3000 -> error(no_goaway_drained) end
    after
        close_quiet(Client2),
        ok = h2:stop_server(Server2),
        flush_msgs()
    end.

settings_goaway_loop(Conn, Test, Ref) ->
    receive
        {h2, Conn, {request, Sid, _M, _P, _H}} ->
            Test ! {req, Ref, Sid},
            settings_goaway_loop(Conn, Test, Ref);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        _ ->
            settings_goaway_loop(Conn, Test, Ref)
    end.

%% ---------------------------------------------------------------------------
%% 11. socket_active validation, defaults (TLS=16, TCP=once), and replenishment
%% ---------------------------------------------------------------------------

socket_active_option_and_replenishment() ->
    %% (a) Option validation
    ?assertEqual(ok, h2_connection:check_opts(#{})),
    ?assertEqual(ok, h2_connection:check_opts(#{socket_active => once})),
    ?assertEqual(ok, h2_connection:check_opts(#{socket_active => 1})),
    ?assertEqual(ok, h2_connection:check_opts(#{socket_active => 16})),
    ?assertEqual(ok, h2_connection:check_opts(#{socket_active => 32767})),
    ?assertEqual({error, {invalid_option, {socket_active, 0}}},
                 h2_connection:check_opts(#{socket_active => 0})),
    ?assertEqual({error, {invalid_option, {socket_active, -1}}},
                 h2_connection:check_opts(#{socket_active => -1})),
    ?assertEqual({error, {invalid_option, {socket_active, 32768}}},
                 h2_connection:check_opts(#{socket_active => 32768})),
    ?assertEqual({error, {invalid_option, {socket_active, true}}},
                 h2_connection:check_opts(#{socket_active => true})),
    ?assertEqual({error, {invalid_option, {socket_active, bad}}},
                 h2:start_server(0, #{transport => tcp,
                                      handler => fun(_, _, _, _, _) -> ok end,
                                      socket_active => bad})),
    ?assertEqual({error, {invalid_option, {socket_active, 0}}},
                 h2:connect("127.0.0.1", 1, #{transport => tcp,
                                              socket_active => 0})),

    %% (b) Verify default TLS socket_active = 16 vs TCP = once, plus bounded
    %%     {active, N} passive replenishment over > 20 separate reads on both
    %%     TLS (default 16) and TCP (explicit socket_active => 4).
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Sid of
            1 -> Test ! {srv_conn, Ref, Conn};
            _ -> ok
        end,
        ok = h2:respond_async(Conn, Sid, 200, [], Path)
    end,

    %% TLS default (socket_active = 16): send 36 sequential requests (at least
    %% 36 separate TLS records -> >= 2 {ssl_passive, Socket} refills, far fewer
    %% set_active calls than 36!).
    {TlsServer, TlsPort} = start_server(ssl, Handler, #{}),
    {ok, TlsClient} = connect(ssl, TlsPort, #{}),
    try
        ok = h2:wait_connected(TlsClient),
        Auth = authority(TlsPort),
        {200, _, <<"/r/0">>} = do_request(TlsClient, <<"GET">>, <<"/r/0">>, Auth),
        TlsSrvConn = receive {srv_conn, Ref, C} -> C after 5000 -> error(no_tls_srv) end,
        ?assertEqual(16, state_socket_active(TlsSrvConn)),
        ?assertEqual(16, state_socket_active(TlsClient)),

        %% Trace set_active/3 calls on TlsSrvConn across 36 sequential requests.
        1 = erlang:trace(TlsSrvConn, true, [call]),
        erlang:trace_pattern({h2_connection, set_active, 3}, true, [local]),
        lists:foreach(fun(I) ->
            P = <<"/r/", (integer_to_binary(I))/binary>>,
            {200, _, P} = do_request(TlsClient, <<"GET">>, P, Auth)
        end, lists:seq(1, 36)),
        SetActiveCalls = drain_set_active_traces(TlsSrvConn, []),
        erlang:trace(TlsSrvConn, false, [call]),
        erlang:trace_pattern({h2_connection, set_active, 3}, false, [local]),
        %% With {active, 16}, 36 sequential reads need ~2-3 set_active calls,
        %% whereas {active, once} would have needed >= 36.
        ?assert(length(SetActiveCalls) >= 2),
        ?assert(length(SetActiveCalls) =< 6),
        ?assert(lists:all(fun(A) -> A =:= 16 end, SetActiveCalls))
    after
        close_quiet(TlsClient),
        ok = h2:stop_server(TlsServer),
        flush_msgs()
    end,

    %% TLS with explicit socket_active => once works too.
    {TlsOnceServer, TlsOncePort} = start_server(ssl, Handler, #{socket_active => once}),
    {ok, TlsOnceClient} = connect(ssl, TlsOncePort, #{socket_active => once}),
    try
        ok = h2:wait_connected(TlsOnceClient),
        {200, _, <<"/once">>} =
            do_request(TlsOnceClient, <<"GET">>, <<"/once">>, authority(TlsOncePort)),
        TlsOnceSrv = receive {srv_conn, Ref, C2} -> C2 after 5000 -> error(no_tls_once_srv) end,
        ?assertEqual(once, state_socket_active(TlsOnceSrv)),
        ?assertEqual(once, state_socket_active(TlsOnceClient))
    after
        close_quiet(TlsOnceClient),
        ok = h2:stop_server(TlsOnceServer),
        flush_msgs()
    end,

    %% TCP default (once) vs explicit socket_active => 4 (exercises {tcp_passive, Socket}).
    {TcpServer, TcpPort} = start_server(tcp, Handler, #{socket_active => 4}),
    {ok, TcpClient} = connect(tcp, TcpPort, #{}),
    try
        ok = h2:wait_connected(TcpClient),
        TcpAuth = authority(TcpPort),
        {200, _, <<"/t/0">>} = do_request(TcpClient, <<"GET">>, <<"/t/0">>, TcpAuth),
        TcpSrvConn = receive {srv_conn, Ref, C3} -> C3 after 5000 -> error(no_tcp_srv) end,
        ?assertEqual(4, state_socket_active(TcpSrvConn)),
        ?assertEqual(once, state_socket_active(TcpClient)),

        1 = erlang:trace(TcpSrvConn, true, [call]),
        erlang:trace_pattern({h2_connection, set_active, 3}, true, [local]),
        lists:foreach(fun(I) ->
            P = <<"/t/", (integer_to_binary(I))/binary>>,
            {200, _, P} = do_request(TcpClient, <<"GET">>, P, TcpAuth)
        end, lists:seq(1, 16)),
        TcpSetCalls = drain_set_active_traces(TcpSrvConn, []),
        erlang:trace(TcpSrvConn, false, [call]),
        erlang:trace_pattern({h2_connection, set_active, 3}, false, [local]),
        %% 16 sequential reads with {active, 4} -> ~4 set_active(4) calls, not 16.
        ?assert(length(TcpSetCalls) >= 3),
        ?assert(length(TcpSetCalls) =< 6),
        ?assert(lists:all(fun(A) -> A =:= 4 end, TcpSetCalls))
    after
        close_quiet(TcpClient),
        ok = h2:stop_server(TcpServer),
        flush_msgs()
    end.

%% Extract socket_active field from h2_connection #state{} (5th element of record tuple:
%% {state, Mode, Socket, Transport, SocketActive, ...}).
state_socket_active(Conn) ->
    {_StateName, StateRec} = sys:get_state(Conn),
    element(5, StateRec).

drain_set_active_traces(Pid, Acc) ->
    receive
        {trace, Pid, call, {h2_connection, set_active, [_T, _S, Active]}} ->
            drain_set_active_traces(Pid, [Active | Acc])
    after 100 ->
        lists:reverse(Acc)
    end.

%% ===========================================================================
%% Helpers
%% ===========================================================================

collect_chunk_loop(Conn, Test, Ref) ->
    receive
        {h2, Conn, {request, Sid, _M, _P, _H}} ->
            Test ! {got_req, Ref, Sid},
            collect_chunk_loop(Conn, Test, Ref);
        {h2, Conn, {data, Sid, Bin, _Fin}} ->
            Test ! {got_chunk, Ref, Sid, byte_size(Bin)},
            collect_chunk_loop(Conn, Test, Ref);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        _ ->
            collect_chunk_loop(Conn, Test, Ref)
    end.

do_request(Client, Method, Path, Auth) ->
    {ok, Sid} = h2:request(Client, Method, Path, [{<<"host">>, Auth}]),
    await_response(Client, Sid).

await_response(Client, Sid) ->
    {Status, Hdrs} = receive
        {h2, Client, {response, Sid, St, Hs}} -> {St, Hs};
        {h2, Client, {stream_reset, Sid, Code}} -> error({unexpected_reset, Sid, Code})
    after 5000 ->
        error({no_response, Sid})
    end,
    Body = collect_body(Client, Sid, <<>>),
    {Status, Hdrs, Body}.

collect_body(Client, Sid, Acc) ->
    receive
        {h2, Client, {data, Sid, D, true}} ->
            <<Acc/binary, D/binary>>;
        {h2, Client, {data, Sid, D, false}} ->
            collect_body(Client, Sid, <<Acc/binary, D/binary>>);
        {h2, Client, {stream_reset, Sid, Code}} ->
            error({unexpected_reset, Sid, Code})
    after 5000 ->
        error({body_timeout, Sid})
    end.

collect_many_with_writes(_Client, ServerConn, Pending, Done, Writes)
  when map_size(Pending) =:= 0 ->
    More = drain_writes(ServerConn, []),
    {Done, lists:reverse(Writes) ++ More};
collect_many_with_writes(Client, ServerConn, Pending, Done, Writes) ->
    receive
        {trace, ServerConn, call, {h2_connection, sock_send, [_St, Io]}} ->
            collect_many_with_writes(Client, ServerConn, Pending, Done,
                                     [iolist_to_binary(Io) | Writes]);
        {h2, Client, {response, _Sid, 200, _}} ->
            collect_many_with_writes(Client, ServerConn, Pending, Done, Writes);
        {h2, Client, {data, Sid, D, true}} ->
            Acc = maps:get(Sid, Pending),
            collect_many_with_writes(Client, ServerConn,
                                     maps:remove(Sid, Pending),
                                     Done#{Sid => <<Acc/binary, D/binary>>},
                                     Writes);
        {h2, Client, {data, Sid, D, false}} ->
            Acc = maps:get(Sid, Pending),
            collect_many_with_writes(Client, ServerConn,
                                     Pending#{Sid => <<Acc/binary, D/binary>>},
                                     Done, Writes)
    after 5000 ->
        error({collect_many_timeout, maps:keys(Pending)})
    end.

drain_writes(Pid, Acc) ->
    receive
        {trace, Pid, call, {h2_connection, sock_send, [_St, Io]}} ->
            drain_writes(Pid, [iolist_to_binary(Io) | Acc])
    after 100 ->
        lists:reverse(Acc)
    end.

start_server(tcp, Handler, Extra) ->
    {ok, Server} = h2:start_server(0, Extra#{transport => tcp, handler => Handler}),
    {Server, h2:server_port(Server)};
start_server(ssl, Handler, Extra) ->
    {Cert, Key} = ensure_certs(),
    {ok, Server} = h2:start_server(0, Extra#{transport => ssl,
                                             cert => Cert,
                                             key => Key,
                                             handler => Handler}),
    {Server, h2:server_port(Server)}.

connect(tcp, Port, Extra) ->
    h2:connect("127.0.0.1", Port, Extra#{transport => tcp});
connect(ssl, Port, Extra) ->
    h2:connect("127.0.0.1", Port, Extra#{transport => ssl,
                                         verify => verify_none}).

authority(Port) ->
    <<"127.0.0.1:", (integer_to_binary(Port))/binary>>.

get_headers(Port) ->
    req_headers(Port, <<"/">>).

req_headers(Port, Path) ->
    [{<<":method">>, <<"GET">>},
     {<<":scheme">>, <<"http">>},
     {<<":authority">>, authority(Port)},
     {<<":path">>, Path}].

post_headers(Port) ->
    [{<<":method">>, <<"POST">>},
     {<<":scheme">>, <<"http">>},
     {<<":authority">>, authority(Port)},
     {<<":path">>, <<"/upload">>}].

raw_connect(Port) ->
    gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}, {packet, raw}], 5000).

raw_finish_handshake(Sock) ->
    raw_finish_handshake(Sock, <<>>, false, false).

raw_finish_handshake(_Sock, _Buf, true, true) ->
    ok;
raw_finish_handshake(Sock, Buf, GotSrvSettings, GotAck) ->
    case h2_frame:decode(Buf) of
        {ok, {settings, _}, Rest} ->
            ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings_ack())),
            raw_finish_handshake(Sock, Rest, true, GotAck);
        {ok, {settings_ack}, Rest} ->
            raw_finish_handshake(Sock, Rest, GotSrvSettings, true);
        {ok, _Other, Rest} ->
            raw_finish_handshake(Sock, Rest, GotSrvSettings, GotAck);
        {more, _} ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            raw_finish_handshake(Sock, <<Buf/binary, Data/binary>>,
                                 GotSrvSettings, GotAck)
    end.

raw_recv_until_headers(Sock, Need, Dec, Timeout) ->
    raw_recv_until_headers(Sock, <<>>, Need, #{}, #{}, Dec,
                           erlang:monotonic_time(millisecond) + Timeout).

raw_recv_until_headers(Sock, Buf, Need, Partial, Done, Dec, Deadline) ->
    case lists:all(fun(V) -> V =:= true end, maps:values(Need)) of
        true ->
            {Dec, Done};
        false ->
            case h2_frame:decode(Buf) of
                {ok, {headers, Sid, HB, _ES, true}, Rest} ->
                    {ok, Hdrs, Dec1} = h2_hpack:decode(HB, Dec),
                    raw_recv_until_headers(Sock, Rest, Need#{Sid => true},
                                           Partial, Done#{Sid => Hdrs}, Dec1, Deadline);
                {ok, {headers, Sid, HB, _ES, false}, Rest} ->
                    raw_recv_until_headers(Sock, Rest, Need,
                                           Partial#{Sid => HB}, Done, Dec, Deadline);
                {ok, {continuation, Sid, HB, false}, Rest} ->
                    Prev = maps:get(Sid, Partial, <<>>),
                    raw_recv_until_headers(Sock, Rest, Need,
                                           Partial#{Sid => <<Prev/binary, HB/binary>>},
                                           Done, Dec, Deadline);
                {ok, {continuation, Sid, HB, true}, Rest} ->
                    Prev = maps:get(Sid, Partial, <<>>),
                    {ok, Hdrs, Dec1} = h2_hpack:decode(<<Prev/binary, HB/binary>>, Dec),
                    raw_recv_until_headers(Sock, Rest, Need#{Sid => true},
                                           maps:remove(Sid, Partial),
                                           Done#{Sid => Hdrs}, Dec1, Deadline);
                {ok, {data, Sid, _, _}, _Rest} ->
                    error({unexpected_data_while_window_zero, Sid});
                {ok, {data, Sid, _, _, _}, _Rest} ->
                    error({unexpected_data_while_window_zero, Sid});
                {ok, _Other, Rest} ->
                    raw_recv_until_headers(Sock, Rest, Need, Partial, Done, Dec, Deadline);
                {more, _} ->
                    Rem = max(1, Deadline - erlang:monotonic_time(millisecond)),
                    {ok, Data} = gen_tcp:recv(Sock, 0, Rem),
                    raw_recv_until_headers(Sock, <<Buf/binary, Data/binary>>,
                                           Need, Partial, Done, Dec, Deadline)
            end
    end.

raw_recv_bodies(Sock, Map, Timeout) ->
    raw_recv_bodies(Sock, <<>>, Map, erlang:monotonic_time(millisecond) + Timeout).

raw_recv_bodies(Sock, Buf, Map, Deadline) ->
    case lists:all(fun({_, Fin}) -> Fin =:= true end, maps:values(Map)) of
        true ->
            Map;
        false ->
            case h2_frame:decode(Buf) of
                {ok, {data, Sid, Data, EndStream, _FC}, Rest} ->
                    Map1 = case maps:find(Sid, Map) of
                        {ok, {Acc, _}} -> Map#{Sid => {<<Acc/binary, Data/binary>>, EndStream}};
                        error -> Map
                    end,
                    raw_recv_bodies(Sock, Rest, Map1, Deadline);
                {ok, _Other, Rest} ->
                    raw_recv_bodies(Sock, Rest, Map, Deadline);
                {more, _} ->
                    Rem = max(1, Deadline - erlang:monotonic_time(millisecond)),
                    {ok, Data} = gen_tcp:recv(Sock, 0, Rem),
                    raw_recv_bodies(Sock, <<Buf/binary, Data/binary>>, Map, Deadline)
            end
    end.

wait_state(Conn, Expected, 0) ->
    error({not_in_state, Expected, sys:get_state(Conn)});
wait_state(Conn, Expected, N) ->
    case sys:get_state(Conn) of
        {Expected, _} -> ok;
        _ -> timer:sleep(10), wait_state(Conn, Expected, N - 1)
    end.

wait_queue_len(Pid, Target, Timeout) ->
    wait_queue_len_until(Pid, Target, erlang:monotonic_time(millisecond) + Timeout).

wait_queue_len_until(Pid, Target, Deadline) ->
    case process_info(Pid, message_queue_len) of
        {message_queue_len, L} when L >= Target ->
            ok;
        _ ->
            case erlang:monotonic_time(millisecond) < Deadline of
                true ->
                    timer:sleep(2),
                    wait_queue_len_until(Pid, Target, Deadline);
                false ->
                    error({queue_len_timeout, Target,
                           process_info(Pid, message_queue_len)})
            end
    end.

trace_on(Pid) ->
    1 = erlang:trace(Pid, true, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
    ok.

trace_off(Pid) ->
    erlang:trace(Pid, false, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
    drain_traces(Pid),
    ok.

drain_traces(Pid) ->
    receive
        {trace, Pid, call, _} -> drain_traces(Pid)
    after 0 -> ok
    end.

collect_writes(Pid, IdleMs, Acc) ->
    receive
        {trace, Pid, call, {h2_connection, sock_send, [_State, Io]}} ->
            collect_writes(Pid, IdleMs, [iolist_to_binary(Io) | Acc])
    after IdleMs ->
        lists:reverse(Acc)
    end.

collect_frames(Pid, IdleMs) ->
    Writes = collect_writes(Pid, IdleMs, []),
    lists:flatmap(fun frames/1, Writes).

frames(<<>>) -> [];
frames(<<Len:24, Type:8, Flags:8, _R:1, Sid:31, Payload:Len/binary, Rest/binary>>) ->
    [{Type, Flags, Sid, Payload} | frames(Rest)].

has_frame_type(Type, Bin) ->
    lists:any(fun({T, _, _, _}) -> T =:= Type end, frames(Bin)).

count_frame_type(Type, Bin) ->
    length([ok || {T, _, _, _} <- frames(Bin), T =:= Type]).

ensure_certs() ->
    Dir = filename:join("/tmp", "h2_respond_async_certs_" ++ os:getpid()),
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
    {Cert, Key}.

close_quiet(Conn) ->
    try h2:close(Conn) catch _:_ -> ok end.

flush_msgs() ->
    receive _ -> flush_msgs()
    after 0 -> ok
    end.

-endif.
