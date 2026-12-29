%% @doc Regression tests for oversized h2:respond/5 body handling (1 MiB
%% boundary, 1 MiB + 1 byte, zero/partial/full flow-control credit, atomic
%% rejection without leaking HEADERS or mutating HPACK, recovery via granular
%% streaming or smaller respond/5, error precedence, no-content statuses, and
%% CONNECT).
-module(h2_respond_oversized_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(MIB, 1024 * 1024).

-define(DATA, 0).
-define(HEADERS, 1).
-define(RST_STREAM, 3).
-define(SETTINGS, 4).
-define(WINDOW_UPDATE, 8).
-define(CONTINUATION, 9).

-define(END_STREAM, 16#1).
-define(END_HEADERS, 16#4).
-define(ACK, 16#1).

respond_oversized_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"exact 1 MiB boundary succeeds under zero, partial, and full credit",
       {timeout, 30, fun exact_1mib_boundary/0}},
      {"1 MiB + 1 byte rejects atomically with no leaked HEADERS and allows recovery",
       {timeout, 30, fun one_byte_over_1mib_atomic_and_recovery/0}},
      {"error precedence, no-content statuses, oversized headers, and CONNECT preserved",
       {timeout, 30, fun precedence_no_content_and_connect/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Exact 1 MiB (1,048,576 bytes) succeeds under zero, partial, and full credit
%% ---------------------------------------------------------------------------

exact_1mib_boundary() ->
    Body = binary:copy(<<$m>>, ?MIB),
    lists:foreach(fun({InitWin, ConnBump}) ->
        Test = self(),
        Ref = make_ref(),
        Handler = fun(Conn, Sid, _M, _P, _H) ->
            Test ! {srv_conn, Ref, Conn},
            Res = h2:respond(Conn, Sid, 200, [{<<"x-edge">>, <<"exact-1mib">>}], Body),
            Test ! {resp_res, Ref, Sid, Res}
        end,
        with_raw_client(InitWin, ConnBump, Handler, fun(Raw0) ->
            {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/1mib">>, true),
            ServerConn = receive {srv_conn, Ref, C} -> C after 5000 -> error(no_conn) end,
            ?assertEqual(ok, receive {resp_res, Ref, Sid, R} -> R after 5000 -> error(no_res) end),
            %% Drain with WINDOW_UPDATEs until END_STREAM.
            {Frames, Raw2} = drain_stream_with_wu(Raw1, Sid),
            {[Hdrs], _} = decode_all_headers(Frames, Raw2),
            ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, Hdrs)),
            ?assertEqual(<<"exact-1mib">>, proplists:get_value(<<"x-edge">>, Hdrs)),
            Got = iolist_to_binary([P || {?DATA, _, S, P} <- Frames, S =:= Sid]),
            ?assertEqual(?MIB, byte_size(Got)),
            ?assertEqual(Body, Got),
            ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
        end)
    end, [{0, 0}, {65535, 0}, {2 * ?MIB, 2 * ?MIB}]).

%% ---------------------------------------------------------------------------
%% 2. 1 MiB + 1 byte (1,048,577 bytes) rejects atomically BEFORE encoding or
%%    sending HEADERS under zero, partial, and full credit; stream recovers via
%%    both granular chunked streaming AND a smaller h2:respond/5.
%% ---------------------------------------------------------------------------

one_byte_over_1mib_atomic_and_recovery() ->
    Over = binary:copy(<<$o>>, ?MIB + 1),
    Tag = {<<"x-oversized-tag">>, <<"dynamic-table-must-stay-in-sync">>},
    lists:foreach(fun({InitWin, ConnBump}) ->
        Test = self(),
        Ref = make_ref(),
        Handler = fun(Conn, Sid, _M, Path, _H) ->
            Test ! {srv_conn, Ref, Conn},
            R0 = h2:respond(Conn, Sid, 200, [Tag], Over),
            Test ! {reject_res, Ref, Sid, R0},
            receive {proceed, Sid} -> ok after 5000 -> error(no_proceed) end,
            case Path of
                <<"/recover-stream">> ->
                    ok = h2:send_response(Conn, Sid, 200, [Tag]),
                    <<Part1:524288/binary, Part2/binary>> = Over,
                    ok = h2:send_data(Conn, Sid, Part1, false, #{block => 5000}),
                    ok = h2:send_data(Conn, Sid, Part2, true, #{block => 5000}),
                    Test ! {recovered, Ref, Sid};
                <<"/recover-respond">> ->
                    ok = h2:respond(Conn, Sid, 200, [Tag], <<"recovered-ok">>),
                    Test ! {recovered, Ref, Sid}
            end
        end,
        with_raw_client(InitWin, ConnBump, Handler, fun(Raw0) ->
            %% Stream 1: rejected 1 MiB + 1 -> verify ZERO frames leaked -> recover via streaming.
            {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/recover-stream">>, true),
            ServerConn = receive {srv_conn, Ref, C} -> C after 5000 -> error(no_conn) end,
            R1 = receive {reject_res, Ref, S1, V1} -> V1 after 5000 -> error(no_r1) end,
            ?assertEqual({error, send_buffer_full}, R1),
            %% Must have written NOTHING on the wire before recovery.
            ?assertEqual(timeout, next_frame_opt(Raw1, 80)),
            %% Signal handler to recover on S1 via granular streaming.
            broadcast_proceed(S1),
            {F1, Raw2} = drain_stream_with_wu(Raw1, S1),
            ok = receive {recovered, Ref, S1} -> ok after 5000 -> error(no_rec1) end,
            ?assertEqual(1, length([F || {?HEADERS, _, S, _} = F <- F1, S =:= S1])),
            {[H1], Raw3} = decode_all_headers(F1, Raw2),
            ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H1)),
            ?assertEqual(<<"dynamic-table-must-stay-in-sync">>,
                         proplists:get_value(<<"x-oversized-tag">>, H1)),
            ?assertEqual(Over, iolist_to_binary([P || {?DATA, _, S, P} <- F1, S =:= S1])),

            %% Stream 3: rejected 1 MiB + 1 -> verify ZERO frames leaked -> recover via respond/5.
            {S3, Raw4} = send_req(Raw3, <<"GET">>, <<"/recover-respond">>, true),
            R3 = receive {reject_res, Ref, S3, V3} -> V3 after 5000 -> error(no_r3) end,
            ?assertEqual({error, send_buffer_full}, R3),
            ?assertEqual(timeout, next_frame_opt(Raw4, 80)),
            broadcast_proceed(S3),
            {F3, Raw5} = drain_stream_with_wu(Raw4, S3),
            ok = receive {recovered, Ref, S3} -> ok after 5000 -> error(no_rec3) end,
            ?assertEqual(1, length([F || {?HEADERS, _, S, _} = F <- F3, S =:= S3])),
            {[H3], _} = decode_all_headers(F3, Raw5),
            ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H3)),
            ?assertEqual(<<"dynamic-table-must-stay-in-sync">>,
                         proplists:get_value(<<"x-oversized-tag">>, H3)),
            ?assertEqual(<<"recovered-ok">>,
                         iolist_to_binary([P || {?DATA, _, S, P} <- F3, S =:= S3])),
            ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
        end)
    end, [{0, 0}, {65535, 0}, {2 * ?MIB, 2 * ?MIB}]).

%% ---------------------------------------------------------------------------
%% 3. Validation error precedence, HEAD/204/304 no-content, oversized headers
%%    (> 16 KiB frame), and CONNECT behavior all preserved cleanly.
%% ---------------------------------------------------------------------------

precedence_no_content_and_connect() ->
    Over = binary:copy(<<$p>>, ?MIB + 1),
    BigHdrVal = binary:copy(<<$h>>, 30000),
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, Method, Path, _H) ->
        case {Method, Path} of
            {<<"GET">>, <<"/precedence">>} ->
                %% Header validation and size limits beat send_buffer_full.
                R1 = h2:respond(Conn, Sid, 200, [{<<"Bad Name">>, <<"v">>}], Over),
                R2 = h2:respond(Conn, Sid, 200, [{<<"x-huge">>, binary:copy(<<$a>>, 70000)}], Over),
                %% Oversized header block (> 16 KiB) + oversized body (> 1 MiB):
                %% rejected atomically before writing HEADERS + CONTINUATION.
                R3 = h2:respond(Conn, Sid, 200, [{<<"x-big">>, BigHdrVal}], Over),
                %% Stream still untouched: valid respond/5 succeeds.
                R4 = h2:respond(Conn, Sid, 200, [], <<"ok">>),
                Test ! {prec_res, Ref, Sid, {R1, R2, R3, R4}};
            {<<"HEAD">>, _} ->
                R = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"1048577">>}], Over),
                Test ! {nc_res, Ref, Sid, R};
            {_, <<"/204">>} ->
                R = h2:respond(Conn, Sid, 204, [], Over),
                Test ! {nc_res, Ref, Sid, R};
            {_, <<"/304">>} ->
                R = h2:respond(Conn, Sid, 304, [], Over),
                Test ! {nc_res, Ref, Sid, R};
            {<<"CONNECT">>, _} ->
                R1 = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"1">>}], Over),
                R2 = h2:respond(Conn, Sid, 200, [], Over),
                %% CONNECT tunnel still untouched after atomic rejection!
                R3 = h2:send_response(Conn, Sid, 200, []),
                R4 = h2:send_data(Conn, Sid, <<"tun">>, true),
                Test ! {conn_res, Ref, Sid, {R1, R2, R3, R4}}
        end
    end,
    with_raw_client_settings([{4, 65535}, {6, 65536}], 0, Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/precedence">>, true),
        ?assertEqual({{error, protocol_error},
                      {error, header_list_too_large},
                      {error, send_buffer_full},
                      ok},
                     receive {prec_res, Ref, S1, R} -> R after 5000 -> error(no_prec) end),
        {F1, Raw2} = drain_stream_with_wu(Raw1, S1),
        ?assertMatch([{?HEADERS, _, S1, _}, {?DATA, _, S1, <<"ok">>}], F1),

        %% HEAD / 204 / 304 drop > 1 MiB body and succeed with HEADERS(END_STREAM).
        {S3, Raw3} = send_req(Raw2, <<"HEAD">>, <<"/h">>, true),
        ?assertEqual(ok, receive {nc_res, Ref, S3, R} -> R after 5000 -> error(no_nc3) end),
        {F3, Raw4} = drain_stream_with_wu(Raw3, S3),
        ?assertMatch([{?HEADERS, Fl, S3, _}] when Fl band ?END_STREAM =/= 0, F3),

        {S5, Raw5} = send_req(Raw4, <<"GET">>, <<"/204">>, true),
        ?assertEqual(ok, receive {nc_res, Ref, S5, R} -> R after 5000 -> error(no_nc5) end),
        {F5, Raw6} = drain_stream_with_wu(Raw5, S5),
        ?assertMatch([{?HEADERS, Fl, S5, _}] when Fl band ?END_STREAM =/= 0, F5),

        {S7, Raw7} = send_req(Raw6, <<"GET">>, <<"/304">>, true),
        ?assertEqual(ok, receive {nc_res, Ref, S7, R} -> R after 5000 -> error(no_nc7) end),
        {F7, Raw8} = drain_stream_with_wu(Raw7, S7),
        ?assertMatch([{?HEADERS, Fl, S7, _}] when Fl band ?END_STREAM =/= 0, F7),

        %% CONNECT: banned_header_in_tunnel_response > send_buffer_full, then recovery works.
        {S9, Raw9} = send_connect(Raw8),
        ?assertEqual({{error, banned_header_in_tunnel_response},
                      {error, send_buffer_full},
                      ok,
                      ok},
                     receive {conn_res, Ref, S9, R} -> R after 5000 -> error(no_conn9) end),
        {F9, _} = drain_stream_with_wu(Raw9, S9),
        ?assertMatch([{?HEADERS, _, S9, _}, {?DATA, _, S9, <<"tun">>}], F9)
    end).

%% ---------------------------------------------------------------------------
%% Wire helpers
%% ---------------------------------------------------------------------------

%% Use a lightweight registered waiter map via process dictionary / ets? Even
%% simpler: pass the handler pid in the reject_res or wrap Handler with self().
broadcast_proceed(Sid) ->
    case get({handler_pid, Sid}) of
        Pid when is_pid(Pid) -> Pid ! {proceed, Sid}, ok;
        undefined -> ok
    end.

with_raw_client(InitWin, ConnBump, Handler, Fun) ->
    with_raw_client_settings([{4, InitWin}], ConnBump, Handler, Fun).

with_raw_client_settings(Settings, ConnBump, Handler, Fun) ->
    Test = self(),
    Wrapped = fun(Conn, Sid, M, P, H) ->
        Test ! {handler_pid_reg, Sid, self()},
        Handler(Conn, Sid, M, P, H)
    end,
    {ok, Server} = h2:start_server(0, #{transport => tcp, handler => Wrapped}),
    Port = h2:server_port(Server),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}, {nodelay, true}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings(Settings))]),
        Raw0 = handshake_client(#{sock => Sock, buf => <<>>, next => 1,
                                  enc => h2_hpack:new_context(),
                                  dec => h2_hpack:new_context()}),
        case ConnBump > 0 of
            true -> ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:window_update(0, ConnBump)));
            false -> ok
        end,
        Fun(Raw0)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server)
    end.

handshake_client(Raw) ->
    {Frame, Raw1} = next_frame(Raw, 3000),
    case Frame of
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =:= 0 ->
            ok = gen_tcp:send(maps:get(sock, Raw1), h2_frame:encode(h2_frame:settings_ack())),
            handshake_client(Raw1);
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =/= 0 ->
            Raw1;
        _ ->
            handshake_client(Raw1)
    end.

send_req(#{sock := Sock, enc := Enc, next := Sid} = Raw, Method, Path, EndStream) ->
    Hdrs = [{<<":method">>, Method},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"127.0.0.1">>},
            {<<":path">>, Path}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, EndStream))),
    receive {handler_pid_reg, Sid, Pid} -> put({handler_pid, Sid}, Pid)
    after 5000 -> error({no_handler_reg, Sid}) end,
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

send_connect(#{sock := Sock, enc := Enc, next := Sid} = Raw) ->
    Hdrs = [{<<":method">>, <<"CONNECT">>},
            {<<":authority">>, <<"target.example:443">>}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, false))),
    receive {handler_pid_reg, Sid, Pid} -> put({handler_pid, Sid}, Pid)
    after 5000 -> error({no_handler_reg, Sid}) end,
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

%% Read frames for Sid, proactively replenishing both connection and stream
%% windows whenever DATA arrives or when the stream is initially stalled at 0.
drain_stream_with_wu(Raw, Sid) ->
    ok = gen_tcp:send(maps:get(sock, Raw), [
        h2_frame:encode(h2_frame:window_update(0, 256 * 1024)),
        h2_frame:encode(h2_frame:window_update(Sid, 256 * 1024))
    ]),
    drain_stream_loop(Raw, Sid, 0, []).

drain_stream_loop(Raw, Sid, PendingAck, Acc) ->
    {Frame, Raw1} = next_frame(Raw, 5000),
    case Frame of
        {?HEADERS, Flags, Sid, _} ->
            Acc1 = [Frame | Acc],
            case Flags band ?END_STREAM =/= 0 of
                true  -> {lists:reverse(Acc1), Raw1};
                false -> drain_stream_loop(Raw1, Sid, PendingAck, Acc1)
            end;
        {?DATA, Flags, Sid, Payload} ->
            Acc1 = [Frame | Acc],
            case Flags band ?END_STREAM =/= 0 of
                true ->
                    {lists:reverse(Acc1), Raw1};
                false ->
                    Ack1 = PendingAck + byte_size(Payload),
                    case Ack1 >= 65536 of
                        true ->
                            ok = gen_tcp:send(maps:get(sock, Raw1), [
                                h2_frame:encode(h2_frame:window_update(0, Ack1)),
                                h2_frame:encode(h2_frame:window_update(Sid, Ack1))
                            ]),
                            drain_stream_loop(Raw1, Sid, 0, Acc1);
                        false ->
                            drain_stream_loop(Raw1, Sid, Ack1, Acc1)
                    end
            end;
        {?RST_STREAM, _, Sid, <<Code:32>>} ->
            error({unexpected_rst, Sid, Code});
        _ ->
            drain_stream_loop(Raw1, Sid, PendingAck, Acc)
    end.

decode_all_headers(Frames, #{dec := Dec0} = Raw) ->
    {List, Dec} = lists:foldl(fun({?HEADERS, _, _, Block}, {Acc, D}) ->
                                      {ok, H, D1} = h2_hpack:decode(Block, D),
                                      {[H | Acc], D1};
                                 (_, AccD) ->
                                      AccD
                              end, {[], Dec0}, Frames),
    {lists:reverse(List), Raw#{dec := Dec}}.

next_frame(Raw, Timeout) ->
    case next_frame_opt(Raw, Timeout) of
        {ok, Frame, Raw1} -> {Frame, Raw1};
        timeout -> error(frame_timeout)
    end.

next_frame_opt(#{sock := Sock, buf := Buf} = S, Timeout) ->
    case parse_frame(Buf) of
        {ok, Frame, Rest} ->
            {ok, Frame, S#{buf => Rest}};
        more ->
            case gen_tcp:recv(Sock, 0, Timeout) of
                {ok, Chunk} ->
                    next_frame_opt(S#{buf => <<Buf/binary, Chunk/binary>>}, Timeout);
                {error, timeout} ->
                    timeout;
                {error, Reason} ->
                    error({recv_failed, Reason})
            end
    end.

parse_frame(<<Len:24, Type:8, Flags:8, _:1, Sid:31, Rest/binary>>)
  when byte_size(Rest) >= Len ->
    <<Payload:Len/binary, More/binary>> = Rest,
    {ok, {Type, Flags, Sid, Payload}, More};
parse_frame(_) ->
    more.

-endif.
