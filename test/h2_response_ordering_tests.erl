%% @doc Regression tests for strict state-machine event ordering when batching
%% outbound responses (Issue 3).
%%
%% Verifies that response batching never overtakes earlier queued events:
%%   * 103 Early Hints (send_response) before final respond/5 on the same stream
%%   * local cancel (h2:cancel) before respond/5 on the same stream
%%   * incoming peer RST_STREAM frame before respond/5 on the same stream
%%   * h2:goaway/1 and peer SETTINGS frames interleaved with respond/5 calls
%% while still coalescing consecutive compatible respond/5 calls into one write.
-module(h2_response_ordering_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

response_ordering_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"queued 103 Early Hints is not overtaken by queued final respond/5",
       {timeout, 30, fun early_hints_before_final_respond/0}},
      {"queued cancel is not overtaken by queued respond/5 on the same stream",
       {timeout, 30, fun cancel_before_respond/0}},
      {"incoming peer RST_STREAM is not overtaken by queued respond/5",
       {timeout, 30, fun peer_rst_before_respond/0}},
      {"GOAWAY and SETTINGS preserve ordering relative to respond/5",
       {timeout, 30, fun goaway_and_settings_ordering/0}}]}.

%% Reproduces the review finding on 7571a3e:
%% Mailbox order: respond(1, 200), send_response(3, 103), respond(3, 200).
%% On 7571a3e, selective receive inside gather_responds skipped send_response(3, 103),
%% sent respond(3, 200) first, and send_response(3, 103) failed with
%% {error, final_response_sent}. 0.20.0 returned ok for both and emitted 103
%% strictly before 200.
early_hints_before_final_respond() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {stream_ready, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, S1} = receive {stream_ready, Ref, C, S1} -> {C, S1}
                           after 5000 -> error(no_s1) end,
        {S3, Raw2} = send_get(Raw1, <<"/3">>, true),
        {ServerConn, S3} = receive {stream_ready, Ref, ServerConn, S3} -> {ServerConn, S3}
                           after 5000 -> error(no_s3) end,

        ok = sys:suspend(ServerConn),
        spawn(fun() ->
            Test ! {r1, Ref, h2:respond(ServerConn, S1, 200, [], <<"one">>)}
        end),
        ok = wait_qlen(ServerConn, 1, 5000),
        spawn(fun() ->
            Test ! {r103, Ref, h2:send_response(ServerConn, S3, 103,
                                                [{<<"link">>, <<"</a.css>; rel=preload">>}])}
        end),
        ok = wait_qlen(ServerConn, 2, 5000),
        spawn(fun() ->
            Test ! {r3, Ref, h2:respond(ServerConn, S3, 200, [], <<"three">>)}
        end),
        ok = wait_qlen(ServerConn, 3, 5000),
        ok = sys:resume(ServerConn),

        ?assertEqual(ok, receive {r1, Ref, V1} -> V1 after 5000 -> error(no_r1) end),
        ?assertEqual(ok, receive {r103, Ref, V103} -> V103 after 5000 -> error(no_r103) end),
        ?assertEqual(ok, receive {r3, Ref, V3} -> V3 after 5000 -> error(no_r3) end),

        %% Decode wire frames in exact order: S3 must receive 103 HEADERS, then
        %% 200 HEADERS, then DATA <<"three">> with END_STREAM.
        {Frames, _Raw3} = read_until_both_done(Raw2, S1, S3),
        {S3Statuses, S3Data} = decode_stream_responses(Frames, S3),
        ?assertEqual([<<"103">>, <<"200">>], S3Statuses),
        ?assertEqual(<<"three">>, S3Data)
    end).

%% Mailbox order: respond(1, 200), cancel(3), respond(3, 200).
%% cancel(3) must run first (returning ok and emitting RST_STREAM(3));
%% respond(3, 200) must fail with {error, invalid_stream_state} and emit no
%% response frames for stream 3.
cancel_before_respond() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {stream_ready, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, S1} = receive {stream_ready, Ref, C, S1} -> {C, S1}
                           after 5000 -> error(no_s1) end,
        {S3, Raw2} = send_get(Raw1, <<"/3">>, true),
        {ServerConn, S3} = receive {stream_ready, Ref, ServerConn, S3} -> {ServerConn, S3}
                           after 5000 -> error(no_s3) end,

        ok = sys:suspend(ServerConn),
        spawn(fun() ->
            Test ! {r1, Ref, h2:respond(ServerConn, S1, 200, [], <<"one">>)}
        end),
        ok = wait_qlen(ServerConn, 1, 5000),
        spawn(fun() ->
            Test ! {rc, Ref, h2:cancel(ServerConn, S3, cancel)}
        end),
        ok = wait_qlen(ServerConn, 2, 5000),
        spawn(fun() ->
            Test ! {r3, Ref, h2:respond(ServerConn, S3, 200, [], <<"three">>)}
        end),
        ok = wait_qlen(ServerConn, 3, 5000),
        ok = sys:resume(ServerConn),

        ?assertEqual(ok, receive {r1, Ref, V1} -> V1 after 5000 -> error(no_r1) end),
        ?assertEqual(ok, receive {rc, Ref, Vc} -> Vc after 5000 -> error(no_rc) end),
        ?assertEqual({error, invalid_stream_state},
                     receive {r3, Ref, V3} -> V3 after 5000 -> error(no_r3) end),

        %% Wire must carry RST_STREAM(3) and zero HEADERS/DATA on stream 3.
        {Frames, _Raw3} = read_frames_until(Raw2, fun(Acc) ->
            has_end_data(S1, Acc) andalso has_rst(S3, Acc)
        end, 5000),
        ?assertEqual([], [F || F <- Frames, is_stream_headers_or_data(S3, F)])
    end).

%% Mailbox order: respond(1, 200), incoming {tcp, Sock, RST_STREAM(3)}, respond(3, 200).
%% The peer's RST_STREAM(3) must be processed before respond(3, 200), so
%% respond(3, 200) must fail with {error, invalid_stream_state} rather than
%% writing a response on the already-reset stream.
peer_rst_before_respond() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {stream_ready, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, S1} = receive {stream_ready, Ref, C, S1} -> {C, S1}
                           after 5000 -> error(no_s1) end,
        {S3, Raw2} = send_get(Raw1, <<"/3">>, true),
        {ServerConn, S3} = receive {stream_ready, Ref, ServerConn, S3} -> {ServerConn, S3}
                           after 5000 -> error(no_s3) end,
        ServerSock = conn_socket(ServerConn),

        ok = sys:suspend(ServerConn),
        spawn(fun() ->
            Test ! {r1, Ref, h2:respond(ServerConn, S1, 200, [], <<"one">>)}
        end),
        ok = wait_qlen(ServerConn, 1, 5000),
        ok = raw_send(Raw2, h2_frame:encode(h2_frame:rst_stream(S3, cancel))),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        spawn(fun() ->
            Test ! {r3, Ref, h2:respond(ServerConn, S3, 200, [], <<"three">>)}
        end),
        ok = wait_qlen(ServerConn, 3, 5000),
        ok = sys:resume(ServerConn),

        ?assertEqual(ok, receive {r1, Ref, V1} -> V1 after 5000 -> error(no_r1) end),
        ?assertEqual({error, invalid_stream_state},
                     receive {r3, Ref, V3} -> V3 after 5000 -> error(no_r3) end),
        {Frames, _} = read_frames_until(Raw2, fun(Acc) -> has_end_data(S1, Acc) end, 5000),
        ?assertEqual([], [F || F <- Frames, is_stream_headers_or_data(S3, F)])
    end).

%% Interleaving peer SETTINGS (shrinking header_table_size to 0) and h2:goaway
%% between two respond/5 calls must preserve exact wire order and HPACK decoding.
goaway_and_settings_ordering() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {stream_ready, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, S1} = receive {stream_ready, Ref, C, S1} -> {C, S1}
                           after 5000 -> error(no_s1) end,
        {S3, Raw2} = send_get(Raw1, <<"/3">>, true),
        {ServerConn, S3} = receive {stream_ready, Ref, ServerConn, S3} -> {ServerConn, S3}
                           after 5000 -> error(no_s3) end,
        ServerSock = conn_socket(ServerConn),
        Tag = {<<"x-custom-tag">>, <<"dynamic-table-value-check">>},

        ok = sys:suspend(ServerConn),
        spawn(fun() ->
            Test ! {r1, Ref, h2:respond(ServerConn, S1, 200, [Tag], <<"one">>)}
        end),
        ok = wait_qlen(ServerConn, 1, 5000),
        %% Peer shrinks HPACK table to 0 via SETTINGS, then server initiates GOAWAY.
        ok = raw_send(Raw2, h2_frame:encode(h2_frame:settings([{1, 0}]))),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        spawn(fun() ->
            Test ! {rg, Ref, h2:goaway(ServerConn)}
        end),
        ok = wait_qlen(ServerConn, 3, 5000),
        spawn(fun() ->
            Test ! {r3, Ref, h2:respond(ServerConn, S3, 200, [Tag], <<"three">>)}
        end),
        ok = wait_qlen(ServerConn, 4, 5000),
        ok = sys:resume(ServerConn),

        ?assertEqual(ok, receive {r1, Ref, V1} -> V1 after 5000 -> error(no_r1) end),
        ?assertEqual(ok, receive {rg, Ref, Vg} -> Vg after 5000 -> error(no_rg) end),
        ?assertEqual(ok, receive {r3, Ref, V3} -> V3 after 5000 -> error(no_r3) end),

        %% Wire must have S1 response, SETTINGS ACK, GOAWAY, and S3 response in
        %% order (with HPACK decoding cleanly across the table-size=0 change).
        {Frames, _} = read_frames_until(Raw2, fun(Acc) ->
            has_end_data(S1, Acc) andalso has_end_data(S3, Acc) andalso has_goaway(Acc)
        end, 5000),
        Pos1 = first_index(fun(F) -> is_stream_end_data(S1, F) end, Frames),
        PosAck = first_index(fun({settings_ack}) -> true; (_) -> false end, Frames),
        PosGo = first_index(fun({goaway, _, _, _}) -> true; (_) -> false end, Frames),
        Pos3 = first_index(fun(F) -> is_stream_headers(S3, F) end, Frames),
        ?assert(Pos1 < PosAck),
        ?assert(PosAck < PosGo),
        ?assert(PosGo < Pos3),
        %% Verify HPACK blocks decode cleanly with a single decoder context.
        {[H1, H3], _} = decode_all_headers(Frames, h2_hpack:new_context()),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H1)),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H3))
    end).

%% ---- helpers ----

with_raw_client(Handler, Fun) ->
    {ok, Server} = h2:start_server(0, #{transport => tcp, handler => Handler}),
    Port = h2:server_port(Server),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        %% Drain initial server SETTINGS and SETTINGS ACK so later frames are clean.
        Raw0 = drain_handshake(#{sock => Sock, enc => h2_hpack:new_context(),
                                 next => 1, buf => <<>>}),
        Fun(Raw0)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server)
    end.

drain_handshake(Raw) ->
    {_, Raw1} = read_frames_until(Raw, fun(Acc) ->
        lists:any(fun({settings_ack}) -> true; (_) -> false end, Acc)
    end, 5000),
    Raw1.

send_get(#{sock := Sock, enc := Enc, next := Sid} = Raw, Path, EndStream) ->
    Hdrs = [{<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"127.0.0.1">>},
            {<<":path">>, Path}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, EndStream))),
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

raw_send(#{sock := Sock}, IoData) ->
    gen_tcp:send(Sock, IoData).

conn_socket(Conn) ->
    {_StateName, StateRec} = sys:get_state(Conn),
    [Sock | _] = [E || E <- tuple_to_list(StateRec), is_port(E)],
    Sock.

wait_qlen(Pid, Min, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_qlen_loop(Pid, Min, Deadline).

wait_qlen_loop(Pid, Min, Deadline) ->
    case process_info(Pid, message_queue_len) of
        {message_queue_len, L} when L >= Min -> ok;
        _ ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error({qlen_timeout, Min});
                false -> timer:sleep(5), wait_qlen_loop(Pid, Min, Deadline)
            end
    end.

wait_tcp_queued(Pid, Sock, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_tcp_loop(Pid, Sock, Deadline).

wait_tcp_loop(Pid, Sock, Deadline) ->
    {messages, Msgs} = process_info(Pid, messages),
    case lists:any(fun({tcp, S, _}) when S =:= Sock -> true; (_) -> false end, Msgs) of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error(tcp_not_queued);
                false -> timer:sleep(5), wait_tcp_loop(Pid, Sock, Deadline)
            end
    end.

read_until_both_done(Raw, S1, S3) ->
    read_frames_until(Raw, fun(Acc) ->
        has_end_data(S1, Acc) andalso has_end_data(S3, Acc)
    end, 5000).

read_frames_until(Raw, Pred, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    read_frames_loop(Raw, Pred, Deadline, []).

read_frames_loop(#{sock := Sock, buf := Buf} = Raw, Pred, Deadline, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, Frame, Rest} ->
            Acc1 = [Frame | Acc],
            Raw1 = Raw#{buf := Rest},
            case Pred(Acc1) of
                true  -> {lists:reverse(Acc1), Raw1};
                false -> read_frames_loop(Raw1, Pred, Deadline, Acc1)
            end;
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 of
                true ->
                    {ok, Data} = gen_tcp:recv(Sock, 0, Left),
                    read_frames_loop(Raw#{buf := <<Buf/binary, Data/binary>>},
                                     Pred, Deadline, Acc);
                false ->
                    error({read_frames_timeout, lists:reverse(Acc)})
            end
    end.

has_end_data(Sid, Frames) ->
    lists:any(fun(F) -> is_stream_end_data(Sid, F) end, Frames).

is_stream_end_data(Sid, {data, Sid, _, true, _}) -> true;
is_stream_end_data(_, _) -> false.

has_rst(Sid, Frames) ->
    lists:any(fun({rst_stream, S, _}) -> S =:= Sid; (_) -> false end, Frames).

has_goaway(Frames) ->
    lists:any(fun({goaway, _, _, _}) -> true; (_) -> false end, Frames).

is_stream_headers(Sid, {headers, Sid, _, _, _}) -> true;
is_stream_headers(_, _) -> false.

is_stream_headers_or_data(Sid, {headers, Sid, _, _, _}) -> true;
is_stream_headers_or_data(Sid, {data, Sid, _, _, _}) -> true;
is_stream_headers_or_data(_, _) -> false.

decode_stream_responses(Frames, Sid) ->
    {StatusesRev, Data, _Dec} = lists:foldl(fun
        ({headers, S, Block, _, _}, {StAcc, DAcc, Dec0}) ->
            {ok, Hdrs, Dec1} = h2_hpack:decode(Block, Dec0),
            case S of
                Sid -> {[proplists:get_value(<<":status">>, Hdrs) | StAcc], DAcc, Dec1};
                _   -> {StAcc, DAcc, Dec1}
            end;
        ({data, S, Bin, _, _}, {StAcc, DAcc, Dec0}) when S =:= Sid ->
            {StAcc, <<DAcc/binary, Bin/binary>>, Dec0};
        (_, Acc) ->
            Acc
    end, {[], <<>>, h2_hpack:new_context()}, Frames),
    {lists:reverse(StatusesRev), Data}.

decode_all_headers(Frames, Dec0) ->
    {Rev, DecN} = lists:foldl(fun
        ({headers, _S, Block, _, _}, {Acc, D0}) ->
            {ok, Hdrs, D1} = h2_hpack:decode(Block, D0),
            {[Hdrs | Acc], D1};
        (_, Acc) ->
            Acc
    end, {[], Dec0}, Frames),
    {lists:reverse(Rev), DecN}.

first_index(Pred, List) ->
    first_index(Pred, List, 1).

first_index(Pred, [H | T], I) ->
    case Pred(H) of
        true  -> I;
        false -> first_index(Pred, T, I + 1)
    end;
first_index(_, [], _) ->
    error(not_found).

-endif.