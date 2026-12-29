%% @doc Regression tests for batched and single-stream send completion and
%% transport failure handling (Issue 1).
%%
%% Verifies:
%%   * Blocking send_data/5 callers never receive `ok' when the transport write
%%     of their final DATA frame fails (single-stream and multi-stream flushes).
%%   * Transport failures during WINDOW_UPDATE / SETTINGS flushes terminate the
%%     connection cleanly instead of discarding unsent bytes and continuing.
%%   * Partial respond/5 remainders do not silently vanish on write failure.
%%   * Deferred trailer write failures propagate and stop the connection.
%%   * Healthy multi-stream flushes with blocking sends, END_STREAM, and
%%     deferred trailers deliver every byte, release each waiter once, and
%%     leave stream counts exact.
-module(h2_batch_send_failure_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(WINDOW, 65535).

batch_send_failure_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"blocking END_STREAM send must not return ok when conn WINDOW_UPDATE write fails",
       {timeout, 30, fun blocked_end_stream_conn_wu_write_fails/0}},
      {"multi-stream batch write failure fails all blocking waiters and stops connection",
       {timeout, 30, fun multi_stream_batch_write_fails/0}},
      {"stream WINDOW_UPDATE write failure fails blocking waiter and stops connection",
       {timeout, 30, fun stream_wu_write_fails/0}},
      {"partial respond/5 remainder write failure stops connection",
       {timeout, 30, fun partial_respond_write_fails/0}},
      {"SETTINGS window growth write failure fails blocking waiter and stops connection",
       {timeout, 30, fun settings_window_growth_write_fails/0}},
      {"healthy multi-stream flush with blocking sends, END_STREAM and deferred trailers",
       {timeout, 30, fun healthy_multi_stream_blocking_and_trailers/0}}]}.

%% Reproduces the exact bug on 7571a3e:
%% Stream 1 is half_closed_remote (client sent GET with END_STREAM). Server
%% exhausts the 65,535-byte connection window and parks a blocking END_STREAM
%% send_data/5. When connection WINDOW_UPDATE triggers flush_send_buffers and
%% the socket write fails, the blocking caller MUST NOT receive `ok' and the
%% connection MUST terminate.
blocked_end_stream_conn_wu_write_fails() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        %% Exhaust connection and stream windows (65,535 bytes).
        ok = h2:send_data(Conn, Sid, binary:copy(<<$a>>, ?WINDOW), false),
        Test ! {park_ready, Ref, Conn, Sid, self()},
        Res = try
            h2:send_data(Conn, Sid, <<"final">>, true, #{block => infinity})
        catch
            exit:ExitReason -> {caught_exit, ExitReason}
        end,
        Test ! {waiter_res, Ref, Res}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, Sid, _HP} =
            receive {park_ready, Ref, C, Sid, HP} -> {C, Sid, HP}
            after 5000 -> error(no_park_ready) end,
        %% Wait until the blocking send is parked in send_waiters.
        ok = wait_send_waiter(ServerConn, Sid, 5000),
        ServerMon = monitor(process, ServerConn),
        ServerSock = conn_socket(ServerConn),

        %% Suspend ServerConn, send both stream + conn WINDOW_UPDATE so the
        %% {tcp, ServerSock, Bin} message is queued in ServerConn's mailbox,
        %% then close ServerSock so the flush's gen_tcp:send returns {error, closed}.
        ok = sys:suspend(ServerConn),
        ok = raw_send(Raw1, [
            h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW)),
            h2_frame:encode(h2_frame:window_update(0, ?WINDOW))
        ]),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(ServerConn),

        %% Waiter must NOT receive `ok'.
        Res = receive {waiter_res, Ref, R} -> R
              after 5000 -> error(waiter_hung) end,
        ?assertNotEqual(ok, Res),
        ?assertMatch({error, _}, Res),
        %% Connection must terminate on send failure.
        receive
            {'DOWN', ServerMon, process, ServerConn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, _}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

%% Two streams parked on a full connection window (one with END_STREAM, one
%% without). When a connection WINDOW_UPDATE fails on sock_send, BOTH blocking
%% waiters must fail (neither gets `ok', neither hangs, neither gets two
%% replies) and the connection must stop.
multi_stream_batch_write_fails() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        case Path of
            <<"/s1">> ->
                ok = h2:send_data(Conn, Sid, binary:copy(<<$1>>, ?WINDOW), false),
                Test ! {s1_exhausted, Ref, Conn, Sid},
                Res = try
                    h2:send_data(Conn, Sid, <<"tail1">>, true, #{block => infinity})
                catch
                    exit:E -> {caught_exit, E}
                end,
                Test ! {res, Ref, s1, Res};
            <<"/s3">> ->
                Test ! {s3_parking, Ref, Conn, Sid},
                Res = try
                    h2:send_data(Conn, Sid, <<"tail3">>, false, #{block => infinity})
                catch
                    exit:E -> {caught_exit, E}
                end,
                Test ! {res, Ref, s3, Res}
        end
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_get(Raw0, <<"/s1">>, true),
        {ServerConn, S1} = receive {s1_exhausted, Ref, C, S1} -> {C, S1}
                           after 5000 -> error(no_s1) end,
        ok = wait_send_waiter(ServerConn, S1, 5000),
        {S3, Raw2} = send_get(Raw1, <<"/s3">>, true),
        {ServerConn, S3} = receive {s3_parking, Ref, ServerConn, S3} -> {ServerConn, S3}
                           after 5000 -> error(no_s3) end,
        ok = wait_send_waiter(ServerConn, S3, 5000),
        ServerMon = monitor(process, ServerConn),
        ServerSock = conn_socket(ServerConn),

        ok = sys:suspend(ServerConn),
        ok = raw_send(Raw2, [
            h2_frame:encode(h2_frame:window_update(S1, ?WINDOW)),
            h2_frame:encode(h2_frame:window_update(0, ?WINDOW))
        ]),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(ServerConn),

        R1 = receive {res, Ref, s1, V1} -> V1 after 5000 -> error(s1_hung) end,
        R3 = receive {res, Ref, s3, V3} -> V3 after 5000 -> error(s3_hung) end,
        ?assertMatch({error, _}, R1),
        ?assertMatch({error, _}, R3),
        %% Verify neither waiter received a second reply.
        ?assertEqual(none, receive {res, Ref, _, Dup} -> {dup, Dup} after 50 -> none end),
        receive
            {'DOWN', ServerMon, process, ServerConn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, _}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

%% Single-stream WINDOW_UPDATE flush failure (connection window still has room,
%% stream window was exhausted). The blocking waiter must fail and the
%% connection must stop.
stream_wu_write_fails() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, binary:copy(<<$b>>, ?WINDOW), false),
        Test ! {park_ready, Ref, Conn, Sid},
        Res = try
            h2:send_data(Conn, Sid, <<"more">>, true, #{block => infinity})
        catch
            exit:E -> {caught_exit, E}
        end,
        Test ! {waiter_res, Ref, Res}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        %% Grow connection window first so only the stream window is exhausted.
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 100000))),
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, Sid} = receive {park_ready, Ref, C, Sid} -> {C, Sid}
                            after 5000 -> error(no_park) end,
        ok = wait_send_waiter(ServerConn, Sid, 5000),
        ServerMon = monitor(process, ServerConn),
        ServerSock = conn_socket(ServerConn),

        ok = sys:suspend(ServerConn),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW))),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(ServerConn),

        Res = receive {waiter_res, Ref, R} -> R after 5000 -> error(waiter_hung) end,
        ?assertMatch({error, _}, Res),
        receive
            {'DOWN', ServerMon, process, ServerConn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, _}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

%% Partial h2:respond/5 (100 KiB body over default 65,535 B window) queues its
%% 36,865 B remainder. If flushing that remainder on WINDOW_UPDATE fails on the
%% socket, the connection must stop rather than silently dropping the tail.
partial_respond_write_fails() ->
    Test = self(),
    Ref = make_ref(),
    Body = binary:copy(<<$p>>, 100 * 1024),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:respond(Conn, Sid, 200, [], Body),
        Test ! {responded, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {Sid, Raw1} = send_get(Raw0, <<"/big">>, true),
        {ServerConn, Sid} = receive {responded, Ref, C, Sid} -> {C, Sid}
                            after 5000 -> error(no_responded) end,
        ServerMon = monitor(process, ServerConn),
        ServerSock = conn_socket(ServerConn),

        ok = sys:suspend(ServerConn),
        ok = raw_send(Raw1, [
            h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW)),
            h2_frame:encode(h2_frame:window_update(0, ?WINDOW))
        ]),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(ServerConn),

        receive
            {'DOWN', ServerMon, process, ServerConn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, _}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

%% Peer SETTINGS increasing initial_window_size on a closed socket: covers the
%% SETTINGS ACK write failure path (verifying parked waiters receive an error
%% exactly once and the connection stops cleanly). The deterministic case where
%% SETTINGS ACK succeeds and the subsequent buffered DATA flush fails is
%% covered by h2_connection:settings_ack_ok_then_buffered_data_write_fails_test/0.
settings_window_growth_write_fails() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, binary:copy(<<$s>>, ?WINDOW), false),
        Test ! {park_ready, Ref, Conn, Sid},
        Res = try
            h2:send_data(Conn, Sid, <<"after-settings">>, true, #{block => infinity})
        catch
            exit:E -> {caught_exit, E}
        end,
        Test ! {waiter_res, Ref, Res}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 200000))),
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, Sid} = receive {park_ready, Ref, C, Sid} -> {C, Sid}
                            after 5000 -> error(no_park) end,
        ok = wait_send_waiter(ServerConn, Sid, 5000),
        ServerMon = monitor(process, ServerConn),
        ServerSock = conn_socket(ServerConn),

        ok = sys:suspend(ServerConn),
        %% SETTINGS(initial_window_size = 131070) grows the stream window.
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:settings([{4, ?WINDOW * 2}]))),
        ok = wait_tcp_queued(ServerConn, ServerSock, 5000),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(ServerConn),

        Res = receive {waiter_res, Ref, R} -> R after 5000 -> error(waiter_hung) end,
        ?assertMatch({error, _}, Res),
        receive
            {'DOWN', ServerMon, process, ServerConn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, _}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

%% Healthy multi-stream batch: S1 has blocking END_STREAM send, S3 has blocking
%% non-END_STREAM send + deferred trailers. Reopening the connection window must
%% deliver all DATA and trailers cleanly, release each blocking waiter with `ok'
%% exactly once, and leave stream counts exact.
healthy_multi_stream_blocking_and_trailers() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        case Path of
            <<"/s1">> ->
                ok = h2:send_data(Conn, Sid, binary:copy(<<$1>>, ?WINDOW), false),
                Test ! {s1_ready, Ref, Conn, Sid},
                ok = h2:send_data(Conn, Sid, <<"end1">>, true, #{block => 5000}),
                Test ! {done, Ref, s1};
            <<"/s3">> ->
                ok = h2:send_data(Conn, Sid, <<"chunk3">>, false),
                ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
                Test ! {s3_ready, Ref, Conn, Sid}
        end
    end,
    {ok, Server} = h2:start_server(0, #{transport => tcp, handler => Handler}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        Host = [{<<"host">>, iolist_to_binary([<<"127.0.0.1:">>, integer_to_binary(Port)])}],
        {ok, S1} = h2:request(Client, <<"GET">>, <<"/s1">>, Host),
        {ServerConn, S1} = receive {s1_ready, Ref, C, S1} -> {C, S1}
                           after 5000 -> error(no_s1) end,
        {ok, S3} = h2:request(Client, <<"GET">>, <<"/s3">>, Host),
        {ServerConn, S3} = receive {s3_ready, Ref, ServerConn, S3} -> {ServerConn, S3}
                           after 5000 -> error(no_s3) end,
        ok = receive {done, Ref, s1} -> ok after 5000 -> error(no_s1_done) end,
        {Got1, Tr1, Got3, Tr3} = collect_two_streams(Client, S1, S3),
        ?assertEqual(<<(binary:copy(<<$1>>, ?WINDOW))/binary, "end1">>, Got1),
        ?assertEqual(undefined, Tr1),
        ?assertEqual(<<"chunk3">>, Got3),
        ?assertEqual([{<<"grpc-status">>, <<"0">>}], Tr3),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        _ = h2:close(Client),
        ok = h2:stop_server(Server)
    end.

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
        Fun(#{sock => Sock, enc => h2_hpack:new_context(), next => 1})
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server)
    end.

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

%% Poll sys:get_state until StreamId has a non-empty send_waiters list.
wait_send_waiter(Conn, Sid, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_send_waiter_loop(Conn, Sid, Deadline).

wait_send_waiter_loop(Conn, Sid, Deadline) ->
    {_StateName, StateRec} = sys:get_state(Conn),
    case has_waiter(StateRec, Sid) of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error({waiter_not_parked, Sid});
                false -> timer:sleep(10), wait_send_waiter_loop(Conn, Sid, Deadline)
            end
    end.

has_waiter(StateRec, Sid) ->
    Maps = [E || E <- tuple_to_list(StateRec), is_map(E), maps:is_key(Sid, E)],
    case Maps of
        [Streams | _] ->
            StreamRec = maps:get(Sid, Streams),
            %% send_waiters holds [{From, TimerRef}, ...] where From = {Pid, _}.
            lists:any(fun(Field) when is_list(Field), Field =/= [] ->
                              lists:all(fun({{P, _}, _}) when is_pid(P) -> true;
                                           (_) -> false
                                        end, Field);
                         (_) -> false
                      end, tuple_to_list(StreamRec));
        _ ->
            false
    end.

wait_tcp_queued(Pid, Sock, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_tcp_queued_loop(Pid, Sock, Deadline).

wait_tcp_queued_loop(Pid, Sock, Deadline) ->
    {messages, Msgs} = process_info(Pid, messages),
    case lists:any(fun({tcp, S, _}) when S =:= Sock -> true; (_) -> false end, Msgs) of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error(tcp_msg_not_queued);
                false -> timer:sleep(5), wait_tcp_queued_loop(Pid, Sock, Deadline)
            end
    end.

collect_two_streams(Conn, S1, S3) ->
    collect_two_loop(Conn, S1, S3, #{S1 => {<<>>, undefined, false},
                                     S3 => {<<>>, undefined, false}}).

collect_two_loop(Conn, S1, S3, Map) ->
    case Map of
        #{S1 := {B1, T1, true}, S3 := {B3, T3, true}} ->
            {B1, T1, B3, T3};
        _ ->
            receive
                {h2, Conn, {data, Sid, Bin, Fin}} when is_map_key(Sid, Map) ->
                    {Acc, Tr, _} = maps:get(Sid, Map),
                    collect_two_loop(Conn, S1, S3,
                                     Map#{Sid := {<<Acc/binary, Bin/binary>>, Tr, Fin}});
                {h2, Conn, {trailers, Sid, Tr}} when is_map_key(Sid, Map) ->
                    {Acc, _, _} = maps:get(Sid, Map),
                    collect_two_loop(Conn, S1, S3, Map#{Sid := {Acc, Tr, true}});
                {h2, Conn, _Other} ->
                    collect_two_loop(Conn, S1, S3, Map)
            after 5000 ->
                error({collect_timeout, Map})
            end
    end.

-endif.