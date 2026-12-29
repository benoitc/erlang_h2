%% @doc Socket-based tests for response-frame write coalescing.
%% Intactness: a large body must arrive byte-for-byte over h2c and TLS, via both
%% the granular (send_response + send_data) and respond/5 send paths.
%% Write count: a body that fits one flow-control window must leave the server in
%% a single DATA-bearing socket write that carries several DATA frames, proving
%% the frames are coalesced (one write, many frames) rather than one write each.
-module(h2_coalesce_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(BIG, 100 * 1024).

%% ---- intactness ----

granular_h2c_test_()  -> {timeout, 30, fun() -> roundtrip(tcp, granular) end}.
respond_h2c_test_()   -> {timeout, 30, fun() -> roundtrip(tcp, respond) end}.
granular_tls_test_()  -> {timeout, 30, fun() -> roundtrip(ssl, granular) end}.
respond_tls_test_()   -> {timeout, 30, fun() -> roundtrip(ssl, respond) end}.

roundtrip(Transport, Mode) ->
    {ok, _} = application:ensure_all_started(h2),
    Body = crypto:strong_rand_bytes(?BIG),
    Hdrs = [{<<"content-type">>, <<"application/octet-stream">>}],
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        case Mode of
            granular ->
                ok = h2:send_response(Conn, Sid, 200, Hdrs),
                ok = h2:send_data(Conn, Sid, Body, true);
            respond ->
                ok = h2:respond(Conn, Sid, 200, Hdrs, Body)
        end
    end,
    {Server, Port} = start_server(Transport, Handler),
    {ok, Client} = connect(Transport, Port),
    ok = h2:wait_connected(Client),
    {ok, Sid} = h2:request(Client, <<"GET">>, <<"/">>, [{<<"host">>, authority(Port)}]),
    Got = collect_body(Client, Sid, <<>>),
    ?assertEqual(byte_size(Body), byte_size(Got)),
    ?assertEqual(Body, Got),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% ---- write count (white-box, h2c) ----
%% A 50 KiB body fits the default 64 KiB window, so it drains in one batched
%% write of four 16 KiB-chunked DATA frames — no WINDOW_UPDATE round-trip, no
%% timing race. Before coalescing this was four separate writes.
coalesced_write_count_test_() ->
    {timeout, 30, fun write_count/0}.

respond_over_window_coalesced_test_() ->
    {timeout, 30, fun respond_over_window_coalesced/0}.

concurrent_over_window_send_queue_test_() ->
    {timeout, 30, fun concurrent_over_window_send_queue/0}.

consume_half_closed_remote_no_window_update_test_() ->
    {timeout, 30, fun consume_half_closed_remote_no_wu/0}.

gather_responds_batches_concurrent_writes_test_() ->
    {timeout, 30, fun gather_responds_batches_concurrent_writes/0}.

gather_responds_preserves_errors_in_batch_test_() ->
    {timeout, 30, fun gather_responds_preserves_errors_in_batch/0}.

flush_send_buffers_coalesces_across_streams_test_() ->
    {timeout, 30, fun flush_send_buffers_coalesces_across_streams/0}.

write_count() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Body = crypto:strong_rand_bytes(50 * 1024),
    Hdrs = [{<<"content-type">>, <<"application/octet-stream">>}],
    %% Hand the connection pid back and block until the test has armed tracing,
    %% so we capture the response writes rather than racing them.
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        TestPid ! {server_conn, Conn, self()},
        receive go -> ok after 5000 -> ok end,
        ok = h2:send_response(Conn, Sid, 200, Hdrs),
        ok = h2:send_data(Conn, Sid, Body, true)
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Client} = connect(tcp, Port),
    ok = h2:wait_connected(Client),
    {ok, Sid} = h2:request(Client, <<"GET">>, <<"/">>, [{<<"host">>, authority(Port)}]),
    {ServerConn, HandlerPid} =
        receive {server_conn, C, HP} -> {C, HP} after 5000 -> error(no_server_conn) end,
    1 = erlang:trace(ServerConn, true, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
    HandlerPid ! go,
    {Got, Writes} = collect_writes(Client, Sid, ServerConn, <<>>, []),
    erlang:trace(ServerConn, false, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
    ?assertEqual(Body, Got),
    DataWrites = [W || W <- Writes, count_data_frames(W) > 0],
    %% Exactly one DATA-bearing write...
    ?assertEqual(1, length(DataWrites)),
    %% ...carrying all four DATA frames (50 KiB / 16 KiB rounded up).
    ?assertEqual(4, count_data_frames(hd(DataWrites))),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% A 100 KiB response sent via h2:respond/5 against default 65,535-byte
%% windows must coalesce HEADERS + the first 65,535 bytes of DATA into a
%% single socket write (no fallback to separate HEADERS + DATA calls), then
%% drain the remainder cleanly on WINDOW_UPDATE.
respond_over_window_coalesced() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Body = crypto:strong_rand_bytes(?BIG),
    Hdrs = [{<<"content-type">>, <<"application/octet-stream">>}],
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        TestPid ! {server_conn, Conn, self()},
        receive go -> ok after 5000 -> ok end,
        ok = h2:respond(Conn, Sid, 200, Hdrs, Body)
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Client} = connect(tcp, Port),
    ok = h2:wait_connected(Client),
    {ok, Sid} = h2:request(Client, <<"GET">>, <<"/">>, [{<<"host">>, authority(Port)}]),
    {ServerConn, HandlerPid} =
        receive {server_conn, C, HP} -> {C, HP} after 5000 -> error(no_server_conn) end,
    1 = erlang:trace(ServerConn, true, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
    HandlerPid ! go,
    {Got, WritesRev} = collect_writes(Client, Sid, ServerConn, <<>>, []),
    erlang:trace(ServerConn, false, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
    ?assertEqual(Body, Got),
    Writes = lists:reverse(WritesRev),
    %% The first response write must carry BOTH the HEADERS frame (type 1)
    %% AND the first window's DATA frames (type 0) in a single sock_send.
    [FirstRespWrite | _] = [W || W <- Writes, has_frame_type(1, W)],
    ?assert(count_data_frames(FirstRespWrite) >= 4),
    ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% Eight concurrent 100 KiB streams over default 65,535-byte windows all
%% complete byte-for-byte via the FIFO send_queue, leaving stream counts exact.
concurrent_over_window_send_queue() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Ref = make_ref(),
    Body = crypto:strong_rand_bytes(?BIG),
    Hdrs = [{<<"content-type">>, <<"application/octet-stream">>}],
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        case Sid of
            1 -> TestPid ! {server_conn, Ref, Conn};
            _ -> ok
        end,
        ok = h2:respond(Conn, Sid, 200, Hdrs, Body)
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Client} = connect(tcp, Port),
    ok = h2:wait_connected(Client),
    Host = [{<<"host">>, authority(Port)}],
    Sids = [begin {ok, S} = h2:request(Client, <<"GET">>, <<"/">>, Host), S end
            || _ <- lists:seq(1, 8)],
    ServerConn = receive {server_conn, Ref, C} -> C after 5000 -> error(no_server_conn) end,
    Bodies = collect_many(Client, maps:from_list([{S, <<>>} || S <- Sids]), #{}),
    lists:foreach(fun(S) ->
        ?assertEqual(Body, maps:get(S, Bodies))
    end, Sids),
    ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% Calling consume/3 after the peer already sent END_STREAM (half_closed_remote)
%% must return ok without writing a dead stream-level WINDOW_UPDATE frame.
consume_half_closed_remote_no_wu() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Handler = fun(Conn, Sid, <<"POST">>, _P, _H) ->
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => manual}),
        TestPid ! {registered, Sid},
        Chunk = receive
            {h2, Conn, {data, Sid, D, true}} -> D
        after 5000 -> error(no_post_data)
        end,
        TestPid ! {before_consume, Conn, self()},
        receive go_consume -> ok after 5000 -> ok end,
        ok = h2:consume(Conn, Sid, byte_size(Chunk)),
        TestPid ! after_consume,
        ok = h2:respond(Conn, Sid, 200, [], Chunk)
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Client} = connect(tcp, Port),
    ok = h2:wait_connected(Client),
    Payload = <<"hello world">>,
    %% Open stream without END_STREAM so handler enables manual flow control
    %% before the DATA frame arrives (making unacked = byte_size(Payload) > 0).
    {ok, Sid} = h2:request(Client,
                           [{<<":method">>, <<"POST">>},
                            {<<":scheme">>, <<"http">>},
                            {<<":authority">>, authority(Port)},
                            {<<":path">>, <<"/echo">>}],
                           #{end_stream => false}),
    receive {registered, Sid} -> ok after 5000 -> error(no_registered) end,
    ok = h2:send_data(Client, Sid, Payload, true),
    {ServerConn, HP} = receive {before_consume, C, P} -> {C, P}
                       after 5000 -> error(no_before_consume) end,
    1 = erlang:trace(ServerConn, true, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
    HP ! go_consume,
    receive after_consume -> ok after 5000 -> error(no_after_consume) end,
    ConsumeWrites = drain_traces(ServerConn, []),
    erlang:trace(ServerConn, false, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
    %% Zero WINDOW_UPDATE frames (type 8) emitted for the already-ended stream.
    StreamWUs = [W || W <- ConsumeWrites, has_frame_type(8, W)],
    ?assertEqual([], StreamWUs),
    ?assertEqual(Payload, collect_body(Client, Sid, <<>>)),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% When 16 concurrent h2:respond/5 calls are queued on the same h2_connection,
%% gather_responds must flush all 16 responses (16 HEADERS + 16 DATA frames)
%% in a single Transport:send write, preserving exact per-stream payloads and
%% HPACK encoding order.
gather_responds_batches_concurrent_writes() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Ref = make_ref(),
    N = 16,
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        TestPid ! {ready, Ref, Conn, Sid, self()},
        receive {go, Ref} -> ok after 5000 -> error(no_go) end,
        ok = h2:respond(Conn, Sid, 200,
                        [{<<"content-type">>, <<"text/plain">>},
                         {<<"x-path">>, Path}],
                        <<"body:", Path/binary>>)
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Client} = connect(tcp, Port),
    ok = h2:wait_connected(Client),
    Host = [{<<"host">>, authority(Port)}],
    Sids = [begin
                Path = <<"/r/", (integer_to_binary(I))/binary>>,
                {ok, S} = h2:request(Client, <<"GET">>, Path, Host),
                {S, Path}
            end || I <- lists:seq(1, N)],
    Ready = [receive {ready, Ref, C, S, HP} -> {C, S, HP}
             after 5000 -> error(no_ready) end || _ <- lists:seq(1, N)],
    [{ServerConn, _, _} | _] = Ready,
    %% Suspend ServerConn while all 16 handlers enqueue their respond/5 calls
    %% so every {'$gen_call', From, {respond, ...}} is deterministically in the
    %% mailbox when ServerConn resumes.
    ok = sys:suspend(ServerConn),
    1 = erlang:trace(ServerConn, true, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
    [HP ! {go, Ref} || {_, _, HP} <- Ready],
    wait_mailbox_len(ServerConn, N, 5000),
    ok = sys:resume(ServerConn),
    Pending = maps:from_list([{S, <<>>} || {S, _} <- Sids]),
    {Bodies, Writes} = collect_many_with_writes(Client, ServerConn, Pending, #{}, []),
    erlang:trace(ServerConn, false, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
    lists:foreach(fun({S, Path}) ->
        ?assertEqual(<<"body:", Path/binary>>, maps:get(S, Bodies))
    end, Sids),
    RespWrites = [W || W <- Writes, has_frame_type(1, W)],
    %% All 16 responses coalesced into one single sock_send write.
    ?assertEqual(1, length(RespWrites)),
    ?assertEqual(N, count_data_frames(hd(RespWrites))),
    ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% A batch that encounters a validation error (100 informational) or unknown
%% stream in the middle must still deliver valid responses, return exact errors
%% to invalid callers, and keep HPACK state intact for subsequent streams.
gather_responds_preserves_errors_in_batch() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        TestPid ! {ready, Ref, Conn, Sid, self()},
        receive {go, Ref, Action} -> Action after 5000 -> error(no_go) end,
        case Path of
            <<"/bad">> ->
                Res = h2:respond(Conn, Sid, 100, [], <<"nope">>),
                TestPid ! {err_res, Ref, Sid, Res},
                ok = h2:respond(Conn, Sid, 200, [], <<"recovered">>);
            _ ->
                ok = h2:respond(Conn, Sid, 200, [{<<"x-p">>, Path}], Path)
        end
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Client} = connect(tcp, Port),
    ok = h2:wait_connected(Client),
    Host = [{<<"host">>, authority(Port)}],
    Paths = [<<"/ok1">>, <<"/bad">>, <<"/ok2">>, <<"/ok3">>],
    Sids = [begin {ok, S} = h2:request(Client, <<"GET">>, P, Host), {S, P} end
            || P <- Paths],
    Ready = [receive {ready, Ref, C, S, HP} -> {C, S, HP}
             after 5000 -> error(no_ready) end || _ <- Paths],
    [{ServerConn, _, _} | _] = Ready,
    ok = sys:suspend(ServerConn),
    [HP ! {go, Ref, run} || {_, _, HP} <- Ready],
    %% Also enqueue an unknown-stream call into the same suspended mailbox.
    UnknownCaller = spawn(fun() ->
        Res = h2:respond(ServerConn, 99999, 200, [], <<"x">>),
        TestPid ! {unknown_res, Ref, Res}
    end),
    wait_mailbox_len(ServerConn, length(Paths) + 1, 5000),
    ok = sys:resume(ServerConn),
    ?assertEqual({error, informational_status},
                 receive {err_res, Ref, _, R1} -> R1 after 5000 -> error(no_err) end),
    ?assertEqual({error, unknown_stream},
                 receive {unknown_res, Ref, R2} -> R2 after 5000 -> error(no_unk) end),
    _ = UnknownCaller,
    Bodies = collect_many(Client, maps:from_list([{S, <<>>} || {S, _} <- Sids]), #{}),
    lists:foreach(fun({S, P}) ->
        Expected = case P of <<"/bad">> -> <<"recovered">>; _ -> P end,
        ?assertEqual(Expected, maps:get(S, Bodies))
    end, Sids),
    %% Follow-up request proves HPACK dynamic table stayed synchronized.
    {ok, SAfter} = h2:request(Client, <<"GET">>, <<"/after">>, Host),
    {_, SAfter, HPAfter} = receive {ready, Ref, C2, SAfter, HP2} -> {C2, SAfter, HP2}
                           after 5000 -> error(no_after) end,
    HPAfter ! {go, Ref, run},
    ?assertEqual(<<"/after">>, collect_body(Client, SAfter, <<>>)),
    ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),
    _ = h2:close(Client),
    ok = h2:stop_server(Server).

%% When a connection-level WINDOW_UPDATE opens room for two queued streams
%% (S1 and S2 both queued behind S0's full 65,535 B window, each with a fresh
%% 65,535 B stream window and a 20 KiB body), flush_send_buffers must coalesce
%% both streams' DATA frames into a single sock_send write deterministically.
flush_send_buffers_coalesces_across_streams() ->
    {ok, _} = application:ensure_all_started(h2),
    TestPid = self(),
    Ref = make_ref(),
    FullWin = binary:copy(<<$0>>, 65535),
    Chunk = crypto:strong_rand_bytes(20 * 1024),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/0">> ->
                ok = h2:respond(Conn, Sid, 200, [], FullWin),
                TestPid ! {s0_sent, Ref, Conn};
            _ ->
                ok = h2:respond(Conn, Sid, 200, [], Chunk),
                TestPid ! {queued, Ref, Sid}
        end
    end,
    {Server, Port} = start_server(tcp, Handler),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [<<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        Enc0 = h2_hpack:new_context(),
        SendGet = fun(Sid, Path, Enc) ->
            {Blk, Enc1} = h2_hpack:encode(
                [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
                 {<<":authority">>, authority(Port)}, {<<":path">>, Path}], Enc),
            ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Blk, true))),
            Enc1
        end,
        Enc1 = SendGet(1, <<"/0">>, Enc0),
        ServerConn = receive {s0_sent, Ref, C} -> C after 5000 -> error(no_s0) end,
        Enc2 = SendGet(3, <<"/1">>, Enc1),
        _Enc3 = SendGet(5, <<"/2">>, Enc2),
        [receive {queued, Ref, S} -> ok after 5000 -> error({not_queued, S}) end
         || S <- [3, 5]],
        %% Both stream 3 and stream 5 have 20 KiB buffered behind conn_window=0.
        %% Reopen conn window by 65,535 B and verify both drain in one sock_send.
        1 = erlang:trace(ServerConn, true, [call]),
        erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:window_update(0, 65535))),
        Writes = drain_traces(ServerConn, []),
        erlang:trace(ServerConn, false, [call]),
        erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
        MultiStreamWrites = [W || W <- Writes,
                                  lists:usort(data_stream_ids(W)) =:= [3, 5]],
        ?assertEqual(1, length(MultiStreamWrites)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server)
    end.

wait_mailbox_len(Pid, Min, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_mailbox_len_loop(Pid, Min, Deadline).

wait_mailbox_len_loop(Pid, Min, Deadline) ->
    case process_info(Pid, message_queue_len) of
        {message_queue_len, L} when L >= Min -> ok;
        _ ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error({mailbox_timeout, Min});
                false -> timer:sleep(5), wait_mailbox_len_loop(Pid, Min, Deadline)
            end
    end.

collect_many_with_writes(_Client, ServerConn, Pending, Done, Writes)
  when map_size(Pending) =:= 0 ->
    {Done, lists:reverse(drain_traces(ServerConn, Writes))};
collect_many_with_writes(Client, ServerConn, Pending, Done, Writes) ->
    receive
        {trace, ServerConn, call, {h2_connection, sock_send, [_S, IoData]}} ->
            collect_many_with_writes(Client, ServerConn, Pending, Done,
                                     [iolist_to_binary(IoData) | Writes]);
        {h2, Client, {data, Sid, Data, true}} ->
            Prev = maps:get(Sid, Pending),
            collect_many_with_writes(Client, ServerConn, maps:remove(Sid, Pending),
                                     Done#{Sid => <<Prev/binary, Data/binary>>}, Writes);
        {h2, Client, {data, Sid, Data, false}} ->
            Prev = maps:get(Sid, Pending),
            collect_many_with_writes(Client, ServerConn,
                                     Pending#{Sid := <<Prev/binary, Data/binary>>},
                                     Done, Writes);
        {h2, Client, _Other} ->
            collect_many_with_writes(Client, ServerConn, Pending, Done, Writes)
    after 15000 ->
        error({timeout_many_writes, maps:keys(Pending)})
    end.

data_stream_ids(Bin) ->
    [Sid || {0, _Flags, Sid, _Payload} <- frames_with_sid(Bin)].

frames_with_sid(<<>>) ->
    [];
frames_with_sid(<<Len:24, Type:8, Flags:8, _R:1, Sid:31, Payload:Len/binary, Rest/binary>>) ->
    [{Type, Flags, Sid, Payload} | frames_with_sid(Rest)].

collect_many(_Client, Pending, Done) when map_size(Pending) =:= 0 ->
    Done;
collect_many(Client, Pending, Done) ->
    receive
        {h2, Client, {data, Sid, Data, true}} ->
            Prev = maps:get(Sid, Pending),
            collect_many(Client, maps:remove(Sid, Pending),
                         Done#{Sid => <<Prev/binary, Data/binary>>});
        {h2, Client, {data, Sid, Data, false}} ->
            Prev = maps:get(Sid, Pending),
            collect_many(Client, Pending#{Sid := <<Prev/binary, Data/binary>>}, Done);
        {h2, Client, _Other} ->
            collect_many(Client, Pending, Done)
    after 15000 ->
        error({timeout_many, maps:keys(Pending)})
    end.

has_frame_type(Type, Bin) ->
    lists:any(fun({T, _, _}) -> T =:= Type end, frames(Bin)).

%% ---- helpers ----

start_server(tcp, Handler) ->
    {ok, Server} = h2:start_server(0, #{handler => Handler, transport => tcp}),
    {Server, h2:server_port(Server)};
start_server(ssl, Handler) ->
    {Cert, Key} = gen_certs(),
    {ok, Server} = h2:start_server(0, #{handler => Handler,
                                        cert => Cert, key => Key}),
    {Server, h2:server_port(Server)}.

connect(tcp, Port) ->
    h2:connect("127.0.0.1", Port, #{transport => tcp});
connect(ssl, Port) ->
    h2:connect("127.0.0.1", Port, #{transport => ssl, verify => verify_none}).

collect_body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Data, true}}  -> <<Acc/binary, Data/binary>>;
        {h2, Conn, {data, Sid, Data, false}} -> collect_body(Conn, Sid, <<Acc/binary, Data/binary>>);
        {h2, Conn, _Other}                   -> collect_body(Conn, Sid, Acc)
    after 15000 ->
        error({timeout, byte_size(Acc)})
    end.

collect_writes(Conn, Sid, ServerConn, Body, Writes) ->
    receive
        {trace, ServerConn, call, {h2_connection, sock_send, [_S, IoData]}} ->
            collect_writes(Conn, Sid, ServerConn, Body,
                           [iolist_to_binary(IoData) | Writes]);
        {h2, Conn, {data, Sid, Data, true}} ->
            %% Body complete; drain any trace messages still in flight.
            {<<Body/binary, Data/binary>>, drain_traces(ServerConn, Writes)};
        {h2, Conn, {data, Sid, Data, false}} ->
            collect_writes(Conn, Sid, ServerConn, <<Body/binary, Data/binary>>, Writes);
        {h2, Conn, _Other} ->
            collect_writes(Conn, Sid, ServerConn, Body, Writes)
    after 15000 ->
        error({timeout, byte_size(Body)})
    end.

drain_traces(ServerConn, Writes) ->
    receive
        {trace, ServerConn, call, {h2_connection, sock_send, [_S, IoData]}} ->
            drain_traces(ServerConn, [iolist_to_binary(IoData) | Writes])
    after 300 ->
        Writes
    end.

%% Count DATA frames (type 0) inside one flattened socket write.
count_data_frames(Bin) ->
    length([t || {0, _Flags, _Payload} <- frames(Bin)]).

frames(<<>>) ->
    [];
frames(<<Len:24, Type:8, Flags:8, _R:1, _Sid:31, Payload:Len/binary, Rest/binary>>) ->
    [{Type, Flags, Payload} | frames(Rest)].

authority(Port) ->
    iolist_to_binary([<<"127.0.0.1:">>, integer_to_binary(Port)]).

gen_certs() ->
    Dir = filename:join("/tmp", "h2_coalesce_" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    Cert = filename:join(Dir, "cert.pem"),
    Key  = filename:join(Dir, "key.pem"),
    Cmd = io_lib:format(
        "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s "
        "-days 1 -nodes -subj '/CN=localhost' 2>/dev/null", [Key, Cert]),
    _ = os:cmd(lists:flatten(Cmd)),
    {Cert, Key}.

-endif.
