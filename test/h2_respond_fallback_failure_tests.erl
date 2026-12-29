%% @doc Regression tests for h2:respond/5 fallback callers when a preceding
%% outbound response batch fails to flush (Issue 2).
%%
%% Verifies that oversized bodies, oversized header blocks, and CONNECT
%% responses requiring fallback receive the transport error (`{error, Reason}')
%% directly when the preceding batch fails — never `need_fallback` triggering a
%% retry and exit against the stopping connection — while validation/state
%% errors preserve their precedence.
-module(h2_respond_fallback_failure_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(SETTINGS, 4).
-define(ACK, 16#1).

fallback_failure_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"oversized body (> 1 MiB) after failed batch returns send_buffer_full cleanly",
       {timeout, 30, fun oversized_body_after_failed_batch/0}},
      {"oversized header block fallback after failed batch returns transport error",
       {timeout, 30, fun oversized_headers_after_failed_batch/0}},
      {"CONNECT fallback after failed batch returns transport error",
       {timeout, 30, fun connect_fallback_after_failed_batch/0}},
      {"validation error precedence preserved when preceding batch fails",
       {timeout, 30, fun validation_precedence_on_failed_batch/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Multiple small callers + oversized body (> 1 MiB) rejected atomically
%%    (no fallback retry, no exit on dying connection)
%% ---------------------------------------------------------------------------

oversized_body_after_failed_batch() ->
    BigBody = binary:copy(<<$b>>, 1024 * 1024 + 64),
    run_batch_plus_followup(
        [<<"/a">>, <<"/b">>, <<"/big">>],
        fun(Conn, [S1, S3, S5]) ->
            [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
             {s3, fun() -> h2:respond(Conn, S3, 200, [], <<"ok3">>) end},
             {s5, fun() -> h2:respond(Conn, S5, 200, [], BigBody) end}]
        end,
        fun(Results) ->
            ?assertMatch(#{s1 := {error, closed},
                           s3 := {error, closed},
                           s5 := {error, send_buffer_full}}, Results)
        end).

%% ---------------------------------------------------------------------------
%% 2. Multiple small callers + oversized header block (> 16 KiB frame) fallback
%% ---------------------------------------------------------------------------

oversized_headers_after_failed_batch() ->
    %% 30,000 bytes Huffman-encodes to > 22 KiB (> 16 KiB peer_max_frame_size),
    %% while staying under the 64 KiB max_header_list_size -> triggers need_fallback.
    BigHdr = [{<<"x-big">>, binary:copy(<<$h>>, 30000)}],
    run_batch_plus_followup(
        [<<"/a">>, <<"/b">>, <<"/bighdr">>],
        fun(Conn, [S1, S3, S5]) ->
            [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
             {s3, fun() -> h2:respond(Conn, S3, 200, [], <<"ok3">>) end},
             {s5, fun() -> h2:respond(Conn, S5, 200, BigHdr, <<"body">>) end}]
        end,
        fun(Results) ->
            ?assertMatch(#{s1 := {error, closed},
                           s3 := {error, closed},
                           s5 := {error, closed}}, Results)
        end).

%% ---------------------------------------------------------------------------
%% 3. Small caller + CONNECT stream fallback caller
%% ---------------------------------------------------------------------------

connect_fallback_after_failed_batch() ->
    run_batch_plus_followup(
        [<<"/a">>, connect],
        fun(Conn, [S1, S3]) ->
            [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
             {s3, fun() -> h2:respond(Conn, S3, 200, [], <<>>) end}]
        end,
        fun(Results) ->
            ?assertMatch(#{s1 := {error, closed},
                           s3 := {error, closed}}, Results)
        end).

%% ---------------------------------------------------------------------------
%% 4. Validation error precedence (101, 103, bad header, closed stream)
%%    preserved cleanly when preceding batch fails
%% ---------------------------------------------------------------------------

validation_precedence_on_failed_batch() ->
    %% 101 forbidden
    run_batch_plus_followup(
        [<<"/a">>, <<"/b">>],
        fun(Conn, [S1, S3]) ->
            [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
             {s3, fun() -> h2:respond(Conn, S3, 101, [], <<>>) end}]
        end,
        fun(Results) ->
            ?assertMatch(#{s1 := {error, closed},
                           s3 := {error, status_101_forbidden}}, Results)
        end),
    %% 103 informational_status
    run_batch_plus_followup(
        [<<"/a">>, <<"/b">>],
        fun(Conn, [S1, S3]) ->
            [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
             {s3, fun() -> h2:respond(Conn, S3, 103, [], <<>>) end}]
        end,
        fun(Results) ->
            ?assertMatch(#{s1 := {error, closed},
                           s3 := {error, informational_status}}, Results)
        end),
    %% Invalid header -> protocol_error
    run_batch_plus_followup(
        [<<"/a">>, <<"/b">>],
        fun(Conn, [S1, S3]) ->
            [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
             {s3, fun() -> h2:respond(Conn, S3, 200, [{<<"Bad Name">>, <<"v">>}], <<"x">>) end}]
        end,
        fun(Results) ->
            ?assertMatch(#{s1 := {error, closed},
                           s3 := {error, protocol_error}}, Results)
        end),
    %% Already-closed stream -> invalid_stream_state
    run_batch_plus_followup_closed_second().

run_batch_plus_followup_closed_second() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {req_ready, Ref, Sid, Conn}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"/a">>),
        {S3, _Raw2} = send_req(Raw1, <<"/closed">>),
        Conn = wait_ready(Ref, S1),
        Conn = wait_ready(Ref, S3),
        %% Close S3 first so it is in `closed' state.
        ok = h2:respond(Conn, S3, 200, [], <<"done">>),
        ServerMon = monitor(process, Conn),
        ServerSock = conn_socket(Conn),
        ok = sys:suspend(Conn),
        Calls = [{s1, fun() -> h2:respond(Conn, S1, 200, [], <<"ok1">>) end},
                 {s3, fun() -> h2:respond(Conn, S3, 200, [], <<"again">>) end}],
        enqueue_calls_in_order(Conn, Ref, Test, Calls),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(Conn),
        Results = collect_results(Ref, [s1, s3]),
        ?assertMatch(#{s1 := {error, closed},
                       s3 := {error, invalid_stream_state}}, Results),
        receive
            {'DOWN', ServerMon, process, Conn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, closed}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

%% ---------------------------------------------------------------------------
%% Harness: open streams, suspend ServerConn, enqueue calls in strict order
%% (verifying queue len increments after each spawn so call ordering is 100%
%% deterministic), close ServerSock, resume, assert results + clean stop.
%% ---------------------------------------------------------------------------

run_batch_plus_followup(Reqs, MakeCalls, AssertFun) ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {req_ready, Ref, Sid, Conn}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {Sids, _RawN} = lists:mapfoldl(fun(connect, R) -> send_connect(R);
                                          (Path, R)    -> send_req(R, Path)
                                       end, Raw0, Reqs),
        [Conn | _] = [wait_ready(Ref, Sid) || Sid <- Sids],
        ServerMon = monitor(process, Conn),
        ServerSock = conn_socket(Conn),

        ok = sys:suspend(Conn),
        Calls = MakeCalls(Conn, Sids),
        enqueue_calls_in_order(Conn, Ref, Test, Calls),
        ok = gen_tcp:close(ServerSock),
        ok = sys:resume(Conn),

        Names = [Name || {Name, _} <- Calls],
        Results = collect_results(Ref, Names),
        AssertFun(Results),
        receive
            {'DOWN', ServerMon, process, Conn, DownReason} ->
                ?assertMatch({shutdown, {send_failed, closed}}, DownReason)
        after 5000 ->
            error(server_conn_did_not_stop)
        end
    end).

enqueue_calls_in_order(Conn, Ref, Test, Calls) ->
    {message_queue_len, Q0} = process_info(Conn, message_queue_len),
    lists:foldl(fun({Name, Fun}, ExpectedQ) ->
        spawn(fun() ->
            Res = try Fun()
                  catch Class:Reason -> {caught, Class, Reason}
                  end,
            Test ! {call_res, Ref, Name, Res}
        end),
        Target = ExpectedQ + 1,
        ok = wait_qlen(Conn, Target, 5000),
        Target
    end, Q0, Calls),
    ok.

wait_qlen(Pid, Target, TimeoutMs) ->
    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
    wait_qlen_loop(Pid, Target, Deadline).

wait_qlen_loop(Pid, Target, Deadline) ->
    {message_queue_len, Len} = process_info(Pid, message_queue_len),
    case Len >= Target of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error({qlen_timeout, Len, Target});
                false -> timer:sleep(1), wait_qlen_loop(Pid, Target, Deadline)
            end
    end.

collect_results(Ref, Names) ->
    maps:from_list([
        begin
            Res = receive {call_res, Ref, Name, R} -> R
                  after 5000 -> error({caller_hung, Name})
                  end,
            {Name, Res}
        end
        || Name <- Names
    ]).

wait_ready(Ref, Sid) ->
    receive {req_ready, Ref, Sid, Conn} -> Conn
    after 5000 -> error({req_not_ready, Sid})
    end.

with_raw_client(Handler, Fun) ->
    {ok, Server} = h2:start_server(0, #{transport => tcp, handler => Handler}),
    Port = h2:server_port(Server),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}, {nodelay, true}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        Raw0 = #{sock => Sock, enc => h2_hpack:new_context(), next => 1},
        Fun(Raw0)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server)
    end.

send_req(#{sock := Sock, enc := Enc, next := Sid} = Raw, Path) ->
    Hdrs = [{<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"127.0.0.1">>},
            {<<":path">>, Path}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, true))),
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

send_connect(#{sock := Sock, enc := Enc, next := Sid} = Raw) ->
    Hdrs = [{<<":method">>, <<"CONNECT">>},
            {<<":authority">>, <<"target.example:443">>}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, false))),
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

conn_socket(Conn) ->
    {_StateName, StateRec} = sys:get_state(Conn),
    [Sock | _] = [E || E <- tuple_to_list(StateRec), is_port(E)],
    Sock.

-endif.
