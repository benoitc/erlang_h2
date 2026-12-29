%% @doc Regression tests for outbound response batch budgeting
%% (?GATHER_MAX_BYTES = 65536, ?GATHER_MAX_RESPONSES = 64):
%%
%%   - Multi-response batches NEVER exceed ?GATHER_MAX_BYTES (pre-append check
%%     flushes an existing non-empty batch before staging a response that would
%%     push the batch over budget).
%%   - Exact multi-frame DATA header accounting (9 bytes per DATA frame, not 1
%%     header total) at the exact 65,536-byte boundary.
%%   - Oversized individual responses (> ?GATHER_MAX_BYTES) still make immediate
%%     progress in one coalesced write without merging additional responses into
%%     an oversized multi-response batch.
%%   - Response count cap (?GATHER_MAX_RESPONSES = 64) splits 70 queued small
%%     responses into 64 + 6.
-module(h2_batch_budget_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(GATHER_MAX_BYTES, 65536).
-define(GATHER_MAX_RESPONSES, 64).
-define(HEADERS_TYPE, 1).
-define(DATA_TYPE, 0).

batch_budget_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"multi-response 40 KiB + 40 KiB stays within 64 KiB budget per write",
       {timeout, 30, fun two_40k_responses_split/0}},
      {"exact multi-frame DATA header accounting at 65,536-byte boundary",
       {timeout, 30, fun exact_boundary_frame_header_accounting/0}},
      {"oversized 100 KiB response makes progress in 1 write without merging next",
       {timeout, 30, fun oversized_single_response_progress/0}},
      {"70 queued small responses respect 64-response batch cap (64 + 6)",
       {timeout, 30, fun response_count_cap_64_plus_6/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Two 40 KiB responses MUST NOT coalesce into an ~80 KiB multi-response write
%% ---------------------------------------------------------------------------

two_40k_responses_split() ->
    Body = binary:copy(<<$a>>, 40 * 1024),
    Writes = run_queued_responds([Body, Body], 256 * 1024),
    RespWrites = [W || W <- Writes, count_headers_frames(W) > 0],
    ?assertEqual(2, length(RespWrites)),
    lists:foreach(fun(W) ->
        ?assertEqual(1, count_headers_frames(W)),
        ?assert(byte_size(W) =< ?GATHER_MAX_BYTES)
    end, RespWrites).

%% ---------------------------------------------------------------------------
%% 2. Exact boundary test proving every 9-byte DATA frame header is counted:
%%    For status 200 with empty custom headers, HPACK block is 1 byte (0x88),
%%    so HEADERS frame = 10 bytes.
%%    A body of 32,740 bytes spans 2 DATA frames (16,384 + 16,356) ->
%%      10 + 32,740 + 2*9 = 32,768 bytes -> 2 responses = exactly 65,536 bytes.
%%    A body of 32,741 bytes spans 2 DATA frames (16,384 + 16,357) ->
%%      10 + 32,741 + 2*9 = 32,769 bytes -> 2 responses = 65,538 > 65,536 bytes.
%%    (Counting only 1 DATA header would undercount by 18 bytes and estimate
%%    65,520 <= 65,536, erroneously coalescing the 32,741-byte pair.)
%% ---------------------------------------------------------------------------

exact_boundary_frame_header_accounting() ->
    %% Exactly 65,536 wire bytes across two responses -> fits in 1 batched write.
    FitBody = binary:copy(<<$b>>, 32740),
    FitWrites = [W || W <- run_queued_responds([FitBody, FitBody], 256 * 1024),
                      count_headers_frames(W) > 0],
    ?assertEqual(1, length(FitWrites)),
    ?assertEqual(2, count_headers_frames(hd(FitWrites))),
    ?assertEqual(?GATHER_MAX_BYTES, byte_size(hd(FitWrites))),

    %% 65,538 wire bytes across two responses -> MUST split into 2 writes.
    OverBody = binary:copy(<<$c>>, 32741),
    OverWrites = [W || W <- run_queued_responds([OverBody, OverBody], 256 * 1024),
                       count_headers_frames(W) > 0],
    ?assertEqual(2, length(OverWrites)),
    lists:foreach(fun(W) ->
        ?assertEqual(1, count_headers_frames(W)),
        ?assertEqual(32769, byte_size(W))
    end, OverWrites).

%% ---------------------------------------------------------------------------
%% 3. An oversized single response (100 KiB > 64 KiB) makes progress in 1
%%    coalesced write, and a queued follow-up response is flushed separately.
%% ---------------------------------------------------------------------------

oversized_single_response_progress() ->
    Big = binary:copy(<<$x>>, 100 * 1024),
    Small = <<"tiny-follow-up">>,
    Writes = run_queued_responds([Big, Small], 512 * 1024),
    RespWrites = [W || W <- Writes, count_headers_frames(W) > 0],
    ?assertEqual(2, length(RespWrites)),
    [W1, W2] = RespWrites,
    %% First write carries the single 100 KiB response (HEADERS + 7 DATA frames).
    ?assertEqual(1, count_headers_frames(W1)),
    ?assertEqual(7, count_data_frames(W1)),
    ?assertEqual(10 + 100 * 1024 + 7 * 9, byte_size(W1)),
    %% Second write carries the small follow-up response cleanly on its own.
    ?assertEqual(1, count_headers_frames(W2)),
    ?assertEqual(1, count_data_frames(W2)),
    ?assert(byte_size(W2) < 128).

%% ---------------------------------------------------------------------------
%% 4. 70 concurrent small responses respect ?GATHER_MAX_RESPONSES = 64 (64 + 6)
%% ---------------------------------------------------------------------------

response_count_cap_64_plus_6() ->
    Bodies = [<<"ok-small-payload">> || _ <- lists:seq(1, 70)],
    Writes = run_queued_responds(Bodies, 256 * 1024),
    RespWrites = [W || W <- Writes, count_headers_frames(W) > 0],
    Counts = [count_headers_frames(W) || W <- RespWrites],
    ?assertEqual([?GATHER_MAX_RESPONSES, 6], Counts),
    lists:foreach(fun(W) ->
        ?assert(byte_size(W) =< ?GATHER_MAX_BYTES)
    end, RespWrites).

%% ---------------------------------------------------------------------------
%% Deterministic harness: open N streams, suspend the server h2_connection,
%% queue all N h2:respond/5 calls in order, arm sock_send tracing, resume,
%% verify every byte arrives intact, and return the traced wire writes.
%% ---------------------------------------------------------------------------

run_queued_responds(Bodies, ClientWindow) ->
    N = length(Bodies),
    TestPid = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _Method, _Path, _Headers) ->
        TestPid ! {req_ready, Ref, Sid, Conn}
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler,
        max_concurrent_streams => max(100, N + 10)
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{
        transport => tcp,
        settings => #{initial_window_size => ClientWindow},
        connection_window_size => ClientWindow * 4
    }),
    try
        ok = h2:wait_connected(Client),
        Host = [{<<"host">>, iolist_to_binary(["127.0.0.1:", integer_to_list(Port)])}],
        Pairs = lists:map(fun(Body) ->
            {ok, Sid} = h2:request(Client, <<"GET">>, <<"/">>, Host),
            {Sid, Body}
        end, Bodies),
        ServerConn = lists:foldl(fun({Sid, _}, Acc) ->
            receive
                {req_ready, Ref, Sid, Conn} ->
                    case Acc of
                        undefined -> Conn;
                        Conn      -> Conn
                    end
            after 5000 ->
                error({req_not_ready, Sid})
            end
        end, undefined, Pairs),

        %% Suspend ServerConn and enqueue all N respond/5 calls in strict stream
        %% order before resuming, so the mailbox contains all N calls together.
        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        Workers = lists:map(fun({Sid, Body}) ->
            spawn_link(fun() ->
                ok = h2:respond(ServerConn, Sid, 200, [], Body),
                TestPid ! {responded, Ref, Sid}
            end)
        end, Pairs),
        %% Wait for every worker to enqueue its gen_statem:call in order.
        ok = wait_queue_len(ServerConn, BaseQ + N, 5000),
        1 = erlang:trace(ServerConn, true, [call]),
        erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
        ok = sys:resume(ServerConn),
        try
            %% Collect every stream body and verify byte-for-byte integrity.
            Expected = maps:from_list(Pairs),
            {Got, Writes} = collect_all(Client, ServerConn, Expected, #{}, []),
            ?assertEqual(Expected, Got),
            lists:foreach(fun({Sid, _}) ->
                receive {responded, Ref, Sid} -> ok
                after 5000 -> error({worker_stuck, Sid})
                end
            end, Pairs),
            ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),
            lists:reverse(Writes)
        after
            erlang:trace(ServerConn, false, [call]),
            erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
            _ = Workers
        end
    after
        try h2:close(Client) catch _:_ -> ok end,
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

wait_queue_len(Pid, Target, TimeoutMs) ->
    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
    wait_queue_len_loop(Pid, Target, Deadline).

wait_queue_len_loop(Pid, Target, Deadline) ->
    {message_queue_len, Len} = process_info(Pid, message_queue_len),
    case Len >= Target of
        true ->
            %% Allow the scheduler a tiny moment so all workers finish calling.
            ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error({queue_len_timeout, Len, Target});
                false -> timer:sleep(1), wait_queue_len_loop(Pid, Target, Deadline)
            end
    end.

collect_all(Client, ServerConn, Expected, Acc, Writes) ->
    case maps:size(Acc) =:= maps:size(Expected)
         andalso lists:all(fun({Sid, {Done, _}}) -> Done andalso maps:is_key(Sid, Expected) end,
                           maps:to_list(Acc)) of
        true ->
            MoreWrites = drain_traces(ServerConn, Writes),
            DoneMap = maps:map(fun(_, {true, Chunks}) ->
                iolist_to_binary(lists:reverse(Chunks))
            end, Acc),
            {DoneMap, MoreWrites};
        false ->
            receive
                {trace, ServerConn, call, {h2_connection, sock_send, [_, IoData]}} ->
                    collect_all(Client, ServerConn, Expected, Acc,
                                [iolist_to_binary(IoData) | Writes]);
                {h2, Client, {response, Sid, 200, _}} ->
                    Acc1 = maps:update_with(Sid, fun(V) -> V end, {false, []}, Acc),
                    collect_all(Client, ServerConn, Expected, Acc1, Writes);
                {h2, Client, {data, Sid, Data, Fin}} ->
                    {_, Chunks} = maps:get(Sid, Acc, {false, []}),
                    Acc1 = maps:put(Sid, {Fin, [Data | Chunks]}, Acc),
                    collect_all(Client, ServerConn, Expected, Acc1, Writes);
                {h2, Client, {stream_reset, Sid, Err}} ->
                    error({unexpected_stream_reset, Sid, Err})
            after 10000 ->
                error({collect_timeout, maps:size(Acc), maps:size(Expected)})
            end
    end.

drain_traces(ServerConn, Writes) ->
    receive
        {trace, ServerConn, call, {h2_connection, sock_send, [_, IoData]}} ->
            drain_traces(ServerConn, [iolist_to_binary(IoData) | Writes])
    after 50 ->
        Writes
    end.

count_headers_frames(Bin) -> count_frame_type(?HEADERS_TYPE, Bin, 0).
count_data_frames(Bin)    -> count_frame_type(?DATA_TYPE, Bin, 0).

count_frame_type(Type, <<Len:24, T:8, _Flags:8, _:1, _Sid:31, _Payload:Len/binary, Rest/binary>>, Acc) ->
    Acc1 = case T =:= Type of true -> Acc + 1; false -> Acc end,
    count_frame_type(Type, Rest, Acc1);
count_frame_type(_Type, <<>>, Acc) ->
    Acc.

flush_msgs() ->
    receive _ -> flush_msgs() after 0 -> ok end.

-endif.
