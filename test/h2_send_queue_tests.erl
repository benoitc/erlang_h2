%% @doc Regression tests for bounded outbound send_queue invariants (Issue 2).
%%
%% Verifies across real connections that the outbound send queue:
%%   * stays strictly bounded to live buffered streams across 250+ requests
%%     drained only by stream-level WINDOW_UPDATE (no unbounded dead-ID leak
%%     and closed-stream eviction stays clean);
%%   * immediately drops stream IDs on local cancel (h2:cancel) and peer
%%     RST_STREAM;
%%   * never holds duplicate stream IDs across repeated send_data calls,
%%     partial drains, SETTINGS window growth, and flush_stream self-casts;
%%   * drains queued streams in FIFO order and leaves stream counts exact.
-module(h2_send_queue_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(WINDOW, 65535).

send_queue_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"long-lived stream-level WINDOW_UPDATE drains never leak dead IDs into send_queue",
       {timeout, 60, fun stream_wu_drains_stay_bounded/0}},
      {"local cancel and peer RST_STREAM immediately remove streams from send_queue",
       {timeout, 30, fun cancel_and_rst_remove_from_send_queue/0}},
      {"repeated buffering, partial drain, SETTINGS growth and FIFO fairness hold queue invariants",
       {timeout, 30, fun fifo_fairness_and_no_duplicates/0}}]}.

%% Reproduces the unbounded send_queue leak on 7571a3e:
%% Peer grants a huge connection window (100 MiB) so connection-level
%% WINDOW_UPDATE never arrives, while each of 250 streams sends 80 KiB (>65,535
%% stream window) and is drained by a stream-level WINDOW_UPDATE. Because 250 >
%% 100, closed-stream eviction also runs. The outbound queue must end empty
%% (0 entries), never holding 250 stale closed stream IDs.
stream_wu_drains_stay_bounded() ->
    Test = self(),
    Ref = make_ref(),
    Body = binary:copy(<<$q>>, 80 * 1024),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        case Sid of 1 -> Test ! {sconn, Ref, Conn}; _ -> ok end,
        ok = h2:respond(Conn, Sid, 200, [], Body)
    end,
    with_raw_client(Handler, fun(Raw0) ->
        %% Huge connection window so only stream-level WINDOW_UPDATE drives drains.
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 100 * 1024 * 1024))),
        {ServerConn, _RawFinal} = lists:foldl(fun(I, {ConnAcc, RawIn}) ->
            {Sid, Raw1} = send_get(RawIn, <<"/r/", (integer_to_binary(I))/binary>>, true),
            Conn1 = case ConnAcc of
                undefined ->
                    receive {sconn, Ref, C} -> C after 5000 -> error(no_sconn) end;
                C ->
                    C
            end,
            %% Receive first 65,535 B, then send stream-level WINDOW_UPDATE only.
            {Part1, Raw2} = read_stream_bytes(Raw1, Sid, ?WINDOW),
            ?assertEqual(?WINDOW, byte_size(Part1)),
            ok = raw_send(Raw2, h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW))),
            {Part2, Raw3} = read_stream_to_end(Raw2, Sid, <<>>),
            ?assertEqual(byte_size(Body) - ?WINDOW, byte_size(Part2)),
            {Conn1, Raw3}
        end, {undefined, Raw0}, lists:seq(1, 250)),
        %% Every stream has completed and closed; send_queue must be empty.
        Ids = inspect_send_queue_ids(ServerConn),
        ?assertEqual([], Ids),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

%% Local cancellation (h2:cancel) and peer RST_STREAM must remove queued stream
%% IDs from send_queue immediately, without waiting for a connection WINDOW_UPDATE.
cancel_and_rst_remove_from_send_queue() ->
    Test = self(),
    Ref = make_ref(),
    FullWin = binary:copy(<<$x>>, ?WINDOW),
    Small = binary:copy(<<$y>>, 4096),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/fill">> ->
                ok = h2:respond(Conn, Sid, 200, [], FullWin),
                Test ! {filled, Ref, Conn};
            _ ->
                ok = h2:respond(Conn, Sid, 200, [], Small),
                Test ! {queued, Ref, Sid}
        end
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {_SFill, Raw1} = send_get(Raw0, <<"/fill">>, true),
        ServerConn = receive {filled, Ref, C} -> C after 5000 -> error(no_filled) end,
        {SidsRev, Raw2} = lists:foldl(fun(I, {Acc, RIn}) ->
            {S, ROut} = send_get(RIn, <<"/q/", (integer_to_binary(I))/binary>>, true),
            {[S | Acc], ROut}
        end, {[], Raw1}, lists:seq(1, 10)),
        Sids = lists:reverse(SidsRev),
        [receive {queued, Ref, S} -> ok after 5000 -> error({not_queued, S}) end
         || S <- Sids],
        QueuedBefore = inspect_send_queue_ids(ServerConn),
        ?assertEqual(10, length(QueuedBefore)),
        ?assertEqual(10, length(lists:usort(QueuedBefore))),

        %% Cancel first 5 locally, reset last 5 from peer.
        {LocalCancel, PeerReset} = lists:split(5, Sids),
        lists:foreach(fun(S) -> ok = h2:cancel(ServerConn, S, cancel) end, LocalCancel),
        ok = raw_send(Raw2, [h2_frame:encode(h2_frame:rst_stream(S, cancel))
                             || S <- PeerReset]),
        %% Sync with a PING so all peer RST_STREAM frames have been processed.
        ok = raw_send(Raw2, h2_frame:encode(h2_frame:ping(<<"sync1234">>))),
        _ = read_until_ping_ack(Raw2, <<"sync1234">>),

        ?assertEqual([], inspect_send_queue_ids(ServerConn)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

%% Repeated send_data calls on already-queued streams must never duplicate IDs
%% in send_queue; FIFO drain order is preserved across incremental connection
%% WINDOW_UPDATEs; SETTINGS initial_window_size growth unblocks stream-blocked
%% streams and leaves send_queue empty.
fifo_fairness_and_no_duplicates() ->
    Test = self(),
    Ref = make_ref(),
    FullWin = binary:copy(<<$f>>, ?WINDOW),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/fill">> ->
                ok = h2:respond(Conn, Sid, 200, [], FullWin),
                Test ! {filled, Ref, Conn};
            <<"/multi">> ->
                ok = h2:send_response(Conn, Sid, 200, []),
                %% Three separate send_data calls while conn_window = 0:
                %% stream ID must appear ONCE in send_queue, never three times.
                ok = h2:send_data(Conn, Sid, binary:copy(<<$a>>, 2000), false),
                ok = h2:send_data(Conn, Sid, binary:copy(<<$b>>, 2000), false),
                ok = h2:send_data(Conn, Sid, binary:copy(<<$c>>, 2000), true),
                Test ! {queued, Ref, Sid};
            <<"/fifo/", _/binary>> ->
                ok = h2:respond(Conn, Sid, 200, [], binary:copy(<<$z>>, 6000)),
                Test ! {queued, Ref, Sid}
        end
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {_SFill, Raw1} = send_get(Raw0, <<"/fill">>, true),
        ServerConn = receive {filled, Ref, C} -> C after 5000 -> error(no_filled) end,
        {SMulti, Raw2} = send_get(Raw1, <<"/multi">>, true),
        receive {queued, Ref, SMulti} -> ok after 5000 -> error(no_multi) end,
        {SF1, Raw3} = send_get(Raw2, <<"/fifo/1">>, true),
        receive {queued, Ref, SF1} -> ok after 5000 -> error(no_f1) end,
        {SF2, Raw4} = send_get(Raw3, <<"/fifo/2">>, true),
        receive {queued, Ref, SF2} -> ok after 5000 -> error(no_f2) end,
        {SF3, Raw5} = send_get(Raw4, <<"/fifo/3">>, true),
        receive {queued, Ref, SF3} -> ok after 5000 -> error(no_f3) end,

        Queued = inspect_send_queue_ids(ServerConn),
        ?assertEqual([SMulti, SF1, SF2, SF3], Queued),

        %% Grant exactly 6000 B at a time: streams must complete in FIFO order.
        %% First drain SFill's 65,535 B so subsequent reads see only the new streams.
        {_FillBytes, Raw6} = read_stream_to_end(Raw5, 1, <<>>),
        ok = raw_send(Raw6, h2_frame:encode(h2_frame:window_update(0, 6000))),
        {GotMulti, Raw7} = read_stream_to_end(Raw6, SMulti, <<>>),
        ?assertEqual(6000, byte_size(GotMulti)),
        ?assertEqual([SF1, SF2, SF3], inspect_send_queue_ids(ServerConn)),

        ok = raw_send(Raw7, h2_frame:encode(h2_frame:window_update(0, 6000))),
        {GotF1, Raw8} = read_stream_to_end(Raw7, SF1, <<>>),
        ?assertEqual(6000, byte_size(GotF1)),
        ?assertEqual([SF2, SF3], inspect_send_queue_ids(ServerConn)),

        %% Shrink stream windows via SETTINGS(IWS = 1000) so SF2/SF3 are blocked
        %% on stream window (-59535 -> still negative? No: SF2/SF3 window was
        %% 65535; delta = 1000 - 65535 = -64535 -> window = 1000!).
        ok = raw_send(Raw8, h2_frame:encode(h2_frame:settings([{4, 1000}]))),
        ok = raw_send(Raw8, h2_frame:encode(h2_frame:window_update(0, 20000))),
        %% SF2 sends 1000 B and stays queued; SF3 sends 1000 B and stays queued.
        {P2, Raw9} = read_stream_bytes(Raw8, SF2, 1000),
        ?assertEqual(1000, byte_size(P2)),
        {P3, Raw10} = read_stream_bytes(Raw9, SF3, 1000),
        ?assertEqual(1000, byte_size(P3)),
        ?assertEqual(2, length(inspect_send_queue_ids(ServerConn))),

        %% Grow stream window back via SETTINGS(IWS = 65535): both SF2 & SF3
        %% drain completely and send_queue empties to [].
        ok = raw_send(Raw10, h2_frame:encode(h2_frame:settings([{4, ?WINDOW}]))),
        {R2, Raw11} = read_stream_to_end(Raw10, SF2, <<>>),
        {R3, _Raw12} = read_stream_to_end(Raw11, SF3, <<>>),
        ?assertEqual(5000, byte_size(R2)),
        ?assertEqual(5000, byte_size(R3)),
        ?assertEqual([], inspect_send_queue_ids(ServerConn)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

%% ---- helpers ----

%% Extract ordered stream IDs from h2_connection's internal send_queue field,
%% supporting both legacy queue:queue() (for baseline verification on 7571a3e)
%% and gb_trees:tree() (after the bounded queue fix).
inspect_send_queue_ids(Conn) ->
    {_StateName, StateRec} = sys:get_state(Conn),
    Fields = tuple_to_list(StateRec),
    case find_gb_tree(Fields) of
        {ok, Tree} ->
            gb_trees:values(Tree);
        none ->
            case [E || E <- Fields, queue:is_queue(E)] of
                [Q | _] -> queue:to_list(Q);
                [] -> error(no_send_queue_field)
            end
    end.

find_gb_tree([]) ->
    none;
find_gb_tree([{0, nil} | _]) ->
    {ok, {0, nil}};
find_gb_tree([{N, {K, V, _L, _R}} = Tree | _])
  when is_integer(N), N > 0, is_integer(K), is_integer(V) ->
    {ok, Tree};
find_gb_tree([_ | Rest]) ->
    find_gb_tree(Rest).

with_raw_client(Handler, Fun) ->
    {ok, Server} = h2:start_server(0, #{transport => tcp, handler => Handler}),
    Port = h2:server_port(Server),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings([])),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        Fun(#{sock => Sock, enc => h2_hpack:new_context(), next => 1, buf => <<>>})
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

read_stream_bytes(Raw, Sid, Need) ->
    read_stream_bytes(Raw, Sid, Need, <<>>).

read_stream_bytes(Raw, _Sid, Need, Acc) when byte_size(Acc) >= Need ->
    {Acc, Raw};
read_stream_bytes(#{sock := Sock, buf := Buf} = Raw, Sid, Need, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Data, _End, _}, Rest} ->
            read_stream_bytes(Raw#{buf := Rest}, Sid, Need, <<Acc/binary, Data/binary>>);
        {ok, _Other, Rest} ->
            read_stream_bytes(Raw#{buf := Rest}, Sid, Need, Acc);
        {more, _} ->
            {ok, More} = gen_tcp:recv(Sock, 0, 5000),
            read_stream_bytes(Raw#{buf := <<Buf/binary, More/binary>>}, Sid, Need, Acc)
    end.

read_stream_to_end(#{sock := Sock, buf := Buf} = Raw, Sid, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Data, true, _}, Rest} ->
            {<<Acc/binary, Data/binary>>, Raw#{buf := Rest}};
        {ok, {data, Sid, Data, false, _}, Rest} ->
            read_stream_to_end(Raw#{buf := Rest}, Sid, <<Acc/binary, Data/binary>>);
        {ok, _Other, Rest} ->
            read_stream_to_end(Raw#{buf := Rest}, Sid, Acc);
        {more, _} ->
            {ok, More} = gen_tcp:recv(Sock, 0, 5000),
            read_stream_to_end(Raw#{buf := <<Buf/binary, More/binary>>}, Sid, Acc)
    end.

read_until_ping_ack(#{sock := Sock, buf := Buf} = Raw, Payload) ->
    case h2_frame:decode(Buf) of
        {ok, {ping_ack, Payload}, Rest} ->
            Raw#{buf := Rest};
        {ok, _Other, Rest} ->
            read_until_ping_ack(Raw#{buf := Rest}, Payload);
        {more, _} ->
            {ok, More} = gen_tcp:recv(Sock, 0, 5000),
            read_until_ping_ack(Raw#{buf := <<Buf/binary, More/binary>>}, Payload)
    end.

-endif.