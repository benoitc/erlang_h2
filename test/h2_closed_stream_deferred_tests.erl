%% @doc Regression tests preventing deferred DATA or trailer writes on closed
%% streams (Issue 4, RFC 9113 §5.1 and §6.4).
%%
%% Verifies:
%%   * Local cancellation (h2:cancel) clears pending_trailers so a late stream
%%     WINDOW_UPDATE never emits a trailer HEADERS frame on the closed stream.
%%   * Peer RST_STREAM clears pending_trailers so a late stream WINDOW_UPDATE
%%     never emits a trailer HEADERS frame on the closed stream.
%%   * A queued `{flush_stream, Sid}' continuation cast arriving after closure
%%     emits neither DATA nor trailers.
%%   * Legitimate half_closed_remote streams still flush buffered DATA and
%%     deferred trailers in order when the window reopens.
-module(h2_closed_stream_deferred_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(WINDOW, 65535).

closed_stream_deferred_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"local cancel with deferred trailers emits nothing on late WINDOW_UPDATE",
       {timeout, 30, fun local_cancel_then_late_wu_no_trailers/0}},
      {"peer RST_STREAM with deferred trailers emits nothing on late WINDOW_UPDATE",
       {timeout, 30, fun peer_rst_then_late_wu_no_trailers/0}},
      {"queued flush_stream self-cast on closed stream emits nothing",
       {timeout, 30, fun queued_flush_cast_after_close_noop/0}},
      {"legitimate half_closed_remote stream still flushes buffered DATA and deferred trailers",
       {timeout, 30, fun half_closed_remote_still_flushes_trailers/0}}]}.

%% Reproduces the review finding:
%% Stream 1 buffers DATA + deferred trailers while window = 0, is cancelled
%% locally (RST_STREAM sent, stream closed), and then receives a late stream
%% WINDOW_UPDATE. RFC 9113 §5.1 / §6.4 forbid sending frames after RST_STREAM.
local_cancel_then_late_wu_no_trailers() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, binary:copy(<<$a>>, ?WINDOW), false),
        ok = h2:send_data(Conn, Sid, <<"buffered-tail">>, false),
        ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
        ok = h2:cancel(Conn, Sid, cancel),
        Test ! {cancelled, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 200000))),
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, false),
        {_Conn, Sid} = receive {cancelled, Ref, C, Sid} -> {C, Sid}
                       after 5000 -> error(no_cancelled) end,
        %% Drain up to RST_STREAM(Sid, cancel).
        {BeforeFrames, Raw2} = read_until_rst(Raw1, Sid, 5000),
        ?assert(lists:any(fun({rst_stream, S, _}) -> S =:= Sid; (_) -> false end, BeforeFrames)),

        %% Send a late stream-level WINDOW_UPDATE + PING sync.
        ok = raw_send(Raw2, [
            h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW)),
            h2_frame:encode(h2_frame:ping(<<"afterwu1">>))
        ]),
        {AfterFrames, _Raw3} = read_until_ping_ack(Raw2, <<"afterwu1">>, 5000),
        %% Zero HEADERS or DATA frames may be emitted on Sid after RST_STREAM.
        BadFrames = [F || F <- AfterFrames, is_stream_data_or_headers(Sid, F)],
        ?assertEqual([], BadFrames)
    end).

peer_rst_then_late_wu_no_trailers() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, binary:copy(<<$b>>, ?WINDOW), false),
        ok = h2:send_data(Conn, Sid, <<"buffered-tail">>, false),
        ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
        Test ! {queued, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 200000))),
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, false),
        {_Conn, Sid} = receive {queued, Ref, C, Sid} -> {C, Sid}
                       after 5000 -> error(no_queued) end,
        %% Drain the initial 65,535 B so subsequent reads only see post-RST frames.
        {_Init, Raw2} = read_stream_bytes(Raw1, Sid, ?WINDOW),
        %% Peer resets stream, then sends a late WINDOW_UPDATE + PING sync.
        ok = raw_send(Raw2, [
            h2_frame:encode(h2_frame:rst_stream(Sid, cancel)),
            h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW)),
            h2_frame:encode(h2_frame:ping(<<"afterwu2">>))
        ]),
        {AfterFrames, _Raw3} = read_until_ping_ack(Raw2, <<"afterwu2">>, 5000),
        BadFrames = [F || F <- AfterFrames, is_stream_data_or_headers(Sid, F)],
        ?assertEqual([], BadFrames)
    end).

%% A `{flush_stream, Sid}' self-cast already queued before the stream closes
%% must be a no-op once the stream is closed (emitting neither DATA nor trailers).
queued_flush_cast_after_close_noop() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, binary:copy(<<$c>>, ?WINDOW), false),
        ok = h2:send_data(Conn, Sid, <<"more">>, false),
        ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
        Test ! {queued, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 200000))),
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, false),
        {ServerConn, Sid} = receive {queued, Ref, C, Sid} -> {C, Sid}
                            after 5000 -> error(no_queued) end,
        {_Init, Raw2} = read_stream_bytes(Raw1, Sid, ?WINDOW),

        %% Cancel stream, then inject a queued `{flush_stream, Sid}' cast.
        ok = h2:cancel(ServerConn, Sid, cancel),
        {_, Raw3} = read_until_rst(Raw2, Sid, 5000),
        gen_statem:cast(ServerConn, {flush_stream, Sid}),
        ok = raw_send(Raw3, h2_frame:encode(h2_frame:ping(<<"aftercst">>))),
        {AfterFrames, _Raw4} = read_until_ping_ack(Raw3, <<"aftercst">>, 5000),
        ?assertEqual([], [F || F <- AfterFrames, is_stream_data_or_headers(Sid, F)])
    end).

%% Legitimate half_closed_remote stream (client sent END_STREAM) must still
%% flush buffered DATA followed by deferred trailers when window reopens.
half_closed_remote_still_flushes_trailers() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, binary:copy(<<$d>>, ?WINDOW), false),
        ok = h2:send_data(Conn, Sid, <<"tail-data">>, false),
        ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
        Test ! {queued, Ref, Conn, Sid}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        ok = raw_send(Raw0, h2_frame:encode(h2_frame:window_update(0, 200000))),
        %% EndStream = true -> server stream is half_closed_remote!
        {Sid, Raw1} = send_get(Raw0, <<"/1">>, true),
        {ServerConn, Sid} = receive {queued, Ref, C, Sid} -> {C, Sid}
                            after 5000 -> error(no_queued) end,
        {Init, Raw2} = read_stream_bytes(Raw1, Sid, ?WINDOW),
        ?assertEqual(?WINDOW, byte_size(Init)),
        ok = raw_send(Raw2, h2_frame:encode(h2_frame:window_update(Sid, ?WINDOW))),
        {RestFrames, _Raw3} = read_until_end_headers(Raw2, Sid, 5000),
        DataFrames = [Bin || {data, S, Bin, false, _} <- RestFrames, S =:= Sid],
        TrailerFrames = [Block || {headers, S, Block, true, true} <- RestFrames, S =:= Sid],
        ?assertEqual(<<"tail-data">>, iolist_to_binary(DataFrames)),
        ?assertEqual(1, length(TrailerFrames)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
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

is_stream_data_or_headers(Sid, {data, Sid, _, _, _}) -> true;
is_stream_data_or_headers(Sid, {headers, Sid, _, _, _}) -> true;
is_stream_data_or_headers(_, _) -> false.

read_stream_bytes(Raw, Sid, Need) ->
    read_stream_bytes(Raw, Sid, Need, <<>>).

read_stream_bytes(Raw, _Sid, Need, Acc) when byte_size(Acc) >= Need ->
    {Acc, Raw};
read_stream_bytes(#{sock := Sock, buf := Buf} = Raw, Sid, Need, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Data, _, _}, Rest} ->
            read_stream_bytes(Raw#{buf := Rest}, Sid, Need, <<Acc/binary, Data/binary>>);
        {ok, _Other, Rest} ->
            read_stream_bytes(Raw#{buf := Rest}, Sid, Need, Acc);
        {more, _} ->
            {ok, More} = gen_tcp:recv(Sock, 0, 5000),
            read_stream_bytes(Raw#{buf := <<Buf/binary, More/binary>>}, Sid, Need, Acc)
    end.

read_until_rst(Raw, Sid, Timeout) ->
    read_frames_until(Raw, fun(Acc) ->
        lists:any(fun({rst_stream, S, _}) -> S =:= Sid; (_) -> false end, Acc)
    end, Timeout).

read_until_ping_ack(Raw, Payload, Timeout) ->
    read_frames_until(Raw, fun(Acc) ->
        lists:any(fun({ping_ack, P}) -> P =:= Payload; (_) -> false end, Acc)
    end, Timeout).

read_until_end_headers(Raw, Sid, Timeout) ->
    read_frames_until(Raw, fun(Acc) ->
        lists:any(fun({headers, S, _, true, true}) -> S =:= Sid; (_) -> false end, Acc)
    end, Timeout).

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

-endif.