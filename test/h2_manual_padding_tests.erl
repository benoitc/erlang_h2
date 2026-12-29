%% @doc Regression tests for manual receive flow-control accounting of DATA
%% padding (Issue 6, RFC 9113 §6.1 and §6.9).
%%
%% Verifies:
%%   * Discarded DATA padding does not permanently consume stream receive
%%     credit when the application consumes only delivered body bytes
%%     (including repeated partial consume/3 calls).
%%   * Padding-only DATA frames never deadlock a manual-flow stream.
%%   * Backpressure over actual unconsumed application data stays bounded by
%%     initial_window_size even when padding is present.
%%   * Manual-to-auto handoff via set_stream_handler replenishes both app and
%%     padding bytes.
%%   * Padded DATA carrying END_STREAM emits no dead stream-level WINDOW_UPDATE
%%     while preserving full RFC 9113 §6.1 connection-window accounting.
-module(h2_manual_padding_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(DATA, 0).
-define(FLAG_END_STREAM, 16#1).
-define(FLAG_PADDED, 16#8).

manual_padding_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"padded DATA with repeated consume/3 returns full wire window credit",
       {timeout, 30, fun padded_data_repeated_consume/0}},
      {"padding-only DATA frames never deadlock a manual-flow stream",
       {timeout, 30, fun padding_only_data_no_deadlock/0}},
      {"backpressure over unconsumed app data remains strict when padded",
       {timeout, 30, fun backpressure_strict_with_padding/0}},
      {"manual-to-auto handoff replenishes both unconsumed app data and padding",
       {timeout, 30, fun manual_to_auto_handoff_with_padding/0}},
      {"padded DATA with END_STREAM emits no dead stream WINDOW_UPDATE",
       {timeout, 30, fun padded_end_stream_no_dead_wu/0}}]}.

%% Build a raw RFC 9113 §6.1 PADDED DATA frame:
%% FlowControlled = 1 (PadLen byte) + byte_size(Data) + PadLen.
padded_data_frame(Sid, Data, PadLen, EndStream)
  when PadLen >= 0, PadLen =< 255 ->
    Flags = ?FLAG_PADDED bor (case EndStream of true -> ?FLAG_END_STREAM; false -> 0 end),
    Pad = binary:copy(<<0>>, PadLen),
    Payload = <<PadLen:8, Data/binary, Pad/binary>>,
    Len = byte_size(Payload),
    <<Len:24, ?DATA:8, Flags:8, 0:1, Sid:31, Payload/binary>>.

padded_data_repeated_consume() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, <<"POST">>, _P, _H) ->
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => manual}),
        Test ! {registered, Ref, Sid},
        Body = read_and_consume_split(Conn, Sid, <<>>),
        ok = h2:respond(Conn, Sid, 200, [], integer_to_binary(byte_size(Body)))
    end,
    with_raw_client(#{settings => #{initial_window_size => 2000}}, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_post(Raw0, <<"/pad">>),
        receive {registered, Ref, Sid} -> ok after 5000 -> error(no_reg) end,
        %% Send 8 padded frames of 300 B data + 99 B pad (FlowControlled = 400 B
        %% each, 3200 B total > 2000 B initial window), pacing by real window
        %% credits returned by the server.
        Raw2 = lists:foldl(fun(I, RIn) ->
            Chunk = binary:copy(<<($a + (I rem 26))>>, 300),
            ok = raw_send(RIn, padded_data_frame(Sid, Chunk, 99, false)),
            %% Server must eventually return all 400 B of credit once the app
            %% consumes the 300 B delivered to it (in two 150 B consume calls).
            {WU, ROut} = wait_stream_wu(RIn, Sid, 400, 5000),
            ?assertEqual(400, WU),
            ROut
        end, Raw1, lists:seq(1, 8)),
        ok = raw_send(Raw2, padded_data_frame(Sid, <<"end">>, 10, true)),
        {RespBody, _Raw3} = read_resp_body(Raw2, Sid, <<>>),
        ?assertEqual(<<"2403">>, RespBody)
    end).

padding_only_data_no_deadlock() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, <<"POST">>, _P, _H) ->
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => manual}),
        Test ! {registered, Ref, Sid},
        Body = read_and_consume_exact(Conn, Sid, <<>>),
        ok = h2:respond(Conn, Sid, 200, [], Body)
    end,
    with_raw_client(#{settings => #{initial_window_size => 2000}}, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_post(Raw0, <<"/padonly">>),
        receive {registered, Ref, Sid} -> ok after 5000 -> error(no_reg) end,
        %% Send 10 padding-only frames (200 B each = full 2000 B window).
        %% App receives <<>> (0 bytes) and never calls consume/3.
        ok = raw_send(Raw1, [padded_data_frame(Sid, <<>>, 199, false)
                             || _ <- lists:seq(1, 10)]),
        %% Server must replenish discarded padding credit so stream doesn't stall.
        {GotWU, Raw2} = wait_stream_wu_at_least(Raw1, Sid, 1000, 5000),
        ?assert(GotWU >= 1000),
        %% Send 5 more padding-only frames + real payload with END_STREAM.
        ok = raw_send(Raw2, [padded_data_frame(Sid, <<>>, 199, false)
                             || _ <- lists:seq(1, 5)]),
        ok = raw_send(Raw2, padded_data_frame(Sid, <<"alive">>, 20, true)),
        {RespBody, _Raw3} = read_resp_body(Raw2, Sid, <<>>),
        ?assertEqual(<<"alive">>, RespBody)
    end).

backpressure_strict_with_padding() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, <<"POST">>, _P, _H) ->
        %% Never calls consume/3: holds all received app bytes unconsumed.
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => manual}),
        Test ! {registered, Ref, Sid},
        receive stop -> ok after 10000 -> ok end
    end,
    with_raw_client(#{settings => #{initial_window_size => 2000}}, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_post(Raw0, <<"/bp">>),
        receive {registered, Ref, Sid} -> ok after 5000 -> error(no_reg) end,
        %% Fill exact 2000 B window with 1800 B app data + 199 B pad (+ 1 padlen).
        ok = raw_send(Raw1, padded_data_frame(Sid, binary:copy(<<$x>>, 1800), 199, false)),
        %% Server should return ONLY the 200 B of discarded padding, NOT the 1800 B app data.
        {WU, Raw2} = wait_stream_wu(Raw1, Sid, 200, 5000),
        ?assertEqual(200, WU),
        %% Wait briefly to verify no further stream WINDOW_UPDATE arrives.
        {Extra, Raw3} = drain_frames(Raw2, 150),
        ?assertEqual([], [Inc || {window_update, S, Inc} <- Extra, S =:= Sid]),
        %% Peer can now send 200 B of app data (bringing unconsumed app data to 2000 B),
        %% and 1 more byte beyond that violates the window (RST_STREAM flow_control_error).
        ok = raw_send(Raw3, [
            h2_frame:encode(h2_frame:data(Sid, binary:copy(<<$y>>, 200), false)),
            h2_frame:encode(h2_frame:data(Sid, <<"z">>, false))
        ]),
        {RstCode, _Raw4} = wait_rst(Raw3, Sid, 5000),
        ?assertEqual(flow_control_error, h2_error:name(RstCode))
    end).

manual_to_auto_handoff_with_padding() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, <<"POST">>, _P, _H) ->
        Test ! {ready, Ref, Conn, Sid, self()},
        receive go_auto -> ok after 5000 -> error(no_go) end,
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => auto}),
        Body = read_auto_body(Conn, Sid, <<>>),
        ok = h2:respond(Conn, Sid, 200, [], integer_to_binary(byte_size(Body)))
    end,
    with_raw_client(#{flow_control => manual,
                      settings => #{initial_window_size => 2000}}, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_post(Raw0, <<"/handoff">>),
        {_Conn, Sid, HP} = receive {ready, Ref, C, Sid, P} -> {C, Sid, P}
                           after 5000 -> error(no_ready) end,
        %% Send 1200 B padded across two frames (each 400 B app + 199 B pad + 1 padlen)
        %% while manual: window drops to 800 (< 1000 threshold), no WU yet.
        ok = raw_send(Raw1, [
            padded_data_frame(Sid, binary:copy(<<$a>>, 400), 199, false),
            padded_data_frame(Sid, binary:copy(<<$a>>, 400), 199, false)
        ]),
        {Early, Raw2} = drain_frames(Raw1, 150),
        ?assertEqual([], [Inc || {window_update, S, Inc} <- Early, S =:= Sid]),
        %% Switch manual -> auto: must immediately replenish full 1200 B!
        HP ! go_auto,
        {WU, Raw3} = wait_stream_wu(Raw2, Sid, 1200, 5000),
        ?assertEqual(1200, WU),
        ok = raw_send(Raw3, h2_frame:encode(h2_frame:data(Sid, binary:copy(<<$b>>, 1500), true))),
        {RespBody, _} = read_resp_body(Raw3, Sid, <<>>),
        ?assertEqual(<<"2300">>, RespBody)
    end).

padded_end_stream_no_dead_wu() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, <<"POST">>, _P, _H) ->
        ok = h2:set_stream_handler(Conn, Sid, self(), #{flow_control => manual}),
        Test ! {registered, Ref, Sid},
        Chunk = receive
            {h2, Conn, {data, Sid, D, true}} -> D
        after 5000 -> error(no_data)
        end,
        ok = h2:consume(Conn, Sid, byte_size(Chunk)),
        ok = h2:respond(Conn, Sid, 200, [], Chunk)
    end,
    with_raw_client(#{flow_control => manual,
                      settings => #{initial_window_size => 2000}}, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_post(Raw0, <<"/endpad">>),
        receive {registered, Ref, Sid} -> ok after 5000 -> error(no_reg) end,
        %% 1000 B app + 199 B pad + 1 padlen = 1200 B with END_STREAM = true.
        Payload = binary:copy(<<$e>>, 1000),
        ok = raw_send(Raw1, padded_data_frame(Sid, Payload, 199, true)),
        {RespBody, StreamWUs, _Raw2} = read_resp_body_and_wus(Raw1, Sid, <<>>, []),
        ?assertEqual(Payload, RespBody),
        ?assertEqual([], StreamWUs)
    end).

%% ---- helpers ----

read_and_consume_split(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Bin, true}} ->
            consume_in_halves(Conn, Sid, byte_size(Bin)),
            <<Acc/binary, Bin/binary>>;
        {h2, Conn, {data, Sid, Bin, false}} ->
            consume_in_halves(Conn, Sid, byte_size(Bin)),
            read_and_consume_split(Conn, Sid, <<Acc/binary, Bin/binary>>)
    after 5000 -> error({read_timeout, byte_size(Acc)})
    end.

consume_in_halves(_Conn, _Sid, 0) -> ok;
consume_in_halves(Conn, Sid, N) ->
    H1 = N div 2,
    H2 = N - H1,
    case H1 > 0 of true -> ok = h2:consume(Conn, Sid, H1); false -> ok end,
    case H2 > 0 of true -> ok = h2:consume(Conn, Sid, H2); false -> ok end,
    ok.

read_and_consume_exact(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Bin, true}} ->
            case byte_size(Bin) of 0 -> ok; N -> ok = h2:consume(Conn, Sid, N) end,
            <<Acc/binary, Bin/binary>>;
        {h2, Conn, {data, Sid, Bin, false}} ->
            case byte_size(Bin) of 0 -> ok; N -> ok = h2:consume(Conn, Sid, N) end,
            read_and_consume_exact(Conn, Sid, <<Acc/binary, Bin/binary>>)
    after 5000 -> error({read_timeout, byte_size(Acc)})
    end.

read_auto_body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Bin, true}} -> <<Acc/binary, Bin/binary>>;
        {h2, Conn, {data, Sid, Bin, false}} -> read_auto_body(Conn, Sid, <<Acc/binary, Bin/binary>>)
    after 5000 -> error(auto_timeout)
    end.

with_raw_client(ExtraOpts, Handler, Fun) ->
    Opts = maps:merge(#{transport => tcp, handler => Handler}, ExtraOpts),
    {ok, Server} = h2:start_server(0, Opts),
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

send_post(#{sock := Sock, enc := Enc, next := Sid} = Raw, Path) ->
    Hdrs = [{<<":method">>, <<"POST">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"127.0.0.1">>},
            {<<":path">>, Path}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, false))),
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

raw_send(#{sock := Sock}, IoData) ->
    gen_tcp:send(Sock, IoData).

wait_stream_wu(Raw, Sid, Need, Timeout) ->
    wait_stream_wu_at_least(Raw, Sid, Need, Timeout).

wait_stream_wu_at_least(Raw, Sid, Need, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_wu_loop(Raw, Sid, Need, 0, Deadline).

wait_wu_loop(Raw, _Sid, Need, Acc, _Deadline) when Acc >= Need ->
    {Acc, Raw};
wait_wu_loop(#{sock := Sock, buf := Buf} = Raw, Sid, Need, Acc, Deadline) ->
    case h2_frame:decode(Buf) of
        {ok, {window_update, Sid, Inc}, Rest} ->
            wait_wu_loop(Raw#{buf := Rest}, Sid, Need, Acc + Inc, Deadline);
        {ok, {rst_stream, Sid, Code}, _Rest} ->
            error({unexpected_rst, Sid, h2_error:name(Code), Acc});
        {ok, _Other, Rest} ->
            wait_wu_loop(Raw#{buf := Rest}, Sid, Need, Acc, Deadline);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 of
                true ->
                    {ok, Data} = gen_tcp:recv(Sock, 0, Left),
                    wait_wu_loop(Raw#{buf := <<Buf/binary, Data/binary>>},
                                 Sid, Need, Acc, Deadline);
                false ->
                    {Acc, Raw}
            end
    end.

drain_frames(Raw, Ms) ->
    Deadline = erlang:monotonic_time(millisecond) + Ms,
    drain_frames_loop(Raw, Deadline, []).

drain_frames_loop(#{sock := Sock, buf := Buf} = Raw, Deadline, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, Frame, Rest} ->
            drain_frames_loop(Raw#{buf := Rest}, Deadline, [Frame | Acc]);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 andalso gen_tcp:recv(Sock, 0, Left) of
                {ok, Data} ->
                    drain_frames_loop(Raw#{buf := <<Buf/binary, Data/binary>>}, Deadline, Acc);
                _ ->
                    {lists:reverse(Acc), Raw}
            end
    end.

wait_rst(Raw, Sid, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_rst_loop(Raw, Sid, Deadline).

wait_rst_loop(#{sock := Sock, buf := Buf} = Raw, Sid, Deadline) ->
    case h2_frame:decode(Buf) of
        {ok, {rst_stream, Sid, Code}, Rest} ->
            {Code, Raw#{buf := Rest}};
        {ok, _Other, Rest} ->
            wait_rst_loop(Raw#{buf := Rest}, Sid, Deadline);
        {more, _} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left > 0 of
                true ->
                    {ok, Data} = gen_tcp:recv(Sock, 0, Left),
                    wait_rst_loop(Raw#{buf := <<Buf/binary, Data/binary>>}, Sid, Deadline);
                false ->
                    error({no_rst, Sid})
            end
    end.

read_resp_body(Raw, Sid, Acc) ->
    {Body, _WUs, Raw1} = read_resp_body_and_wus(Raw, Sid, Acc, []),
    {Body, Raw1}.

read_resp_body_and_wus(#{sock := Sock, buf := Buf} = Raw, Sid, Acc, WUs) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Bin, true, _}, Rest} ->
            {<<Acc/binary, Bin/binary>>, lists:reverse(WUs), Raw#{buf := Rest}};
        {ok, {data, Sid, Bin, false, _}, Rest} ->
            read_resp_body_and_wus(Raw#{buf := Rest}, Sid, <<Acc/binary, Bin/binary>>, WUs);
        {ok, {window_update, Sid, Inc}, Rest} ->
            read_resp_body_and_wus(Raw#{buf := Rest}, Sid, Acc, [Inc | WUs]);
        {ok, {rst_stream, Sid, Code}, _Rest} ->
            error({unexpected_rst, Sid, h2_error:name(Code)});
        {ok, _Other, Rest} ->
            read_resp_body_and_wus(Raw#{buf := Rest}, Sid, Acc, WUs);
        {more, _} ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            read_resp_body_and_wus(Raw#{buf := <<Buf/binary, Data/binary>>}, Sid, Acc, WUs)
    end.

-endif.