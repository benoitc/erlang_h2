%% @doc Regression tests protecting committed response bodies, pending
%% END_STREAM, and deferred trailers across handler exceptions, blocking and
%% non-blocking send_data, and send_trailers.
-module(h2_committed_response_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

-define(DATA, 0).
-define(HEADERS, 1).
-define(RST_STREAM, 3).
-define(SETTINGS, 4).
-define(WINDOW_UPDATE, 8).

-define(END_STREAM, 16#1).
-define(END_HEADERS, 16#4).
-define(ACK, 16#1).

-define(INTERNAL_ERROR, 2).

committed_response_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"handler crash after zero-credit buffered respond/5 does not corrupt body",
       {timeout, 30, fun crash_after_zero_credit_respond/0}},
      {"handler crash after partial-credit buffered respond/5 does not corrupt body",
       {timeout, 30, fun crash_after_partial_credit_respond/0}},
      {"handler crash before final headers (including after 103, HEAD, zero credit) sends 500",
       {timeout, 30, fun crash_before_final_headers_sends_500/0}},
      {"handler crash after committed 200 headers resets stream with INTERNAL_ERROR and frees slot (spawn & inline)",
       {timeout, 30, fun crash_after_committed_200_headers_no_500_body/0}},
      {"handler crash after pending deferred trailers preserves response and drains cleanly",
       {timeout, 30, fun crash_after_pending_trailers_preserves_response/0}},
      {"handler crash after HEAD/204/304/closed/cancelled does nothing; incomplete CONNECT resets",
       {timeout, 30, fun crash_on_no_content_closed_and_connect/0}},
      {"repeated incomplete handler crashes do not trip MadeYouReset peer-abuse budget",
       {timeout, 30, fun handler_crashes_do_not_burn_reset_budget/0}},
      {"send_data (blocking & non-blocking) and send_trailers after buffered respond/5 rejected",
       {timeout, 30, fun sends_after_buffered_respond_rejected/0}},
      {"send_data and send_trailers after buffered END_STREAM send_data rejected",
       {timeout, 30, fun sends_after_buffered_end_stream_rejected/0}},
      {"pending trailers cannot be replaced or overtaken by later sends",
       {timeout, 30, fun pending_trailers_protected/0}},
      {"valid incremental streaming, HEAD/204/304, and CONNECT tunnel preserved",
       {timeout, 30, fun valid_streaming_no_content_and_connect_preserved/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Handler exception after zero-credit buffered respond/5 (exact repro!)
%% ---------------------------------------------------------------------------

crash_after_zero_credit_respond() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"1">>}], <<"x">>),
        Test ! {responded, Ref, Sid},
        error(handler_boom_zero_credit)
    end,
    with_raw_client(0, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/zero">>, true),
        receive {responded, Ref, Sid} -> ok after 5000 -> error(no_responded) end,
        %% Give run_handler catch block time to run before releasing window.
        timer:sleep(80),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, 1024))),
        {Frames, Raw2} = wait_stream_end(Raw1, Sid),
        Hdrs = [HB || {?HEADERS, _, S, HB} <- Frames, S =:= Sid],
        ?assertEqual(1, length(Hdrs)),
        {ok, Dec, _} = h2_hpack:decode(hd(Hdrs), maps:get(dec, Raw2)),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, Dec)),
        ?assertEqual(<<"1">>, proplists:get_value(<<"content-length">>, Dec)),
        Data = iolist_to_binary([P || {?DATA, _, S, P} <- Frames, S =:= Sid]),
        ?assertEqual(<<"x">>, Data)
    end).

%% ---------------------------------------------------------------------------
%% 2. Handler exception after partial-credit buffered respond/5
%% ---------------------------------------------------------------------------

crash_after_partial_credit_respond() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"10">>}], <<"0123456789">>),
        Test ! {responded, Ref, Sid},
        error(handler_boom_partial_credit)
    end,
    with_raw_client(4, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/partial">>, true),
        receive {responded, Ref, Sid} -> ok after 5000 -> error(no_responded) end,
        timer:sleep(80),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, 1024))),
        {Frames, Raw2} = wait_stream_end(Raw1, Sid),
        Hdrs = [HB || {?HEADERS, _, S, HB} <- Frames, S =:= Sid],
        ?assertEqual(1, length(Hdrs)),
        {ok, Dec, _} = h2_hpack:decode(hd(Hdrs), maps:get(dec, Raw2)),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, Dec)),
        Data = iolist_to_binary([P || {?DATA, _, S, P} <- Frames, S =:= Sid]),
        ?assertEqual(<<"0123456789">>, Data)
    end).

%% ---------------------------------------------------------------------------
%% 3. Handler crash before final headers (or after 103) still sends 500 + body
%% ---------------------------------------------------------------------------

crash_before_final_headers_sends_500() ->
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/after-103">> ->
                ok = h2:send_response(Conn, Sid, 103, [{<<"link">>, <<"</a.css>">>}]),
                error(boom_after_103);
            _ ->
                error(boom_early)
        end
    end,
    with_raw_client(65535, Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/early">>, true),
        {F1, Raw2} = wait_stream_end(Raw1, S1),
        {[H1], Raw3} = decode_all_headers(F1, Raw2),
        ?assertEqual(<<"500">>, proplists:get_value(<<":status">>, H1)),
        ?assertEqual(<<"Internal Server Error">>,
                     iolist_to_binary([P || {?DATA, _, S, P} <- F1, S =:= S1])),

        {S3, Raw4} = send_req(Raw3, <<"GET">>, <<"/after-103">>, true),
        {F3, Raw5} = wait_stream_end(Raw4, S3),
        {[H103, H500], Raw6} = decode_all_headers(F3, Raw5),
        ?assertEqual(<<"103">>, proplists:get_value(<<":status">>, H103)),
        ?assertEqual(<<"500">>, proplists:get_value(<<":status">>, H500)),
        ?assertEqual(<<"Internal Server Error">>,
                     iolist_to_binary([P || {?DATA, _, S, P} <- F3, S =:= S3])),

        %% HEAD crash before headers sends 500 with END_STREAM and no body.
        {S5, Raw7} = send_req(Raw6, <<"HEAD">>, <<"/early-head">>, true),
        {F5, Raw8} = wait_stream_end(Raw7, S5),
        ?assertMatch([{?HEADERS, Fl, S5, _}] when Fl band ?END_STREAM =/= 0, F5),
        {[H500Head], _} = decode_all_headers(F5, Raw8),
        ?assertEqual(<<"500">>, proplists:get_value(<<":status">>, H500Head))
    end),
    %% Zero-credit crash before headers buffers 500 body and drains on WINDOW_UPDATE.
    with_raw_client(0, Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/zero-early">>, true),
        timer:sleep(50),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(S1, 1024))),
        {F1, Raw2} = wait_stream_end(Raw1, S1),
        {[H1], _} = decode_all_headers(F1, Raw2),
        ?assertEqual(<<"500">>, proplists:get_value(<<":status">>, H1)),
        ?assertEqual(<<"Internal Server Error">>,
                     iolist_to_binary([P || {?DATA, _, S, P} <- F1, S =:= S1]))
    end).

%% ---------------------------------------------------------------------------
%% 4. Handler crash after committed 200 headers MUST reset stream with
%%    INTERNAL_ERROR, release concurrency slot (max_concurrent_streams => 1),
%%    keep stream counts exact, and allow immediate follow-up requests in both
%%    spawn and inline modes (under both full and partial window credit).
%% ---------------------------------------------------------------------------

crash_after_committed_200_headers_no_500_body() ->
    lists:foreach(fun({Mode, InitWin}) ->
        Test = self(),
        Ref = make_ref(),
        Handler = fun(Conn, Sid, _M, Path, _H) ->
            case Path of
                <<"/mid">> ->
                    Test ! {srv_conn, Ref, Conn},
                    ok = h2:send_response(Conn, Sid, 200, [{<<"content-length">>, <<"5">>}]),
                    ok = h2:send_data(Conn, Sid, <<"hi">>, false),
                    error(boom_mid_body);
                <<"/ok">> ->
                    ok = h2:respond(Conn, Sid, 200, [], <<"follow-up-ok">>)
            end
        end,
        ServerOpts = #{
            transport => tcp,
            handler => Handler,
            handler_mode => Mode,
            settings => #{max_concurrent_streams => 1}
        },
        with_raw_client_opts(InitWin, ServerOpts, fun(Raw0) ->
            {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/mid">>, true),
            ServerConn = receive {srv_conn, Ref, C} -> C after 5000 -> error(no_srv_conn) end,
            {Frames, RstCode, Raw2} = wait_stream_rst(Raw1, Sid),
            ?assertEqual(?INTERNAL_ERROR, RstCode),
            {[Dec], Raw3} = decode_all_headers(Frames, Raw2),
            ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, Dec)),
            Data = iolist_to_binary([P || {?DATA, _, S, P} <- Frames, S =:= Sid]),
            ExpectedData = case InitWin of
                65535 -> <<"hi">>;
                1     -> <<"h">>
            end,
            ?assertEqual(ExpectedData, Data),
            ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),

            %% Concurrency slot (max_concurrent_streams = 1) must be free now:
            %% a follow-up request on the same connection succeeds immediately.
            {Sid2, Raw4} = send_req(Raw3, <<"GET">>, <<"/ok">>, true),
            case InitWin of
                1 -> ok = raw_send(Raw4, h2_frame:encode(h2_frame:window_update(Sid2, 1024)));
                _ -> ok
            end,
            {Frames2, Raw5} = wait_stream_end(Raw4, Sid2),
            {[Dec2], _} = decode_all_headers(Frames2, Raw5),
            ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, Dec2)),
            ?assertEqual(<<"follow-up-ok">>,
                         iolist_to_binary([P || {?DATA, _, S, P} <- Frames2, S =:= Sid2])),
            ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
        end)
    end, [{spawn, 65535}, {inline, 65535}, {spawn, 1}, {inline, 1}]).

%% ---------------------------------------------------------------------------
%% 4b. Handler crash after pending deferred trailers preserves the response
%% ---------------------------------------------------------------------------

crash_after_pending_trailers_preserves_response() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        Test ! {srv_conn, Ref, Conn},
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, <<"body">>, false),
        ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
        error(boom_after_trailers)
    end,
    with_raw_client(0, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/tr">>, true),
        ServerConn = receive {srv_conn, Ref, C} -> C after 5000 -> error(no_srv_conn) end,
        timer:sleep(80),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, 1024))),
        {Frames, Raw2} = wait_stream_end(Raw1, Sid),
        ?assertMatch([{?HEADERS, _, Sid, _},
                      {?DATA, DFlags, Sid, <<"body">>},
                      {?HEADERS, TFlags, Sid, _}]
                     when (DFlags band ?END_STREAM =:= 0) andalso
                          (TFlags band ?END_STREAM =/= 0),
                     Frames),
        {[HResp, HTr], _} = decode_all_headers(Frames, Raw2),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, HResp)),
        ?assertEqual([{<<"grpc-status">>, <<"0">>}], HTr),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

%% ---------------------------------------------------------------------------
%% 4c. Crash after HEAD/204/304/cancelled is a clean no-op; incomplete CONNECT
%%     resets with INTERNAL_ERROR and frees the slot
%% ---------------------------------------------------------------------------

crash_on_no_content_closed_and_connect() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, Method, Path, _H) ->
        Test ! {srv_conn, Ref, Conn},
        case {Method, Path} of
            {<<"HEAD">>, _} ->
                ok = h2:send_response(Conn, Sid, 200, [{<<"content-length">>, <<"4">>}]),
                error(boom_head_done);
            {_, <<"/204">>} ->
                ok = h2:send_response(Conn, Sid, 204, []),
                error(boom_204_done);
            {_, <<"/304">>} ->
                ok = h2:send_response(Conn, Sid, 304, []),
                error(boom_304_done);
            {_, <<"/cancelled">>} ->
                ok = h2:cancel(Conn, Sid, cancel),
                error(boom_after_cancel);
            {<<"CONNECT">>, _} ->
                ok = h2:send_response(Conn, Sid, 200, []),
                error(boom_incomplete_connect);
            {_, <<"/ok">>} ->
                ok = h2:respond(Conn, Sid, 200, [], <<"ok">>)
        end
    end,
    ServerOpts = #{
        transport => tcp,
        handler => Handler,
        settings => #{max_concurrent_streams => 1}
    },
    with_raw_client_opts(65535, ServerOpts, fun(Raw0) ->
        %% HEAD / 204 / 304: complete on HEADERS, crash does not send RST_STREAM.
        {S1, Raw1} = send_req(Raw0, <<"HEAD">>, <<"/h">>, true),
        ServerConn = receive {srv_conn, Ref, C} -> C after 5000 -> error(no_srv_conn) end,
        {F1, Raw2} = wait_stream_end(Raw1, S1),
        ?assertMatch([{?HEADERS, Fl, S1, _}] when Fl band ?END_STREAM =/= 0, F1),

        {S3, Raw3} = send_req(Raw2, <<"GET">>, <<"/204">>, true),
        {F3, Raw4} = wait_stream_end(Raw3, S3),
        ?assertMatch([{?HEADERS, Fl, S3, _}] when Fl band ?END_STREAM =/= 0, F3),

        {S5, Raw5} = send_req(Raw4, <<"GET">>, <<"/304">>, true),
        {F5, Raw6} = wait_stream_end(Raw5, S5),
        ?assertMatch([{?HEADERS, Fl, S5, _}] when Fl band ?END_STREAM =/= 0, F5),

        %% Already cancelled: single RST(CANCEL = 8), no second RST(INTERNAL_ERROR).
        {S7, Raw7} = send_req(Raw6, <<"GET">>, <<"/cancelled">>, true),
        {[], 8, Raw8} = wait_stream_rst(Raw7, S7),

        %% Incomplete CONNECT 200 tunnel: reset with INTERNAL_ERROR, frees slot.
        {S9, Raw9} = send_connect(Raw8),
        {F9, ?INTERNAL_ERROR, Raw10} = wait_stream_rst(Raw9, S9),
        ?assertMatch([{?HEADERS, _, S9, _}], F9),

        %% Follow-up request still succeeds on max_concurrent_streams = 1.
        {S11, Raw11} = send_req(Raw10, <<"GET">>, <<"/ok">>, true),
        {F11, _} = wait_stream_end(Raw11, S11),
        ?assertEqual(<<"ok">>, iolist_to_binary([P || {?DATA, _, S, P} <- F11, S =:= S11])),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

%% ---------------------------------------------------------------------------
%% 4d. 110 incomplete handler crashes (> 100/s MadeYouReset cap) must NOT count
%%     against the peer-abuse reset budget or tear down the connection
%% ---------------------------------------------------------------------------

handler_crashes_do_not_burn_reset_budget() ->
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/crash">> ->
                ok = h2:send_response(Conn, Sid, 200, []),
                error(handler_fault);
            <<"/ok">> ->
                ok = h2:respond(Conn, Sid, 200, [], <<"still-alive">>)
        end
    end,
    ServerOpts = #{
        transport => tcp,
        handler => Handler,
        handler_mode => inline,
        settings => #{max_concurrent_streams => 1}
    },
    with_raw_client_opts(65535, ServerOpts, fun(Raw0) ->
        RawN = lists:foldl(fun(_, Raw) ->
            {Sid, R1} = send_req(Raw, <<"GET">>, <<"/crash">>, true),
            {_Frames, ?INTERNAL_ERROR, R2} = wait_stream_rst(R1, Sid),
            R2
        end, Raw0, lists:seq(1, 110)),
        {LastSid, RawLast} = send_req(RawN, <<"GET">>, <<"/ok">>, true),
        {Frames, _} = wait_stream_end(RawLast, LastSid),
        ?assertEqual(<<"still-alive">>,
                     iolist_to_binary([P || {?DATA, _, S, P} <- Frames, S =:= LastSid]))
    end).

%% ---------------------------------------------------------------------------
%% 5. send_data (non-blocking + blocking) & send_trailers after buffered respond
%% ---------------------------------------------------------------------------

sends_after_buffered_respond_rejected() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"1">>}], <<"x">>),
        R1 = h2:send_data(Conn, Sid, <<"y">>, false),
        R2 = h2:send_data(Conn, Sid, <<"z">>, true),
        R3 = h2:send_data(Conn, Sid, <<"w">>, false, #{block => 1000}),
        R4 = h2:send_data(Conn, Sid, <<"v">>, true, #{block => 1000}),
        R5 = h2:send_trailers(Conn, Sid, [{<<"x-t">>, <<"1">>}]),
        Test ! {results, Ref, Sid, {R1, R2, R3, R4, R5}}
    end,
    with_raw_client(0, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/after-resp">>, true),
        Res = receive {results, Ref, Sid, R} -> R after 5000 -> error(no_results) end,
        ?assertEqual({{error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state}}, Res),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, 1024))),
        {Frames, _Raw2} = wait_stream_end(Raw1, Sid),
        DataFrames = [F || {?DATA, _, S, _} = F <- Frames, S =:= Sid],
        ?assertMatch([{?DATA, Flags, Sid, <<"x">>}] when Flags band ?END_STREAM =/= 0,
                     DataFrames),
        ?assertEqual(1, length([F || {?HEADERS, _, S, _} = F <- Frames, S =:= Sid]))
    end).

%% ---------------------------------------------------------------------------
%% 6. send_data and send_trailers after buffered END_STREAM send_data rejected
%% ---------------------------------------------------------------------------

sends_after_buffered_end_stream_rejected() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, <<"a">>, false),
        ok = h2:send_data(Conn, Sid, <<"b">>, true),
        R1 = h2:send_data(Conn, Sid, <<"c">>, false),
        R2 = h2:send_data(Conn, Sid, <<"d">>, true),
        R3 = h2:send_data(Conn, Sid, <<"e">>, false, #{block => 1000}),
        R4 = h2:send_trailers(Conn, Sid, [{<<"x-t">>, <<"1">>}]),
        Test ! {results, Ref, Sid, {R1, R2, R3, R4}}
    end,
    with_raw_client(0, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/after-end">>, true),
        Res = receive {results, Ref, Sid, R} -> R after 5000 -> error(no_results) end,
        ?assertEqual({{error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state}}, Res),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, 1024))),
        {Frames, _Raw2} = wait_stream_end(Raw1, Sid),
        Data = iolist_to_binary([P || {?DATA, _, S, P} <- Frames, S =:= Sid]),
        ?assertEqual(<<"ab">>, Data),
        ?assertEqual(1, length([F || {?HEADERS, _, S, _} = F <- Frames, S =:= Sid]))
    end).

%% ---------------------------------------------------------------------------
%% 7. Pending deferred trailers cannot be replaced or overtaken by later sends
%% ---------------------------------------------------------------------------

pending_trailers_protected() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, <<"body">>, false),
        ok = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"0">>}]),
        R1 = h2:send_data(Conn, Sid, <<"extra">>, false),
        R2 = h2:send_data(Conn, Sid, <<"extra">>, true),
        R3 = h2:send_data(Conn, Sid, <<"extra">>, false, #{block => 1000}),
        R4 = h2:send_trailers(Conn, Sid, [{<<"grpc-status">>, <<"2">>}]),
        Test ! {results, Ref, Sid, {R1, R2, R3, R4}}
    end,
    with_raw_client(0, Handler, fun(Raw0) ->
        {Sid, Raw1} = send_req(Raw0, <<"GET">>, <<"/trailers">>, true),
        Res = receive {results, Ref, Sid, R} -> R after 5000 -> error(no_results) end,
        ?assertEqual({{error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state},
                      {error, invalid_stream_state}}, Res),
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(Sid, 1024))),
        {Frames, Raw2} = wait_stream_end(Raw1, Sid),
        ?assertMatch([{?HEADERS, _, Sid, _},
                      {?DATA, DFlags, Sid, <<"body">>},
                      {?HEADERS, TFlags, Sid, _}]
                     when (DFlags band ?END_STREAM =:= 0) andalso
                          (TFlags band ?END_STREAM =/= 0),
                     Frames),
        {[RespHdrs, TrHdrs], _} = decode_all_headers(Frames, Raw2),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, RespHdrs)),
        ?assertEqual([{<<"grpc-status">>, <<"0">>}], TrHdrs)
    end).

%% ---------------------------------------------------------------------------
%% 8. Valid incremental streaming, HEAD/204/304, and CONNECT tunnel preserved
%% ---------------------------------------------------------------------------

valid_streaming_no_content_and_connect_preserved() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, Method, Path, _H) ->
        case {Method, Path} of
            {<<"CONNECT">>, _} ->
                ok = h2:send_response(Conn, Sid, 200, []),
                ok = h2:send_data(Conn, Sid, <<"t1">>, false),
                ok = h2:send_data(Conn, Sid, <<"t2">>, false),
                ok = h2:send_data(Conn, Sid, <<"t3">>, true),
                AfterEnd = h2:send_data(Conn, Sid, <<"t4">>, false),
                Test ! {connect_res, Ref, Sid, AfterEnd};
            {<<"HEAD">>, _} ->
                ok = h2:send_response(Conn, Sid, 200, [{<<"content-length">>, <<"9">>}]),
                ok = h2:send_data(Conn, Sid, <<"dropped">>, true),
                ok = h2:send_trailers(Conn, Sid, [{<<"x-t">>, <<"1">>}]),
                Test ! {no_content_ok, Ref, Sid};
            {_, <<"/204">>} ->
                ok = h2:respond(Conn, Sid, 204, [], <<"dropped">>),
                ok = h2:send_data(Conn, Sid, <<"more">>, true),
                Test ! {no_content_ok, Ref, Sid};
            {_, <<"/304">>} ->
                ok = h2:send_response(Conn, Sid, 304, []),
                ok = h2:send_data(Conn, Sid, <<"dropped">>, true),
                Test ! {no_content_ok, Ref, Sid};
            _ ->
                ok = h2:send_response(Conn, Sid, 200, []),
                ok = h2:send_data(Conn, Sid, <<"p1">>, false),
                ok = h2:send_data(Conn, Sid, <<"p2">>, false),
                ok = h2:send_data(Conn, Sid, <<"p3">>, true),
                Test ! {stream_ok, Ref, Sid}
        end
    end,
    with_raw_client(0, Handler, fun(Raw0) ->
        %% Incremental streaming across buffered zero-window chunks.
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/inc">>, true),
        receive {stream_ok, Ref, S1} -> ok after 5000 -> error(no_stream) end,
        ok = raw_send(Raw1, h2_frame:encode(h2_frame:window_update(S1, 1024))),
        {F1, Raw2} = wait_stream_end(Raw1, S1),
        ?assertEqual(<<"p1p2p3">>, iolist_to_binary([P || {?DATA, _, S, P} <- F1, S =:= S1])),

        %% HEAD, 204, 304 still end on HEADERS and drop later data/trailers.
        {S3, Raw3} = send_req(Raw2, <<"HEAD">>, <<"/h">>, true),
        receive {no_content_ok, Ref, S3} -> ok after 5000 -> error(no_head) end,
        {F3, Raw4} = wait_stream_end(Raw3, S3),
        ?assertMatch([{?HEADERS, Fl, S3, _}] when Fl band ?END_STREAM =/= 0, F3),

        {S5, Raw5} = send_req(Raw4, <<"GET">>, <<"/204">>, true),
        receive {no_content_ok, Ref, S5} -> ok after 5000 -> error(no_204) end,
        {F5, Raw6} = wait_stream_end(Raw5, S5),
        ?assertMatch([{?HEADERS, Fl, S5, _}] when Fl band ?END_STREAM =/= 0, F5),

        {S7, Raw7} = send_req(Raw6, <<"GET">>, <<"/304">>, true),
        receive {no_content_ok, Ref, S7} -> ok after 5000 -> error(no_304) end,
        {F7, Raw8} = wait_stream_end(Raw7, S7),
        ?assertMatch([{?HEADERS, Fl, S7, _}] when Fl band ?END_STREAM =/= 0, F7),

        %% CONNECT tunnel streams chunks and rejects sends after buffered END_STREAM.
        {S9, Raw9} = send_connect(Raw8),
        AfterEnd = receive {connect_res, Ref, S9, R} -> R after 5000 -> error(no_connect) end,
        ?assertEqual({error, invalid_stream_state}, AfterEnd),
        ok = raw_send(Raw9, h2_frame:encode(h2_frame:window_update(S9, 1024))),
        {F9, _Raw10} = wait_stream_end(Raw9, S9),
        ?assertEqual(<<"t1t2t3">>, iolist_to_binary([P || {?DATA, _, S, P} <- F9, S =:= S9]))
    end).

%% ---------------------------------------------------------------------------
%% Wire helpers
%% ---------------------------------------------------------------------------

with_raw_client(InitialWindow, Handler, Fun) ->
    with_raw_client_opts(InitialWindow, #{transport => tcp, handler => Handler}, Fun).

with_raw_client_opts(InitialWindow, ServerOpts, Fun) ->
    {ok, Server} = h2:start_server(0, ServerOpts),
    Port = h2:server_port(Server),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw}, {nodelay, true}], 5000),
    try
        ClientSettings = [{4, InitialWindow}],
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings(ClientSettings))]),
        Raw0 = handshake_client(#{sock => Sock, buf => <<>>, next => 1,
                                  enc => h2_hpack:new_context(),
                                  dec => h2_hpack:new_context()}),
        Fun(Raw0)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server)
    end.

handshake_client(Raw) ->
    {Frame, Raw1} = next_frame(Raw, 3000),
    case Frame of
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =:= 0 ->
            ok = raw_send(Raw1, h2_frame:encode(h2_frame:settings_ack())),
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
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

send_connect(#{sock := Sock, enc := Enc, next := Sid} = Raw) ->
    Hdrs = [{<<":method">>, <<"CONNECT">>},
            {<<":authority">>, <<"target.example:443">>}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, false))),
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

raw_send(#{sock := Sock}, IoData) ->
    gen_tcp:send(Sock, IoData).

wait_stream_end(Raw, Sid) ->
    wait_stream_end(Raw, Sid, []).

wait_stream_end(Raw, Sid, Acc) ->
    {Frame, Raw1} = next_frame(Raw, 5000),
    case Frame of
        {T, Flags, Sid, _} when T =:= ?HEADERS; T =:= ?DATA ->
            Acc1 = [Frame | Acc],
            case Flags band ?END_STREAM =/= 0 of
                true  -> {lists:reverse(Acc1), Raw1};
                false -> wait_stream_end(Raw1, Sid, Acc1)
            end;
        {?RST_STREAM, _, Sid, <<Code:32>>} ->
            error({unexpected_rst, Sid, Code});
        _ ->
            wait_stream_end(Raw1, Sid, Acc)
    end.

wait_stream_rst(Raw, Sid) ->
    wait_stream_rst(Raw, Sid, []).

wait_stream_rst(Raw, Sid, Acc) ->
    {Frame, Raw1} = next_frame(Raw, 5000),
    case Frame of
        {?RST_STREAM, _, Sid, <<Code:32>>} ->
            {lists:reverse(Acc), Code, Raw1};
        {T, _, Sid, _} when T =:= ?HEADERS; T =:= ?DATA ->
            wait_stream_rst(Raw1, Sid, [Frame | Acc]);
        _ ->
            wait_stream_rst(Raw1, Sid, Acc)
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
