%% @doc Frames that were already on their way when we sent RST_STREAM.
%%
%% RFC 9113 §5.1: an endpoint that sends RST_STREAM on a stream "could receive
%% any type of frame", because the peer sent them before it saw the reset, and
%% "MUST minimally process and then discard" them. For DATA, minimal
%% processing is counting the payload against the connection window (§6.9).
%% The reset is not repeated: §5.4.2 says an endpoint SHOULD NOT send more than
%% one RST_STREAM for a stream.
%%
%% How much can be in flight is bounded by the stream window the peer was
%% given, since a closed stream gets no WINDOW_UPDATE. DATA past that bound, or
%% on a stream the peer had already ended, is still answered with
%% RST_STREAM(STREAM_CLOSED) and counted against the MadeYouReset budget, so a
%% peer that really floods is still dropped.
%%
%% Every case drives a raw peer over gen_tcp and asserts the exact frames.
-module(h2_reset_in_flight_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

-define(DATA, 0).
-define(HEADERS, 1).
-define(RST_STREAM, 3).
-define(PING, 6).
-define(GOAWAY, 7).
-define(WINDOW_UPDATE, 8).

-define(FLAG_ACK, 16#1).
-define(END_STREAM, 16#1).

-define(NO_ERROR, 0).
-define(INTERNAL_ERROR, 2).
-define(STREAM_CLOSED, 5).
-define(ENHANCE_YOUR_CALM, 11).

in_flight_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"server: DATA in flight after h2:cancel is discarded, not reset again",
       {timeout, 30, fun server_data_after_cancel/0}},
      {"server: it is still discarded once the stream record is evicted",
       {timeout, 60, fun server_data_after_eviction/0}},
      {"server: DATA past the stream window is reset and counted",
       {timeout, 30, fun server_data_past_window/0}},
      {"server: DATA after the request ended is reset and counted",
       {timeout, 30, fun server_data_after_request_end/0}},
      {"server: DATA after the peer's own reset is still a stream error",
       {timeout, 30, fun server_data_after_peer_reset/0}},
      {"server: DATA in flight after a 413 for max_body_size is discarded",
       {timeout, 30, fun server_data_after_too_large/0}},
      {"server: DATA in flight after handler crash reset is discarded",
       {timeout, 30, fun server_data_after_handler_crash_reset/0}},
      {"server: DATA after declared max_body_size with END_STREAM is reset",
       {timeout, 30, fun server_data_after_declared_too_large_end_stream/0}},
      {"server: in-flight HEADERS after h2:cancel are bounded then reset",
       {timeout, 30, fun server_headers_after_cancel_bounded/0}},
      {"client: DATA in flight after h2:cancel is discarded, not reset again",
       {timeout, 30, fun client_data_after_cancel/0}},
      {"client: in-flight response HEADERS and DATA after h2:cancel keep HPACK in sync",
       {timeout, 30, fun client_headers_and_data_after_cancel/0}}]}.

%% ---------------------------------------------------------------------------
%% Server: raw client
%% ---------------------------------------------------------------------------

%% The server answers before it reads the body, then cancels the stream with
%% NO_ERROR (RFC 9113 §8.1), as a server refusing an upload does. 400 frames
%% of 100 bytes are within the stream window, take the connection window past
%% its refill point, and are more than the 100 resets per second a connection
%% allows.
server_data_after_cancel() ->
    with_raw_client(#{}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/refuse">>, false),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        ok = send(Raw2, [data(Sid, 100) || _ <- lists:seq(1, 400)]),
        {Back, Raw3} = ping_round_trip(Raw2),
        ?assertEqual([], frames_of_type(Back, ?RST_STREAM)),
        ?assertEqual([], frames_of_type(Back, ?GOAWAY)),
        %% The payload still counts against the connection window (§6.9), so
        %% the server refills it...
        ?assertMatch([_ | _], [F || {?WINDOW_UPDATE, _, 0, _} = F <- Back]),
        %% ...and a closed stream gets no WINDOW_UPDATE.
        ?assertEqual([], [F || {?WINDOW_UPDATE, _, S, _} = F <- Back, S =:= Sid]),
        %% The connection is still good for another request.
        assert_serves(Raw3)
    end).

%% The record of a closed stream is dropped after 100 later closes; its close
%% reason is kept for 10,000. The allowance has to outlive the record.
server_data_after_eviction() ->
    with_raw_client(#{}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/refuse">>, false),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        Raw3 = lists:foldl(fun(_, R) -> serve_one(R) end, Raw2, lists:seq(1, 150)),
        ok = send(Raw3, [data(Sid, 100) || _ <- lists:seq(1, 300)]),
        {Back, Raw4} = ping_round_trip(Raw3),
        ?assertEqual([], frames_of_type(Back, ?RST_STREAM)),
        ?assertEqual([], frames_of_type(Back, ?GOAWAY)),
        assert_serves(Raw4)
    end).

%% A stream window of 1000 bytes is all the peer may have in flight. Sending
%% the window and then 200 one-byte frames makes the server reset each of them,
%% and the per-second budget ends the connection.
server_data_past_window() ->
    with_raw_client(#{settings => #{initial_window_size => 1000}}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/refuse">>, false),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        ok = send(Raw2, [data(Sid, 100) || _ <- lists:seq(1, 10)]),
        {Within, Raw3} = ping_round_trip(Raw2),
        ?assertEqual([], frames_of_type(Within, ?RST_STREAM)),
        ok = send(Raw3, [data(Sid, 1) || _ <- lists:seq(1, 202)]),
        {Back, _} = read_frames(Raw3, fun({T, _, _, _}) -> T =:= ?GOAWAY end, 10000),
        ?assertMatch([_ | _], [F || {?RST_STREAM, _, S, <<?STREAM_CLOSED:32>>} = F <- Back,
                                    S =:= Sid]),
        ?assertMatch({?GOAWAY, _, 0, <<_:32, ?ENHANCE_YOUR_CALM:32, _/binary>>},
                     lists:last([none | Back]))
    end).

%% The request had already ended, so the peer may not send DATA on it, and
%% nothing sent before our reset can be in flight.
server_data_after_request_end() ->
    with_raw_client(#{}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/refuse-open">>, true),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        ok = send(Raw2, data(Sid, 100)),
        {Back, _} = read_frames(Raw2, fun({T, _, _, _}) -> T =:= ?RST_STREAM end, 5000),
        ?assertMatch({?RST_STREAM, _, Sid, <<?STREAM_CLOSED:32>>},
                     lists:last([none | Back]))
    end).

%% RFC 9113 §5.1: DATA after the peer's RST_STREAM is a stream error.
server_data_after_peer_reset() ->
    with_raw_client(#{}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/quiet">>, false),
        ok = send(Raw1, [h2_frame:encode(h2_frame:rst_stream(Sid, cancel)),
                         data(Sid, 100)]),
        {Back, _} = read_frames(Raw1, fun({T, _, _, _}) -> T =:= ?RST_STREAM end, 5000),
        ?assertMatch({?RST_STREAM, _, Sid, <<?STREAM_CLOSED:32>>},
                     lists:last([none | Back]))
    end).

%% A body over max_body_size is answered 413 and reset with NO_ERROR. The rest
%% of the body can already be on its way.
server_data_after_too_large() ->
    with_raw_client(#{max_body_size => 1000}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/quiet">>, false),
        ok = send(Raw1, [data(Sid, 400) || _ <- lists:seq(1, 3)]),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        ok = send(Raw2, [data(Sid, 10) || _ <- lists:seq(1, 300)]),
        {Back, _} = ping_round_trip(Raw2),
        ?assertEqual([], frames_of_type(Back, ?RST_STREAM)),
        ?assertEqual([], frames_of_type(Back, ?GOAWAY))
    end).

%% When a server handler crashes after sending incomplete final headers on an
%% open upload stream, handler_crash_reset emits RST_STREAM(INTERNAL_ERROR).
%% Client DATA still in flight within the stream window MUST be discarded
%% without extra RST_STREAM frames or ENHANCE_YOUR_CALM.
server_data_after_handler_crash_reset() ->
    with_raw_client(#{}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/crash-mid">>, false),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?INTERNAL_ERROR}, Reset),
        ok = send(Raw2, [data(Sid, 100) || _ <- lists:seq(1, 400)]),
        {Back, Raw3} = ping_round_trip(Raw2),
        ?assertEqual([], frames_of_type(Back, ?RST_STREAM)),
        ?assertEqual([], frames_of_type(Back, ?GOAWAY)),
        ?assertMatch([_ | _], [F || {?WINDOW_UPDATE, _, 0, _} = F <- Back]),
        assert_serves(Raw3)
    end).

%% A request that declared Content-Length > max_body_size AND set END_STREAM
%% already ended the client's side, so subsequent DATA is NOT legitimately in
%% flight and MUST receive RST_STREAM(STREAM_CLOSED).
server_data_after_declared_too_large_end_stream() ->
    with_raw_client(#{max_body_size => 1000}, fun(Raw0) ->
        Headers = request_headers(<<"POST">>, <<"/quiet">>)
                  ++ [{<<"content-length">>, <<"5000">>}],
        {Sid, Raw1} = open(Raw0, Headers, true),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        ok = send(Raw2, data(Sid, 100)),
        {Back, _} = read_frames(Raw2, fun({T, _, _, _}) -> T =:= ?RST_STREAM end, 5000),
        ?assertMatch({?RST_STREAM, _, Sid, <<?STREAM_CLOSED:32>>},
                     lists:last([none | Back]))
    end).

%% RFC 9113 §5.1 / §5.4.2: a bounded number of in-flight HEADERS frames
%% (e.g. trailers) after our RST_STREAM are HPACK-decoded and discarded without
%% a second RST_STREAM, while flooding beyond the bound still triggers
%% RST_STREAM(STREAM_CLOSED) and GOAWAY(ENHANCE_YOUR_CALM).
server_headers_after_cancel_bounded() ->
    with_raw_client(#{}, fun(Raw0) ->
        {Sid, Raw1} = post(Raw0, <<"/refuse">>, false),
        {Reset, Raw2} = wire_reset(Raw1, Sid),
        ?assertEqual({rst, ?NO_ERROR}, Reset),
        %% First in-flight HEADERS (END_STREAM=false) is decoded & discarded.
        {Blk1, Enc1} = h2_hpack:encode([{<<"x-inflight-1">>, <<"val1">>}],
                                       maps:get(enc, Raw2)),
        ok = send(Raw2, h2_frame:encode(h2_frame:headers(Sid, Blk1, false))),
        {Within, Raw3} = ping_round_trip(Raw2#{enc := Enc1}),
        ?assertEqual([], frames_of_type(Within, ?RST_STREAM)),
        %% Second in-flight HEADERS (END_STREAM=true) is also decoded & discarded,
        %% and closes the remaining allowance.
        {Blk2, Enc2} = h2_hpack:encode([{<<"x-inflight-2">>, <<"val2">>}], Enc1),
        ok = send(Raw3, h2_frame:encode(h2_frame:headers(Sid, Blk2, true))),
        {Within2, Raw4} = ping_round_trip(Raw3#{enc := Enc2}),
        ?assertEqual([], frames_of_type(Within2, ?RST_STREAM)),
        %% Connection still serves and HPACK dynamic table stayed in sync.
        Raw4a = serve_one(Raw4),
        %% Now open another cancelled stream and flood 205 HEADERS frames:
        %% past the 2-frame cap, the server resets and drops the connection.
        {Sid2, Raw5} = post(Raw4a, <<"/refuse">>, false),
        {Reset2, Raw6} = wire_reset(Raw5, Sid2),
        ?assertEqual({rst, ?NO_ERROR}, Reset2),
        {FloodFrames, _EncFinal} = lists:mapfoldl(fun(_, E) ->
            {B, E1} = h2_hpack:encode([{<<"x-flood">>, <<"1">>}], E),
            {h2_frame:encode(h2_frame:headers(Sid2, B, false)), E1}
        end, maps:get(enc, Raw6), lists:seq(1, 205)),
        ok = send(Raw6, FloodFrames),
        {Back, _} = read_frames(Raw6, fun({T, _, _, _}) -> T =:= ?GOAWAY end, 10000),
        ?assertMatch([_ | _], [F || {?RST_STREAM, _, S, <<?STREAM_CLOSED:32>>} = F <- Back,
                                    S =:= Sid2]),
        ?assertMatch({?GOAWAY, _, 0, <<_:32, ?ENHANCE_YOUR_CALM:32, _/binary>>},
                     lists:last([none | Back]))
    end).

%% ---------------------------------------------------------------------------
%% Client: raw server
%% ---------------------------------------------------------------------------

%% The client cancels a download while the server still has DATA on the way.
client_data_after_cancel() ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {packet, raw},
                                  {reuseaddr, true}]),
    {ok, Port} = inet:port(LS),
    Test = self(),
    Peer = spawn_link(fun() -> raw_server(LS, Test) end),
    {ok, Conn} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Conn),
        {ok, Sid} = h2:request(Conn, <<"GET">>, <<"/">>, [{<<"host">>, <<"x">>}]),
        receive {peer, Peer, response_sent} -> ok
        after 5000 -> error(no_response_sent)
        end,
        ok = h2:cancel(Conn, Sid, cancel),
        receive {peer, Peer, {frames, Back}} ->
            %% The reset the cancel sent was read before the DATA went out.
            ?assertEqual([], frames_of_type(Back, ?RST_STREAM)),
            ?assertEqual([], frames_of_type(Back, ?GOAWAY))
        after 10000 -> error(no_frames_reported)
        end
    after
        try h2:close(Conn) catch _:_ -> ok end,
        unlink(Peer),
        exit(Peer, kill),
        gen_tcp:close(LS),
        flush()
    end.

%% Answers the first request with a 200 that does not end, waits for the
%% client's RST_STREAM, then sends 400 DATA frames "already in flight" and a
%% PING. Reports every frame the client sent up to the PING's answer.
raw_server(LS, Test) ->
    {ok, S} = gen_tcp:accept(LS, 5000),
    {ok, ?PREFACE} = gen_tcp:recv(S, byte_size(?PREFACE), 5000),
    ok = gen_tcp:send(S, [h2_frame:encode(h2_frame:settings([])),
                          h2_frame:encode(h2_frame:settings_ack())]),
    Raw = #{sock => S, buf => <<>>},
    {Frames, Raw1} = read_frames(Raw, fun({T, _, _, _}) -> T =:= ?HEADERS end, 5000),
    {?HEADERS, _, Sid, _} = lists:last(Frames),
    {Block, _} = h2_hpack:encode([{<<":status">>, <<"200">>}],
                                 h2_hpack:new_context()),
    ok = gen_tcp:send(S, h2_frame:encode(h2_frame:headers(Sid, Block, false))),
    Test ! {peer, self(), response_sent},
    {_, Raw2} = read_frames(Raw1, fun({T, _, _, _}) -> T =:= ?RST_STREAM end, 5000),
    ok = gen_tcp:send(S, [data(Sid, 100) || _ <- lists:seq(1, 400)]),
    {Back, _} = ping_round_trip(Raw2),
    Test ! {peer, self(), {frames, Back}},
    receive stop -> ok after 5000 -> ok end,
    gen_tcp:close(S).

%% The client cancels a request before the server's in-flight response HEADERS
%% (which updates the HPACK dynamic table), DATA, and trailing HEADERS arrive.
%% RFC 9113 §5.1 / §4.3: client MUST decode the discarded HEADERS to keep HPACK
%% synchronized, discard the DATA, emit no duplicate RST_STREAM, and decode a
%% follow-up response referencing the dynamic-table entry from stream 1.
client_headers_and_data_after_cancel() ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {packet, raw},
                                  {reuseaddr, true}]),
    {ok, Port} = inet:port(LS),
    Test = self(),
    Peer = spawn_link(fun() -> raw_server_headers_in_flight(LS, Test) end),
    {ok, Conn} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Conn),
        {ok, Sid1} = h2:request(Conn, <<"GET">>, <<"/slow">>, [{<<"host">>, <<"x">>}]),
        receive {peer, Peer, req1_seen} -> ok after 5000 -> error(no_req1) end,
        %% Cancel BEFORE server sends response HEADERS + DATA + trailers.
        ok = h2:cancel(Conn, Sid1, cancel),
        receive {peer, Peer, {frames, Back}} ->
            ?assertEqual([], frames_of_type(Back, ?RST_STREAM)),
            ?assertEqual([], frames_of_type(Back, ?GOAWAY))
        after 10000 -> error(no_frames)
        end,
        %% Second request proves HPACK stayed synchronized across the discarded
        %% stream-1 HEADERS (server references dynamic entry inserted on Sid1).
        {ok, Sid3} = h2:request(Conn, <<"GET">>, <<"/ok">>, [{<<"host">>, <<"x">>}]),
        {200, Hdrs3} = receive
            {h2, Conn, {response, Sid3, Status, H}} -> {Status, H}
        after 5000 -> error(no_resp3)
        end,
        ?assertEqual(<<"dyn-from-cancelled-stream">>,
                     proplists:get_value(<<"x-dyn-sync">>, Hdrs3))
    after
        try h2:close(Conn) catch _:_ -> ok end,
        unlink(Peer),
        exit(Peer, kill),
        gen_tcp:close(LS),
        flush()
    end.

raw_server_headers_in_flight(LS, Test) ->
    {ok, S} = gen_tcp:accept(LS, 5000),
    {ok, ?PREFACE} = gen_tcp:recv(S, byte_size(?PREFACE), 5000),
    ok = gen_tcp:send(S, [h2_frame:encode(h2_frame:settings([])),
                          h2_frame:encode(h2_frame:settings_ack())]),
    Raw = #{sock => S, buf => <<>>},
    {Frames1, Raw1} = read_frames(Raw, fun({T, _, _, _}) -> T =:= ?HEADERS end, 5000),
    {?HEADERS, _, Sid1, _} = lists:last(Frames1),
    Test ! {peer, self(), req1_seen},
    %% Wait for client's RST_STREAM(CANCEL), then send the response HEADERS +
    %% DATA + trailers that were "already in flight".
    {_, Raw2} = read_frames(Raw1, fun({T, _, _, _}) -> T =:= ?RST_STREAM end, 5000),
    Enc0 = h2_hpack:new_context(),
    DynHdr = {<<"x-dyn-sync">>, <<"dyn-from-cancelled-stream">>},
    {RespBlk1, Enc1} = h2_hpack:encode([{<<":status">>, <<"200">>}, DynHdr], Enc0),
    {TrlBlk1, Enc2} = h2_hpack:encode([{<<"x-trailer">>, <<"done">>}], Enc1),
    ok = gen_tcp:send(S, [h2_frame:encode(h2_frame:headers(Sid1, RespBlk1, false)),
                          [data(Sid1, 100) || _ <- lists:seq(1, 200)],
                          h2_frame:encode(h2_frame:headers(Sid1, TrlBlk1, true))]),
    {Back, Raw3} = ping_round_trip(Raw2),
    Test ! {peer, self(), {frames, Back}},
    %% Answer stream 3 referencing DynHdr from Enc2 (indexed dynamic-table ref).
    {Frames3, _Raw4} = read_frames(Raw3, fun({T, _, _, _}) -> T =:= ?HEADERS end, 5000),
    {?HEADERS, _, Sid3, _} = lists:last(Frames3),
    {RespBlk3, _Enc3} = h2_hpack:encode([{<<":status">>, <<"200">>}, DynHdr], Enc2),
    ok = gen_tcp:send(S, h2_frame:encode(h2_frame:headers(Sid3, RespBlk3, true))),
    receive stop -> ok after 5000 -> ok end,
    gen_tcp:close(S).

%% ---------------------------------------------------------------------------
%% Helpers
%% ---------------------------------------------------------------------------

%% The handler answers by path:
%%   /refuse       405 with a body, then h2:cancel with NO_ERROR
%%   /refuse-open  405 that does not end, then h2:cancel with NO_ERROR
%%   /done    200 with an empty body
%%   /quiet   nothing
with_raw_client(Opts, Fun) ->
    Handler = fun(Conn, Sid, _Method, Path, _Headers) ->
        case Path of
            <<"/refuse">> ->
                ok = h2:respond(Conn, Sid, 405, [], <<"refused">>),
                ok = h2:cancel(Conn, Sid, no_error);
            <<"/refuse-open">> ->
                ok = h2:send_response(Conn, Sid, 405, []),
                ok = h2:cancel(Conn, Sid, no_error);
            <<"/crash-mid">> ->
                ok = h2:send_response(Conn, Sid, 200, []),
                error(simulated_handler_crash);
            <<"/done">> ->
                ok = h2:respond(Conn, Sid, 200, [], <<>>);
            <<"/quiet">> ->
                ok
        end
    end,
    {ok, Ref} = h2:start_server(0, Opts#{transport => tcp, handler => Handler}),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", h2:server_port(Ref),
                                 [binary, {active, false}, {packet, raw}], 5000),
    ok = gen_tcp:send(Sock, [?PREFACE,
                             h2_frame:encode(h2_frame:settings([])),
                             h2_frame:encode(h2_frame:settings_ack())]),
    Raw = #{sock => Sock, buf => <<>>, next => 1, enc => h2_hpack:new_context()},
    try
        Fun(Raw)
    after
        _ = gen_tcp:close(Sock),
        h2:stop_server(Ref),
        flush()
    end.

request_headers(Method, Path) ->
    [{<<":method">>, Method}, {<<":scheme">>, <<"http">>},
     {<<":path">>, Path}, {<<":authority">>, <<"x">>}].

post(Raw, Path, EndStream) ->
    open(Raw, request_headers(<<"POST">>, Path), EndStream).

open(#{next := Sid, enc := Enc, sock := Sock} = Raw, Headers, EndStream) ->
    {Block, Enc1} = h2_hpack:encode(Headers, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, EndStream))),
    {Sid, Raw#{next := Sid + 2, enc := Enc1}}.

%% A complete request, answered and closed, to push older streams out of the
%% connection's stream table.
serve_one(Raw0) ->
    {Sid, Raw1} = open(Raw0, request_headers(<<"GET">>, <<"/done">>), true),
    {Back, Raw2} = read_frames(Raw1, ends(Sid), 5000),
    ?assertMatch([_ | _], [F || {_, _, S, _} = F <- Back, S =:= Sid]),
    Raw2.

%% A request that is answered shows the connection is still serving.
assert_serves(Raw0) ->
    {Sid, Raw1} = open(Raw0, request_headers(<<"GET">>, <<"/done">>), true),
    {Back, _} = read_frames(Raw1, ends(Sid), 5000),
    ?assertMatch({?HEADERS, _, Sid, _}, hd(Back ++ [none])),
    ?assertMatch({_, F, Sid, _} when F band ?END_STREAM =:= ?END_STREAM,
                 lists:last([none | Back])).

%% True for the frame that ends the response on Sid.
ends(Sid) ->
    fun({T, F, S, _}) ->
        S =:= Sid andalso (T =:= ?HEADERS orelse T =:= ?DATA)
            andalso F band ?END_STREAM =:= ?END_STREAM
    end.

data(Sid, Size) ->
    h2_frame:encode(h2_frame:data(Sid, binary:copy(<<"x">>, Size), false)).

send(#{sock := Sock}, IoData) -> gen_tcp:send(Sock, IoData).

%% Everything the peer sends until it answers a PING sent now. Frames that
%% arrived earlier are in the result too.
ping_round_trip(#{sock := Sock} = Raw) ->
    Opaque = <<"inflight">>,
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:ping(Opaque))),
    read_frames(Raw, fun({T, F, _, P}) ->
        T =:= ?PING andalso F band ?FLAG_ACK =:= ?FLAG_ACK andalso P =:= Opaque
    end, 10000).

frames_of_type(Frames, Type) ->
    [F || {T, _, _, _} = F <- Frames, T =:= Type].

%% The RST_STREAM the peer sent on Sid.
wire_reset(Raw, Sid) ->
    {Frames, Raw1} = read_frames(Raw, fun({T, _, S, _}) ->
        T =:= ?RST_STREAM andalso S =:= Sid
    end, 5000),
    case lists:last([none | Frames]) of
        {?RST_STREAM, _, Sid, <<Code:32>>} -> {{rst, Code}, Raw1};
        _ -> {no_reset, Raw1}
    end.

%% Read frames until Stop(Frame) is true (that frame included) or Ms elapse.
read_frames(Raw, Stop, Ms) ->
    read_frames(Raw, Stop, erlang:monotonic_time(millisecond) + Ms, []).

read_frames(#{buf := Buf, sock := Sock} = Raw, Stop, Deadline, Acc) ->
    case Buf of
        <<Len:24, Type:8, Flags:8, _:1, Sid:31, Payload:Len/binary, Rest/binary>> ->
            Frame = {Type, Flags, Sid, Payload},
            Raw1 = Raw#{buf := Rest},
            case Stop(Frame) of
                true  -> {lists:reverse([Frame | Acc]), Raw1};
                false -> read_frames(Raw1, Stop, Deadline, [Frame | Acc])
            end;
        _ ->
            T = Deadline - erlang:monotonic_time(millisecond),
            case T > 0 andalso gen_tcp:recv(Sock, 0, T) of
                {ok, Data} ->
                    read_frames(Raw#{buf := <<Buf/binary, Data/binary>>},
                                Stop, Deadline, Acc);
                _ ->
                    {lists:reverse(Acc), Raw}
            end
    end.

flush() ->
    receive _ -> flush() after 0 -> ok end.

-endif.
