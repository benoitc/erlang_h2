%% @doc Regression tests preventing duplicate final responses on a stream
%% (Issue 5, RFC 9110 §15.2 / RFC 9113 §8.1).
%%
%% Verifies:
%%   * A partially buffered respond/5 rejects a second respond/5 or
%%     send_response/4 with `{error, final_response_sent}' without overwriting
%%     pending body bytes, emitting a second header block, or mutating HPACK
%%     context / windows / stream state.
%%   * After send_response/4 sends a final (>= 200) status, neither
%%     send_response/4 nor respond/5 can send another final (or interim)
%%     response on that stream.
%%   * Valid 1xx informational responses before a final respond/5 or
%%     send_response/4, CONNECT 200 tunnels (rejecting a second final), and
%%     HEAD / 204 / 304 no-content responses keep their existing semantics.
-module(h2_duplicate_response_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(WINDOW, 65535).

duplicate_response_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"partially buffered respond/5 rejects duplicate respond/5 and send_response/4",
       {timeout, 30, fun duplicate_while_partially_buffered/0}},
      {"granular send_response/4 rejects duplicate final send_response/4 and respond/5",
       {timeout, 30, fun duplicate_after_granular_send_response/0}},
      {"valid interim, CONNECT tunnel, and HEAD/204/304 behavior preserved",
       {timeout, 30, fun valid_interim_connect_and_no_content_preserved/0}}]}.

duplicate_while_partially_buffered() ->
    Test = self(),
    Ref = make_ref(),
    Body = crypto:strong_rand_bytes(100 * 1024),
    DupTag = {<<"x-rejected-dup">>, <<"must-not-enter-hpack-dynamic-table">>},
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/big">> ->
                ok = h2:respond(Conn, Sid, 200, [{<<"x-orig">>, <<"yes">>}], Body),
                R1 = h2:respond(Conn, Sid, 200, [DupTag], <<"overwritten">>),
                R2 = h2:send_response(Conn, Sid, 500, [DupTag]),
                R3 = h2:send_response(Conn, Sid, 103, []),
                Test ! {dup_results, Ref, Conn, Sid, {R1, R2, R3}};
            <<"/check">> ->
                %% Reuse DupTag on a later stream: if the rejected calls had
                %% mutated the HPACK encoder, the peer's decoder would fail.
                ok = h2:respond(Conn, Sid, 200, [DupTag], <<"after">>),
                Test ! {after_done, Ref, Sid}
        end
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/big">>, true),
        {ServerConn, S1, {R1, R2, R3}} =
            receive {dup_results, Ref, C, S1, Res} -> {C, S1, Res}
            after 5000 -> error(no_dup_results) end,
        ?assertEqual({error, final_response_sent}, R1),
        ?assertEqual({error, final_response_sent}, R2),
        ?assertEqual({error, final_response_sent}, R3),

        %% Drain initial 65,535 B, reopen windows, and verify entire original
        %% 100 KiB body arrives intact with exactly ONE HEADERS frame on S1.
        {P1, H1Frames, Raw2} = read_stream_data_and_headers(Raw1, S1, ?WINDOW),
        ?assertEqual(?WINDOW, byte_size(P1)),
        ?assertEqual(1, length(H1Frames)),
        ok = raw_send(Raw2, [
            h2_frame:encode(h2_frame:window_update(S1, ?WINDOW)),
            h2_frame:encode(h2_frame:window_update(0, ?WINDOW))
        ]),
        {P2, H1More, Raw3} = read_stream_to_end_with_headers(Raw2, S1),
        ?assertEqual([], H1More),
        ?assertEqual(Body, <<P1/binary, P2/binary>>),

        %% Follow-up stream verifies HPACK table stayed synchronized.
        {S3, Raw4} = send_req(Raw3, <<"GET">>, <<"/check">>, true),
        receive {after_done, Ref, S3} -> ok after 5000 -> error(no_after) end,
        {Got3, H3Frames, _Raw5} = read_stream_to_end_with_headers(Raw4, S3),
        ?assertEqual(<<"after">>, Got3),
        ?assertEqual(1, length(H3Frames)),
        %% Decode both header blocks in order with one HPACK context.
        Dec0 = h2_hpack:new_context(),
        {ok, DecH1, Dec1} = h2_hpack:decode(hd(H1Frames), Dec0),
        {ok, DecH3, _Dec2} = h2_hpack:decode(hd(H3Frames), Dec1),
        ?assertEqual(<<"yes">>, proplists:get_value(<<"x-orig">>, DecH1)),
        ?assertEqual(<<"must-not-enter-hpack-dynamic-table">>,
                     proplists:get_value(<<"x-rejected-dup">>, DecH3)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

duplicate_after_granular_send_response() ->
    Test = self(),
    Ref = make_ref(),
    DupTag = {<<"x-dup-granular">>, <<"never-encoded">>},
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/s1">> ->
                ok = h2:send_response(Conn, Sid, 103, [{<<"link">>, <<"</x>">>}]),
                ok = h2:send_response(Conn, Sid, 200, [{<<"x-ok">>, <<"1">>}]),
                R1 = h2:send_response(Conn, Sid, 200, [DupTag]),
                R2 = h2:send_response(Conn, Sid, 404, [DupTag]),
                R3 = h2:send_response(Conn, Sid, 103, []),
                R4 = h2:respond(Conn, Sid, 200, [DupTag], <<"nope">>),
                ok = h2:send_data(Conn, Sid, <<"real-body">>, true),
                Test ! {s1_res, Ref, Conn, {R1, R2, R3, R4}};
            <<"/s3">> ->
                ok = h2:respond(Conn, Sid, 200, [DupTag], <<"ok3">>),
                Test ! {s3_done, Ref}
        end
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/s1">>, true),
        {ServerConn, {R1, R2, R3, R4}} =
            receive {s1_res, Ref, C, Res} -> {C, Res}
            after 5000 -> error(no_s1_res) end,
        ?assertEqual({error, final_response_sent}, R1),
        ?assertEqual({error, final_response_sent}, R2),
        ?assertEqual({error, final_response_sent}, R3),
        ?assertEqual({error, final_response_sent}, R4),
        {Got1, H1Blocks, Raw2} = read_stream_to_end_with_headers(Raw1, S1),
        ?assertEqual(<<"real-body">>, Got1),
        %% Exactly 2 HEADERS frames on S1: 103 and 200 (zero duplicates).
        ?assertEqual(2, length(H1Blocks)),

        {S3, Raw3} = send_req(Raw2, <<"GET">>, <<"/s3">>, true),
        receive {s3_done, Ref} -> ok after 5000 -> error(no_s3) end,
        {Got3, H3Blocks, _Raw4} = read_stream_to_end_with_headers(Raw3, S3),
        ?assertEqual(<<"ok3">>, Got3),
        Dec0 = h2_hpack:new_context(),
        {ok, H103, Dec1} = h2_hpack:decode(lists:nth(1, H1Blocks), Dec0),
        {ok, H200, Dec2} = h2_hpack:decode(lists:nth(2, H1Blocks), Dec1),
        {ok, H3, _Dec3} = h2_hpack:decode(hd(H3Blocks), Dec2),
        ?assertEqual(<<"103">>, proplists:get_value(<<":status">>, H103)),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H200)),
        ?assertEqual(<<"never-encoded">>, proplists:get_value(<<"x-dup-granular">>, H3)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    end).

valid_interim_connect_and_no_content_preserved() ->
    Test = self(),
    Ref = make_ref(),
    Handler = fun(Conn, Sid, Method, Path, _H) ->
        case {Method, Path} of
            {<<"GET">>, <<"/interim-then-respond">>} ->
                ok = h2:send_response(Conn, Sid, 103, []),
                ok = h2:respond(Conn, Sid, 200, [], <<"ok">>),
                Test ! {done, Ref, interim};
            {<<"CONNECT">>, _} ->
                ok = h2:send_response(Conn, Sid, 200, []),
                R1 = h2:send_response(Conn, Sid, 200, []),
                R2 = h2:respond(Conn, Sid, 200, [], <<"bad">>),
                ok = h2:send_data(Conn, Sid, <<"tunnel-bytes">>, true),
                Test ! {done, Ref, connect, {R1, R2}};
            {<<"HEAD">>, _} ->
                ok = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"10">>}], <<"ignored">>),
                R = h2:send_response(Conn, Sid, 200, []),
                Test ! {done, Ref, head, R};
            {<<"GET">>, <<"/204">>} ->
                ok = h2:respond(Conn, Sid, 204, [], <<"ignored">>),
                R = h2:send_response(Conn, Sid, 200, []),
                Test ! {done, Ref, s204, R};
            {<<"GET">>, <<"/304">>} ->
                ok = h2:respond(Conn, Sid, 304, [], <<"ignored">>),
                R = h2:send_response(Conn, Sid, 200, []),
                Test ! {done, Ref, s304, R}
        end
    end,
    with_raw_client(Handler, fun(Raw0) ->
        {S1, Raw1} = send_req(Raw0, <<"GET">>, <<"/interim-then-respond">>, true),
        receive {done, Ref, interim} -> ok after 5000 -> error(no_interim) end,
        {B1, H1, Raw2} = read_stream_to_end_with_headers(Raw1, S1),
        ?assertEqual(<<"ok">>, B1),
        ?assertEqual(2, length(H1)),

        {S3, Raw3} = send_connect(Raw2),
        {CR1, CR2} = receive {done, Ref, connect, CR} -> CR after 5000 -> error(no_connect) end,
        ?assertEqual({error, final_response_sent}, CR1),
        ?assertEqual({error, final_response_sent}, CR2),
        {B3, H3, Raw4} = read_stream_to_end_with_headers(Raw3, S3),
        ?assertEqual(<<"tunnel-bytes">>, B3),
        ?assertEqual(1, length(H3)),

        {_S5, Raw5} = send_req(Raw4, <<"HEAD">>, <<"/h">>, true),
        ?assertEqual({error, invalid_stream_state},
                     receive {done, Ref, head, RH} -> RH after 5000 -> error(no_head) end),
        {_S7, Raw6} = send_req(Raw5, <<"GET">>, <<"/204">>, true),
        ?assertEqual({error, invalid_stream_state},
                     receive {done, Ref, s204, R204} -> R204 after 5000 -> error(no_204) end),
        {_S9, _Raw7} = send_req(Raw6, <<"GET">>, <<"/304">>, true),
        ?assertEqual({error, invalid_stream_state},
                     receive {done, Ref, s304, R304} -> R304 after 5000 -> error(no_304) end)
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
            {<<":authority">>, <<"127.0.0.1:443">>}],
    {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, false))),
    {Sid, Raw#{enc := Enc1, next := Sid + 2}}.

raw_send(#{sock := Sock}, IoData) ->
    gen_tcp:send(Sock, IoData).

read_stream_data_and_headers(Raw, Sid, Need) ->
    read_sdh_loop(Raw, Sid, Need, <<>>, []).

read_sdh_loop(Raw, _Sid, Need, DataAcc, HAcc) when byte_size(DataAcc) >= Need ->
    {DataAcc, lists:reverse(HAcc), Raw};
read_sdh_loop(#{sock := Sock, buf := Buf} = Raw, Sid, Need, DataAcc, HAcc) ->
    case h2_frame:decode(Buf) of
        {ok, {headers, Sid, Block, _, _}, Rest} ->
            read_sdh_loop(Raw#{buf := Rest}, Sid, Need, DataAcc, [Block | HAcc]);
        {ok, {data, Sid, Bin, _, _}, Rest} ->
            read_sdh_loop(Raw#{buf := Rest}, Sid, Need, <<DataAcc/binary, Bin/binary>>, HAcc);
        {ok, _Other, Rest} ->
            read_sdh_loop(Raw#{buf := Rest}, Sid, Need, DataAcc, HAcc);
        {more, _} ->
            {ok, More} = gen_tcp:recv(Sock, 0, 5000),
            read_sdh_loop(Raw#{buf := <<Buf/binary, More/binary>>}, Sid, Need, DataAcc, HAcc)
    end.

read_stream_to_end_with_headers(Raw, Sid) ->
    read_end_loop(Raw, Sid, <<>>, []).

read_end_loop(#{sock := Sock, buf := Buf} = Raw, Sid, DataAcc, HAcc) ->
    case h2_frame:decode(Buf) of
        {ok, {headers, Sid, Block, true, _}, Rest} ->
            {DataAcc, lists:reverse([Block | HAcc]), Raw#{buf := Rest}};
        {ok, {headers, Sid, Block, false, _}, Rest} ->
            read_end_loop(Raw#{buf := Rest}, Sid, DataAcc, [Block | HAcc]);
        {ok, {data, Sid, Bin, true, _}, Rest} ->
            {<<DataAcc/binary, Bin/binary>>, lists:reverse(HAcc), Raw#{buf := Rest}};
        {ok, {data, Sid, Bin, false, _}, Rest} ->
            read_end_loop(Raw#{buf := Rest}, Sid, <<DataAcc/binary, Bin/binary>>, HAcc);
        {ok, _Other, Rest} ->
            read_end_loop(Raw#{buf := Rest}, Sid, DataAcc, HAcc);
        {more, _} ->
            {ok, More} = gen_tcp:recv(Sock, 0, 5000),
            read_end_loop(Raw#{buf := <<Buf/binary, More/binary>>}, Sid, DataAcc, HAcc)
    end.

-endif.