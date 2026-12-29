%% @doc Regression tests for RFC 7541 §4.2 and §6.3 encoder Dynamic Table Size
%% Updates (issue #57).
%%
%% When a peer changes SETTINGS_HEADER_TABLE_SIZE (including Cloudflare
%% advertising 0, or a peer raising it above 4096, or sending multiple changes
%% before the next header block), the HPACK encoder MUST signal the change at
%% the start of the next encoded header block.
-module(h2_hpack_table_size_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

-define(DATA, 0).
-define(HEADERS, 1).
-define(SETTINGS, 4).
-define(CONTINUATION, 9).

-define(FLAG_END_STREAM, 16#1).
-define(FLAG_ACK, 16#1).
-define(FLAG_END_HEADERS, 16#4).

-define(SETTINGS_HEADER_TABLE_SIZE, 16#1).

hpack_table_size_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"unit: reducing table size to 0 emits 0x20 once and avoids indexing",
       fun unit_reduce_to_zero/0},
      {"unit: reducing table size to non-zero emits size update and stays in sync",
       fun unit_reduce_to_nonzero/0},
      {"unit: increasing table size emits size update so decoder grows in sync",
       fun unit_increase_keeps_decoder_in_sync/0},
      {"unit: multiple size changes before next block follow RFC 7541 §4.2",
       fun unit_multiple_changes_rfc7541/0},
      {"unit: unchanged table size and decoded updates emit no encoder update",
       fun unit_unchanged_and_decode_no_spurious_update/0},
      {"client: emits 0x20 after server SETTINGS_HEADER_TABLE_SIZE=0 (Cloudflare repro)",
       {timeout, 30, fun client_emits_0x20_on_server_table_size_0/0}},
      {"client+server: h2 client talks to h2 server with header_table_size=0",
       {timeout, 30, fun h2_client_to_h2_server_table_size_0/0}},
      {"server: emits 0x20 after client SETTINGS_HEADER_TABLE_SIZE=0 (respond & granular)",
       {timeout, 30, fun server_emits_0x20_on_client_table_size_0/0}},
      {"client: emits min then final size updates across two SETTINGS frames",
       {timeout, 30, fun client_emits_min_and_final_across_two_settings/0}},
      {"server: respond/5 CONTINUATION fallback preserves pending 0x20 update",
       {timeout, 30, fun server_respond_fallback_preserves_size_update/0}}]}.

%% ---------------------------------------------------------------------------
%% Unit HPACK tests (RFC 7541 §4.2 & §6.3)
%% ---------------------------------------------------------------------------

unit_reduce_to_zero() ->
    Headers = [
        {<<":method">>, <<"GET">>},
        {<<":scheme">>, <<"https">>},
        {<<":path">>, <<"/">>},
        {<<":authority">>, <<"example.com">>},
        {<<"x-custom">>, <<"val">>}
    ],
    Enc0 = h2_hpack:new_context(),
    Enc1 = h2_hpack:set_max_table_size(0, Enc0),
    {Block1, Enc2} = h2_hpack:encode(Headers, Enc1),
    %% First byte MUST be 0x20 (Dynamic Table Size Update to 0).
    ?assertMatch(<<16#20, _/binary>>, Block1),
    %% Strict decoder enforcing RFC 7541 §4.2 accepts it.
    StrictDec0 = h2_hpack:set_peer_max_table_size(0, h2_hpack:new_context()),
    ?assertEqual({ok, Headers}, decode_headers_only(Block1, StrictDec0)),
    {ok, Headers, StrictDec1} = h2_hpack:decode(Block1, StrictDec0),

    %% Second encode MUST NOT repeat 0x20.
    {Block2, _Enc3} = h2_hpack:encode(Headers, Enc2),
    ?assertNotMatch(<<16#20, _/binary>>, Block2),
    ?assertMatch({ok, Headers, _}, h2_hpack:decode(Block2, StrictDec1)).

unit_reduce_to_nonzero() ->
    Enc0 = h2_hpack:new_context(),
    Dec0 = h2_hpack:new_context(),
    Big1 = [{<<"x-one">>, binary:copy(<<"a">>, 200)}],
    Big2 = [{<<"x-two">>, binary:copy(<<"b">>, 200)}],
    {B1, Enc1} = h2_hpack:encode(Big1, Enc0),
    {ok, Big1, Dec1} = h2_hpack:decode(B1, Dec0),
    {B2, Enc2} = h2_hpack:encode(Big2, Enc1),
    {ok, Big2, Dec2} = h2_hpack:decode(B2, Dec1),

    %% Shrink to 128 bytes (evicts both 237-byte entries).
    Enc3 = h2_hpack:set_max_table_size(128, Enc2),
    Dec3 = h2_hpack:set_peer_max_table_size(128, Dec2),
    Small = [{<<"x-k">>, <<"v">>}],
    {B3, Enc4} = h2_hpack:encode(Small, Enc3),
    %% 128 with 5-bit prefix + 001 mask: 0x3f, 128-31=97 (0x61).
    ?assertMatch(<<16#3f, 16#61, _/binary>>, B3),
    {ok, Small, Dec4} = h2_hpack:decode(B3, Dec3),

    %% Re-encoding Big1 must still decode cleanly (not reference evicted index).
    {B4, _Enc5} = h2_hpack:encode(Big1, Enc4),
    ?assertNotMatch(<<16#3f, 16#61, _/binary>>, B4),
    ?assertMatch({ok, Big1, _}, h2_hpack:decode(B4, Dec4)).

unit_increase_keeps_decoder_in_sync() ->
    %% Peer raises SETTINGS_HEADER_TABLE_SIZE from 4096 to 8192.
    %% Per RFC 7541 §4.2, decoder's effective table max remains 4096 until
    %% the encoder sends a Dynamic Table Size Update to 8192.
    Enc0 = h2_hpack:set_max_table_size(8192, h2_hpack:new_context()),
    Dec0 = h2_hpack:set_peer_max_table_size(8192, h2_hpack:new_context()),

    %% Insert > 4096 bytes of unique headers (12 * ~440 = ~5280 bytes).
    Batch = [{<<"x-h-", (integer_to_binary(I))/binary>>,
              binary:copy(<<($a + (I rem 26))>>, 400)}
             || I <- lists:seq(1, 12)],
    {B1, Enc1} = h2_hpack:encode(Batch, Enc0),
    %% Must begin with size update to 8192 (001 + 5-bit prefix 8192).
    ExpectedUpd = encode_size_update(8192),
    UpdLen = byte_size(ExpectedUpd),
    ?assertMatch(<<ExpectedUpd:UpdLen/binary, _/binary>>, B1),
    {ok, Batch, Dec1} = h2_hpack:decode(B1, Dec0),

    %% Re-encode the very first header (which would have been evicted if the
    %% decoder were still capped at 4096).
    First = [hd(Batch)],
    {B2, _Enc2} = h2_hpack:encode(First, Enc1),
    %% Should be indexed (1 byte) and decode identically.
    ?assertEqual(1, byte_size(B2)),
    ?assertMatch({ok, First, _}, h2_hpack:decode(B2, Dec1)).

unit_multiple_changes_rfc7541() ->
    Get = [{<<":method">>, <<"GET">>}],

    %% 1) 4096 -> 0 -> 2048: MUST emit 0 then 2048.
    C1 = h2_hpack:set_max_table_size(2048,
            h2_hpack:set_max_table_size(0, h2_hpack:new_context())),
    {B1, _} = h2_hpack:encode(Get, C1),
    ?assertEqual(<<(encode_size_update(0))/binary,
                   (encode_size_update(2048))/binary, 16#82>>, B1),

    %% 2) 4096 -> 512 -> 4096 (decrease then restore): MUST still emit 512 then 4096.
    C2 = h2_hpack:set_max_table_size(4096,
            h2_hpack:set_max_table_size(512, h2_hpack:new_context())),
    {B2, _} = h2_hpack:encode(Get, C2),
    ?assertEqual(<<(encode_size_update(512))/binary,
                   (encode_size_update(4096))/binary, 16#82>>, B2),

    %% 3) 4096 -> 2048 -> 512 (two decreases): emits single update 512.
    C3 = h2_hpack:set_max_table_size(512,
            h2_hpack:set_max_table_size(2048, h2_hpack:new_context())),
    {B3, _} = h2_hpack:encode(Get, C3),
    ?assertEqual(<<(encode_size_update(512))/binary, 16#82>>, B3),

    %% 4) 4096 -> 8192 -> 16384 (two increases): emits single update 16384.
    C4 = h2_hpack:set_max_table_size(16384,
            h2_hpack:set_max_table_size(8192, h2_hpack:new_context())),
    {B4, _} = h2_hpack:encode(Get, C4),
    ?assertEqual(<<(encode_size_update(16384))/binary, 16#82>>, B4),

    %% 5) 4096 -> 8192 -> 4096 (grow then revert without encoding): emits nothing.
    C5 = h2_hpack:set_max_table_size(4096,
            h2_hpack:set_max_table_size(8192, h2_hpack:new_context())),
    {B5, _} = h2_hpack:encode(Get, C5),
    ?assertEqual(<<16#82>>, B5),

    %% 6) 4096 -> 8192 -> 1024 -> 4096: emits 1024 then 4096.
    C6 = h2_hpack:set_max_table_size(4096,
            h2_hpack:set_max_table_size(1024,
                h2_hpack:set_max_table_size(8192, h2_hpack:new_context()))),
    {B6, _} = h2_hpack:encode(Get, C6),
    ?assertEqual(<<(encode_size_update(1024))/binary,
                   (encode_size_update(4096))/binary, 16#82>>, B6).

unit_unchanged_and_decode_no_spurious_update() ->
    Get = [{<<":method">>, <<"GET">>}],
    %% Unchanged size (4096 -> 4096): no size update emitted.
    C1 = h2_hpack:set_max_table_size(4096, h2_hpack:new_context()),
    {B1, _} = h2_hpack:encode(Get, C1),
    ?assertEqual(<<16#82>>, B1),

    %% Decoding a peer's size update must not schedule an outbound encoder update.
    {ok, Get, Dec1} = h2_hpack:decode(<<16#20, 16#82>>, h2_hpack:new_context()),
    {B2, _} = h2_hpack:encode(Get, Dec1),
    ?assertEqual(<<16#82>>, B2).

%% ---------------------------------------------------------------------------
%% End-to-end HTTP/2 wire tests
%% ---------------------------------------------------------------------------

%% Exact Cloudflare scenario from #57: server advertises SETTINGS_HEADER_TABLE_SIZE=0,
%% client ACKs SETTINGS, then sends two requests. First request's HEADERS block
%% MUST start with 0x20 and decode cleanly with a strict decoder; second MUST NOT
%% repeat 0x20.
client_emits_0x20_on_server_table_size_0() ->
    with_raw_server([{?SETTINGS_HEADER_TABLE_SIZE, 0}], fun(Conn, Peer) ->
        {ok, S1} = h2:request(Conn, <<"GET">>, <<"/cf-1">>,
                              [{<<"host">>, <<"example.com">>},
                               {<<"x-trace">>, <<"one">>}]),
        {ok, B1} = peer_read_header_block(Peer, S1),
        ?assertMatch(<<16#20, _/binary>>, B1),
        Dec0 = h2_hpack:set_peer_max_table_size(0, h2_hpack:new_context()),
        {ok, H1, Dec1} = h2_hpack:decode(B1, Dec0),
        ?assertEqual(<<"/cf-1">>, proplists:get_value(<<":path">>, H1)),
        ?assertEqual(<<"one">>, proplists:get_value(<<"x-trace">>, H1)),

        {ok, S3} = h2:request(Conn, <<"GET">>, <<"/cf-2">>,
                              [{<<"host">>, <<"example.com">>},
                               {<<"x-trace">>, <<"two">>}]),
        {ok, B3} = peer_read_header_block(Peer, S3),
        ?assertNotMatch(<<16#20, _/binary>>, B3),
        {ok, H3, _Dec2} = h2_hpack:decode(B3, Dec1),
        ?assertEqual(<<"/cf-2">>, proplists:get_value(<<":path">>, H3)),
        ?assertEqual(<<"two">>, proplists:get_value(<<"x-trace">>, H3))
    end).

%% An h2 server with settings => #{header_table_size => 0} enforces RFC 7541 §4.2
%% on its own decoder. An h2 client connecting to it MUST succeed without
%% COMPRESSION_ERROR.
h2_client_to_h2_server_table_size_0() ->
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        ok = h2:respond(Conn, Sid, 200, [{<<"x-echo-path">>, Path}], Path)
    end,
    {ok, Srv} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler,
        settings => #{header_table_size => 0}
    }),
    Port = h2:server_port(Srv),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% Wait briefly for peer SETTINGS (table_size=0) to be processed.
        wait_peer_table_size(Client, 0, 5000),
        lists:foreach(fun(Path) ->
            {ok, Sid} = h2:request(Client, <<"GET">>, Path,
                                   [{<<"host">>, <<"127.0.0.1">>},
                                    {<<"x-req">>, Path}]),
            {200, Body} = collect_response(Client, Sid),
            ?assertEqual(Path, Body)
        end, [<<"/one">>, <<"/two">>, <<"/three">>])
    after
        try h2:close(Client) catch _:_ -> ok end,
        ok = h2:stop_server(Srv),
        flush()
    end.

%% Server side: raw client advertises SETTINGS_HEADER_TABLE_SIZE=0; server
%% answers via respond/5 (first) and send_response/4 + send_data/4 (second).
server_emits_0x20_on_client_table_size_0() ->
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        case Path of
            <<"/fast">> ->
                ok = h2:respond(Conn, Sid, 200, [{<<"x-srv">>, <<"fast">>}], <<"ok1">>);
            <<"/granular">> ->
                ok = h2:send_response(Conn, Sid, 200, [{<<"x-srv">>, <<"gran">>}]),
                ok = h2:send_data(Conn, Sid, <<"ok2">>, true)
        end
    end,
    with_raw_client(Handler, [{?SETTINGS_HEADER_TABLE_SIZE, 0}], fun(Raw0) ->
        {S1, Raw1} = client_send_get(Raw0, <<"/fast">>),
        {B1, Raw2} = client_read_header_block(Raw1, S1),
        ?assertMatch(<<16#20, _/binary>>, B1),
        Dec0 = h2_hpack:set_peer_max_table_size(0, h2_hpack:new_context()),
        {ok, H1, Dec1} = h2_hpack:decode(B1, Dec0),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H1)),
        ?assertEqual(<<"fast">>, proplists:get_value(<<"x-srv">>, H1)),

        {S3, Raw3} = client_send_get(Raw2, <<"/granular">>),
        {B3, _Raw4} = client_read_header_block(Raw3, S3),
        ?assertNotMatch(<<16#20, _/binary>>, B3),
        {ok, H3, _Dec2} = h2_hpack:decode(B3, Dec1),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H3)),
        ?assertEqual(<<"gran">>, proplists:get_value(<<"x-srv">>, H3))
    end).

%% Raw server sends two SETTINGS frames changing header_table_size (0 then 1024)
%% after an initial request; client's next request MUST start with 0 then 1024.
client_emits_min_and_final_across_two_settings() ->
    with_raw_server([], fun(Conn, Peer) ->
        {ok, S1} = h2:request(Conn, <<"GET">>, <<"/init">>,
                              [{<<"host">>, <<"example.com">>},
                               {<<"x-seed">>, <<"populated-dynamic-entry">>}]),
        {ok, B1} = peer_read_header_block(Peer, S1),
        {ok, _, Dec1} = h2_hpack:decode(B1, h2_hpack:new_context()),

        %% Server shrinks to 0, then raises to 1024 before client's next request.
        ok = peer_send_settings_and_wait_ack(Peer, [{?SETTINGS_HEADER_TABLE_SIZE, 0}]),
        ok = peer_send_settings_and_wait_ack(Peer, [{?SETTINGS_HEADER_TABLE_SIZE, 1024}]),

        {ok, S3} = h2:request(Conn, <<"GET">>, <<"/after">>,
                              [{<<"host">>, <<"example.com">>},
                               {<<"x-seed">>, <<"populated-dynamic-entry">>}]),
        {ok, B3} = peer_read_header_block(Peer, S3),
        ExpectedPrefix = <<(encode_size_update(0))/binary,
                           (encode_size_update(1024))/binary>>,
        PrefixLen = byte_size(ExpectedPrefix),
        ?assertMatch(<<ExpectedPrefix:PrefixLen/binary, _/binary>>, B3),
        Dec2 = h2_hpack:set_peer_max_table_size(1024,
                   h2_hpack:set_peer_max_table_size(0, Dec1)),
        {ok, H3, _} = h2_hpack:decode(B3, Dec2),
        ?assertEqual(<<"/after">>, proplists:get_value(<<":path">>, H3))
    end).

%% Server respond/5 whose encoded headers exceed MaxFrameSize falls back to
%% send_response/4 + send_data/4 (CONTINUATION). Dropping the speculative
%% encode_context in stage_respond must preserve the pending 0x20 size update
%% for the fallback send_response/4.
server_respond_fallback_preserves_size_update() ->
    BigHeaders = [{<<"x-pad-", (integer_to_binary(I))/binary>>,
                   binary:copy(<<"z">>, 400)}
                  || I <- lists:seq(1, 50)],
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:respond(Conn, Sid, 200, BigHeaders, <<"body">>)
    end,
    with_raw_client(Handler, [{?SETTINGS_HEADER_TABLE_SIZE, 0}], fun(Raw0) ->
        {S1, Raw1} = client_send_get(Raw0, <<"/big-hdrs">>),
        {B1, _Raw2} = client_read_header_block(Raw1, S1),
        ?assertMatch(<<16#20, _/binary>>, B1),
        Dec0 = h2_hpack:set_peer_max_table_size(0, h2_hpack:new_context()),
        {ok, H1, _} = h2_hpack:decode(B1, Dec0),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, H1))
    end).

%% ---------------------------------------------------------------------------
%% Helpers
%% ---------------------------------------------------------------------------

encode_size_update(Size) ->
    %% RFC 7541 §6.3: 001 prefix + 5-bit integer.
    <<0:3, Low:5, Rest/binary>> = h2_hpack:encode_integer(Size, 5),
    <<2#001:3, Low:5, Rest/binary>>.

decode_headers_only(Bin, Ctx) ->
    case h2_hpack:decode(Bin, Ctx) of
        {ok, H, _} -> {ok, H};
        Err -> Err
    end.

wait_peer_table_size(Conn, Expected, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_peer_table_size_loop(Conn, Expected, Deadline).

wait_peer_table_size_loop(Conn, Expected, Deadline) ->
    case maps:get(header_table_size, h2:get_peer_settings(Conn), undefined) of
        Expected -> ok;
        _ ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true -> error({peer_table_size_timeout, Expected});
                false -> timer:sleep(10), wait_peer_table_size_loop(Conn, Expected, Deadline)
            end
    end.

collect_response(Conn, Sid) ->
    collect_response(Conn, Sid, undefined, <<>>).

collect_response(Conn, Sid, Status, Acc) ->
    receive
        {h2, Conn, {response, Sid, S, _H}} ->
            collect_response(Conn, Sid, S, Acc);
        {h2, Conn, {data, Sid, D, true}} ->
            {Status, <<Acc/binary, D/binary>>};
        {h2, Conn, {data, Sid, D, false}} ->
            collect_response(Conn, Sid, Status, <<Acc/binary, D/binary>>);
        {h2, Conn, {goaway, _, Code}} ->
            error({unexpected_goaway, Code});
        {h2, Conn, {stream_reset, Sid, Code}} ->
            error({unexpected_reset, Code})
    after 5000 ->
        error(response_timeout)
    end.

with_raw_server(ServerSettings, Fun) ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {packet, raw},
                                  {reuseaddr, true}]),
    {ok, Port} = inet:port(LS),
    Parent = self(),
    Peer = spawn_link(fun() ->
        {ok, Sock} = gen_tcp:accept(LS, 5000),
        {ok, ?PREFACE} = gen_tcp:recv(Sock, byte_size(?PREFACE), 5000),
        ok = gen_tcp:send(Sock, [h2_frame:encode(h2_frame:settings(ServerSettings)),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        %% Wait for client's SETTINGS ACK for our ServerSettings.
        Raw0 = #{sock => Sock, buf => <<>>},
        {_, Raw1} = read_frames(Raw0, fun({T, F, _, _}) ->
            T =:= ?SETTINGS andalso (F band ?FLAG_ACK) =/= 0
        end, 5000),
        Parent ! {peer_ready, self()},
        raw_server_loop(Raw1)
    end),
    {ok, Conn} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Conn),
        receive {peer_ready, Peer} -> ok after 5000 -> error(peer_not_ready) end,
        Fun(Conn, Peer)
    after
        try h2:close(Conn) catch _:_ -> ok end,
        Peer ! stop,
        unlink(Peer),
        exit(Peer, kill),
        gen_tcp:close(LS),
        flush()
    end.

raw_server_loop(Raw) ->
    receive
        {read_header_block, From, Ref, Sid} ->
            {Block, Raw1} = read_header_block_for_stream(Raw, Sid),
            From ! {Ref, {ok, Block}},
            raw_server_loop(Raw1);
        {send_settings, From, Ref, Settings} ->
            ok = gen_tcp:send(maps:get(sock, Raw),
                              h2_frame:encode(h2_frame:settings(Settings))),
            {_, Raw1} = read_frames(Raw, fun({T, F, _, _}) ->
                T =:= ?SETTINGS andalso (F band ?FLAG_ACK) =/= 0
            end, 5000),
            From ! {Ref, ok},
            raw_server_loop(Raw1);
        stop ->
            gen_tcp:close(maps:get(sock, Raw))
    end.

peer_read_header_block(Peer, Sid) ->
    Ref = make_ref(),
    Peer ! {read_header_block, self(), Ref, Sid},
    receive {Ref, Res} -> Res after 5000 -> error(peer_read_timeout) end.

peer_send_settings_and_wait_ack(Peer, Settings) ->
    Ref = make_ref(),
    Peer ! {send_settings, self(), Ref, Settings},
    receive {Ref, ok} -> ok after 5000 -> error(peer_settings_ack_timeout) end.

with_raw_client(Handler, ClientSettings, Fun) ->
    {ok, Srv} = h2:start_server(0, #{transport => tcp, handler => Handler}),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", h2:server_port(Srv),
                                 [binary, {active, false}, {packet, raw}], 5000),
    try
        ok = gen_tcp:send(Sock, [?PREFACE,
                                 h2_frame:encode(h2_frame:settings(ClientSettings)),
                                 h2_frame:encode(h2_frame:settings_ack())]),
        Raw0 = #{sock => Sock, buf => <<>>, next => 1, enc => h2_hpack:new_context()},
        %% Wait until server ACKs our SETTINGS so header_table_size is applied.
        {_, Raw1} = read_frames(Raw0, fun({T, F, _, _}) ->
            T =:= ?SETTINGS andalso (F band ?FLAG_ACK) =/= 0
        end, 5000),
        Fun(Raw1)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Srv),
        flush()
    end.

client_send_get(#{sock := Sock, next := Sid, enc := Enc} = Raw, Path) ->
    Headers = [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
               {<<":authority">>, <<"localhost">>}, {<<":path">>, Path}],
    {Block, Enc1} = h2_hpack:encode(Headers, Enc),
    ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, true))),
    {Sid, Raw#{next := Sid + 2, enc := Enc1}}.

client_read_header_block(Raw, Sid) ->
    read_header_block_for_stream(Raw, Sid).

read_header_block_for_stream(Raw0, Sid) ->
    {Frames1, Raw1} = read_frames(Raw0, fun({T, _, S, _}) ->
        T =:= ?HEADERS andalso S =:= Sid
    end, 5000),
    {?HEADERS, Flags, Sid, Payload} = lists:last(Frames1),
    case (Flags band ?FLAG_END_HEADERS) =/= 0 of
        true ->
            {Payload, Raw1};
        false ->
            {Frames2, Raw2} = read_frames(Raw1, fun({T, F, S, _}) ->
                T =:= ?CONTINUATION andalso S =:= Sid
                andalso (F band ?FLAG_END_HEADERS) =/= 0
            end, 5000),
            Conts = [P || {?CONTINUATION, _, S, P} <- Frames2, S =:= Sid],
            {iolist_to_binary([Payload | Conts]), Raw2}
    end.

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
                    error({read_frames_timeout, lists:reverse(Acc)})
            end
    end.

flush() ->
    receive _ -> flush() after 0 -> ok end.

-endif.
