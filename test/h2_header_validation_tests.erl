%% @doc Regression tests for HTTP/2 header validation (RFC 9110 §5.2, §7.2,
%% §8.6; RFC 9113 §8.1.1, §8.3.1):
%%
%%   - Content-Length MUST be 1*DIGIT (strict ASCII decimal digits; signs like
%%     "+1" or "-1", whitespace, empty values, and conflicting duplicates are
%%     malformed on both inbound and outbound requests and responses).
%%   - Host is a singleton request header; duplicate or conflicting Host fields
%%     are malformed with or without :authority, on both inbound and outbound
%%     requests.
%%   - Valid authority/Host matching, valid Content-Length values (including
%%     identical duplicates), and existing pseudo-header semantics are preserved.
-module(h2_header_validation_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

-define(DATA, 0).
-define(HEADERS, 1).
-define(RST_STREAM, 3).
-define(SETTINGS, 4).
-define(GOAWAY, 7).

-define(END_STREAM, 16#1).
-define(END_HEADERS, 16#4).
-define(ACK, 16#1).

-define(PROTOCOL_ERROR, 1).

header_validation_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"Content-Length strict 1*DIGIT unit checks (parse + inbound + outbound)",
       fun content_length_unit/0},
      {"Host singleton and authority consistency unit checks",
       fun host_unit/0},
      {"inbound server request rejects signed Content-Length and duplicate/conflicting Host",
       {timeout, 30, fun inbound_request_wire/0}},
      {"inbound client response rejects signed and conflicting Content-Length",
       {timeout, 30, fun inbound_response_wire/0}},
      {"outbound client requests reject signed Content-Length and duplicate Host",
       {timeout, 30, fun outbound_request_wire/0}},
      {"outbound server responses reject signed and conflicting Content-Length",
       {timeout, 30, fun outbound_response_wire/0}},
      {"large decimal Content-Length respects max_body_size without excessive work",
       {timeout, 30, fun large_content_length_max_body_size/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Unit checks: Content-Length (RFC 9110 §8.6, RFC 9113 §8.1.1)
%% ---------------------------------------------------------------------------

content_length_unit() ->
    ReqBase = [{<<":method">>, <<"POST">>},
               {<<":scheme">>, <<"https">>},
               {<<":authority">>, <<"example.com">>},
               {<<":path">>, <<"/upload">>}],
    RespBase = [{<<":status">>, <<"200">>}],

    %% Accepted values: 1*DIGIT and identical duplicates.
    ?assertEqual({ok, undefined}, h2_headers:parse_content_length([])),
    ValidCases = [
        {[{<<"content-length">>, <<"0">>}], 0},
        {[{<<"content-length">>, <<"00">>}], 0},
        {[{<<"content-length">>, binary:copy(<<"0">>, 1000)}], 0},
        {[{<<"content-length">>, <<(binary:copy(<<"0">>, 1000))/binary, "42">>}], 42},
        {[{<<"content-length">>, <<"42">>}], 42},
        {[{<<"content-length">>, <<"123456789012">>}], 123456789012},
        {[{<<"content-length">>, <<"42">>}, {<<"content-length">>, <<"42">>}], 42},
        {[{<<"content-length">>, <<"0042">>}, {<<"content-length">>, <<"0042">>}], 42}
    ],
    lists:foreach(fun({CLs, Expected}) ->
        ?assertEqual({ok, Expected}, h2_headers:parse_content_length(CLs)),
        ?assertEqual(ok, h2_headers:validate_initial_headers(server, ReqBase ++ CLs)),
        ?assertEqual(ok, h2_headers:validate_initial_headers(client, RespBase ++ CLs)),
        ?assertEqual(ok, h2_headers:validate_outbound_request(ReqBase ++ CLs)),
        ?assertEqual(ok, h2_headers:validate_outbound_response(RespBase ++ CLs))
    end, ValidCases),

    %% Rejected values: signed, empty, whitespace, non-digit, comma-list, conflicting.
    InvalidCases = [
        [{<<"content-length">>, <<"+0">>}],
        [{<<"content-length">>, <<"+1">>}],
        [{<<"content-length">>, <<"+42">>}],
        [{<<"content-length">>, <<"0+1">>}],
        [{<<"content-length">>, <<"0000+1">>}],
        [{<<"content-length">>, <<"-0">>}],
        [{<<"content-length">>, <<"-1">>}],
        [{<<"content-length">>, <<>>}],
        [{<<"content-length">>, <<" 1">>}],
        [{<<"content-length">>, <<"1 ">>}],
        [{<<"content-length">>, <<"\t1">>}],
        [{<<"content-length">>, <<"1\t">>}],
        [{<<"content-length">>, <<"1, 1">>}],
        [{<<"content-length">>, <<"1, 2">>}],
        [{<<"content-length">>, <<"1a">>}],
        [{<<"content-length">>, <<"abc">>}],
        [{<<"content-length">>, <<"1.0">>}],
        [{<<"content-length">>, <<"0x10">>}],
        [{<<"content-length">>, <<"1">>}, {<<"content-length">>, <<"2">>}],
        [{<<"content-length">>, <<"042">>}, {<<"content-length">>, <<"42">>}],
        [{<<"content-length">>, <<"+1">>}, {<<"content-length">>, <<"+1">>}]
    ],
    lists:foreach(fun(CLs) ->
        ?assertEqual({error, protocol_error}, h2_headers:parse_content_length(CLs)),
        ?assertEqual({error, protocol_error},
                     h2_headers:validate_initial_headers(server, ReqBase ++ CLs)),
        ?assertEqual({error, protocol_error},
                     h2_headers:validate_initial_headers(client, RespBase ++ CLs)),
        ?assertEqual({error, protocol_error},
                     h2_headers:validate_outbound_request(ReqBase ++ CLs)),
        ?assertEqual({error, protocol_error},
                     h2_headers:validate_outbound_response(RespBase ++ CLs))
    end, InvalidCases).

%% ---------------------------------------------------------------------------
%% 2. Unit checks: Host singleton & :authority consistency
%% ---------------------------------------------------------------------------

host_unit() ->
    WithAuth = [{<<":method">>, <<"GET">>},
                {<<":scheme">>, <<"https">>},
                {<<":authority">>, <<"example.com">>},
                {<<":path">>, <<"/">>}],
    NoAuth = [{<<":method">>, <<"GET">>},
              {<<":scheme">>, <<"https">>},
              {<<":path">>, <<"/">>}],
    Connect = [{<<":method">>, <<"CONNECT">>},
               {<<":authority">>, <<"example.com:443">>}],
    ExtConnect = [{<<":method">>, <<"CONNECT">>},
                  {<<":protocol">>, <<"websocket">>},
                  {<<":scheme">>, <<"https">>},
                  {<<":authority">>, <<"example.com:443">>},
                  {<<":path">>, <<"/ws">>}],

    %% Valid cases preserved.
    ValidReqs = [
        WithAuth,
        NoAuth,
        WithAuth ++ [{<<"host">>, <<"example.com">>}],
        WithAuth ++ [{<<"host">>, <<"EXAMPLE.COM">>}],
        NoAuth ++ [{<<"host">>, <<"example.com">>}],
        Connect ++ [{<<"host">>, <<"example.com:443">>}],
        ExtConnect ++ [{<<"host">>, <<"EXAMPLE.COM:443">>}]
    ],
    lists:foreach(fun(Req) ->
        ?assertEqual(ok, h2_headers:validate_initial_headers(server, Req)),
        ?assertEqual(ok, h2_headers:validate_outbound_request(Req))
    end, ValidReqs),

    %% Duplicate and conflicting Host fields MUST be rejected.
    InvalidReqs = [
        %% Single Host conflicting with :authority
        WithAuth ++ [{<<"host">>, <<"other.com">>}],
        %% First Host matches :authority, second conflicts
        WithAuth ++ [{<<"host">>, <<"example.com">>}, {<<"host">>, <<"other.com">>}],
        %% First Host conflicts, second matches :authority
        WithAuth ++ [{<<"host">>, <<"other.com">>}, {<<"host">>, <<"example.com">>}],
        %% Duplicate identical Host with :authority
        WithAuth ++ [{<<"host">>, <<"example.com">>}, {<<"host">>, <<"example.com">>}],
        %% Conflicting Host without :authority
        NoAuth ++ [{<<"host">>, <<"example.com">>}, {<<"host">>, <<"other.com">>}],
        %% Duplicate identical Host without :authority
        NoAuth ++ [{<<"host">>, <<"example.com">>}, {<<"host">>, <<"example.com">>}],
        %% Duplicate Host on vanilla CONNECT
        Connect ++ [{<<"host">>, <<"example.com:443">>}, {<<"host">>, <<"example.com:443">>}],
        Connect ++ [{<<"host">>, <<"example.com:443">>}, {<<"host">>, <<"evil.com:443">>}],
        %% Duplicate Host on extended CONNECT
        ExtConnect ++ [{<<"host">>, <<"example.com:443">>}, {<<"host">>, <<"other.com:443">>}]
    ],
    lists:foreach(fun(Req) ->
        ?assertEqual({error, protocol_error},
                     h2_headers:validate_initial_headers(server, Req)),
        ?assertEqual({error, protocol_error},
                     h2_headers:validate_outbound_request(Req))
    end, InvalidReqs).

%% ---------------------------------------------------------------------------
%% 3. Inbound request over the wire (raw client -> h2 server)
%% ---------------------------------------------------------------------------

inbound_request_wire() ->
    Test = self(),
    Handler = fun(Conn, Sid, _Method, Path, _Headers) ->
        Test ! {handled, Sid, Path},
        ok = h2:respond(Conn, Sid, 200, [], <<"ok">>)
    end,
    with_raw_client(Handler, fun(Raw0) ->
        %% S1: signed Content-Length "+1" -> stream RST PROTOCOL_ERROR, handler not invoked.
        Raw1 = send_req_headers(Raw0, 1, [
            {<<":method">>, <<"POST">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"example.com">>},
            {<<":path">>, <<"/signed-cl">>},
            {<<"content-length">>, <<"+1">>}
        ], false),
        {Rst1, Raw2} = wait_stream_rst(Raw1, 1),
        ?assertEqual(?PROTOCOL_ERROR, Rst1),

        %% S3: duplicate conflicting Host (first matches :authority, second differs)
        Raw3 = send_req_headers(Raw2, 3, [
            {<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"example.com">>},
            {<<":path">>, <<"/conflict-host">>},
            {<<"host">>, <<"example.com">>},
            {<<"host">>, <<"evil.com">>}
        ], true),
        {Rst3, Raw4} = wait_stream_rst(Raw3, 3),
        ?assertEqual(?PROTOCOL_ERROR, Rst3),

        %% S5: duplicate identical Host without :authority
        Raw5 = send_req_headers(Raw4, 5, [
            {<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"http">>},
            {<<":path">>, <<"/dup-host">>},
            {<<"host">>, <<"example.com">>},
            {<<"host">>, <<"example.com">>}
        ], true),
        {Rst5, Raw6} = wait_stream_rst(Raw5, 5),
        ?assertEqual(?PROTOCOL_ERROR, Rst5),

        %% S7: valid request with matching Host and valid Content-Length "0"
        Raw7 = send_req_headers(Raw6, 7, [
            {<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"example.com">>},
            {<<":path">>, <<"/good">>},
            {<<"host">>, <<"EXAMPLE.COM">>},
            {<<"content-length">>, <<"0">>}
        ], true),
        {Frames7, _Raw8} = wait_stream_end(Raw7, 7),
        ?assertMatch([{?HEADERS, _, 7, _}, {?DATA, _, 7, <<"ok">>}], Frames7),
        ?assertEqual([{7, <<"/good">>}], drain_handled())
    end).

%% ---------------------------------------------------------------------------
%% 4. Inbound response over the wire (raw server -> h2 client)
%% ---------------------------------------------------------------------------

inbound_response_wire() ->
    with_raw_server(fun(Client, Peer0) ->
        Host = [{<<"host">>, <<"example.com">>}],
        {ok, S1} = h2:request(Client, <<"GET">>, <<"/signed-cl">>, Host),
        {ok, S3} = h2:request(Client, <<"GET">>, <<"/conflict-cl">>, Host),
        {ok, S5} = h2:request(Client, <<"GET">>, <<"/good">>, Host),
        Peer1 = wait_peer_requests(Peer0, [S1, S3, S5]),

        %% Respond to S1 with signed Content-Length "+2".
        Peer2 = peer_send_headers(Peer1, S1, [
            {<<":status">>, <<"200">>},
            {<<"content-length">>, <<"+2">>}
        ], false),
        receive
            {h2, Client, {stream_reset, S1, Err1}} ->
                ?assertEqual(protocol_error, Err1);
            {h2, Client, {response, S1, Status1, _}} ->
                ?assertEqual(should_have_reset_s1, {unexpected_response, Status1})
        after 3000 ->
            ?assert(false)
        end,

        %% Respond to S3 with conflicting Content-Length headers.
        Peer3 = peer_send_headers(Peer2, S3, [
            {<<":status">>, <<"200">>},
            {<<"content-length">>, <<"2">>},
            {<<"content-length">>, <<"3">>}
        ], false),
        receive
            {h2, Client, {stream_reset, S3, Err3}} ->
                ?assertEqual(protocol_error, Err3);
            {h2, Client, {response, S3, Status3, _}} ->
                ?assertEqual(should_have_reset_s3, {unexpected_response, Status3})
        after 3000 ->
            ?assert(false)
        end,

        %% Respond to S5 with valid Content-Length "2" and body "ok".
        Peer4 = peer_send_headers(Peer3, S5, [
            {<<":status">>, <<"200">>},
            {<<"content-length">>, <<"2">>}
        ], false),
        ok = gen_tcp:send(maps:get(sock, Peer4), frame(?DATA, ?END_STREAM, S5, <<"ok">>)),
        receive
            {h2, Client, {response, S5, 200, _}} -> ok
        after 3000 ->
            ?assert(false)
        end,
        receive
            {h2, Client, {data, S5, <<"ok">>, true}} -> ok
        after 3000 ->
            ?assert(false)
        end
    end).

%% ---------------------------------------------------------------------------
%% 5. Outbound request validation (h2:request/4 and h2:request/3)
%% ---------------------------------------------------------------------------

outbound_request_wire() ->
    with_raw_server(fun(Client, Peer0) ->
        %% request/4: signed Content-Length rejected.
        ?assertEqual({error, protocol_error},
                     h2:request(Client, <<"POST">>, <<"/a">>,
                                [{<<"host">>, <<"example.com">>},
                                 {<<"content-length">>, <<"+1">>}])),
        %% request/4: conflicting Content-Length rejected.
        ?assertEqual({error, protocol_error},
                     h2:request(Client, <<"POST">>, <<"/a">>,
                                [{<<"host">>, <<"example.com">>},
                                 {<<"content-length">>, <<"1">>},
                                 {<<"content-length">>, <<"2">>}])),
        %% request/4: conflicting duplicate Host rejected.
        ?assertEqual({error, protocol_error},
                     h2:request(Client, <<"GET">>, <<"/a">>,
                                [{<<"host">>, <<"a.example">>},
                                 {<<"host">>, <<"b.example">>}])),
        %% request/4: identical duplicate Host rejected.
        ?assertEqual({error, protocol_error},
                     h2:request(Client, <<"GET">>, <<"/a">>,
                                [{<<"host">>, <<"a.example">>},
                                 {<<"host">>, <<"a.example">>}])),
        %% request/3 (raw headers): signed Content-Length rejected.
        Base = [{<<":method">>, <<"POST">>},
                {<<":scheme">>, <<"http">>},
                {<<":authority">>, <<"a.example">>},
                {<<":path">>, <<"/raw">>}],
        ?assertEqual({error, protocol_error},
                     h2:request(Client, Base ++ [{<<"content-length">>, <<"+5">>}], #{})),
        %% request/3 (raw headers): duplicate/conflicting Host rejected.
        ?assertEqual({error, protocol_error},
                     h2:request(Client, Base ++ [{<<"host">>, <<"a.example">>},
                                                 {<<"host">>, <<"b.example">>}], #{})),
        ?assertEqual({error, protocol_error},
                     h2:request(Client, Base ++ [{<<"host">>, <<"a.example">>},
                                                 {<<"host">>, <<"a.example">>}], #{})),

        %% Nothing was written and stream id 1 is still unused; valid request succeeds.
        ?assertEqual({ok, 1},
                     h2:request(Client, <<"GET">>, <<"/ok">>,
                                [{<<"host">>, <<"a.example">>},
                                 {<<"content-length">>, <<"0">>}])),
        Peer1 = wait_peer_requests(Peer0, [1]),
        ?assertEqual([1], maps:get(seen, Peer1))
    end).

%% ---------------------------------------------------------------------------
%% 6. Outbound response validation (h2:send_response/4 and h2:respond/5)
%% ---------------------------------------------------------------------------

outbound_response_wire() ->
    Test = self(),
    Handler = fun(Conn, Sid, _Method, _Path, _Headers) ->
        R1 = h2:send_response(Conn, Sid, 200, [{<<"content-length">>, <<"+5">>}]),
        R2 = h2:send_response(Conn, Sid, 200, [{<<"content-length">>, <<"1">>},
                                               {<<"content-length">>, <<"2">>}]),
        R3 = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"+5">>}], <<"hello">>),
        R4 = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"1">>},
                                         {<<"content-length">>, <<"2">>}], <<"hello">>),
        %% After rejections, stream is intact and a valid response succeeds.
        R5 = h2:respond(Conn, Sid, 200, [{<<"content-length">>, <<"5">>}], <<"hello">>),
        Test ! {outbound_resp_results, Sid, {R1, R2, R3, R4, R5}}
    end,
    with_raw_client(Handler, fun(Raw0) ->
        Raw1 = send_req_headers(Raw0, 1, [
            {<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"http">>},
            {<<":authority">>, <<"example.com">>},
            {<<":path">>, <<"/resp">>}
        ], true),
        {Frames, Raw2} = wait_stream_end(Raw1, 1),
        ?assertMatch([{?HEADERS, _, 1, _}, {?DATA, _, 1, <<"hello">>}], Frames),
        [{?HEADERS, _, 1, HB} | _] = Frames,
        {ok, DecHeaders, _} = h2_hpack:decode(HB, maps:get(dec, Raw2)),
        ?assertEqual(<<"200">>, proplists:get_value(<<":status">>, DecHeaders)),
        ?assertEqual(<<"5">>, proplists:get_value(<<"content-length">>, DecHeaders)),
        receive
            {outbound_resp_results, 1, Res} ->
                ?assertEqual({{error, protocol_error},
                              {error, protocol_error},
                              {error, protocol_error},
                              {error, protocol_error},
                              ok}, Res)
        after 3000 ->
            ?assert(false)
        end
    end).

%% ---------------------------------------------------------------------------
%% 7. Large decimal Content-Length (leading zeros + 20k digits) and max_body_size
%% ---------------------------------------------------------------------------

large_content_length_max_body_size() ->
    %% 1,000-digit Content-Length exceeds max_body_size => 1024 -> 413 response.
    HugeCL = binary:copy(<<"9">>, 1000),
    Test = self(),
    Handler = fun(Conn, Sid, _M, Path, _H) ->
        Test ! {handled, Sid, Path},
        ok = h2:respond(Conn, Sid, 200, [], <<"ok">>)
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler,
        max_body_size => 1024
    }),
    try
        Port = h2:server_port(Server),
        {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                     [binary, {active, false}, {packet, raw}, {nodelay, true}]),
        try
            ok = gen_tcp:send(Sock, [?PREFACE, frame(?SETTINGS, 0, 0, <<>>)]),
            Raw0 = handshake_client(#{sock => Sock, buf => <<>>,
                                      enc => h2_hpack:new_context(),
                                      dec => h2_hpack:new_context()}),
            %% S1: huge valid decimal CL > max_body_size -> server answers 413 directly.
            Raw1 = send_req_headers(Raw0, 1, [
                {<<":method">>, <<"POST">>},
                {<<":scheme">>, <<"http">>},
                {<<":authority">>, <<"example.com">>},
                {<<":path">>, <<"/huge-cl">>},
                {<<"content-length">>, HugeCL}
            ], false),
            {Frames1, Raw2} = wait_stream_end(Raw1, 1),
            [{?HEADERS, _, 1, HB1} | _] = Frames1,
            {ok, Dec1, DecCtx1} = h2_hpack:decode(HB1, maps:get(dec, Raw2)),
            ?assertEqual(<<"413">>, proplists:get_value(<<":status">>, Dec1)),

            %% S3: 1,000 leading zeros followed by "0" (= 0 <= max_body_size) -> accepted!
            Raw3 = send_req_headers(Raw2#{dec => DecCtx1}, 3, [
                {<<":method">>, <<"GET">>},
                {<<":scheme">>, <<"http">>},
                {<<":authority">>, <<"example.com">>},
                {<<":path">>, <<"/zeros">>},
                {<<"content-length">>, binary:copy(<<"0">>, 1000)}
            ], true),
            {Frames3, _} = wait_stream_end(Raw3, 3),
            ?assertMatch([{?HEADERS, _, 3, _}, {?DATA, _, 3, <<"ok">>}], Frames3),
            ?assertEqual([{3, <<"/zeros">>}], drain_handled())
        after
            gen_tcp:close(Sock)
        end
    after
        h2:stop_server(Server)
    end.

%% ---------------------------------------------------------------------------
%% Wire helpers
%% ---------------------------------------------------------------------------

with_raw_client(Handler, Body) ->
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        handler => Handler
    }),
    try
        Port = h2:server_port(Server),
        {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                     [binary, {active, false}, {packet, raw}, {nodelay, true}]),
        try
            ok = gen_tcp:send(Sock, [?PREFACE, frame(?SETTINGS, 0, 0, <<>>)]),
            Raw0 = handshake_client(#{sock => Sock, buf => <<>>,
                                      enc => h2_hpack:new_context(),
                                      dec => h2_hpack:new_context()}),
            Body(Raw0)
        after
            gen_tcp:close(Sock)
        end
    after
        h2:stop_server(Server)
    end.

with_raw_server(Body) ->
    {ok, LSock} = gen_tcp:listen(0, [binary, {active, false}, {packet, raw},
                                     {reuseaddr, true}, {nodelay, true}]),
    {ok, Port} = inet:port(LSock),
    Self = self(),
    Acceptor = spawn_link(fun() ->
        {ok, Sock} = gen_tcp:accept(LSock, 5000),
        ok = recv_exact(Sock, byte_size(?PREFACE)),
        ok = gen_tcp:send(Sock, frame(?SETTINGS, 0, 0, <<>>)),
        Peer0 = handshake_server(#{sock => Sock, buf => <<>>,
                                   enc => h2_hpack:new_context(),
                                   dec => h2_hpack:new_context(),
                                   seen => []}),
        ok = gen_tcp:controlling_process(Sock, Self),
        Self ! {accepted, Peer0}
    end),
    try
        {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
        try
            Peer0 = receive {accepted, P} -> P after 5000 -> error(accept_timeout) end,
            Sock = maps:get(sock, Peer0),
            try
                ok = h2:wait_connected(Client),
                Body(Client, Peer0)
            after
                gen_tcp:close(Sock)
            end
        after
            try h2:close(Client) catch _:_ -> ok end
        end
    after
        unlink(Acceptor),
        exit(Acceptor, kill),
        gen_tcp:close(LSock)
    end.

handshake_client(Raw) ->
    {Frame, Raw1} = next_frame(Raw, 3000),
    case Frame of
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =:= 0 ->
            ok = gen_tcp:send(maps:get(sock, Raw1), frame(?SETTINGS, ?ACK, 0, <<>>)),
            handshake_client(Raw1);
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =/= 0 ->
            Raw1;
        _ ->
            handshake_client(Raw1)
    end.

handshake_server(Peer) ->
    {Frame, Peer1} = next_frame(Peer, 3000),
    case Frame of
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =:= 0 ->
            ok = gen_tcp:send(maps:get(sock, Peer1), frame(?SETTINGS, ?ACK, 0, <<>>)),
            handshake_server(Peer1);
        {?SETTINGS, Flags, 0, _} when Flags band ?ACK =/= 0 ->
            Peer1;
        _ ->
            handshake_server(Peer1)
    end.

send_req_headers(#{sock := Sock, enc := Enc} = Raw, Sid, Headers, EndStream) ->
    {HB, Enc1} = h2_hpack:encode(Headers, Enc),
    Flags = ?END_HEADERS bor (case EndStream of true -> ?END_STREAM; false -> 0 end),
    ok = gen_tcp:send(Sock, frame(?HEADERS, Flags, Sid, HB)),
    Raw#{enc => Enc1}.

peer_send_headers(#{sock := Sock, enc := Enc} = Peer, Sid, Headers, EndStream) ->
    {HB, Enc1} = h2_hpack:encode(Headers, Enc),
    Flags = ?END_HEADERS bor (case EndStream of true -> ?END_STREAM; false -> 0 end),
    ok = gen_tcp:send(Sock, frame(?HEADERS, Flags, Sid, HB)),
    Peer#{enc => Enc1}.

wait_stream_rst(Raw, Sid) ->
    {Frame, Raw1} = next_frame(Raw, 3000),
    case Frame of
        {?RST_STREAM, _, Sid, <<Code:32>>} ->
            {Code, Raw1};
        {?HEADERS, _, Sid, _} ->
            error({unexpected_headers_on_rejected_stream, Sid});
        _ ->
            wait_stream_rst(Raw1, Sid)
    end.

wait_stream_end(Raw, Sid) ->
    wait_stream_end(Raw, Sid, []).

wait_stream_end(Raw, Sid, Acc) ->
    {Frame, Raw1} = next_frame(Raw, 3000),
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

wait_peer_requests(Peer, ExpectedIds) ->
    Seen = maps:get(seen, Peer),
    case lists:all(fun(Id) -> lists:member(Id, Seen) end, ExpectedIds) of
        true ->
            Peer;
        false ->
            {Frame, Peer1} = next_frame(Peer, 3000),
            case Frame of
                {?HEADERS, _, Sid, _} ->
                    wait_peer_requests(Peer1#{seen => Seen ++ [Sid]}, ExpectedIds);
                _ ->
                    wait_peer_requests(Peer1, ExpectedIds)
            end
    end.

drain_handled() ->
    drain_handled([]).

drain_handled(Acc) ->
    receive
        {handled, Sid, Path} -> drain_handled([{Sid, Path} | Acc])
    after 100 ->
        lists:reverse(Acc)
    end.

next_frame(#{sock := Sock, buf := Buf} = S, Timeout) ->
    case parse_frame(Buf) of
        {ok, Frame, Rest} ->
            {Frame, S#{buf => Rest}};
        more ->
            {ok, Chunk} = gen_tcp:recv(Sock, 0, Timeout),
            next_frame(S#{buf => <<Buf/binary, Chunk/binary>>}, Timeout)
    end.

parse_frame(<<Len:24, Type:8, Flags:8, _:1, Sid:31, Rest/binary>>)
  when byte_size(Rest) >= Len ->
    <<Payload:Len/binary, More/binary>> = Rest,
    {ok, {Type, Flags, Sid, Payload}, More};
parse_frame(_) ->
    more.

recv_exact(Sock, N) ->
    case gen_tcp:recv(Sock, N, 3000) of
        {ok, Bin} when byte_size(Bin) =:= N -> ok;
        Other -> error({recv_exact_failed, Other})
    end.

frame(Type, Flags, Sid, Payload) ->
    Len = byte_size(Payload),
    <<Len:24, Type:8, Flags:8, 0:1, Sid:31, Payload/binary>>.

-endif.
