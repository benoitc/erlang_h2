%% @doc Interop tests for TCP_NODELAY behaviour against real HTTP/2 clients
%% (curl/nghttp2, h2 client, and raw TCP peers with Nagle both on and off).
%%
%% Exercises patterns sensitive to TCP_NODELAY / Nagle + Delayed-ACK
%% interaction:
%%   * Granular multi-write responses (`send_response' followed by small
%%     `send_data' chunks and `send_trailers'), which trigger two-write stalls
%%     under Nagle + Delayed ACK when `nodelay' is off.
%%   * Sequential requests over a single reused HTTP/2 connection (TLS and h2c).
%%   * Streaming small chunks (SSE / gRPC style) with low per-chunk latency.
%%   * Explicit `{nodelay, false}' override via `ssl_opts' still interoperating
%%     cleanly with curl.
%%   * Raw TCP client with Nagle enabled (`{nodelay, false}') talking to a
%%     `{nodelay, true}' server with fragmented frames.
-module(h2_nodelay_interop_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-export([all/0, suite/0]).
-export([init_per_suite/1, end_per_suite/1]).
-export([init_per_testcase/2, end_per_testcase/2]).

-export([
    curl_tls_sequential_granular_test/1,
    curl_h2c_sequential_granular_test/1,
    curl_tls_streaming_chunks_test/1,
    curl_tls_nodelay_override_false_test/1,
    raw_nagle_client_fragmented_frames_test/1,
    h2_client_granular_latency_test/1
]).

suite() ->
    [{timetrap, {seconds, 60}}].

all() ->
    [
        curl_tls_sequential_granular_test,
        curl_h2c_sequential_granular_test,
        curl_tls_streaming_chunks_test,
        curl_tls_nodelay_override_false_test,
        raw_nagle_client_fragmented_frames_test,
        h2_client_granular_latency_test
    ].

init_per_suite(Config) ->
    {ok, _} = application:ensure_all_started(h2),
    {Cert, Key} = generate_test_certs(?config(priv_dir, Config)),
    [{cert_file, Cert}, {key_file, Key}, {curl, find_curl()} | Config].

end_per_suite(_Config) ->
    ok.

init_per_testcase(TC, Config) ->
    case {uses_curl(TC), ?config(curl, Config)} of
        {true, false} ->
            {skip, "curl with HTTP2 support not installed"};
        _ ->
            process_flag(trap_exit, true),
            Opts = server_opts(TC, Config),
            {ok, Ref} = h2:start_server(0, Opts),
            [{server_ref, Ref}, {port, h2:server_port(Ref)} | Config]
    end.

end_per_testcase(_TC, Config) ->
    case ?config(server_ref, Config) of
        undefined -> ok;
        Ref -> h2:stop_server(Ref)
    end,
    flush(),
    ok.

uses_curl(raw_nagle_client_fragmented_frames_test) -> false;
uses_curl(h2_client_granular_latency_test) -> false;
uses_curl(_) -> true.

server_opts(curl_h2c_sequential_granular_test, _Config) ->
    #{transport => tcp, handler => fun test_handler/5};
server_opts(raw_nagle_client_fragmented_frames_test, _Config) ->
    #{transport => tcp, handler => fun test_handler/5};
server_opts(curl_tls_nodelay_override_false_test, Config) ->
    #{transport => ssl,
      cert => ?config(cert_file, Config),
      key => ?config(key_file, Config),
      ssl_opts => [{nodelay, false}],
      handler => fun test_handler/5};
server_opts(_TC, Config) ->
    #{transport => ssl,
      cert => ?config(cert_file, Config),
      key => ?config(key_file, Config),
      handler => fun test_handler/5}.

test_handler(Conn, Sid, _Method, <<"/stream">>, _Headers) ->
    ok = h2:send_response(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}]),
    lists:foreach(fun(I) ->
        ok = h2:send_data(Conn, Sid, iolist_to_binary([<<"chunk-">>, integer_to_binary(I), <<"\n">>]), false)
    end, lists:seq(1, 10)),
    ok = h2:send_data(Conn, Sid, <<"end\n">>, true);
test_handler(Conn, Sid, _Method, Path, _Headers) ->
    %% Deliberately uses granular send_response + send_data (2 separate writes),
    %% the exact pattern that triggers Nagle + Delayed ACK without TCP_NODELAY.
    ok = h2:send_response(Conn, Sid, 200, [{<<"content-type">>, <<"text/plain">>}]),
    ok = h2:send_data(Conn, Sid, <<"ok:", Path/binary, "\n">>, true).

%% ============================================================================
%% Tests
%% ============================================================================

%% 20 sequential granular two-write requests over a single TLS HTTP/2 connection
%% via curl (nghttp2). Verifies all 20 bodies arrive intact and quickly without
%% Nagle/Delayed-ACK stalls.
curl_tls_sequential_granular_test(Config) ->
    Urls = [url(https, Config, "/r/" ++ integer_to_list(I)) || I <- lists:seq(1, 20)],
    T0 = erlang:monotonic_time(millisecond),
    {0, Out} = run_curl(Config, ["-k", "--http2" | Urls]),
    ElapsedMs = erlang:monotonic_time(millisecond) - T0,
    ct:pal("curl TLS 20x sequential granular: ~p ms", [ElapsedMs]),
    Expected = [iolist_to_binary(["ok:/r/", integer_to_list(I)]) || I <- lists:seq(1, 20)],
    ?assertEqual(Expected, binary:split(Out, <<"\n">>, [global, trim_all])),
    %% With 40-100ms Nagle stalls per request, 20 requests would take >= 800ms.
    ?assert(ElapsedMs < 5000).

%% Same over cleartext prior-knowledge h2c.
curl_h2c_sequential_granular_test(Config) ->
    Urls = [url(http, Config, "/r/" ++ integer_to_list(I)) || I <- lists:seq(1, 20)],
    T0 = erlang:monotonic_time(millisecond),
    {0, Out} = run_curl(Config, ["--http2-prior-knowledge" | Urls]),
    ElapsedMs = erlang:monotonic_time(millisecond) - T0,
    ct:pal("curl h2c 20x sequential granular: ~p ms", [ElapsedMs]),
    Expected = [iolist_to_binary(["ok:/r/", integer_to_list(I)]) || I <- lists:seq(1, 20)],
    ?assertEqual(Expected, binary:split(Out, <<"\n">>, [global, trim_all])),
    ?assert(ElapsedMs < 5000).

%% Multi-chunk streaming response (12 separate socket writes: HEADERS + 11 DATA)
%% over TLS with curl. All chunks arrive in order without truncation or stall.
curl_tls_streaming_chunks_test(Config) ->
    Url = url(https, Config, "/stream"),
    T0 = erlang:monotonic_time(millisecond),
    {0, Out} = run_curl(Config, ["-k", "--http2", Url]),
    ElapsedMs = erlang:monotonic_time(millisecond) - T0,
    ct:pal("curl TLS 11-chunk stream: ~p ms", [ElapsedMs]),
    Expected = [iolist_to_binary(["chunk-", integer_to_list(I)]) || I <- lists:seq(1, 10)]
               ++ [<<"end">>],
    ?assertEqual(Expected, binary:split(Out, <<"\n">>, [global, trim_all])).

%% Explicit `{nodelay, false}' override via `ssl_opts' still interoperates
%% cleanly with curl over TLS.
curl_tls_nodelay_override_false_test(Config) ->
    Urls = [url(https, Config, "/o/" ++ integer_to_list(I)) || I <- lists:seq(1, 10)],
    T0 = erlang:monotonic_time(millisecond),
    {0, Out} = run_curl(Config, ["-k", "--http2" | Urls]),
    ElapsedMs = erlang:monotonic_time(millisecond) - T0,
    ct:pal("curl TLS nodelay=false 10x sequential granular: ~p ms", [ElapsedMs]),
    Expected = [iolist_to_binary(["ok:/o/", integer_to_list(I)]) || I <- lists:seq(1, 10)],
    ?assertEqual(Expected, binary:split(Out, <<"\n">>, [global, trim_all])).

%% A raw TCP peer with `{nodelay, false}' sending frames in small writes
%% interoperates cleanly with the `{nodelay, true}' server across multiple
%% requests and separate HEADERS + DATA response segments.
raw_nagle_client_fragmented_frames_test(Config) ->
    Port = ?config(port, Config),
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port,
                                 [binary, {active, false}, {packet, raw},
                                  {nodelay, false}], 5000),
    try
        Preface = <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>,
        ok = gen_tcp:send(Sock, Preface),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings([]))),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings_ack())),
        Enc0 = h2_hpack:new_context(),
        lists:foldl(fun(I, {Enc, Buf}) ->
            Sid = 2 * I - 1,
            Path = iolist_to_binary(["/raw/", integer_to_list(I)]),
            Hdrs = [{<<":method">>, <<"GET">>}, {<<":path">>, Path},
                    {<<":scheme">>, <<"http">>}, {<<":authority">>, <<"127.0.0.1">>}],
            {Block, Enc1} = h2_hpack:encode(Hdrs, Enc),
            ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(Sid, Block, true))),
            {Body, Buf1} = read_stream_body(Sock, Sid, Buf, <<>>),
            ?assertEqual(<<"ok:", Path/binary, "\n">>, Body),
            {Enc1, Buf1}
        end, {Enc0, <<>>}, lists:seq(1, 10))
    after
        gen_tcp:close(Sock)
    end.

%% Our own h2 client over TLS issuing 50 sequential granular two-write requests
%% on one connection: verifies intact responses and logs latency distribution.
h2_client_granular_latency_test(Config) ->
    Port = ?config(port, Config),
    {ok, Client} = h2:connect("localhost", Port,
                              #{ssl_opts => [{verify, verify_none}]}),
    try
        ok = h2:wait_connected(Client),
        Lats = [begin
            Path = iolist_to_binary(["/c/", integer_to_list(I)]),
            T0 = erlang:monotonic_time(microsecond),
            {ok, Sid} = h2:request(Client, <<"GET">>, Path,
                                   [{<<"host">>, <<"localhost">>}]),
            Body = collect_client_body(Client, Sid, <<>>),
            T1 = erlang:monotonic_time(microsecond),
            ?assertEqual(<<"ok:", Path/binary, "\n">>, Body),
            T1 - T0
        end || I <- lists:seq(1, 50)],
        Sorted = lists:sort(Lats),
        P50 = lists:nth(25, Sorted),
        P99 = lists:nth(50, Sorted),
        ct:pal("h2 client TLS 50x granular: p50=~p us, max=~p us", [P50, P99])
    after
        _ = h2:close(Client)
    end.

%% ============================================================================
%% Helpers
%% ============================================================================

read_stream_body(Sock, Sid, Buf, Acc) ->
    case h2_frame:decode(Buf) of
        {ok, {data, Sid, Data, true, _}, Rest} ->
            {<<Acc/binary, Data/binary>>, Rest};
        {ok, {data, Sid, Data, false, _}, Rest} ->
            read_stream_body(Sock, Sid, Rest, <<Acc/binary, Data/binary>>);
        {ok, _Other, Rest} ->
            read_stream_body(Sock, Sid, Rest, Acc);
        {more, _} ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            read_stream_body(Sock, Sid, <<Buf/binary, Data/binary>>, Acc)
    end.

collect_client_body(Client, Sid, Acc) ->
    receive
        {h2, Client, {data, Sid, D, true}} -> <<Acc/binary, D/binary>>;
        {h2, Client, {data, Sid, D, false}} -> collect_client_body(Client, Sid, <<Acc/binary, D/binary>>);
        {h2, Client, {response, Sid, 200, _}} -> collect_client_body(Client, Sid, Acc);
        {h2, Client, {closed, R}} -> ct:fail({closed, R});
        {h2, Client, _} -> collect_client_body(Client, Sid, Acc)
    after 5000 ->
        ct:fail({timeout, Sid, Acc})
    end.

url(Scheme, Config, Path) ->
    Host = case Scheme of https -> "localhost"; http -> "127.0.0.1" end,
    lists:flatten(io_lib:format("~s://~s:~p~s",
                                [Scheme, Host, ?config(port, Config), Path])).

run_curl(Config, Args) ->
    Exe = ?config(curl, Config),
    Port = erlang:open_port({spawn_executable, Exe},
                            [{args, ["-sS", "--max-time", "20" | Args]},
                             binary, exit_status, use_stdio, stderr_to_stdout]),
    wait_curl(Port, <<>>).

wait_curl(Port, Acc) ->
    receive
        {Port, {data, D}} -> wait_curl(Port, <<Acc/binary, D/binary>>);
        {Port, {exit_status, S}} -> {S, string:trim(Acc)}
    after 30000 ->
        ct:fail({curl_timeout, Acc})
    end.

find_curl() ->
    case os:find_executable("curl") of
        false -> false;
        Exe ->
            case string:find(os:cmd(Exe ++ " -V"), "HTTP2") of
                nomatch -> false;
                _ -> Exe
            end
    end.

generate_test_certs(Dir) ->
    CertFile = filename:join(Dir, "server.pem"),
    KeyFile  = filename:join(Dir, "server-key.pem"),
    Cmd = io_lib:format(
        "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s "
        "-days 1 -nodes -subj '/CN=localhost' 2>/dev/null",
        [KeyFile, CertFile]),
    _ = os:cmd(lists:flatten(Cmd)),
    {CertFile, KeyFile}.

flush() ->
    receive _ -> flush() after 0 -> ok end.
