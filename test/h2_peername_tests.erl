%% @doc Tests for h2:peername/1. Over loopback the accessor must return a real
%% {IpAddress, Port} for a live connection, on the server side (where an
%% embedder needs the remote client's address) as well as the client side.
%% Peer address is read once at connection start and served from cache without
%% calling into inet/ssl on every lookup.
-module(h2_peername_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

peername_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"h2c peername on server and client", {timeout, 30, fun peername/0}},
      {"h2c peername is served from cache without calling inet:peername",
       {timeout, 30, fun peername_cached_tcp/0}},
      {"TLS peername and peercert are served from cache without calling ssl",
       {timeout, 30, fun peername_and_peercert_cached_tls/0}},
      {"peername returns {error, closed} once the connection is gone",
       {timeout, 30, fun peername_closed/0}}]}.

peername() ->
    Self = self(),
    Handler = fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Self ! {server_conn, Conn},
        h2:send_response(Conn, StreamId, 200,
                         [{<<"content-type">>, <<"text/plain">>}]),
        h2:send_data(Conn, StreamId, <<"ok">>, true)
    end,
    {ok, Server} = h2:start_server(0, #{handler   => Handler,
                                        transport => tcp}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    ok = h2:wait_connected(Client),

    {ok, _} = h2:request(Client, <<"GET">>, <<"/">>,
                         [{<<"host">>, authority(Port)}]),

    ServerConn = receive {server_conn, C} -> C after 2000 -> error(no_server_conn) end,

    %% Server side: the remote client's ephemeral address.
    ?assertMatch({ok, {{127,0,0,1}, _ClientPort}}, h2:peername(ServerConn)),
    %% Client side: the server's listen port.
    ?assertEqual({ok, {{127,0,0,1}, Port}}, h2:peername(Client)),

    _ = h2:close(Client),
    ok = h2:stop_server(Server),
    ok.

peername_cached_tcp() ->
    Self = self(),
    Handler = fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Self ! {server_conn, Conn},
        h2:respond(Conn, StreamId, 200, [], <<"ok">>)
    end,
    {ok, Server} = h2:start_server(0, #{handler => Handler, transport => tcp}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        {ok, _} = h2:request(Client, <<"GET">>, <<"/">>,
                             [{<<"host">>, authority(Port)}]),
        ServerConn = receive {server_conn, C} -> C after 2000 -> error(no_server_conn) end,
        %% Trace inet:peername/1 on the connection process: repeated calls must
        %% serve the cached value with zero inet:peername/1 invocations.
        1 = erlang:trace(ServerConn, true, [call]),
        erlang:trace_pattern({inet, peername, 1}, true, [local]),
        try
            {ok, Peer1} = h2:peername(ServerConn),
            {ok, Peer2} = h2:peername(ServerConn),
            ?assertEqual(Peer1, Peer2),
            ?assertEqual(0, count_traces(ServerConn, {inet, peername, 1}))
        after
            erlang:trace(ServerConn, false, [call]),
            erlang:trace_pattern({inet, peername, 1}, false, [local])
        end
    after
        _ = h2:close(Client),
        ok = h2:stop_server(Server)
    end.

peername_and_peercert_cached_tls() ->
    {Cert, Key} = gen_certs(),
    Self = self(),
    Handler = fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Self ! {server_conn, Conn},
        h2:respond(Conn, StreamId, 200, [], <<"ok">>)
    end,
    {ok, Server} = h2:start_server(0, #{cert => Cert, key => Key,
                                        handler => Handler}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{verify => verify_none}),
    try
        ok = h2:wait_connected(Client),
        {ok, _} = h2:request(Client, <<"GET">>, <<"/">>,
                             [{<<"host">>, authority(Port)}]),
        ServerConn = receive {server_conn, C} -> C after 2000 -> error(no_server_conn) end,
        1 = erlang:trace(ServerConn, true, [call]),
        erlang:trace_pattern({ssl, peername, 1}, true, [local]),
        erlang:trace_pattern({ssl, peercert, 1}, true, [local]),
        try
            {ok, Peer1} = h2:peername(ServerConn),
            {ok, Peer2} = h2:peername(ServerConn),
            ?assertEqual(Peer1, Peer2),
            ?assertEqual({error, no_peercert}, h2:peercert(ServerConn)),
            ?assertEqual({error, no_peercert}, h2:peercert(ServerConn)),
            ?assertEqual(0, count_traces(ServerConn, {ssl, peername, 1})),
            ?assertEqual(0, count_traces(ServerConn, {ssl, peercert, 1}))
        after
            erlang:trace(ServerConn, false, [call]),
            erlang:trace_pattern({ssl, peername, 1}, false, [local]),
            erlang:trace_pattern({ssl, peercert, 1}, false, [local])
        end
    after
        _ = h2:close(Client),
        ok = h2:stop_server(Server)
    end.

peername_closed() ->
    Self = self(),
    Handler = fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Self ! {server_conn, Conn},
        h2:respond(Conn, StreamId, 200, [], <<"ok">>)
    end,
    {ok, Server} = h2:start_server(0, #{handler => Handler, transport => tcp}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    ok = h2:wait_connected(Client),
    {ok, _} = h2:request(Client, <<"GET">>, <<"/">>,
                         [{<<"host">>, authority(Port)}]),
    ServerConn = receive {server_conn, C} -> C after 2000 -> error(no_server_conn) end,
    CRef = monitor(process, Client),
    SRef = monitor(process, ServerConn),
    ok = h2:close(Client),
    [receive {'DOWN', R, process, _, _} -> ok after 5000 -> error(not_down) end
     || R <- [CRef, SRef]],
    ?assertEqual({error, closed}, h2:peername(Client)),
    ?assertEqual({error, closed}, h2:peername(ServerConn)),
    ok = h2:stop_server(Server).

count_traces(Pid, {M, F, A}) ->
    count_traces(Pid, M, F, A, 0).

count_traces(Pid, M, F, A, Acc) ->
    receive
        {trace, Pid, call, {M, F, Args}} when length(Args) =:= A ->
            count_traces(Pid, M, F, A, Acc + 1)
    after 50 ->
        Acc
    end.

authority(Port) ->
    iolist_to_binary([<<"127.0.0.1:">>, integer_to_binary(Port)]).

gen_certs() ->
    Dir = filename:join("/tmp", "h2_peername_" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    Cert = filename:join(Dir, "cert.pem"),
    Key  = filename:join(Dir, "key.pem"),
    case filelib:is_regular(Cert) andalso filelib:is_regular(Key) of
        true -> ok;
        false ->
            Cmd = io_lib:format(
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s "
                "-days 1 -nodes -subj '/CN=localhost' 2>/dev/null", [Key, Cert]),
            _ = os:cmd(lists:flatten(Cmd)),
            ok
    end,
    {Cert, Key}.

-endif.
