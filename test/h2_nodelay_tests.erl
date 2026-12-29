%% @doc Tests that server listen sockets enable TCP_NODELAY by default on both
%% TCP (h2c) and TLS listeners, that accepted sockets inherit the option, and
%% that `ssl_opts => [{nodelay, false}]' can still override it.
-module(h2_nodelay_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

nodelay_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"h2c server enables nodelay by default on accepted sockets",
       {timeout, 30, fun tcp_nodelay_default/0}},
      {"TLS server enables nodelay by default on accepted sockets",
       {timeout, 30, fun ssl_nodelay_default/0}},
      {"TLS server allows overriding nodelay via ssl_opts",
       {timeout, 30, fun ssl_nodelay_override/0}}]}.

tcp_nodelay_default() ->
    Self = self(),
    {ok, Server} = h2:start_server(0, #{transport => tcp,
                                        handler => report_handler(Self)}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        ServerConn = first_server_conn(Client, Port),
        Sock = conn_socket(ServerConn),
        ?assertEqual({ok, [{nodelay, true}]}, inet:getopts(Sock, [nodelay]))
    after
        _ = h2:close(Client),
        ok = h2:stop_server(Server)
    end.

ssl_nodelay_default() ->
    {Cert, Key} = gen_certs(),
    Self = self(),
    {ok, Server} = h2:start_server(0, #{cert => Cert, key => Key,
                                        handler => report_handler(Self)}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{verify => verify_none}),
    try
        ok = h2:wait_connected(Client),
        ServerConn = first_server_conn(Client, Port),
        Sock = conn_socket(ServerConn),
        ?assertEqual({ok, [{nodelay, true}]}, ssl:getopts(Sock, [nodelay]))
    after
        _ = h2:close(Client),
        ok = h2:stop_server(Server)
    end.

ssl_nodelay_override() ->
    {Cert, Key} = gen_certs(),
    Self = self(),
    {ok, Server} = h2:start_server(0, #{cert => Cert, key => Key,
                                        ssl_opts => [{nodelay, false}],
                                        handler => report_handler(Self)}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{verify => verify_none}),
    try
        ok = h2:wait_connected(Client),
        ServerConn = first_server_conn(Client, Port),
        Sock = conn_socket(ServerConn),
        ?assertEqual({ok, [{nodelay, false}]}, ssl:getopts(Sock, [nodelay]))
    after
        _ = h2:close(Client),
        ok = h2:stop_server(Server)
    end.

report_handler(Test) ->
    fun(Conn, Sid, _Method, _Path, _Headers) ->
        Test ! {server_conn, Conn},
        h2:respond(Conn, Sid, 200, [], <<"ok">>)
    end.

first_server_conn(Client, Port) ->
    Host = iolist_to_binary([<<"127.0.0.1:">>, integer_to_binary(Port)]),
    {ok, Sid} = h2:request(Client, <<"GET">>, <<"/">>, [{<<"host">>, Host}]),
    ServerConn = receive
        {server_conn, C} -> C
    after 5000 ->
        error(no_server_conn)
    end,
    drain_stream(Client, Sid),
    ServerConn.

drain_stream(Client, Sid) ->
    receive
        {h2, Client, {data, Sid, _, true}} -> ok;
        {h2, Client, _} -> drain_stream(Client, Sid)
    after 5000 ->
        error(stream_timeout)
    end.

conn_socket(Conn) ->
    {_StateName, StateRec} = sys:get_state(Conn),
    [Sock | _] = [E || E <- tuple_to_list(StateRec),
                       is_port(E) orelse (is_tuple(E) andalso element(1, E) =:= sslsocket)],
    Sock.

gen_certs() ->
    Dir = filename:join("/tmp", "h2_nodelay_" ++ os:getpid()),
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
