%% @doc h2:connection_info/1 reports the transport and, over TLS, the
%% negotiated version and ALPN on both ends. draft-ietf-webtrans-http2 §7
%% needs the TLS version to decide whether WebTransport is allowed.
-module(h2_connection_info_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

connection_info_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"TLS 1.3 reports version and ALPN on both ends",
       {timeout, 30, fun tls13/0}},
      {"a server limited to TLS 1.2 reports tlsv1.2",
       {timeout, 30, fun tls12/0}},
      {"cleartext reports tcp and no TLS version",
       {timeout, 30, fun cleartext/0}},
      {"no sni_hostname without SNI, and never on the client",
       {timeout, 30, fun no_sni/0}},
      {"a closed connection returns {error, closed}",
       {timeout, 30, fun closed/0}},
      {"still answers in closing, after a connection error",
       {timeout, 30, fun closing/0}},
      {"a TLS socket answers as its connection",
       {timeout, 30, fun socket_tls/0}},
      {"a TCP socket answers as its connection",
       {timeout, 30, fun socket_tcp/0}}]}.

tls13() ->
    {Client, Server, Ref} = connect(#{}),
    try
        ?assertMatch({ok, #{transport := ssl, tls_version := 'tlsv1.3',
                            alpn := <<"h2">>}}, h2:connection_info(Client)),
        ?assertMatch({ok, #{transport := ssl, tls_version := 'tlsv1.3',
                            alpn := <<"h2">>, sni_hostname := "localhost"}},
                     h2:connection_info(Server))
    after
        stop(Client, Ref)
    end.

tls12() ->
    {Client, Server, Ref} = connect(#{ssl_opts => [{versions, ['tlsv1.2']}]}),
    try
        ?assertMatch({ok, #{transport := ssl, tls_version := 'tlsv1.2'}},
                     h2:connection_info(Client)),
        ?assertMatch({ok, #{transport := ssl, tls_version := 'tlsv1.2'}},
                     h2:connection_info(Server))
    after
        stop(Client, Ref)
    end.

cleartext() ->
    Self = self(),
    {ok, Ref} = h2:start_server(0, #{transport => tcp, handler => handler(Self)}),
    {ok, Client} = h2:connect("127.0.0.1", h2:server_port(Ref), #{transport => tcp}),
    try
        Server = server_conn(Client),
        {ok, CInfo} = h2:connection_info(Client),
        {ok, SInfo} = h2:connection_info(Server),
        ?assertEqual(#{transport => tcp}, CInfo),
        ?assertEqual(#{transport => tcp}, SInfo)
    after
        stop(Client, Ref)
    end.

%% A client that sends no server name gives the server no sni_hostname. OTP
%% fills in sni_hostname only on the server side.
no_sni() ->
    {Cert, Key} = gen_certs(),
    Self = self(),
    {ok, Ref} = h2:start_server(0, #{cert => Cert, key => Key,
                                     handler => handler(Self)}),
    {ok, Client} = h2:connect("127.0.0.1", h2:server_port(Ref),
                              #{ssl_opts => [{verify, verify_none},
                                             {server_name_indication, disable}]}),
    try
        Server = server_conn(Client),
        {ok, CInfo} = h2:connection_info(Client),
        {ok, SInfo} = h2:connection_info(Server),
        ?assertMatch(#{transport := ssl, alpn := <<"h2">>}, SInfo),
        ?assertNot(maps:is_key(sni_hostname, SInfo)),
        ?assertNot(maps:is_key(sni_hostname, CInfo))
    after
        stop(Client, Ref)
    end.

%% Once the connection process is gone the call returns, it does not exit.
closed() ->
    {Client, Server, Ref} = connect(#{}),
    CRef = monitor(process, Client),
    SRef = monitor(process, Server),
    ok = h2:close(Client),
    [receive {'DOWN', R, process, _, _} -> ok after 5000 -> error(not_down) end
     || R <- [CRef, SRef]],
    ?assertEqual({error, closed}, h2:connection_info(Client)),
    ?assertEqual({error, closed}, h2:connection_info(Server)),
    ok = h2:stop_server(Ref).

%% A zero WINDOW_UPDATE increment on stream 0 is a connection error
%% (RFC 9113 §6.9): the server sends GOAWAY and waits in `closing' for the
%% peer to close. It still answers there.
closing() ->
    {Cert, Key} = gen_certs(),
    {ok, Ref} = h2:start_server(0, #{cert => Cert, key => Key,
                                     handler => handler(self())}),
    {Sock, Relay, Server} = closing_server(h2:server_port(Ref)),
    try
        ?assertMatch({ok, #{transport := ssl, tls_version := _,
                            alpn := <<"h2">>, sni_hostname := "localhost"}},
                     h2:connection_info(Server))
    after
        Relay ! stop,
        _ = ssl:close(Sock),
        h2:stop_server(Ref)
    end.

socket_tls() ->
    {Cert, Key} = gen_certs(),
    {ok, LSock} = ssl:listen(0, [binary, {active, false}, {reuseaddr, true},
                                 {certfile, Cert}, {keyfile, Key},
                                 {alpn_preferred_protocols, [<<"h2">>]}]),
    {ok, {_, Port}} = ssl:sockname(LSock),
    Accept = fun() ->
                     {ok, TS} = ssl:transport_accept(LSock, 5000),
                     {ok, S} = ssl:handshake(TS, 5000),
                     S
             end,
    Acceptor = serve_accepted(Accept),
    try
        {ok, Client} = h2:connect("localhost", Port,
                                  #{ssl_opts => [{verify, verify_none},
                                                 {server_name_indication,
                                                  "localhost"}]}),
        Server = server_conn(Client),
        SockInfo = sock_info(),
        ?assertMatch({ok, #{transport := ssl, alpn := <<"h2">>,
                            sni_hostname := "localhost"}}, SockInfo),
        ?assertEqual(SockInfo, h2:connection_info(Server)),
        _ = h2:close(Client)
    after
        Acceptor ! stop,
        ssl:close(LSock)
    end.

socket_tcp() ->
    {ok, LSock} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}]),
    {ok, Port} = inet:port(LSock),
    Accept = fun() -> {ok, S} = gen_tcp:accept(LSock, 5000), S end,
    Acceptor = serve_accepted(Accept),
    try
        {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
        Server = server_conn(Client),
        ?assertEqual({ok, #{transport => tcp}}, sock_info()),
        ?assertEqual({ok, #{transport => tcp}}, h2:connection_info(Server)),
        _ = h2:close(Client)
    after
        Acceptor ! stop,
        gen_tcp:close(LSock)
    end.

%% ---------------------------------------------------------------------------

%% Accept a socket, report h2:connection_info/1 on it, then serve it. The
%% acceptor stays alive: serve_socket/2 links the connection to it.
serve_accepted(Accept) ->
    Self = self(),
    spawn(fun() ->
                  Sock = Accept(),
                  Self ! {sock_info, h2:connection_info(Sock)},
                  {ok, _} = h2:serve_socket(Sock, #{handler => handler(Self)}),
                  receive stop -> ok end
          end).

sock_info() ->
    receive {sock_info, Info} -> Info after 5000 -> error(no_sock_info) end.

%% A raw TLS client opens one stream, then breaks the protocol and keeps its
%% socket open, so the server connection stays in `closing'. It talks through
%% a relay that drops what the server sends from then on: OTP's ssl would
%% answer the server's close_notify by closing.
closing_server(Port) ->
    {Relay, RelayPort} = relay(Port),
    {ok, Sock} = ssl:connect("localhost", RelayPort,
                             [binary, {active, false}, {verify, verify_none},
                              {alpn_advertised_protocols, [<<"h2">>]}], 5000),
    Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>},
               {<<":scheme">>, <<"https">>}, {<<":authority">>, <<"localhost">>}],
    {Block, _} = h2_hpack:encode(Headers, h2_hpack:new_context()),
    ok = ssl:send(Sock, [<<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>,
                         h2_frame:encode(h2_frame:settings([])),
                         h2_frame:encode(h2_frame:settings_ack()),
                         h2_frame:encode(h2_frame:headers(1, Block, true))]),
    Server = receive {server_conn, C} -> C after 5000 -> error(no_request) end,
    Relay ! hold,
    ok = ssl:send(Sock, <<4:24, 8:8, 0:8, 0:1, 0:31, 0:32>>),
    ok = wait_state(Server, closing, 200),
    {Sock, Relay, Server}.

%% A TCP relay to Port for one connection. After `hold' it drops what the
%% server sends and ignores its half-close.
relay(Port) ->
    {ok, L} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}]),
    {ok, RelayPort} = inet:port(L),
    Relay = spawn(fun() ->
                          {ok, Down} = gen_tcp:accept(L, 5000),
                          {ok, Up} = gen_tcp:connect("localhost", Port,
                                                     [binary, {active, true},
                                                      {exit_on_close, false}]),
                          ok = inet:setopts(Down, [{active, true}]),
                          relay_loop(Down, Up, forward)
                  end),
    ok = gen_tcp:controlling_process(L, Relay),
    {Relay, RelayPort}.

relay_loop(Down, Up, Mode) ->
    receive
        {tcp, Down, Data} ->
            _ = gen_tcp:send(Up, Data), relay_loop(Down, Up, Mode);
        {tcp, Up, Data} when Mode =:= forward ->
            _ = gen_tcp:send(Down, Data), relay_loop(Down, Up, Mode);
        hold ->
            relay_loop(Down, Up, hold);
        stop ->
            gen_tcp:close(Down), gen_tcp:close(Up);
        _ ->
            relay_loop(Down, Up, Mode)
    end.

wait_state(Conn, Name, 0) ->
    error({not_in_state, Name, sys:get_state(Conn)});
wait_state(Conn, Name, N) ->
    case sys:get_state(Conn) of
        {Name, _} -> ok;
        _ -> timer:sleep(10), wait_state(Conn, Name, N - 1)
    end.


connect(ServerExtra) ->
    {Cert, Key} = gen_certs(),
    Self = self(),
    {ok, Ref} = h2:start_server(0, maps:merge(#{cert => Cert, key => Key,
                                                handler => handler(Self)},
                                              ServerExtra)),
    {ok, Client} = h2:connect("localhost", h2:server_port(Ref),
                              #{ssl_opts => [{verify, verify_none},
                                             {server_name_indication, "localhost"}]}),
    {Client, server_conn(Client), Ref}.

handler(Test) ->
    fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Test ! {server_conn, Conn},
        h2:send_response(Conn, StreamId, 200, []),
        h2:send_data(Conn, StreamId, <<>>, true)
    end.

server_conn(Client) ->
    {ok, _} = h2:request(Client, <<"GET">>, <<"/">>, [{<<"host">>, <<"localhost">>}]),
    receive {server_conn, C} -> C after 5000 -> error(no_server_conn) end.

stop(Client, Ref) ->
    _ = h2:close(Client),
    ok = h2:stop_server(Ref).

gen_certs() ->
    Dir = filename:join("/tmp", "h2_connection_info_" ++ os:getpid()),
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
