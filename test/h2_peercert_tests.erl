%% @doc h2:peercert/1 returns the peer's TLS certificate (DER), read inside the
%% connection process. A server only gets a client certificate when it asks
%% for one with `verify => verify_peer' and `cacerts'.
-module(h2_peercert_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

peercert_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"server sees the client certificate", {timeout, 30, fun client_cert/0}},
      {"no client certificate", {timeout, 30, fun no_client_cert/0}},
      {"cleartext has no certificate", {timeout, 30, fun cleartext/0}},
      {"answers after GOAWAY on both ends", {timeout, 30, fun after_goaway/0}},
      {"a closed connection returns {error, closed}", {timeout, 30, fun closed/0}},
      {"still answers in closing, after a connection error",
       {timeout, 30, fun closing/0}},
      {"a TLS socket answers as its connection", {timeout, 30, fun socket_tls/0}},
      {"a TCP socket answers as its connection", {timeout, 30, fun socket_tcp/0}}]}.

client_cert() ->
    #{client := {CCert, CKey}} = Certs = certs(),
    {Client, Server, Ref} = tls(Certs, [{certfile, CCert}, {keyfile, CKey}]),
    try
        ?assertEqual({ok, der(CCert)}, h2:peercert(Server))
    after
        stop(Client, Ref)
    end.

no_client_cert() ->
    {Client, Server, Ref} = tls(certs(), []),
    try
        ?assertEqual({error, no_peercert}, h2:peercert(Server))
    after
        stop(Client, Ref)
    end.

cleartext() ->
    Self = self(),
    {ok, Ref} = h2:start_server(0, #{transport => tcp, handler => handler(Self)}),
    {ok, Client} = h2:connect("127.0.0.1", h2:server_port(Ref), #{transport => tcp}),
    try
        Server = server_conn(Client),
        ?assertEqual({error, no_peercert}, h2:peercert(Server)),
        ?assertEqual({error, no_peercert}, h2:peercert(Client))
    after
        stop(Client, Ref)
    end.

after_goaway() ->
    #{server := {SCert, _}, client := {CCert, CKey}} = Certs = certs(),
    {Client, Server, Ref} = tls(Certs, [{certfile, CCert}, {keyfile, CKey}]),
    try
        ok = h2:goaway(Server),
        receive {h2, Client, {goaway, _, _}} -> ok after 5000 -> error(no_goaway) end,
        %% Server is in goaway_sent, client in goaway_received.
        ?assertEqual({ok, der(CCert)}, h2:peercert(Server)),
        ?assertEqual({ok, der(SCert)}, h2:peercert(Client))
    after
        stop(Client, Ref)
    end.

%% Once the connection process is gone the call returns, it does not exit.
closed() ->
    #{client := {CCert, CKey}} = Certs = certs(),
    {Client, Server, Ref} = tls(Certs, [{certfile, CCert}, {keyfile, CKey}]),
    CRef = monitor(process, Client),
    SRef = monitor(process, Server),
    ok = h2:close(Client),
    [receive {'DOWN', R, process, _, _} -> ok after 5000 -> error(not_down) end
     || R <- [CRef, SRef]],
    ?assertEqual({error, closed}, h2:peercert(Client)),
    ?assertEqual({error, closed}, h2:peercert(Server)),
    ok = h2:stop_server(Ref).

%% A zero WINDOW_UPDATE increment on stream 0 is a connection error
%% (RFC 9113 §6.9): the server sends GOAWAY and waits in `closing' for the
%% peer to close. It still answers there.
closing() ->
    #{client := {CCert, CKey}} = Certs = certs(),
    Ref = tls_server(Certs),
    {Sock, Relay, Server} = closing_server(h2:server_port(Ref),
                                           [{certfile, CCert}, {keyfile, CKey}]),
    try
        ?assertEqual({ok, der(CCert)}, h2:peercert(Server))
    after
        Relay ! stop,
        _ = ssl:close(Sock),
        h2:stop_server(Ref)
    end.

socket_tls() ->
    #{server := {SCert, SKey}, client := {CCert, CKey}, ca := CA} = certs(),
    {ok, LSock} = ssl:listen(0, [binary, {active, false}, {reuseaddr, true},
                                 {certfile, SCert}, {keyfile, SKey},
                                 {verify, verify_peer}, {cacerts, [der(CA)]},
                                 {fail_if_no_peer_cert, false},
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
                                                 {certfile, CCert},
                                                 {keyfile, CKey}]}),
        Server = server_conn(Client),
        ?assertEqual({ok, der(CCert)}, sock_cert()),
        ?assertEqual({ok, der(CCert)}, h2:peercert(Server)),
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
        ?assertEqual({error, no_peercert}, sock_cert()),
        ?assertEqual({error, no_peercert}, h2:peercert(Server)),
        _ = h2:close(Client)
    after
        Acceptor ! stop,
        gen_tcp:close(LSock)
    end.

%% ---------------------------------------------------------------------------

%% Accept a socket, report h2:peercert/1 on it, then serve it. The acceptor
%% stays alive: serve_socket/2 links the connection to it.
serve_accepted(Accept) ->
    Self = self(),
    spawn(fun() ->
                  Sock = Accept(),
                  Self ! {sock_cert, h2:peercert(Sock)},
                  {ok, _} = h2:serve_socket(Sock, #{handler => handler(Self)}),
                  receive stop -> ok end
          end).

sock_cert() ->
    receive {sock_cert, Cert} -> Cert after 5000 -> error(no_sock_cert) end.

%% A raw TLS client opens one stream, then breaks the protocol and keeps its
%% socket open, so the server connection stays in `closing'. It talks through
%% a relay that drops what the server sends from then on: OTP's ssl would
%% answer the server's close_notify by closing.
closing_server(Port, ClientSsl) ->
    {Relay, RelayPort} = relay(Port),
    {ok, Sock} = ssl:connect("localhost", RelayPort,
                             [binary, {active, false}, {verify, verify_none},
                              {alpn_advertised_protocols, [<<"h2">>]}
                              | ClientSsl], 5000),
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


%% fail_if_no_peer_cert => false lets a client without a certificate in,
%% so peercert/1 can report that it sent none.
tls(Certs, ClientSsl) ->
    Ref = tls_server(Certs),
    {ok, Client} = h2:connect("localhost", h2:server_port(Ref),
                              #{ssl_opts => [{verify, verify_none} | ClientSsl]}),
    {Client, server_conn(Client), Ref}.

tls_server(#{server := {SCert, SKey}, ca := CA}) ->
    {ok, Ref} = h2:start_server(0, #{cert => SCert, key => SKey,
                                     verify => verify_peer,
                                     cacerts => [der(CA)],
                                     ssl_opts => [{fail_if_no_peer_cert, false}],
                                     handler => handler(self())}),
    Ref.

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

der(PemFile) ->
    {ok, Pem} = file:read_file(PemFile),
    [{'Certificate', Der, not_encrypted}] = public_key:pem_decode(Pem),
    Der.

%% A self-signed server cert, and a client cert signed by a test CA: OTP
%% rejects a self-signed client cert even when it is listed in cacerts.
certs() ->
    Dir = filename:join("/tmp", "h2_peercert_" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    F = fun(N) -> filename:join(Dir, N) end,
    case filelib:is_regular(F("client-cert.pem")) of
        true -> ok;
        false ->
            Cmds = [
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s -days 1 "
                "-nodes -subj '/CN=localhost'",
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s -days 1 "
                "-nodes -subj '/CN=test-ca'",
                "openssl req -newkey rsa:2048 -keyout ~s -out ~s -nodes "
                "-subj '/CN=client'",
                "openssl x509 -req -in ~s -CA ~s -CAkey ~s -CAcreateserial "
                "-out ~s -days 1"],
            Args = [[F("server-key.pem"), F("server-cert.pem")],
                    [F("ca-key.pem"), F("ca-cert.pem")],
                    [F("client-key.pem"), F("client.csr")],
                    [F("client.csr"), F("ca-cert.pem"), F("ca-key.pem"),
                     F("client-cert.pem")]],
            [os:cmd(lists:flatten(io_lib:format(C ++ " 2>/dev/null", A)))
             || {C, A} <- lists:zip(Cmds, Args)],
            ok
    end,
    #{server => {F("server-cert.pem"), F("server-key.pem")},
      client => {F("client-cert.pem"), F("client-key.pem")},
      ca => F("ca-cert.pem")}.

-endif.
