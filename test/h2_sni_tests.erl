%% @doc h2:connect/3 never sends an IP literal as the TLS server name
%% (RFC 6066 §3), keeps checking the certificate against the address, and
%% keeps a server_name_indication the caller gives.
%% It also checks that an IPv6 address connects over plain TCP.
-module(h2_sni_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

sni_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"an IPv4 address is sent as no server name",
       {timeout, 30, fun ipv4/0}},
      {"an IPv6 address connects and is sent as no server name",
       {timeout, 30, fun ipv6/0}},
      {"a host name is sent as the server name",
       {timeout, 30, fun hostname/0}},
      {"server_name_indication in ssl_opts is kept",
       {timeout, 30, fun explicit_sni/0}},
      {"the certificate is still checked against the address",
       {timeout, 30, fun hostname_check/0}},
      {"an IPv6 address connects over plain TCP",
       {timeout, 30, fun ipv6_tcp/0}}]}.

ipv4() ->
    ?assertNot(maps:is_key(sni_hostname, server_info("127.0.0.1", []))).

ipv6() ->
    {Cert, Key} = certs(),
    case ssl:listen(0, [inet6, {ip, {0, 0, 0, 0, 0, 0, 0, 1}}, binary,
                        {active, false}, {certfile, Cert}, {keyfile, Key},
                        {alpn_preferred_protocols, [<<"h2">>]}]) of
        {ok, LSock} ->
            {ok, {_, Port}} = ssl:sockname(LSock),
            Acceptor = serve_accepted(LSock),
            try
                {ok, Client} = h2:connect("::1", Port,
                                          #{ssl_opts => [{verify, verify_none}]}),
                {ok, Info} = h2:connection_info(server_conn(Client)),
                ?assertMatch(#{transport := ssl, alpn := <<"h2">>}, Info),
                ?assertNot(maps:is_key(sni_hostname, Info)),
                _ = h2:close(Client)
            after
                Acceptor ! stop,
                ssl:close(LSock)
            end;
        {error, Reason} ->
            %% No IPv6 loopback on this host.
            ?debugFmt("IPv6 case skipped: ~p", [Reason])
    end.

%% Not about SNI, but the same host handling: the address is passed on as a
%% tuple, so an IPv6 address connects without TLS too.
ipv6_tcp() ->
    case gen_tcp:listen(0, [inet6, {ip, {0, 0, 0, 0, 0, 0, 0, 1}}, binary,
                            {active, false}]) of
        {ok, LSock} ->
            {ok, Port} = inet:port(LSock),
            Self = self(),
            Acceptor = spawn(fun() ->
                                     {ok, S} = gen_tcp:accept(LSock, 5000),
                                     {ok, _} = h2:serve_socket(
                                                 S, #{handler => handler(Self)}),
                                     receive stop -> ok end
                             end),
            try
                {ok, Client} = h2:connect("::1", Port, #{transport => tcp}),
                {ok, Info} = h2:connection_info(server_conn(Client)),
                ?assertEqual(#{transport => tcp}, Info),
                _ = h2:close(Client)
            after
                Acceptor ! stop,
                gen_tcp:close(LSock)
            end;
        {error, Reason} ->
            %% No IPv6 loopback on this host.
            ?debugFmt("IPv6 case skipped: ~p", [Reason])
    end.

hostname() ->
    ?assertMatch(#{sni_hostname := "localhost"}, server_info("localhost", [])).

explicit_sni() ->
    ?assertMatch(#{sni_hostname := "localhost"},
                 server_info("127.0.0.1", [{server_name_indication, "localhost"}])).

%% The certificate names localhost and no address. Trusted, it is accepted
%% for "localhost" and refused for 127.0.0.1: the address is still checked
%% even though no server name is sent.
hostname_check() ->
    {Cert, Key} = certs(),
    {ok, Ref} = h2:start_server(0, #{cert => Cert, key => Key,
                                     handler => handler(self())}),
    Port = h2:server_port(Ref),
    Verify = #{ssl_opts => [{verify, verify_peer}, {cacerts, [der(ca())]}]},
    try
        {ok, Ok} = h2:connect("localhost", Port, Verify),
        _ = h2:close(Ok),
        {error, {tls_alert, {_, Desc}}} = h2:connect("127.0.0.1", Port, Verify),
        ?assertNotEqual(nomatch, string:find(Desc, "hostname_check_failed"))
    after
        h2:stop_server(Ref)
    end.

%% ---------------------------------------------------------------------------

%% connection_info/1 of the server end of a connection made to Host.
server_info(Host, ClientSsl) ->
    {Cert, Key} = certs(),
    {ok, Ref} = h2:start_server(0, #{cert => Cert, key => Key,
                                     handler => handler(self())}),
    try
        {ok, Client} = h2:connect(Host, h2:server_port(Ref),
                                  #{ssl_opts => [{verify, verify_none} | ClientSsl]}),
        {ok, Info} = h2:connection_info(server_conn(Client)),
        _ = h2:close(Client),
        Info
    after
        h2:stop_server(Ref)
    end.

%% Accept one socket and serve it. The acceptor stays alive: serve_socket/2
%% links the connection to it.
serve_accepted(LSock) ->
    Self = self(),
    spawn(fun() ->
                  {ok, TS} = ssl:transport_accept(LSock, 5000),
                  {ok, S} = ssl:handshake(TS, 5000),
                  {ok, _} = h2:serve_socket(S, #{handler => handler(Self)}),
                  receive stop -> ok end
          end).

handler(Test) ->
    fun(Conn, StreamId, _Method, _Path, _Headers) ->
        Test ! {server_conn, Conn},
        h2:send_response(Conn, StreamId, 200, []),
        h2:send_data(Conn, StreamId, <<>>, true)
    end.

server_conn(Client) ->
    {ok, _} = h2:request(Client, <<"GET">>, <<"/">>, [{<<"host">>, <<"localhost">>}]),
    receive {server_conn, C} -> C after 5000 -> error(no_server_conn) end.

der(PemFile) ->
    {ok, Pem} = file:read_file(PemFile),
    [{'Certificate', Der, not_encrypted}] = public_key:pem_decode(Pem),
    Der.

%% A server certificate for DNS:localhost, with no address in it, signed by
%% a test CA: OTP refuses a self-signed server certificate even when trusted,
%% and checks names only against subjectAltName.
certs() ->
    F = fun(N) -> filename:join(cert_dir(), N) end,
    case filelib:is_regular(F("server-cert.pem")) of
        true -> ok;
        false ->
            ok = file:write_file(F("san.ext"), "subjectAltName=DNS:localhost\n"),
            Cmds = [
                "openssl req -x509 -newkey rsa:2048 -keyout ~s -out ~s -days 1 "
                "-nodes -subj '/CN=test-ca'",
                "openssl req -newkey rsa:2048 -keyout ~s -out ~s -nodes "
                "-subj '/CN=localhost'",
                "openssl x509 -req -in ~s -CA ~s -CAkey ~s -CAcreateserial "
                "-extfile ~s -out ~s -days 1"],
            Args = [[F("ca-key.pem"), F("ca-cert.pem")],
                    [F("server-key.pem"), F("server.csr")],
                    [F("server.csr"), F("ca-cert.pem"), F("ca-key.pem"),
                     F("san.ext"), F("server-cert.pem")]],
            [os:cmd(lists:flatten(io_lib:format(C ++ " 2>/dev/null", A)))
             || {C, A} <- lists:zip(Cmds, Args)],
            ok
    end,
    {F("server-cert.pem"), F("server-key.pem")}.

ca() ->
    filename:join(cert_dir(), "ca-cert.pem").

cert_dir() ->
    Dir = filename:join("/tmp", "h2_sni_" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    Dir.

-endif.
