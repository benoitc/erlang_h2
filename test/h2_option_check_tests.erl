%% @doc An invalid `connection_window_size', `max_body_size' or
%% `goaway_timeout' is refused before a socket is opened or taken. Before,
%% h2:start_server/2 listened and then dropped every connection it accepted,
%% h2:serve_socket/2 took the socket and closed it, and h2:connect/3 dialed
%% the server and left the socket open.
-module(h2_option_check_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

option_check_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"start_server refuses an invalid option before it listens",
       fun start_server_refuses/0},
      {"serve_socket refuses an invalid option and leaves the socket alone",
       fun serve_socket_refuses/0},
      {"connect refuses an invalid option before it dials",
       fun connect_refuses/0},
      {"guard: the boundary values are accepted",
       {timeout, 30, fun boundary_values_accepted/0}}]}.

%% Each invalid option with the error it has always been reported with.
invalid() ->
    [{#{connection_window_size => 10}, {invalid_option, {connection_window_size, 10}}},
     {#{connection_window_size => 65534}, {invalid_option, {connection_window_size, 65534}}},
     {#{connection_window_size => big}, {invalid_option, {connection_window_size, big}}},
     {#{max_body_size => -1}, {badarg, {max_body_size, -1}}},
     {#{goaway_timeout => foo}, {badarg, {goaway_timeout, foo}}}].

start_server_refuses() ->
    Before = supervisor:which_children(h2_sup),
    lists:foreach(fun({Bad, Reason}) ->
        ?assertEqual({error, Reason},
                     h2:start_server(0, Bad#{transport => tcp, handler => fun handler/5})),
        ?assertEqual(Before, supervisor:which_children(h2_sup))
    end, invalid()).

%% The socket is still the caller's and still open after each refusal.
serve_socket_refuses() ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(LS),
    {ok, Client} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}]),
    {ok, Sock} = gen_tcp:accept(LS, 5000),
    try
        lists:foreach(fun({Bad, Reason}) ->
            ?assertEqual({error, Reason},
                         h2:serve_socket(Sock, Bad#{handler => fun handler/5})),
            ?assertEqual(ok, gen_tcp:controlling_process(Sock, self())),
            ok = gen_tcp:send(Sock, <<"x">>),
            ?assertEqual({ok, <<"x">>}, gen_tcp:recv(Client, 1, 1000))
        end, invalid())
    after
        gen_tcp:close(Client),
        gen_tcp:close(Sock),
        gen_tcp:close(LS)
    end.

%% Over TCP and TLS, nothing reaches the listener.
connect_refuses() ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(LS),
    try
        [begin
             ?assertEqual({error, Reason},
                          h2:connect("127.0.0.1", Port, Bad#{transport => T})),
             ?assertEqual({error, timeout}, gen_tcp:accept(LS, 100))
         end || T <- [tcp, ssl], {Bad, Reason} <- invalid()]
    after
        gen_tcp:close(LS)
    end.

%% The lowest and highest valid values still start a server that a client
%% with the same options can connect to.
boundary_values_accepted() ->
    lists:foreach(fun(Good) ->
        {ok, Ref} = h2:start_server(0, Good#{transport => tcp, handler => fun handler/5}),
        try
            {ok, Conn} = h2:connect("127.0.0.1", h2:server_port(Ref),
                                    Good#{transport => tcp}),
            ok = h2:close(Conn)
        after
            h2:stop_server(Ref)
        end
    end, [#{connection_window_size => 65535},
          #{connection_window_size => 2147483647},
          #{max_body_size => 1},
          #{max_body_size => infinity},
          #{goaway_timeout => 0},
          #{goaway_timeout => infinity}]).

handler(Conn, StreamId, _Method, _Path, _Headers) ->
    ok = h2:send_response(Conn, StreamId, 200, []),
    ok = h2:send_data(Conn, StreamId, <<"ok">>, true).

-endif.
