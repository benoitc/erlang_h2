%% @doc A client connection is not linked to its owner. It monitors the
%% owner, stops with `{shutdown, {owner_exit, Reason}}' when the owner exits,
%% and reports every close with `{h2, Conn, {closed, Reason}}'. A server
%% closing the connection never reaches the owner, or the process that called
%% h2:connect, as an exit signal.
%%
%% Every case drives an h2 client against a raw gen_tcp server peer.
-module(h2_client_owner_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).

-define(HEADERS, 1).

client_owner_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"the server answers and closes: the owner survives",
       {timeout, 30, fun() -> owner_survives_server_close(false) end}},
      {"the server answers, sends GOAWAY and closes: the owner survives",
       {timeout, 30, fun() -> owner_survives_server_close(true) end}},
      {"the server answers and closes: a trapping owner gets no exit",
       {timeout, 30, fun() -> owner_trapping_gets_no_exit(false) end}},
      {"the server answers, sends GOAWAY and closes: a trapping owner gets no exit",
       {timeout, 30, fun() -> owner_trapping_gets_no_exit(true) end}},
      {"the server closes after the preface: connect returns an error",
       {timeout, 30, fun() -> close_during_setup(preface) end}},
      {"the server closes after its SETTINGS: connect returns an error",
       {timeout, 30, fun() -> close_during_setup(settings) end}},
      {"after a hand-off the server closes: the caller of connect survives",
       {timeout, 30, fun handoff_caller_survives_server_close/0}},
      {"after a hand-off the caller of connect exits: the connection stays",
       {timeout, 30, fun handoff_caller_exit_keeps_connection/0}},
      {"the owner is killed: the connection stops with owner_exit",
       {timeout, 30, fun owner_killed_stops_connection/0}},
      {"guard: the owner of a handed-off connection is killed",
       {timeout, 30, fun owner_killed_after_handoff/0}},
      {"guard: the owner is killed while connect starts the connection",
       {timeout, 60, fun owner_killed_during_connect/0}},
      {"guard: the owner is dead when the connection starts",
       {timeout, 30, fun owner_dead_at_start/0}}]}.

%% ---------------------------------------------------------------------------
%% Server close
%% ---------------------------------------------------------------------------

%% The server answers and closes, after a GOAWAY or without one. The owner,
%% which does not trap exits, gets the whole response and
%% `{closed, tcp_closed}', and is still alive.
owner_survives_server_close(GoAway) ->
    with_peer(fun(Raw) -> answer_then_close(Raw, GoAway) end, fun(Port) ->
        {Owner, Saw} = run_owner(Port, false),
        assert_closed_response(Saw, GoAway),
        ?assert(is_process_alive(Owner)),
        exit(Owner, kill)
    end).

%% The same with an owner that traps exits: it gets no `{'EXIT', Conn, _}'.
owner_trapping_gets_no_exit(GoAway) ->
    with_peer(fun(Raw) -> answer_then_close(Raw, GoAway) end, fun(Port) ->
        {Owner, Saw} = run_owner(Port, true),
        assert_closed_response(Saw, GoAway),
        ?assertEqual([], maps:get(exits, Saw)),
        exit(Owner, kill)
    end).

%% The server closes before the SETTINGS exchange ends: right after the
%% client preface, or after its own SETTINGS without acknowledging the
%% client's. h2:connect returns an error, the caller is alive, and the
%% connection process it started is gone.
close_during_setup(Stage) ->
    with_peer(fun(Raw) -> close_in_setup(Raw, Stage) end, fun(Port) ->
        Test = self(),
        Caller = spawn(fun() ->
            receive go -> ok end,
            Test ! {connect, self(),
                    h2:connect("127.0.0.1", Port, #{transport => tcp})},
            stay_alive()
        end),
        CRef = erlang:monitor(process, Caller),
        1 = erlang:trace(Caller, true, [procs, set_on_spawn, {tracer, Test}]),
        Caller ! go,
        Conn = receive {trace, Caller, spawn, Pid, _} -> Pid
               after 5000 -> error(no_spawn)
               end,
        try
            Result = receive
                {connect, Caller, R} -> R;
                {'DOWN', CRef, process, Caller, Why} -> error({caller_died, Why})
            after 5000 -> error(no_connect_result)
            end,
            ?assertMatch({error, _}, Result),
            ?assertNot(is_process_alive(Conn)),
            receive {trace, Conn, exit, _} -> ok
            after 1000 -> error(connection_left)
            end,
            receive
                {'DOWN', CRef, process, Caller, Reason} ->
                    error({caller_died, Reason})
            after 200 -> ok
            end
        after
            exit(Caller, kill),
            flush_trace()
        end
    end).

%% ---------------------------------------------------------------------------
%% Hand-off
%% ---------------------------------------------------------------------------

%% The process that called connect hands the connection to this one, then
%% the server closes: that process is still alive.
handoff_caller_survives_server_close() ->
    with_peer(fun(Raw) -> answer_then_close(Raw, false) end, fun(Port) ->
        {Caller, Conn} = spawn_connect(Port, false),
        CRef = erlang:monitor(process, Caller),
        ok = h2:controlling_process(Conn, self()),
        assert_closed_response(get_until_down(Conn), false),
        receive
            {'DOWN', CRef, process, Caller, Reason} ->
                error({caller_died, Reason})
        after 200 -> ok
        end,
        exit(Caller, kill)
    end).

%% After a hand-off, the process that called connect exits normally: the
%% connection keeps serving its new owner.
handoff_caller_exit_keeps_connection() ->
    with_peer(fun answer_each/1, fun(Port) ->
        Test = self(),
        {Caller, CRef} = spawn_monitor(fun() ->
            {ok, Conn} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
            ok = h2:controlling_process(Conn, Test),
            Test ! {conn, self(), Conn}
        end),
        Conn = receive {conn, Caller, C} -> C after 5000 -> error(no_conn) end,
        receive {'DOWN', CRef, process, Caller, normal} -> ok
        after 5000 -> error(caller_alive)
        end,
        try
            {ok, Sid} = h2:request(Conn, <<"GET">>, <<"/">>,
                                   [{<<"host">>, <<"x">>}]),
            ?assertEqual({200, <<"bye">>}, response(Conn, Sid))
        after
            try h2:close(Conn) catch _:_ -> ok end
        end
    end).

%% ---------------------------------------------------------------------------
%% Owner exit
%% ---------------------------------------------------------------------------

%% The owner is killed and the connection stops with
%% `{shutdown, {owner_exit, killed}}'.
owner_killed_stops_connection() ->
    with_peer(fun hold_open/1, fun(Port) ->
        {Owner, Conn} = spawn_connect(Port, false),
        ?assertEqual({shutdown, {owner_exit, killed}}, kill_and_wait(Owner, Conn))
    end).

%% Guard: the same for the owner a connection was handed to. The process
%% that called connect traps exits and stays alive, so only the new owner's
%% monitor can stop the connection.
owner_killed_after_handoff() ->
    with_peer(fun hold_open/1, fun(Port) ->
        {Caller, Conn} = spawn_connect(Port, true),
        Owner = spawn(fun stay_alive/0),
        Caller ! {handoff, Conn, Owner, self()},
        receive {handed_off, Caller, ok} -> ok
        after 5000 -> error(no_handoff)
        end,
        ?assertEqual({shutdown, {owner_exit, killed}}, kill_and_wait(Owner, Conn)),
        exit(Caller, kill)
    end).

%% Guard: the owner is killed while connect is starting the connection.
%% Each kill lands 5 to 500 us after the connection process is spawned, and
%% that process must stop. At least one kill must land before connect
%% returned, or the window was never hit.
owner_killed_during_connect() ->
    with_peer(fun hold_open/1, fun(Port) ->
        Hits = lists:sum([kill_connect(Port, D) || D <- lists:seq(5, 500, 5)]),
        ?assert(Hits > 0)
    end).

%% Guard: the owner is already dead when the connection starts, as when it
%% dies inside start/4 before init/1 takes its monitor. The monitor fires at
%% once and the connection stops with `{shutdown, {owner_exit, noproc}}'.
owner_dead_at_start() ->
    with_peer(fun silent/1, fun(Port) ->
        {ok, Sock} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}]),
        {Owner, ORef} = spawn_monitor(fun() -> ok end),
        receive {'DOWN', ORef, process, Owner, _} -> ok end,
        Test = self(),
        Starter = spawn(fun() ->
            receive go -> ok end,
            Test ! {started, self(), start_conn(Sock, Owner)},
            stay_alive()
        end),
        1 = erlang:trace(Starter, true, [procs, set_on_spawn, {tracer, Test}]),
        Starter ! go,
        try
            Conn = receive {started, Starter, {ok, C}} -> C
                   after 5000 -> error(not_started)
                   end,
            receive {trace, Conn, exit, Reason} ->
                ?assertEqual({shutdown, {owner_exit, noproc}}, Reason)
            after 1000 -> error(connection_left)
            end
        after
            exit(Starter, kill),
            flush_trace(),
            gen_tcp:close(Sock)
        end
    end).

%% The connection under test, owned by a process other than the caller.
start_conn(Sock, Owner) ->
    h2_connection:start(client, Sock, Owner, #{}).

%% ---------------------------------------------------------------------------
%% Client side
%% ---------------------------------------------------------------------------

stay_alive() ->
    receive after infinity -> ok end.

%% Spawn a process that connects and stays alive; it hands the connection
%% over on request. Returns it and the connection.
spawn_connect(Port, Trap) ->
    Test = self(),
    Pid = spawn(fun() ->
        _ = process_flag(trap_exit, Trap),
        {ok, Conn} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
        Test ! {conn, self(), Conn},
        receive
            {handoff, Conn, To, From} ->
                From ! {handed_off, self(), h2:controlling_process(Conn, To)},
                stay_alive()
        end
    end),
    receive {conn, Pid, Conn} -> {Pid, Conn}
    after 5000 -> error(no_conn)
    end.

%% Spawn an owner that connects, sends one GET and reports what it received
%% until the connection is gone, then stays alive. Fails if the owner dies
%% first.
run_owner(Port, Trap) ->
    Test = self(),
    Owner = spawn(fun() ->
        _ = process_flag(trap_exit, Trap),
        {ok, Conn} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
        Test ! {owner_saw, self(), get_until_down(Conn)},
        stay_alive()
    end),
    Ref = erlang:monitor(process, Owner),
    receive
        {owner_saw, Owner, Saw} ->
            erlang:demonitor(Ref, [flush]),
            {Owner, Saw};
        {'DOWN', Ref, process, Owner, Reason} ->
            error({owner_died, Reason})
    after 5000 -> error(no_owner_report)
    end.

%% Send one GET on Conn and collect what the calling process receives for
%% it, events and exit signals, until the connection process is gone.
get_until_down(Conn) ->
    Ref = erlang:monitor(process, Conn),
    {ok, Sid} = h2:request(Conn, <<"GET">>, <<"/">>, [{<<"host">>, <<"x">>}]),
    collect_until_down(Conn, Ref, #{sid => Sid, events => [], exits => []}).

collect_until_down(Conn, Ref, #{events := Es, exits := Xs} = Acc) ->
    receive
        {h2, Conn, Event} ->
            collect_until_down(Conn, Ref, Acc#{events := Es ++ [Event]});
        {'EXIT', Conn, Reason} ->
            collect_until_down(Conn, Ref, Acc#{exits := Xs ++ [Reason]});
        {'DOWN', Ref, process, Conn, Reason} ->
            %% An exit signal may trail the monitor: give it a moment.
            Late = receive {'EXIT', Conn, R} -> [R] after 100 -> [] end,
            Acc#{exits := Xs ++ Late, down => Reason}
    after 5000 -> error({no_close, Acc})
    end.

%% The whole answer_then_close/2 response, then the server's close.
assert_closed_response(#{sid := Sid, events := Events} = Saw, GoAway) ->
    ?assertMatch({response, Sid, 200, _}, lists:keyfind(response, 1, Events)),
    ?assertEqual(<<"bye">>, << <<D/binary>> || {data, I, D, _} <- Events,
                                               I =:= Sid >>),
    ?assertMatch([_], [E || {data, I, _, true} = E <- Events, I =:= Sid]),
    ?assertEqual(GoAway, lists:member({goaway, Sid, no_error}, Events)),
    ?assert(lists:member({closed, tcp_closed}, Events)),
    ?assertEqual({shutdown, tcp_closed}, maps:get(down, Saw)).

response(Conn, Sid) ->
    receive {h2, Conn, {response, Sid, Status, _}} -> {Status, body(Conn, Sid, <<>>)}
    after 5000 -> error(no_response)
    end.

body(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, D, true}} -> <<Acc/binary, D/binary>>;
        {h2, Conn, {data, Sid, D, false}} -> body(Conn, Sid, <<Acc/binary, D/binary>>)
    after 5000 -> error({no_body_end, Acc})
    end.

kill_and_wait(Owner, Conn) ->
    Ref = erlang:monitor(process, Conn),
    exit(Owner, kill),
    receive {'DOWN', Ref, process, Conn, Reason} -> Reason
    after 5000 -> error(connection_survived_owner)
    end.

%% Run connect in a fresh process and kill it DelayUs after it spawns the
%% connection, then wait for the connection to stop. Returns 1 when the kill
%% landed before connect returned, else 0.
kill_connect(Port, DelayUs) ->
    Test = self(),
    Owner = spawn(fun() ->
        receive go -> ok end,
        {ok, _} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
        Test ! {connected, self()},
        stay_alive()
    end),
    1 = erlang:trace(Owner, true, [procs, set_on_spawn, {tracer, Test}]),
    Owner ! go,
    Conn = receive {trace, Owner, spawn, Pid, _} -> Pid
           after 5000 -> error(no_spawn)
           end,
    spin(erlang:monotonic_time(microsecond) + DelayUs),
    exit(Owner, kill),
    receive {trace, Conn, exit, _} -> ok
    after 5000 -> error({connection_left, DelayUs})
    end,
    Returned = receive {connected, Owner} -> true after 0 -> false end,
    flush_trace(),
    case Returned of
        true -> 0;
        false -> 1
    end.

spin(Until) ->
    case erlang:monotonic_time(microsecond) >= Until of
        true -> ok;
        false -> spin(Until)
    end.

flush_trace() ->
    receive
        {trace, _, _, _} -> flush_trace();
        {trace, _, _, _, _} -> flush_trace()
    after 0 -> ok
    end.

%% ---------------------------------------------------------------------------
%% Raw server peer
%% ---------------------------------------------------------------------------

%% Listen on a free port and run Peer(Raw) in a new process for every
%% connection accepted, then run Fun(Port).
with_peer(Peer, Fun) ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {packet, raw},
                                  {reuseaddr, true}]),
    {ok, Port} = inet:port(LS),
    Acceptor = spawn(fun() -> accept_loop(LS, Peer) end),
    try
        Fun(Port)
    after
        exit(Acceptor, kill),
        gen_tcp:close(LS),
        flush()
    end.

accept_loop(LS, Peer) ->
    case gen_tcp:accept(LS) of
        {ok, S} ->
            Pid = spawn(fun() ->
                receive {go, S} -> Peer(#{sock => S, buf => <<>>}) end
            end),
            ok = gen_tcp:controlling_process(S, Pid),
            Pid ! {go, S},
            accept_loop(LS, Peer);
        {error, _} ->
            ok
    end.

%% Read the client preface and send SETTINGS and an ACK of the client's.
%% Returns closed when the client went away first.
handshake(#{sock := S} = Raw) ->
    case gen_tcp:recv(S, byte_size(?PREFACE), 5000) of
        {ok, ?PREFACE} ->
            ok = gen_tcp:send(S, [h2_frame:encode(h2_frame:settings([])),
                                  h2_frame:encode(h2_frame:settings_ack())]),
            {ok, Raw};
        _ ->
            closed
    end.

%% Answer the first request with 200 and `bye', send GOAWAY if asked, then
%% close.
answer_then_close(Raw0, GoAway) ->
    {ok, Raw} = handshake(Raw0),
    {ok, Sid, #{sock := S} = Raw1} = next_request(Raw),
    GoAwayFrame = [h2_frame:encode(h2_frame:goaway(Sid, no_error, <<>>)) || GoAway],
    ok = gen_tcp:send(S, [response_frames(Sid), GoAwayFrame]),
    close_peer(Raw1).

%% Close during the SETTINGS exchange: after the client preface, or after
%% sending SETTINGS without acknowledging the client's.
close_in_setup(#{sock := S} = Raw, Stage) ->
    {ok, ?PREFACE} = gen_tcp:recv(S, byte_size(?PREFACE), 5000),
    case Stage of
        preface -> ok;
        settings -> ok = gen_tcp:send(S, h2_frame:encode(h2_frame:settings([])))
    end,
    close_peer(Raw).

%% Answer every request with 200 and `bye' until the client closes.
answer_each(Raw0) ->
    case handshake(Raw0) of
        {ok, Raw} -> answer_loop(Raw);
        closed -> ok
    end.

answer_loop(#{sock := S} = Raw) ->
    case next_request(Raw) of
        {ok, Sid, Raw1} ->
            ok = gen_tcp:send(S, response_frames(Sid)),
            answer_loop(Raw1);
        {error, _} ->
            gen_tcp:close(S)
    end.

%% Complete the handshake and keep the connection open until the client
%% closes it.
hold_open(#{sock := S} = Raw) ->
    _ = handshake(Raw),
    drain(S),
    gen_tcp:close(S).

%% Read and drop everything until the client closes.
silent(#{sock := S}) ->
    drain(S),
    gen_tcp:close(S).

response_frames(Sid) ->
    {Block, _} = h2_hpack:encode([{<<":status">>, <<"200">>}], h2_hpack:new_context()),
    [h2_frame:encode(h2_frame:headers(Sid, Block, false)),
     h2_frame:encode(h2_frame:data(Sid, <<"bye">>, true))].

%% Read frames up to the client's next HEADERS; returns its stream id.
next_request(Raw) ->
    case recv_frame(Raw) of
        {ok, {?HEADERS, _, Sid, _}, Raw1} -> {ok, Sid, Raw1};
        {ok, _, Raw1} -> next_request(Raw1);
        {error, _} = Error -> Error
    end.

recv_frame(#{sock := S, buf := Buf} = Raw) ->
    case Buf of
        <<Len:24, Type:8, Flags:8, _:1, Sid:31, Payload:Len/binary, Rest/binary>> ->
            {ok, {Type, Flags, Sid, Payload}, Raw#{buf := Rest}};
        _ ->
            case gen_tcp:recv(S, 0, 10000) of
                {ok, Data} -> recv_frame(Raw#{buf := <<Buf/binary, Data/binary>>});
                {error, _} = Error -> Error
            end
    end.

%% Close with a FIN: shut the write side, then read until the client closes,
%% so bytes left unread cannot turn the close into a reset.
close_peer(#{sock := S}) ->
    ok = gen_tcp:shutdown(S, write),
    drain(S),
    gen_tcp:close(S).

drain(S) ->
    case gen_tcp:recv(S, 0, 10000) of
        {ok, _} -> drain(S);
        {error, _} -> ok
    end.

flush() ->
    receive _ -> flush() after 0 -> ok end.

-endif.
