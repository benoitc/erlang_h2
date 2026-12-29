%% @doc Deterministic fault-injecting transport helper for test-only use.
%%
%% Implements `send/2' matching `gen_tcp:send/2' / `ssl:send/2' so in-module
%% `-ifdef(TEST)' tests in `h2_connection' can succeed on write #1 (e.g.
%% SETTINGS ACK or buffered DATA) and fail deterministically on write #2 (e.g.
%% buffered DATA flush or deferred trailers), while recording every wire frame
%% attempted.
-module(h2_fault_transport).

-export([start/1, send/2, writes/1, stop/1]).

-spec start([ok | {error, term()}]) -> pid().
start(Outcomes) ->
    spawn_link(fun() -> loop(Outcomes, []) end).

-spec send(pid(), iodata()) -> ok | {error, term()}.
send(Pid, IoData) ->
    Ref = make_ref(),
    Pid ! {send, self(), Ref, iolist_to_binary(IoData)},
    receive
        {send_reply, Ref, Reply} -> Reply
    after 5000 ->
        error(fault_transport_timeout)
    end.

-spec writes(pid()) -> [binary()].
writes(Pid) ->
    Ref = make_ref(),
    Pid ! {writes, self(), Ref},
    receive
        {writes_reply, Ref, Writes} -> Writes
    after 5000 ->
        error(fault_transport_timeout)
    end.

-spec stop(pid()) -> ok.
stop(Pid) ->
    Pid ! stop,
    ok.

loop(Outcomes, Writes) ->
    receive
        {send, From, Ref, Bin} ->
            {Reply, Rest} = case Outcomes of
                [H | T] -> {H, T};
                []      -> {ok, []}
            end,
            From ! {send_reply, Ref, Reply},
            loop(Rest, [Bin | Writes]);
        {writes, From, Ref} ->
            From ! {writes_reply, Ref, lists:reverse(Writes)},
            loop(Outcomes, Writes);
        stop ->
            ok
    end.
