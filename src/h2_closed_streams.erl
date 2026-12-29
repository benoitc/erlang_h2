%% @doc A bounded memory of how recently closed streams ended.
%%
%% RFC 9113 §5.1 treats a frame that arrives on a closed stream differently
%% depending on how the stream closed: after END_STREAM it is a connection
%% error, after RST_STREAM a stream error. A connection therefore has to
%% remember closed streams for a while, and a peer must not be able to make
%% that memory grow without limit.
%%
%% Two layers, both first in first out:
%% <ul>
%% <li>the ids of the last 100 closed streams, whose full records the
%%     connection still keeps in its stream table. `add/3' returns the ids
%%     that fall out, for the caller to drop from that table;</li>
%% <li>the close reason of the last 10,000 closed streams, kept here.</li>
%% </ul>
%%
%% Past both, `reason/2' answers `unknown' and the connection falls back to
%% the stream id ranges it has used.
%%
%% A stream that this endpoint reset also remembers how many bytes of DATA and
%% how many HEADERS blocks the peer may still have in flight (see `discard/4'
%% and `discard_headers/3'), in the second layer, so that it outlives the
%% stream's full record.
%%
%% Internal: used by `h2_connection' only.
-module(h2_closed_streams).

-export([new/0, add/3, reason/2, no_content/2, discard/3, discard/4, discard_headers/3]).

-export_type([t/0, reason/0]).

%% How many closed streams keep their full record in the stream table.
-define(RECORDS_LIMIT, 100).
%% How many closed streams keep their close reason.
-define(REASONS_LIMIT, 10000).

-record(closed, {
    records = queue:new() :: queue:queue(non_neg_integer()),
    records_count = 0 :: non_neg_integer(),
    reasons = #{} :: #{non_neg_integer() => reason()},
    reasons_q = queue:new() :: queue:queue(non_neg_integer()),
    reasons_count = 0 :: non_neg_integer()
}).

%% `no_content': closed by END_STREAM after a response with no content was
%% sent. It reads as `end_stream' through `reason/2'.
%%
%% `rst': the peer reset the stream. `{rst_sent, DataAllowance, HdrAllowance}':
%% this endpoint did; the peer may still have up to DataAllowance bytes of DATA
%% and HdrAllowance HEADERS blocks on the way. Both read as `rst' through
%% `reason/2'.
-type reason() :: end_stream | no_content | rst
                | {rst_sent, non_neg_integer(), non_neg_integer()}.
-opaque t() :: #closed{}.

-spec new() -> t().
new() ->
    #closed{}.

%% @doc Remember that StreamId closed with Reason. Returns the stream ids whose
%% full record is now past the limit and should be dropped from the stream
%% table.
-spec add(non_neg_integer(), reason(), t()) -> {[non_neg_integer()], t()}.
add(StreamId, Reason, #closed{records = Q, records_count = N,
                              reasons = Reasons, reasons_q = RQ,
                              reasons_count = RN} = Closed) ->
    {Evicted, Q1, N1} = evict_records(queue:in(StreamId, Q), N + 1, []),
    {Reasons1, RQ1, RN1} = evict_reasons(maps:put(StreamId, Reason, Reasons),
                                         queue:in(StreamId, RQ), RN + 1),
    {Evicted, Closed#closed{records = Q1, records_count = N1,
                            reasons = Reasons1, reasons_q = RQ1,
                            reasons_count = RN1}}.

%% @doc How StreamId closed, or `unknown' when it is not remembered.
-spec reason(non_neg_integer(), t()) -> end_stream | rst | unknown.
reason(StreamId, #closed{reasons = Reasons}) ->
    case maps:get(StreamId, Reasons, unknown) of
        no_content         -> end_stream;
        {rst_sent, _, _}   -> rst;
        Reason             -> Reason
    end.

%% @doc True when StreamId closed after a response with no content was sent.
-spec no_content(non_neg_integer(), t()) -> boolean().
no_content(StreamId, #closed{reasons = Reasons}) ->
    maps:get(StreamId, Reasons, unknown) =:= no_content.

%% @doc Take a DATA frame of Size bytes on StreamId out of the allowance of a
%% stream this endpoint reset. RFC 9113 §5.1: the peer may have sent frames
%% before it saw the RST_STREAM, and they are discarded. A closed stream gets no
%% WINDOW_UPDATE, so the stream window the peer had left at the reset bounds
%% what can be in flight; that is the allowance. Returns `no' when the stream
%% is not one this endpoint reset, or the frame does not fit what is left, and
%% the caller treats the frame as a stream error.
%%
%% A frame costs at least one byte, so empty frames do not go on for free.
%% If the discarded frame carries END_STREAM, both allowances drop to zero
%% because the peer cannot legitimately send anything after its own END_STREAM.
-spec discard(non_neg_integer(), non_neg_integer(), t()) -> {ok, t()} | no.
discard(StreamId, Size, Closed) ->
    discard(StreamId, Size, false, Closed).

-spec discard(non_neg_integer(), non_neg_integer(), boolean(), t()) -> {ok, t()} | no.
discard(StreamId, Size, EndStream, #closed{reasons = Reasons} = Closed) ->
    case maps:find(StreamId, Reasons) of
        {ok, {rst_sent, Allowance, HdrAllowance}} when Allowance >= max(Size, 1) ->
            Next = case EndStream of
                true  -> {rst_sent, 0, 0};
                false -> {rst_sent, Allowance - max(Size, 1), HdrAllowance}
            end,
            {ok, Closed#closed{reasons = Reasons#{StreamId := Next}}};
        _ ->
            no
    end.

%% @doc Take an in-flight HEADERS block on StreamId out of the bounded header
%% allowance of a stream this endpoint reset (RFC 9113 §5.1, §5.4.2). The
%% caller must still HPACK-decode the block (§4.3). If the discarded HEADERS
%% carries END_STREAM, both DATA and HEADERS allowances drop to zero.
-spec discard_headers(non_neg_integer(), boolean(), t()) -> {ok, t()} | no.
discard_headers(StreamId, EndStream, #closed{reasons = Reasons} = Closed) ->
    case maps:find(StreamId, Reasons) of
        {ok, {rst_sent, Allowance, HdrAllowance}} when HdrAllowance > 0 ->
            Next = case EndStream of
                true  -> {rst_sent, 0, 0};
                false -> {rst_sent, Allowance, HdrAllowance - 1}
            end,
            {ok, Closed#closed{reasons = Reasons#{StreamId := Next}}};
        _ ->
            no
    end.

evict_records(Q, N, Acc) when N =< ?RECORDS_LIMIT ->
    {lists:reverse(Acc), Q, N};
evict_records(Q, N, Acc) ->
    {{value, OldId}, Q1} = queue:out(Q),
    evict_records(Q1, N - 1, [OldId | Acc]).

evict_reasons(Reasons, Q, N) when N =< ?REASONS_LIMIT ->
    {Reasons, Q, N};
evict_reasons(Reasons, Q, N) ->
    {{value, OldId}, Q1} = queue:out(Q),
    evict_reasons(maps:remove(OldId, Reasons), Q1, N - 1).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

add_all(Ids, Reason, Closed0) ->
    lists:foldl(fun(Id, {Acc, C}) ->
        {Evicted, C1} = add(Id, Reason, C),
        {Acc ++ Evicted, C1}
    end, {[], Closed0}, Ids).

reason_test_() ->
    {[], C} = add_all([1, 3, 5], end_stream, new()),
    {[], C1} = add(7, rst, C),
    {[], C2} = add(9, no_content, C1),
    [?_assertEqual(end_stream, reason(1, C2)),
     ?_assertEqual(rst, reason(7, C2)),
     %% no_content reads as end_stream, and is told apart by no_content/2.
     ?_assertEqual(end_stream, reason(9, C2)),
     ?_assert(no_content(9, C2)),
     ?_assertNot(no_content(1, C2)),
     ?_assertEqual(unknown, reason(11, C2)),
     ?_assertNot(no_content(11, C2))].

discard_test_() ->
    {[], C} = add(1, {rst_sent, 10, 2}, new()),
    {[], C1} = add(3, rst, C),
    {[], C2} = add(5, end_stream, C1),
    {ok, C3} = discard(1, 4, C2),
    {ok, C4} = discard(1, 5, C3),
    {ok, C5} = discard(1, 1, C4),
    {ok, CH1} = discard_headers(1, false, C2),
    {ok, CH2} = discard_headers(1, false, CH1),
    {ok, CHEnd} = discard_headers(1, true, C2),
    {ok, CDEnd} = discard(1, 4, true, C2),
    [%% A stream we reset reads as reset.
     ?_assertEqual(rst, reason(1, C)),
     %% The allowance is spent frame by frame, down to nothing.
     ?_assertEqual(no, discard(1, 1, C5)),
     ?_assertEqual(no, discard(1, 0, C5)),
     %% A frame that does not fit is refused and spends nothing.
     ?_assertEqual(no, discard(1, 11, C2)),
     ?_assertMatch({ok, _}, discard(1, 10, C2)),
     %% An empty frame costs a byte.
     ?_assertMatch({ok, _}, discard(1, 0, C4)),
     ?_assertEqual(no, discard(1, 0, C5)),
     %% END_STREAM on discarded DATA or HEADERS zeroes remaining allowance.
     ?_assertEqual(no, discard(1, 1, CDEnd)),
     ?_assertEqual(no, discard_headers(1, false, CDEnd)),
     ?_assertEqual(no, discard(1, 1, CHEnd)),
     ?_assertEqual(no, discard_headers(1, false, CHEnd)),
     %% Bounded HEADERS allowance: 2 allowed, 3rd refused; DATA unaffected when END_STREAM=false.
     ?_assertEqual(no, discard_headers(1, false, CH2)),
     ?_assertMatch({ok, _}, discard(1, 10, CH1)),
     %% Only a stream we reset has an allowance.
     ?_assertEqual(no, discard(3, 1, C2)),
     ?_assertEqual(no, discard(5, 1, C2)),
     ?_assertEqual(no, discard(7, 1, C2)),
     ?_assertEqual(no, discard_headers(3, false, C2)),
     ?_assertEqual(no, discard_headers(5, false, C2)),
     ?_assertEqual(no, discard_headers(7, false, C2))].

discard_survives_eviction_test_() ->
    {[], C} = add(1, {rst_sent, 100, 2}, new()),
    %% Past the records limit the full record goes; the allowance stays.
    {Evicted, C1} = add_all(lists:seq(3, 2 * (?RECORDS_LIMIT + 1), 2), end_stream, C),
    [?_assert(lists:member(1, Evicted)),
     ?_assertMatch({ok, _}, discard(1, 100, C1)),
     ?_assertMatch({ok, _}, discard_headers(1, false, C1))].

records_limit_test_() ->
    Ids = lists:seq(1, 2 * ?RECORDS_LIMIT + 5, 2),
    {Evicted, C} = add_all(Ids, rst, new()),
    Over = length(Ids) - ?RECORDS_LIMIT,
    [%% Nothing is evicted until the limit is passed.
     ?_assertMatch({[], _}, add_all(lists:seq(1, 2 * ?RECORDS_LIMIT, 2), rst, new())),
     %% Then the oldest ids come back, oldest first.
     ?_assertEqual(lists:sublist(Ids, Over), Evicted),
     ?_assertEqual(?RECORDS_LIMIT, C#closed.records_count),
     %% Their reason is still known.
     ?_assertEqual(rst, reason(hd(Ids), C))].

reasons_limit_test_() ->
    Ids = lists:seq(1, 2 * (?REASONS_LIMIT + 3), 2),
    {_, C} = add_all(Ids, end_stream, new()),
    [?_assertEqual(?REASONS_LIMIT, C#closed.reasons_count),
     ?_assertEqual(?REASONS_LIMIT, map_size(C#closed.reasons)),
     %% The three oldest are forgotten, the rest are kept.
     ?_assertEqual([unknown, unknown, unknown, end_stream],
                   [reason(Id, C) || Id <- lists:sublist(Ids, 4)]),
     ?_assertEqual(end_stream, reason(lists:last(Ids), C))].

-endif.
