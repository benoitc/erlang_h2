%% @doc Behavioural and wire-level tests for fire-and-forget async cast APIs:
%%   * h2:consume_async/3 — manual flow control replenishment (server uploads &
%%     client downloads), padded DATA credit piggybacking (RFC 9113 §6.1, §6.9),
%%     strict-FIFO coalescing in out_batch (consecutive consume_async casts,
%%     ?GATHER_MAX_RESPONSES cap, piggybacking with respond/5, no dead
%%     WINDOW_UPDATE after respond/5 closes a half_closed_remote stream),
%%     no-op on auto/half_closed_remote/closed/unknown/dead connections, and
%%     caller-side argument validation.
%%   * h2:cancel_async/2,3 — exact RST_STREAM wire vectors (cancel, no_error,
%%     {unknown, Code}), caller-side error-code validation, no-op on
%%     closed/unknown/dead connections, zero MadeYouReset budget impact with
%%     bounded in-flight DATA discard (RFC 9113 §5.1, §5.4.2), ordering with
%%     consume_async, and operation in settings/goaway_sent/goaway_received.
-module(h2_async_cast_tests).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

-define(PREFACE, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>).
-define(WINDOW, 65535).
-define(GATHER_MAX_RESPONSES, 64).
-define(TYPE_DATA, 0).
-define(TYPE_HEADERS, 1).
-define(TYPE_RST, 3).
-define(TYPE_SETTINGS, 4).
-define(TYPE_WINDOW_UPDATE, 8).
-define(FLAG_END_STREAM, 16#1).
-define(FLAG_END_HEADERS, 16#4).
-define(FLAG_PADDED, 16#8).
-define(NO_ERROR, 16#0).
-define(CANCEL, 16#8).

async_cast_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(h2) end,
     fun(_) -> ok end,
     [{"server manual upload streaming with consume_async/3",
       {timeout, 30, fun server_upload_consume_async/0}},
      {"client manual download streaming with consume_async/3",
       {timeout, 30, fun client_download_consume_async/0}},
      {"consecutive consume_async/3 frames coalesce into one sock_send",
       {timeout, 30, fun consume_async_coalesces_in_out_batch/0}},
      {"70 queued consume_async/3 casts split at batch cap (64 + 6)",
       {timeout, 30, fun consume_async_respects_batch_cap/0}},
      {"consume_async/3 piggybacks with respond/5 and skips closing streams",
       {timeout, 30, fun consume_async_piggybacks_respond_and_skips_closed/0}},
      {"padded DATA with consume_async/3 restores full wire credit",
       {timeout, 30, fun padded_data_consume_async/0}},
      {"consume_async/3 ignores auto/closed/unknown/dead and rejects bad args",
       {timeout, 30, fun consume_async_edge_cases/0}},
      {"cancel_async/2,3 wire vectors, validation, and no-ops",
       {timeout, 30, fun cancel_async_vectors_and_edge_cases/0}},
      {"cancel_async/3 does not trip MadeYouReset and discards in-flight DATA",
       {timeout, 30, fun cancel_async_no_madeyoureset_and_inflight_discard/0}},
      {"FIFO ordering between consume_async/3 and cancel_async/3",
       {timeout, 30, fun consume_and_cancel_async_ordering/0}},
      {"cancel_async/2 works in goaway_sent (draining) and goaway_received",
       {timeout, 30, fun cancel_async_in_goaway_states/0}},
      {"consume_async/3 and cancel_async/3 work in settings state",
       {timeout, 30, fun async_casts_in_settings_state/0}}]}.

%% ---------------------------------------------------------------------------
%% 1. Server manual upload streaming with consume_async/3
%% ---------------------------------------------------------------------------

server_upload_consume_async() ->
    Test = self(),
    Total = 160000,
    Upload = crypto:strong_rand_bytes(Total),
    ConnHandler = fun(Conn, _Info) ->
        upload_server_loop(Conn, Test, #{})
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual,
        connection_window_size => 262144
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        {ok, Sid} = h2:request(Client, post_headers(Port),
                               #{handler => self(), end_stream => false}),
        %% Send 160 KiB (> 65535 stream window) using blocking send_data so
        %% upload progress depends strictly on server's consume_async/3.
        ok = send_in_chunks(Client, Sid, Upload, 16384),
        receive {h2, Client, {response, Sid, 200, _}} -> ok
        after 5000 -> error(no_response) end,
        {RespBody, true} = drain_all(Client, Sid, <<>>),
        ?assertEqual(integer_to_binary(Total), RespBody),
        GotUpload = receive {uploaded, Sid, Bin} -> Bin
                    after 5000 -> error(no_uploaded) end,
        ?assertEqual(Upload, GotUpload)
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

upload_server_loop(Conn, Test, AccMap) ->
    receive
        {h2, Conn, {request, Sid, <<"POST">>, <<"/upload">>, _Hdrs}} ->
            upload_server_loop(Conn, Test, AccMap#{Sid => []});
        {h2, Conn, {data, Sid, Bin, false}} ->
            case byte_size(Bin) of
                0 -> ok;
                N -> ok = h2:consume_async(Conn, Sid, N)
            end,
            Chunks = maps:get(Sid, AccMap, []),
            upload_server_loop(Conn, Test, AccMap#{Sid => [Bin | Chunks]});
        {h2, Conn, {data, Sid, Bin, true}} ->
            %% Calling consume_async after END_STREAM must be a clean no-op.
            case byte_size(Bin) of
                0 -> ok;
                N -> ok = h2:consume_async(Conn, Sid, N)
            end,
            Full = iolist_to_binary(lists:reverse([Bin | maps:get(Sid, AccMap, [])])),
            Test ! {uploaded, Sid, Full},
            ok = h2:respond(Conn, Sid, 200, [], integer_to_binary(byte_size(Full))),
            upload_server_loop(Conn, Test, maps:remove(Sid, AccMap));
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok
    end.

%% ---------------------------------------------------------------------------
%% 2. Client manual download streaming with consume_async/3
%% ---------------------------------------------------------------------------

client_download_consume_async() ->
    Total = 150000,
    Body = crypto:strong_rand_bytes(Total),
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, Body, true)
    end,
    {ok, Server} = h2:start_server(0, #{handler => Handler, transport => tcp}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{
        transport => tcp,
        connection_window_size => 262144
    }),
    try
        ok = h2:wait_connected(Client),
        {ok, Sid} = h2:request(Client, get_headers(Port),
                               #{handler => self(), flow_control => manual,
                                 end_stream => true}),
        receive {h2, Client, {response, Sid, 200, _}} -> ok
        after 5000 -> error(no_response) end,
        %% Pull first window without consuming: no stream WINDOW_UPDATE yet.
        trace_on(Client),
        {First, false} = drain_idle(Client, Sid, <<>>, 300),
        ?assert(byte_size(First) =< ?WINDOW),
        PreFrames = collect_frames(Client, 100),
        ?assertEqual([], [F || {?TYPE_WINDOW_UPDATE, _, S, _} = F <- PreFrames, S =:= Sid]),
        %% Consume asynchronously and verify exact WINDOW_UPDATE on the wire.
        Ack = byte_size(First),
        ok = h2:consume_async(Client, Sid, Ack),
        FirstWUs = collect_frames(Client, 300),
        StreamWUs = [Inc || {?TYPE_WINDOW_UPDATE, _, S, <<_:1, Inc:31>>} <- FirstWUs, S =:= Sid],
        ?assertEqual([Ack], StreamWUs),
        trace_off(Client),
        %% Consume remaining chunks asynchronously until END_STREAM.
        Rest = consume_async_loop(Client, Sid, First),
        ?assertEqual(Body, Rest)
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 3. Consecutive consume_async/3 casts coalesce into a single sock_send
%% ---------------------------------------------------------------------------

consume_async_coalesces_in_out_batch() ->
    Test = self(),
    Ref = make_ref(),
    NStreams = 8,
    ChunkSize = 4096,
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        collect_chunk_loop(Conn, Test, Ref, #{})
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual,
        connection_window_size => 262144
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        Sids = [begin
            {ok, Sid} = h2:request(Client, post_headers(Port),
                                   #{handler => self(), end_stream => false}),
            ok = h2:send_data(Client, Sid, binary:copy(<<$x>>, ChunkSize), false),
            Sid
        end || _ <- lists:seq(1, NStreams)],
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        lists:foreach(fun(Sid) ->
            receive {got_chunk, Ref, Sid, ChunkSize} -> ok
            after 5000 -> error({no_chunk, Sid}) end
        end, Sids),

        %% Suspend ServerConn, enqueue all 8 consume_async casts in order, then
        %% trace sock_send on resume: all 8 WINDOW_UPDATE frames must coalesce
        %% into ONE single 104-byte (8 * 13) sock_send write in exact FIFO order.
        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        lists:foreach(fun(Sid) ->
            ok = h2:consume_async(ServerConn, Sid, ChunkSize)
        end, Sids),
        ok = wait_queue_len(ServerConn, BaseQ + NStreams, 5000),
        trace_on(ServerConn),
        ok = sys:resume(ServerConn),
        Writes = collect_writes(ServerConn, 200, []),
        trace_off(ServerConn),

        ?assertEqual(1, length(Writes)),
        [SingleWrite] = Writes,
        ?assertEqual(NStreams * 13, byte_size(SingleWrite)),
        Decoded = [{S, Inc} || {?TYPE_WINDOW_UPDATE, 0, S, <<_:1, Inc:31>>} <- frames(SingleWrite)],
        ?assertEqual([{Sid, ChunkSize} || Sid <- Sids], Decoded)
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 4. 70 queued consume_async/3 casts split at ?GATHER_MAX_RESPONSES = 64
%% ---------------------------------------------------------------------------

consume_async_respects_batch_cap() ->
    Test = self(),
    Ref = make_ref(),
    NStreams = 70,
    ChunkSize = 100,
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        collect_chunk_loop(Conn, Test, Ref, #{})
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual,
        settings => #{max_concurrent_streams => 200},
        connection_window_size => 262144
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        Sids = [begin
            {ok, Sid} = h2:request(Client, post_headers(Port),
                                   #{handler => self(), end_stream => false}),
            ok = h2:send_data(Client, Sid, binary:copy(<<$y>>, ChunkSize), false),
            Sid
        end || _ <- lists:seq(1, NStreams)],
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        lists:foreach(fun(Sid) ->
            receive {got_chunk, Ref, Sid, ChunkSize} -> ok
            after 5000 -> error({no_chunk, Sid}) end
        end, Sids),

        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        lists:foreach(fun(Sid) ->
            ok = h2:consume_async(ServerConn, Sid, ChunkSize)
        end, Sids),
        ok = wait_queue_len(ServerConn, BaseQ + NStreams, 5000),
        trace_on(ServerConn),
        ok = sys:resume(ServerConn),
        Writes = collect_writes(ServerConn, 200, []),
        trace_off(ServerConn),

        Counts = [length(frames(W)) || W <- Writes],
        ?assertEqual([?GATHER_MAX_RESPONSES, NStreams - ?GATHER_MAX_RESPONSES], Counts),
        AllWUs = [{S, Inc} || W <- Writes,
                              {?TYPE_WINDOW_UPDATE, 0, S, <<_:1, Inc:31>>} <- frames(W)],
        ?assertEqual([{Sid, ChunkSize} || Sid <- Sids], AllWUs)
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 5. consume_async/3 piggybacks with respond/5 and skips closing stream
%% ---------------------------------------------------------------------------

consume_async_piggybacks_respond_and_skips_closed() ->
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        collect_chunk_loop(Conn, Test, Ref, #{})
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% Stream 1: open (remote still sending) with 2048 unacked bytes.
        {ok, Sid1} = h2:request(Client, post_headers(Port),
                                #{handler => self(), end_stream => false}),
        ok = h2:send_data(Client, Sid1, binary:copy(<<$a>>, 2048), false),
        %% Stream 3: half_closed_remote (peer sent END_STREAM) with 1024 unacked bytes.
        {ok, Sid3} = h2:request(Client, post_headers(Port),
                                #{handler => self(), end_stream => false}),
        ok = h2:send_data(Client, Sid3, binary:copy(<<$b>>, 1024), true),

        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {got_chunk, Ref, Sid1, 2048} -> ok after 5000 -> error(no_s1) end,
        receive {got_chunk, Ref, Sid3, 1024} -> ok after 5000 -> error(no_s3) end,

        %% Queue in strict order:
        %%   1) respond(Sid3, 200, [], <<"done">>) — closes half_closed_remote Sid3
        %%   2) consume_async(Sid3, 1024)          — MUST NOT emit WINDOW_UPDATE!
        %%   3) consume_async(Sid1, 2048)          — MUST piggyback in same write!
        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        Responder = spawn_link(fun() ->
            ok = h2:respond(ServerConn, Sid3, 200, [], <<"done">>),
            Test ! {responded, Ref, Sid3}
        end),
        ok = wait_queue_len(ServerConn, BaseQ + 1, 5000),
        ok = h2:consume_async(ServerConn, Sid3, 1024),
        ok = h2:consume_async(ServerConn, Sid1, 2048),
        ok = wait_queue_len(ServerConn, BaseQ + 3, 5000),

        trace_on(ServerConn),
        ok = sys:resume(ServerConn),
        receive {responded, Ref, Sid3} -> ok after 5000 -> error(no_respond) end,
        Writes = collect_writes(ServerConn, 200, []),
        trace_off(ServerConn),
        _ = Responder,

        %% Everything coalesced into ONE single write: HEADERS(Sid3), DATA(Sid3),
        %% WINDOW_UPDATE(Sid1, 2048), and ZERO WINDOW_UPDATE for Sid3.
        ?assertEqual(1, length(Writes)),
        [SingleWrite] = Writes,
        Decoded = frames(SingleWrite),
        Types = [{T, S} || {T, _, S, _} <- Decoded],
        ?assertEqual([{?TYPE_HEADERS, Sid3}, {?TYPE_DATA, Sid3},
                      {?TYPE_WINDOW_UPDATE, Sid1}], Types),
        ?assertEqual([{Sid1, 2048}],
                     [{S, Inc} || {?TYPE_WINDOW_UPDATE, _, S, <<_:1, Inc:31>>} <- Decoded]),
        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 6. Padded DATA with consume_async/3 restores full wire credit
%% ---------------------------------------------------------------------------

padded_data_consume_async() ->
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        padded_server_loop(Conn, Test, Ref)
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual,
        settings => #{initial_window_size => 1000},
        connection_window_size => 65535
    }),
    Port = h2:server_port(Server),
    {ok, Sock} = raw_connect(Port),
    try
        ok = raw_handshake(Sock),
        %% Send POST headers (open stream 1) + padded DATA: 300 app bytes +
        %% 100 padding bytes + 1 pad-length byte = 401 wire bytes.
        Enc0 = h2_hpack:new_context(),
        {HB, _} = h2_hpack:encode(post_headers(Port), Enc0),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(1, HB, false, true))),
        PadPayload = <<100:8, (binary:copy(<<$p>>, 300))/binary, 0:(100*8)>>,
        ok = gen_tcp:send(Sock, <<(byte_size(PadPayload)):24, ?TYPE_DATA:8,
                                  ?FLAG_PADDED:8, 0:1, 1:31, PadPayload/binary>>),
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {got_padded, Ref, 1, 300} -> ok after 5000 -> error(no_padded) end,
        %% Application only saw 300 bytes and calls consume_async(300): wire
        %% WINDOW_UPDATE must return all 401 wire bytes (300 + 101 padding).
        ok = h2:consume_async(ServerConn, 1, 300),
        WUInc = wait_raw_window_update(Sock, 1, 3000),
        ?assertEqual(401, WUInc)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

padded_server_loop(Conn, Test, Ref) ->
    receive
        {h2, Conn, {data, Sid, Bin, false}} ->
            Test ! {got_padded, Ref, Sid, byte_size(Bin)},
            padded_server_loop(Conn, Test, Ref);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        _ ->
            padded_server_loop(Conn, Test, Ref)
    end.

%% ---------------------------------------------------------------------------
%% 7. consume_async/3 edge cases & caller validation
%% ---------------------------------------------------------------------------

consume_async_edge_cases() ->
    Handler = fun(Conn, Sid, _M, _P, _H) ->
        ok = h2:send_response(Conn, Sid, 200, []),
        ok = h2:send_data(Conn, Sid, <<"hello">>, true)
    end,
    {ok, Server} = h2:start_server(0, #{handler => Handler, transport => tcp}),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% Caller-side guard rejects bad ByteCount without crashing Client.
        ?assertError(function_clause, h2:consume_async(Client, 1, -1)),
        ?assertError(function_clause, h2:consume_async(Client, 1, bad)),
        ?assert(is_process_alive(Client)),

        %% Unknown stream, 0-byte ack, and auto-mode stream are silent no-ops.
        trace_on(Client),
        ok = h2:consume_async(Client, 999, 1024),
        ok = h2:consume_async(Client, 0, 1024),
        ?assertEqual([], collect_frames(Client, 100)),
        trace_off(Client),

        %% Auto-mode stream still works cleanly after edge calls.
        {ok, Sid} = h2:request(Client, get_headers(Port), #{handler => self()}),
        receive {h2, Client, {response, Sid, 200, _}} -> ok
        after 5000 -> error(no_response) end,
        {<<"hello">>, true} = drain_all(Client, Sid, <<>>),
        trace_on(Client),
        ok = h2:consume_async(Client, Sid, 5),
        ?assertEqual([], collect_frames(Client, 100)),
        trace_off(Client),

        %% Dead connection returns ok without exiting noproc.
        ok = h2:close(Client),
        ?assertEqual(ok, h2:consume_async(Client, Sid, 100))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 8. cancel_async/2,3 wire vectors, validation, and no-ops
%% ---------------------------------------------------------------------------

cancel_async_vectors_and_edge_cases() ->
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        cancel_watch_loop(Conn, Test, Ref)
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        %% Caller-side error code validation never crashes Client.
        ?assertError(function_clause, h2:cancel_async(Client, 1, bogus_error)),
        ?assert(is_process_alive(Client)),

        %% (a) cancel_async/2 -> RST_STREAM(CANCEL)
        {ok, S1} = h2:request(Client, post_headers(Port),
                              #{handler => self(), end_stream => false}),
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {req, Ref, S1} -> ok after 5000 -> error(no_req_s1) end,
        trace_on(Client),
        ok = h2:cancel_async(Client, S1),
        Frames1 = collect_frames(Client, 200),
        trace_off(Client),
        ?assertEqual([?CANCEL], [Code || {?TYPE_RST, _, S, <<Code:32>>} <- Frames1, S =:= S1]),
        receive {srv_reset, Ref, S1, cancel} -> ok after 5000 -> error(no_srv_reset_s1) end,

        %% (b) Duplicate cancel_async on already-closed stream & unknown stream emit nothing.
        trace_on(Client),
        ok = h2:cancel_async(Client, S1),
        ok = h2:cancel_async(Client, S1, no_error),
        ok = h2:cancel_async(Client, 999, cancel),
        ?assertEqual([], collect_frames(Client, 100)),
        trace_off(Client),

        %% (c) Server-side cancel_async/3 with no_error (abandoned upload body)
        {ok, S3} = h2:request(Client, post_headers(Port),
                              #{handler => self(), end_stream => false}),
        receive {req, Ref, S3} -> ok after 5000 -> error(no_req_s3) end,
        trace_on(ServerConn),
        ok = h2:cancel_async(ServerConn, S3, no_error),
        Frames3 = collect_frames(ServerConn, 200),
        trace_off(ServerConn),
        ?assertEqual([?NO_ERROR], [Code || {?TYPE_RST, _, S, <<Code:32>>} <- Frames3, S =:= S3]),
        receive {h2, Client, {stream_reset, S3, no_error}} -> ok
        after 5000 -> error(no_client_reset_s3) end,

        %% (d) Custom {unknown, Code} error code
        {ok, S5} = h2:request(Client, post_headers(Port),
                              #{handler => self(), end_stream => false}),
        receive {req, Ref, S5} -> ok after 5000 -> error(no_req_s5) end,
        ok = h2:cancel_async(Client, S5, {unknown, 42}),
        receive {srv_reset, Ref, S5, {unknown, 42}} -> ok
        after 5000 -> error(no_srv_reset_s5) end,

        ?assertEqual(ok, h2_connection:verify_stream_counts(ServerConn)),
        ?assertEqual(ok, h2_connection:verify_stream_counts(Client)),

        %% (e) Dead connection returns ok without exiting noproc.
        ok = h2:close(Client),
        ?assertEqual(ok, h2:cancel_async(Client, S5)),
        ?assertEqual(ok, h2:cancel_async(Client, S5, no_error))
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

cancel_watch_loop(Conn, Test, Ref) ->
    receive
        {h2, Conn, {request, Sid, _M, _P, _H}} ->
            Test ! {req, Ref, Sid},
            cancel_watch_loop(Conn, Test, Ref);
        {h2, Conn, {stream_reset, Sid, Code}} ->
            Test ! {srv_reset, Ref, Sid, Code},
            cancel_watch_loop(Conn, Test, Ref);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        _ ->
            cancel_watch_loop(Conn, Test, Ref)
    end.

%% ---------------------------------------------------------------------------
%% 9. cancel_async/3 does not trip MadeYouReset and discards in-flight DATA
%% ---------------------------------------------------------------------------

cancel_async_no_madeyoureset_and_inflight_discard() ->
    %% Server responds 405 + cancel_async(no_error) on 120 streams (> 100/s
    %% MadeYouReset budget), while raw client still sends in-flight DATA on
    %% every stream. Connection must stay alive and never send GOAWAY.
    ConnHandler = fun(Conn, _Info) ->
        abandon_server_loop(Conn)
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        request_end_stream => true,
        settings => #{max_concurrent_streams => 200}
    }),
    Port = h2:server_port(Server),
    {ok, Sock} = raw_connect(Port),
    try
        ok = raw_handshake(Sock),
        Enc0 = h2_hpack:new_context(),
        {Enc1, _} = lists:foldl(fun(I, {EncAcc, _}) ->
            Sid = 2 * I - 1,
            {HB, EncNext} = h2_hpack:encode(post_headers(Port), EncAcc),
            ok = gen_tcp:send(Sock, [
                h2_frame:encode(h2_frame:headers(Sid, HB, false, true)),
                h2_frame:encode(h2_frame:data(Sid, <<"in-flight-body">>, false))
            ]),
            {EncNext, ok}
        end, {Enc0, ok}, lists:seq(1, 120)),
        %% Follow up with a normal GET to prove the connection is still healthy
        %% (no GOAWAY(ENHANCE_YOUR_CALM) was sent).
        FinalSid = 241,
        {GetHB, _} = h2_hpack:encode(get_headers(Port), Enc1),
        ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:headers(FinalSid, GetHB, true, true))),
        ok = wait_raw_headers_no_goaway(Sock, FinalSid, 5000)
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

abandon_server_loop(Conn) ->
    receive
        {h2, Conn, {request, Sid, <<"POST">>, _, _, false}} ->
            ok = h2:respond(Conn, Sid, 405, [], <<"nope">>),
            ok = h2:cancel_async(Conn, Sid, no_error),
            abandon_server_loop(Conn);
        {h2, Conn, {request, Sid, <<"GET">>, _, _, true}} ->
            ok = h2:respond(Conn, Sid, 200, [], <<"alive">>),
            abandon_server_loop(Conn);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        _ ->
            abandon_server_loop(Conn)
    end.

%% ---------------------------------------------------------------------------
%% 10. FIFO ordering between consume_async/3 and cancel_async/3
%% ---------------------------------------------------------------------------

consume_and_cancel_async_ordering() ->
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        collect_chunk_loop(Conn, Test, Ref, #{})
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual
    }),
    Port = h2:server_port(Server),
    {ok, Client} = h2:connect("127.0.0.1", Port, #{transport => tcp}),
    try
        ok = h2:wait_connected(Client),
        {ok, S1} = h2:request(Client, post_headers(Port),
                              #{handler => self(), end_stream => false}),
        ok = h2:send_data(Client, S1, binary:copy(<<$a>>, 1024), false),
        {ok, S3} = h2:request(Client, post_headers(Port),
                              #{handler => self(), end_stream => false}),
        ok = h2:send_data(Client, S3, binary:copy(<<$b>>, 1024), false),

        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {got_chunk, Ref, S1, 1024} -> ok after 5000 -> error(no_s1) end,
        receive {got_chunk, Ref, S3, 1024} -> ok after 5000 -> error(no_s3) end,

        %% Queue in strict order while ServerConn is suspended:
        %%   S1: consume_async(1024) THEN cancel_async(cancel)
        %%       -> WINDOW_UPDATE(S1, 1024) MUST precede RST_STREAM(S1, cancel)
        %%   S3: cancel_async(no_error) THEN consume_async(1024)
        %%       -> ONLY RST_STREAM(S3, no_error), ZERO WINDOW_UPDATE for S3!
        ok = sys:suspend(ServerConn),
        {message_queue_len, BaseQ} = process_info(ServerConn, message_queue_len),
        ok = h2:consume_async(ServerConn, S1, 1024),
        ok = h2:cancel_async(ServerConn, S1, cancel),
        ok = h2:cancel_async(ServerConn, S3, no_error),
        ok = h2:consume_async(ServerConn, S3, 1024),
        ok = wait_queue_len(ServerConn, BaseQ + 4, 5000),

        trace_on(ServerConn),
        ok = sys:resume(ServerConn),
        Frames = collect_frames(ServerConn, 200),
        trace_off(ServerConn),

        Relevant = [{T, S} || {T, _, S, _} <- Frames, S =:= S1 orelse S =:= S3],
        ?assertEqual([{?TYPE_WINDOW_UPDATE, S1},
                      {?TYPE_RST, S1},
                      {?TYPE_RST, S3}], Relevant)
    after
        close_quiet(Client),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 11. cancel_async/2 works in goaway_sent (draining) and goaway_received
%% ---------------------------------------------------------------------------

cancel_async_in_goaway_states() ->
    %% (a) goaway_received: peer sends GOAWAY, client cancels open stream via cancel_async
    {Port1, Raw1} = start_raw_goaway_server(goaway, self()),
    {ok, Conn1} = h2:connect("127.0.0.1", Port1, #{transport => tcp}),
    try
        ok = h2:wait_connected(Conn1),
        {ok, Sid1} = h2:request(Conn1, post_headers(Port1), #{end_stream => false}),
        receive {h2, Conn1, {goaway, 0, no_error}} -> ok
        after 5000 -> error(no_goaway) end,
        ok = h2:cancel_async(Conn1, Sid1),
        receive {raw_rst, Sid1, ?CANCEL} -> ok
        after 5000 -> error(no_rst_goaway_received) end
    after
        close_quiet(Conn1),
        Raw1 ! stop,
        flush_msgs()
    end,

    %% (b) goaway_sent: we initiate graceful GOAWAY, then cancel the last open
    %%     stream via cancel_async -> RST_STREAM sent & connection drains cleanly!
    {Port2, Raw2} = start_raw_goaway_server(plain, self()),
    {ok, Conn2} = h2:connect("127.0.0.1", Port2, #{transport => tcp, goaway_timeout => 5000}),
    try
        ok = h2:wait_connected(Conn2),
        {ok, Sid2} = h2:request(Conn2, post_headers(Port2), #{end_stream => false}),
        ok = h2:goaway(Conn2),
        %% Wait past the 100 ms drain gap so Conn2 enters goaway_draining = true.
        timer:sleep(150),
        ok = h2:cancel_async(Conn2, Sid2, no_error),
        receive {raw_rst, Sid2, ?NO_ERROR} -> ok
        after 5000 -> error(no_rst_goaway_sent) end,
        receive {h2, Conn2, {closed, goaway_drained}} -> ok
        after 3000 -> error(no_goaway_drained) end
    after
        close_quiet(Conn2),
        Raw2 ! stop,
        flush_msgs()
    end.

%% ---------------------------------------------------------------------------
%% 12. consume_async/3 and cancel_async/3 work in `settings` state
%% ---------------------------------------------------------------------------

async_casts_in_settings_state() ->
    %% Raw client sends preface + SETTINGS + pipelined POST + DATA WITHOUT
    %% ACKing the server's SETTINGS, so the server stays in `settings` state.
    Test = self(),
    Ref = make_ref(),
    ConnHandler = fun(Conn, _Info) ->
        Test ! {server_conn, Ref, Conn},
        collect_chunk_loop(Conn, Test, Ref, #{})
    end,
    {ok, Server} = h2:start_server(0, #{
        transport => tcp,
        connection_handler => ConnHandler,
        flow_control => manual
    }),
    Port = h2:server_port(Server),
    {ok, Sock} = raw_connect(Port),
    try
        %% Send client preface + empty SETTINGS (do NOT ACK server's SETTINGS!).
        ok = gen_tcp:send(Sock, [?PREFACE, h2_frame:encode(h2_frame:settings([]))]),
        Enc0 = h2_hpack:new_context(),
        {HB, _} = h2_hpack:encode(post_headers(Port), Enc0),
        ok = gen_tcp:send(Sock, [
            h2_frame:encode(h2_frame:headers(1, HB, false, true)),
            h2_frame:encode(h2_frame:data(1, binary:copy(<<$s>>, 512), false))
        ]),
        ServerConn = receive {server_conn, Ref, C} -> C
                     after 5000 -> error(no_server_conn) end,
        receive {got_chunk, Ref, 1, 512} -> ok after 5000 -> error(no_chunk_settings) end,
        %% Confirm server is still in `settings` state!
        {settings, _} = sys:get_state(ServerConn),

        ok = h2:consume_async(ServerConn, 1, 512),
        ?assertEqual(512, wait_raw_window_update(Sock, 1, 3000)),
        ok = h2:cancel_async(ServerConn, 1, cancel),
        ?assertEqual(?CANCEL, wait_raw_rst(Sock, 1, 3000))
    after
        _ = gen_tcp:close(Sock),
        ok = h2:stop_server(Server),
        flush_msgs()
    end.

%% ===========================================================================
%% Helpers
%% ===========================================================================

collect_chunk_loop(Conn, Test, Ref, Acc) ->
    receive
        {h2, Conn, {data, Sid, Bin, _Fin}} ->
            Test ! {got_chunk, Ref, Sid, byte_size(Bin)},
            collect_chunk_loop(Conn, Test, Ref, Acc);
        {h2, Conn, {closed, _}} ->
            ok;
        {'EXIT', Conn, _} ->
            ok;
        _ ->
            collect_chunk_loop(Conn, Test, Ref, Acc)
    end.

send_in_chunks(Conn, Sid, Bin, ChunkSize) when byte_size(Bin) =< ChunkSize ->
    h2:send_data(Conn, Sid, Bin, true, #{block => 5000});
send_in_chunks(Conn, Sid, Bin, ChunkSize) ->
    <<Chunk:ChunkSize/binary, Rest/binary>> = Bin,
    ok = h2:send_data(Conn, Sid, Chunk, false, #{block => 5000}),
    send_in_chunks(Conn, Sid, Rest, ChunkSize).

consume_async_loop(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Data, true}} ->
            ok = h2:consume_async(Conn, Sid, byte_size(Data)),
            <<Acc/binary, Data/binary>>;
        {h2, Conn, {data, Sid, Data, false}} ->
            ok = h2:consume_async(Conn, Sid, byte_size(Data)),
            consume_async_loop(Conn, Sid, <<Acc/binary, Data/binary>>)
    after 5000 ->
        error({download_timeout, byte_size(Acc)})
    end.

drain_all(Conn, Sid, Acc) ->
    receive
        {h2, Conn, {data, Sid, Data, true}}  -> {<<Acc/binary, Data/binary>>, true};
        {h2, Conn, {data, Sid, Data, false}} -> drain_all(Conn, Sid, <<Acc/binary, Data/binary>>)
    after 5000 ->
        error({drain_timeout, byte_size(Acc)})
    end.

drain_idle(Conn, Sid, Acc, IdleMs) ->
    receive
        {h2, Conn, {data, Sid, Data, true}}  -> {<<Acc/binary, Data/binary>>, true};
        {h2, Conn, {data, Sid, Data, false}} -> drain_idle(Conn, Sid, <<Acc/binary, Data/binary>>, IdleMs)
    after IdleMs ->
        {Acc, false}
    end.

authority(Port) ->
    iolist_to_binary([<<"127.0.0.1:">>, integer_to_binary(Port)]).

get_headers(Port) ->
    [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"http">>},
     {<<":path">>, <<"/get">>}, {<<":authority">>, authority(Port)}].

post_headers(Port) ->
    [{<<":method">>, <<"POST">>}, {<<":scheme">>, <<"http">>},
     {<<":path">>, <<"/upload">>}, {<<":authority">>, authority(Port)}].

trace_on(Conn) ->
    1 = erlang:trace(Conn, true, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, true, [local]),
    ok.

trace_off(Conn) ->
    erlang:trace(Conn, false, [call]),
    erlang:trace_pattern({h2_connection, sock_send, 2}, false, [local]),
    ok.

collect_frames(Conn, IdleMs) ->
    Bins = collect_writes(Conn, IdleMs, []),
    lists:flatmap(fun frames/1, Bins).

collect_writes(Conn, IdleMs, Acc) ->
    receive
        {trace, Conn, call, {h2_connection, sock_send, [_S, IoData]}} ->
            collect_writes(Conn, IdleMs, [iolist_to_binary(IoData) | Acc])
    after IdleMs ->
        lists:reverse(Acc)
    end.

frames(<<Len:24, Type:8, Flags:8, _:1, Sid:31, Payload:Len/binary, Rest/binary>>) ->
    [{Type, Flags, Sid, Payload} | frames(Rest)];
frames(<<>>) ->
    [].

wait_queue_len(Pid, Target, TimeoutMs) ->
    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
    wait_queue_len_loop(Pid, Target, Deadline).

wait_queue_len_loop(Pid, Target, Deadline) ->
    {message_queue_len, Len} = process_info(Pid, message_queue_len),
    case Len >= Target of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> error({queue_len_timeout, Len, Target});
                false -> timer:sleep(1), wait_queue_len_loop(Pid, Target, Deadline)
            end
    end.

raw_connect(Port) ->
    gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}, {packet, raw}, {nodelay, true}], 5000).

raw_handshake(Sock) ->
    ok = gen_tcp:send(Sock, [?PREFACE, h2_frame:encode(h2_frame:settings([]))]),
    wait_raw_settings_exchange(Sock, false, false).

wait_raw_settings_exchange(_Sock, true, true) -> ok;
wait_raw_settings_exchange(Sock, GotSrvSettings, GotAck) ->
    {Type, Flags, _Sid, _Payload} = read_raw_frame(Sock, 5000),
    case {Type, Flags band 1} of
        {?TYPE_SETTINGS, 0} ->
            ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings_ack())),
            wait_raw_settings_exchange(Sock, true, GotAck);
        {?TYPE_SETTINGS, 1} ->
            wait_raw_settings_exchange(Sock, GotSrvSettings, true);
        _ ->
            wait_raw_settings_exchange(Sock, GotSrvSettings, GotAck)
    end.

read_raw_frame(Sock, Timeout) ->
    {ok, <<Len:24, Type:8, Flags:8, _:1, Sid:31>>} = gen_tcp:recv(Sock, 9, Timeout),
    Payload = case Len of
        0 -> <<>>;
        _ -> {ok, P} = gen_tcp:recv(Sock, Len, Timeout), P
    end,
    {Type, Flags, Sid, Payload}.

wait_raw_window_update(Sock, TargetSid, Timeout) ->
    case read_raw_frame(Sock, Timeout) of
        {?TYPE_WINDOW_UPDATE, _, TargetSid, <<_:1, Inc:31>>} -> Inc;
        _ -> wait_raw_window_update(Sock, TargetSid, Timeout)
    end.

wait_raw_rst(Sock, TargetSid, Timeout) ->
    case read_raw_frame(Sock, Timeout) of
        {?TYPE_RST, _, TargetSid, <<Code:32>>} -> Code;
        _ -> wait_raw_rst(Sock, TargetSid, Timeout)
    end.

wait_raw_headers_no_goaway(Sock, TargetSid, Timeout) ->
    case read_raw_frame(Sock, Timeout) of
        {7, _, _, Payload} ->
            error({unexpected_goaway, Payload});
        {?TYPE_HEADERS, _, TargetSid, _} ->
            ok;
        _ ->
            wait_raw_headers_no_goaway(Sock, TargetSid, Timeout)
    end.

start_raw_goaway_server(Mode, TestPid) ->
    {ok, LS} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}, {nodelay, true}]),
    {ok, Port} = inet:port(LS),
    Pid = spawn(fun() ->
        case gen_tcp:accept(LS, 5000) of
            {ok, Sock} ->
                {ok, ?PREFACE} = gen_tcp:recv(Sock, byte_size(?PREFACE), 5000),
                ok = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings([]))),
                ok = inet:setopts(Sock, [{active, true}]),
                raw_goaway_loop(Sock, Mode, TestPid, <<>>, false);
            _ ->
                ok
        end,
        _ = gen_tcp:close(LS)
    end),
    {Port, Pid}.

raw_goaway_loop(Sock, Mode, TestPid, Buf, GoawaySent) ->
    receive
        {tcp, Sock, Data} ->
            {Rest, GoawaySent1} = raw_goaway_frames(Sock, Mode, TestPid,
                                                    <<Buf/binary, Data/binary>>, GoawaySent),
            raw_goaway_loop(Sock, Mode, TestPid, Rest, GoawaySent1);
        {tcp_closed, Sock} ->
            _ = gen_tcp:close(Sock),
            ok;
        stop ->
            _ = gen_tcp:close(Sock),
            ok
    after 10000 ->
        _ = gen_tcp:close(Sock),
        ok
    end.

raw_goaway_frames(Sock, Mode, TestPid,
                  <<Len:24, Type:8, Flags:8, _:1, Sid:31, Payload:Len/binary, Rest/binary>>,
                  GoawaySent) ->
    GoawaySent1 = case {Type, Flags band 1} of
        {?TYPE_SETTINGS, 0} ->
            _ = gen_tcp:send(Sock, h2_frame:encode(h2_frame:settings_ack())),
            GoawaySent;
        {?TYPE_HEADERS, _} when Mode =:= goaway, not GoawaySent ->
            _ = gen_tcp:send(Sock, h2_frame:encode(h2_frame:goaway(0, no_error, <<>>))),
            true;
        {?TYPE_RST, _} ->
            <<Code:32>> = Payload,
            TestPid ! {raw_rst, Sid, Code},
            GoawaySent;
        _ ->
            GoawaySent
    end,
    raw_goaway_frames(Sock, Mode, TestPid, Rest, GoawaySent1);
raw_goaway_frames(_Sock, _Mode, _TestPid, Rest, GoawaySent) ->
    {Rest, GoawaySent}.

close_quiet(Conn) ->
    try h2:close(Conn) catch _:_ -> ok end.

flush_msgs() ->
    receive _ -> flush_msgs()
    after 0 -> ok
    end.

-endif.
