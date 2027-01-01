# Inside h2_connection

This page is a reading guide to `src/h2_connection.erl`, the state machine
that holds most of the protocol. Read it before you change that file. It
assumes you know the model in [Architecture](../architecture.md).

The file is large because one process has to see every frame of a
connection. It is easier to work in once you know that a small set of
functions carries the rules, and that the rest calls them.

## Layout

The file is cut into sections by banner comments. In order:

| Section | What is there |
| --- | --- |
| API Functions | The exported calls, mostly a thin `gen_statem:call` or cast. `peername/1`, `connection_info/1` and `peercert/1` go through `call_or_closed/2`, so a connection that is gone answers `{error, closed}`. `init/1` reads the options, and caches the peer address and TLS values those calls return through `sock_peername/1`, `sock_connection_info/1` and `sock_peercert/1`, which `h2` also calls when given a socket. |
| State: preface, settings, connected, goaway_sent, goaway_received, closing | One function per connection state. They receive socket data, API calls and timers, and delegate. |
| Data Handling | `handle_data/3` appends socket bytes to the buffer; `process_frames/2` decodes frames one at a time and enforces the reset budget. |
| Frame Handling | `handle_frame/3`, one clause per frame type. |
| Settings Handling | Applying the peer's SETTINGS and our own once acknowledged. |
| Headers Handling | Header blocks and CONTINUATION, then what to do with a request, a response or trailers once `h2_headers` has judged them: create the stream, tell the owner, or reset. |
| Data Frame Handling | DATA frames, body-length checks, receive windows, WINDOW_UPDATE. |
| Send Operations | Requests, responses, data and trailers going out; send buffers; callers blocked on a full window. |
| Common Call Handling | Calls that work in several states (`handle_stream_call/3`, `handle_call_common/4`, `handle_common/4`). |
| Stream Management | The stream table, the active-stream counters and closing. |
| Frame Sending | Writing frames to the socket; `sent_rst/3` and the reset budget. |
| Utilities | Socket helpers, timers, owner notification. |

## What lives outside this file

Two parts need no connection state and are separate modules. Change them
there, not here.

| Module | What it does | Why it is separate |
| --- | --- | --- |
| `h2_headers` | Judges a decoded header list (request, response, trailers, outbound) and reads it (status, content length, method and path). | It is a pure function of the headers. `h2_connection` only decides what a verdict means for the stream. |
| `h2_closed_streams` | Remembers how recently closed streams ended, within two fixed bounds. | The bounds are a safety property and are tested on their own. `close_stream/3` is the only writer. |

## How a frame is handled

1. A state function gets `{tcp, Socket, Data}` or `{ssl, Socket, Data}` and
   calls `handle_data/3`.
2. `process_frames/2` decodes the next frame with `h2_frame:decode/2`.
3. `handle_frame/3` handles it and returns one of:
   - `{ok, NextStateName, State}`: carry on.
   - `{error, ErrorCode, State}`: a connection error. The caller sends GOAWAY
     and moves to `closing`.
4. `process_frames/2` loops until the buffer holds no complete frame, then
   re-arms the socket.

A frame handler does not stop the process or write the GOAWAY for an error
itself. It returns the error and lets `process_frames/2` do it, so the last
stream id and the state change are right every time.

## Functions to use, not to copy

These are the choke points. Each exists because the same rule was once
written out in several places and the copies drifted apart.

| Function | Use it to | What it guarantees |
| --- | --- | --- |
| `reset_stream/3` | reset a stream because of what the peer sent | the handler or owner is told once, RST_STREAM is sent and counted, the stream is closed |
| `sent_rst/3` | send an RST_STREAM the peer caused, when `reset_stream/3` does not fit (the stream is unknown or already closed) | the reset counts against the MadeYouReset budget |
| `send_rst_stream/3` | send an RST_STREAM the application asked for (`h2:cancel`), or a pre-admission REFUSED_STREAM | not counted: these are not abuse |
| `dispatch_stream_event/3`, `dispatch_stream_event_inflight/4` | deliver any per-stream event (`response`, `informational`, `data`, `trailers`, `stream_reset`) | per-stream handler, `defer` buffer, client owner, connection-wide `default_stream_handler`, or server buffer is chosen in one place; buffered events are replayed in order |
| `put_stream/3` | store a stream record | the active-stream counters stay exact |
| `enqueue_send/3`, `dequeue_send/2` | add or remove a stream in the bounded outbound `send_queue` (`gb_trees`) | at most one entry per live stream (`size =< active_stream_count`), zero duplicates, FIFO order |
| `close_stream/3` | close a stream | `send_buffer`, `pending_end_stream`, and `pending_trailers` are cleared, the stream is dequeued from `send_queue`, blocked senders are released, the close reason is remembered for late frames (`h2_closed_streams`), old records are evicted |
| `bump_flood_counter/2` | count a frame the peer can send cheaply | the per-second cap for that frame type |
| `check_outbound/3` | check a header block before you send it (request, response or trailers) | it is validated first, then held to the peer's header list limit, and nothing is encoded if it is refused |
| `send_failed/3`, `fail_all_send_waiters/2` | end a call or flush whose socket write failed | every affected caller and parked blocking `send_data/5` waiter gets `{error, Reason}` once (timers cancelled), never `ok`, and the connection stops |
| `flush_out_batch/1`, `flush_out_batch_before_event/3` | flush staged `respond/5` calls, `respond_async/5` casts, and `consume_async/3` `WINDOW_UPDATE` frames | strict FIFO `gen_statem` event and HPACK ordering (no selective `receive`), bounded by 64 items and 64 KiB exact wire bytes (oversized single responses flush immediately on their own), closing streams and replying `ok` only after `sock_send` succeeds |
| `after_local_end/1`, `close_if_ended/3` | move a stream on after you sent END_STREAM | the same transition on every send path, and the stream is closed once both sides have ended |
| `open_client_stream/6` | send the HEADERS of a new request | the stream is stored and its id taken only if the write succeeded |
| `notify_owner/2`, `notify_all_handlers/2` | send a connection event | owner, connection-wide `default_stream_handler`, and per-stream handlers are notified without duplicates |

If you find yourself writing `send_rst_stream` followed by `close_stream`,
you want `reset_stream/3`.

The calls that send a header block (`handle_send_request/6`,
`handle_send_request_headers/5`, `handle_send_response/6`, `handle_respond/6`)
each keep their own checks, because the order in which errors are reported is
part of their contract and `test/h2_send_paths_tests.erl` pins it. Only the
steps that are identical are shared. The small helpers are inlined by the
compiler (see the `-compile` attribute at the top of the file), so using them
costs nothing on the request path.

## Things that are easy to break

- **Every header block must be decoded**, even for a stream you refuse or
  have already reset. HPACK state is shared by the whole connection; skipping
  a block desynchronises the tables and the next request fails with
  COMPRESSION_ERROR. See `reject_header_block/5`.
- **A stream is a tunnel only after the 2xx.** `tunnel` is set when the
  response is sent (server) or received (client), never when the CONNECT
  request is seen.
- **Closed streams still matter.** A frame on a stream that ended with
  END_STREAM is a connection error; on a stream that was reset it is a stream
  error. `close_stream/3` records which one. When we sent the RST_STREAM
  (`rst_sent`), DATA the peer already had in flight is discarded within the
  stream window it had left, and up to two in-flight HEADERS blocks are
  HPACK-decoded and discarded, because each reset they caused would otherwise
  count against the budget and a large upload we refuse or a cancelled request
  could end the connection. Pass `rst_sent` when the reset is ours (including
  `handler_crash_reset/3`), `rst` when the peer's.
- **REFUSED_STREAM for too many concurrent streams is not counted** against
  the reset budget. A busy, well-behaved client must not be dropped.
- **A server answers before the SETTINGS exchange ends.** Calls a request
  handler can make must work in the `settings` state as well as in
  `connected`.
- **`goaway_sent` and `goaway_received` are sticky.** Frame handlers return
  `connected` as the next state out of habit; `next_frame_state/2` keeps the
  connection where it is.
- **Stage before writing, commit only after `sock_send == ok`.** Both the
  outbound response batch (`out_batch_*`) and flow-control queue flush
  (`flush_send_queue/8` + `commit_flush_batch/6` + `apply_flush_commits/2`)
  build wire iodata purely first. After a coalesced DATA batch write succeeds,
  `apply_flush_commits/2` runs in two phases: Phase 1 commits every successful
  DATA transition, window update, stream closure, and drained blocking-waiter
  `ok` reply; Phase 2 then emits deferred trailer `HEADERS` in commit order.
  Transport errors terminate the connection, fail only remaining unsatisfied
  callers and waiters once, and return `{error, Reason}` rather than
  `need_fallback` to a following fallback-requiring `respond/5`.
- **Committed buffered END_STREAM and trailers are immutable.** Once
  `pending_end_stream = true` or `pending_trailers =/= undefined` is set on a
  buffered stream, further `send_data` (blocking or non-blocking) and
  `send_trailers` calls return `{error, invalid_stream_state}` so a buffered
  response cannot be modified, un-terminated, or have its trailers replaced.
- **Atomic handler-crash recovery (`handler_crash/2`).** On an unhandled server
  handler exception, `run_handler/8` in `h2.erl` makes one atomic call into
  `h2_connection`: sends `500` if no final response was sent yet (including
  after 1xx only), preserves any already-committed complete response (including
  buffered `pending_end_stream` or deferred trailers), resets an incomplete
  response whose final headers were already sent (or when `500` cannot fit the
  peer's header list limit) with a checked `RST_STREAM(INTERNAL_ERROR)` write
  (closing the stream and releasing its concurrency slot on success without
  counting against MadeYouReset peer-abuse budgets, or stopping through
  `send_failed/3` on transport error), and ignores already-closed streams.
- **Never bypass the `gen_statem` mailbox.** Outbound frame batching
  accumulates consecutive compatible `{respond, ...}` calls,
  `{respond_async, ...}` casts, and `{consume_async, ...}` `WINDOW_UPDATE`
  frames in `#state.out_batch_*` and flushes before any other event via
  `{next_event, EventType, Event}` (or on a mailbox-tail `flush_out_batch`
  message). Do not add a selective `receive` inside a callback: it would
  overtake interim responses, cancellations, `SETTINGS`, `RST_STREAM`, or
  `GOAWAY` frames. When `stage_complete_respond/7` stages a stream that is
  closing (`half_closed_remote`), it clears `unacked` and `unacked_padding` so
  a trailing `consume_async` in the same batch never emits a dead
  `WINDOW_UPDATE`. When `respond_async/5` hits `need_fallback` (oversized
  headers needing CONTINUATION, or CONNECT) it flushes `out_batch` and emits
  the response directly inside `h2_connection`; on outbound validation or
  `send_buffer_full` errors against an open stream with
  `response_seen_final =:= false`, it flushes `out_batch` and resets the stream
  with `RST_STREAM(INTERNAL_ERROR)` + `close_stream(..., rst_sent, ...)` without
  counting against MadeYouReset (`sent_rst_flood`).
- **Bounded `send_queue` invariant.** `send_queue` is a `gb_trees` keyed by a
  monotonic sequence number and mirrored by `#stream.send_queue_key`. Every
  drain-to-empty or `close_stream/3` must call `dequeue_send/2`, keeping
  `gb_trees:size(send_queue) =< active_stream_count` with no duplicates or dead
  stream IDs.
- **Manual receive flow control and padding.** In `manual` mode, `#stream.unacked`
  counts only delivered application bytes while `#stream.unacked_padding`
  tracks discarded DATA padding (RFC 9113 §6.1, §6.9). `handle_consume/4` and
  `handle_consume_async/3` piggyback `unacked_padding`, and
  `maybe_send_window_update/4` replenishes only `unacked_padding` if padding
  alone reaches threshold or empties the stream window; both are cleared cleanly
  on `manual -> auto` handoff and on remote `END_STREAM`.
- **Bounded `{active, N}` and `closing` handoff.** Live states arm
  `#state.socket_active` (`16` by default on `ssl`, `once` on `gen_tcp`,
  configurable via `socket_active => once | 1..32767`). In `{active, N}` mode,
  `rearm_after_data/1` is a no-op after data reads and `handle_common/4`
  re-arms `{active, N}` on `{ssl_passive, Socket}` / `{tcp_passive, Socket}`
  across live states (`preface`, `settings`, `connected`, `goaway_sent`,
  `goaway_received`). After sending a connection-error `GOAWAY` (RFC 9113
  §5.4.1, §6.8), `closing` half-closes the write side, explicitly switches back
  to `{active, once}` (ignoring any stale `*_passive` messages), and drains
  unread data so the peer sees `GOAWAY` plus a clean FIN before `terminate/3`
  closes the socket. If `set_active/3` returns `{error, _}` (on entering
  `closing` or after dropping trailing `{tcp|ssl, Socket, _Data}`), the peer is
  already gone and no `tcp_closed` / `ssl_closed` message will arrive, so the
  state stops immediately instead of parking until `close_timeout`.

## Tests

Private functions are tested at the bottom of the module under
`-ifdef(TEST)`. Behaviour is tested from outside with raw-socket peers; the
table in [Contributing](../contributing.md#where-to-change-what) says which
file covers which area.
