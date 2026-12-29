%% @doc HTTP/2 header list validation and reading (RFC 9113 §8, RFC 8441).
%%
%% Everything here is a pure function of a decoded header list: is this a
%% well-formed request, response or trailer section, and what does it say
%% (status, content length, method and path). The module knows nothing about
%% connections, streams or sockets. `h2_connection' decides what to do with a
%% verdict: which stream it concerns and whether to reset it.
%%
%% Internal: use the `h2' module. To add or change a header rule, start here
%% and cite the RFC section next to the check.
-module(h2_headers).

%% Validation of a received header block.
-export([validate_initial_headers/2, validate_trailers/2]).
%% Validation of a header block about to be sent.
-export([validate_outbound_request/1, validate_outbound_response/1,
         has_banned_tunnel_header/1, outbound_response_headers/2]).
%% Reading a header list.
-export([parse_status/1, parse_content_length/1, extract_request_headers/1,
         header_list_size/1, strip_pseudo/1]).
%% Message framing rules that follow from the headers.
-export([no_content_status/2, end_stream_body_mismatch/2]).

-compile({inline, [is_lower_tchar/1, is_tchar/1, is_banned_conn_header/1]}).

-type headers() :: [{binary(), binary()}].

-spec validate_initial_headers(client | server, headers()) ->
    ok | {error, atom()}.
-spec validate_trailers(headers(), EndStream :: boolean()) ->
    ok | {error, atom()}.
-spec validate_outbound_request(headers()) -> ok | {error, atom()}.
-spec validate_outbound_response(headers()) -> ok | {error, atom()}.
-spec has_banned_tunnel_header(headers()) -> boolean().
-spec outbound_response_headers(non_neg_integer(), headers()) -> headers().
-spec parse_status(headers()) -> {ok, 100..599} | malformed.
-spec parse_content_length(headers()) ->
    {ok, non_neg_integer() | undefined} | {error, protocol_error}.
-spec extract_request_headers(headers()) -> {binary(), binary(), headers()}.
-spec header_list_size(headers()) -> non_neg_integer().
-spec strip_pseudo(headers()) -> headers().
-spec no_content_status(binary() | undefined, integer()) -> boolean().
-spec end_stream_body_mismatch(non_neg_integer() | undefined, boolean()) ->
    boolean().

end_stream_body_mismatch(undefined, _EndStream) -> false;
end_stream_body_mismatch(CL, true) when CL > 0  -> true;
end_stream_body_mismatch(_, _)                  -> false.

strip_pseudo(Headers) ->
    [H || {N, _} = H <- Headers, not is_pseudo_header(N)].

%% RFC 9113 §8.1.1: Content-Length parser. Multiple headers with the same
%% value collapse into one; mismatched values are malformed. Non-numeric or
%% negative values are malformed.
parse_content_length(Headers) ->
    parse_content_length(Headers, undefined).

parse_content_length([], undefined) ->
    {ok, undefined};
parse_content_length([], Val) ->
    case parse_nonneg_integer(Val) of
        {ok, N} -> {ok, N};
        error -> {error, protocol_error}
    end;
parse_content_length([{<<"content-length">>, V} | Rest], undefined) ->
    parse_content_length(Rest, V);
parse_content_length([{<<"content-length">>, V} | Rest], V) ->
    parse_content_length(Rest, V);
parse_content_length([{<<"content-length">>, _} | _], _Prev) ->
    {error, protocol_error};
parse_content_length([_ | Rest], Acc) ->
    parse_content_length(Rest, Acc).

%% RFC 9110 §8.6: Content-Length = 1*DIGIT (strict ASCII decimal digits only;
%% signs such as "+1" or "-1", whitespace, and empty values are malformed).
%% Leading zeros are stripped in O(N) with zero allocation, the remaining
%% significant digits are verified in O(N) (4 bytes per step), and ERTS
%% binary_to_integer/1 performs the numeric conversion in C without O(N^2)
%% per-digit bignum allocation.
parse_nonneg_integer(<<>>) ->
    error;
parse_nonneg_integer(Bin) when is_binary(Bin) ->
    strip_zeros_and_parse(Bin);
parse_nonneg_integer(_) ->
    error.

strip_zeros_and_parse(<<$0, $0, $0, $0, Rest/binary>>) ->
    strip_zeros_and_parse(Rest);
strip_zeros_and_parse(<<$0, Rest/binary>>) ->
    strip_zeros_and_parse(Rest);
strip_zeros_and_parse(<<>>) ->
    %% Non-empty input (checked in parse_nonneg_integer/1) consisting purely
    %% of ASCII '0' digits.
    {ok, 0};
strip_zeros_and_parse(SigBin) ->
    case is_decimal_digits(SigBin) of
        true  -> {ok, binary_to_integer(SigBin)};
        false -> error
    end.

is_valid_content_length(<<>>) ->
    false;
is_valid_content_length(Bin) when is_binary(Bin) ->
    is_decimal_digits(Bin);
is_valid_content_length(_) ->
    false.

is_decimal_digits(<<A, B, C, D, Rest/binary>>)
  when A >= $0, A =< $9, B >= $0, B =< $9,
       C >= $0, C =< $9, D >= $0, D =< $9 ->
    is_decimal_digits(Rest);
is_decimal_digits(<<A, Rest/binary>>) when A >= $0, A =< $9 ->
    is_decimal_digits(Rest);
is_decimal_digits(<<>>) ->
    true;
is_decimal_digits(_) ->
    false.

%% Validate an initial request/response HEADERS block per RFC 9113 §8.2-§8.3,
%% RFC 9110 §5.2/§7.2/§8.6 and RFC 8441 §4 in a single pass over Headers.
%% Checks: pseudo-header order/set/duplicates, lowercase header names,
%% forbidden value bytes and leading/trailing whitespace, connection-specific
%% headers, TE header restriction, Content-Length syntax/consistency, :path
%% syntax (requests), :authority userinfo, singleton Host and :authority vs
%% Host consistency (requests).
validate_initial_headers(server, Headers) ->
    validate_request_headers(Headers, pseudo,
                             undefined, undefined, undefined,
                             undefined, undefined, undefined, false, undefined);
validate_initial_headers(client, Headers) ->
    validate_response_headers(Headers, pseudo, false, false, undefined).

%% Validate a trailing HEADERS block per RFC 9113 §8.1:
%% MUST have END_STREAM, MUST NOT contain any pseudo-header, and must satisfy
%% field name/value and connection-specific header rules.
validate_trailers(Headers, true) ->
    validate_trailer_headers(Headers, false);
validate_trailers(_Headers, false) ->
    {error, protocol_error}.

%% Single-pass validator for request HEADERS (RFC 9113 §8.2, §8.3.1, §8.5;
%% RFC 9110 §5.2, §7.2, §8.6; RFC 8441 §4).
validate_request_headers([], _Phase, Method, Scheme, Path, Authority, Protocol,
                         Host, _HasTE, _CL) ->
    validate_request_pseudos(Method, Scheme, Path, Authority, Protocol, Host);
validate_request_headers([{<<":method">>, Value} | Rest], pseudo,
                         undefined, Scheme, Path, Authority, Protocol, Host, HasTE, CL) ->
    case bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_request_headers(Rest, pseudo, Value, Scheme, Path,
                                          Authority, Protocol, Host, HasTE, CL)
    end;
validate_request_headers([{<<":scheme">>, Value} | Rest], pseudo,
                         Method, undefined, Path, Authority, Protocol, Host, HasTE, CL) ->
    case bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_request_headers(Rest, pseudo, Method, Value, Path,
                                          Authority, Protocol, Host, HasTE, CL)
    end;
validate_request_headers([{<<":path">>, Value} | Rest], pseudo,
                         Method, Scheme, undefined, Authority, Protocol, Host, HasTE, CL) ->
    case bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_request_headers(Rest, pseudo, Method, Scheme, Value,
                                          Authority, Protocol, Host, HasTE, CL)
    end;
validate_request_headers([{<<":authority">>, Value} | Rest], pseudo,
                         Method, Scheme, Path, undefined, Protocol, Host, HasTE, CL) ->
    %% RFC 9113 §8.3.1: `:authority` MUST NOT include the deprecated userinfo
    %% subcomponent.
    case bad_value(Value) orelse binary:match(Value, <<"@">>) =/= nomatch of
        true  -> {error, protocol_error};
        false -> validate_request_headers(Rest, pseudo, Method, Scheme, Path,
                                          Value, Protocol, Host, HasTE, CL)
    end;
validate_request_headers([{<<":protocol">>, Value} | Rest], pseudo,
                         Method, Scheme, Path, Authority, undefined, Host, HasTE, CL) ->
    case bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_request_headers(Rest, pseudo, Method, Scheme, Path,
                                          Authority, Value, Host, HasTE, CL)
    end;
validate_request_headers([{<<$:, _/binary>>, _} | _], _Phase,
                         _Method, _Scheme, _Path, _Authority, _Protocol, _Host, _HasTE, _CL) ->
    %% Pseudo-header after regular header, duplicate pseudo-header, or
    %% unknown/forbidden pseudo-header.
    {error, protocol_error};
validate_request_headers([{<<>>, _} | _], _Phase,
                         _Method, _Scheme, _Path, _Authority, _Protocol, _Host, _HasTE, _CL) ->
    {error, protocol_error};
validate_request_headers([{<<"te">>, <<"trailers">>} | Rest], _Phase,
                         Method, Scheme, Path, Authority, Protocol, Host, false, CL) ->
    validate_request_headers(Rest, regular, Method, Scheme, Path,
                             Authority, Protocol, Host, true, CL);
validate_request_headers([{<<"te">>, _} | _], _Phase,
                         _Method, _Scheme, _Path, _Authority, _Protocol, _Host, _HasTE, _CL) ->
    %% RFC 9113 §8.2.2: TE is only allowed with the exact value "trailers"
    %% (and not duplicated).
    {error, protocol_error};
validate_request_headers([{<<"host">>, Value} | Rest], _Phase,
                         Method, Scheme, Path, Authority, Protocol, undefined, HasTE, CL) ->
    case bad_value(Value) of
        true ->
            {error, protocol_error};
        false ->
            validate_request_headers(Rest, regular, Method, Scheme, Path,
                                     Authority, Protocol, Value, HasTE, CL)
    end;
validate_request_headers([{<<"host">>, _} | _], _Phase,
                         _Method, _Scheme, _Path, _Authority, _Protocol, _Host, _HasTE, _CL) ->
    %% RFC 9110 §5.2, §7.2 / RFC 9113 §8.3.1: Host is a singleton request field;
    %% duplicate or conflicting Host fields are malformed.
    {error, protocol_error};
validate_request_headers([{<<"content-length">>, Value} | Rest], _Phase,
                         Method, Scheme, Path, Authority, Protocol, Host, HasTE, undefined) ->
    case is_valid_content_length(Value) of
        true ->
            validate_request_headers(Rest, regular, Method, Scheme, Path,
                                     Authority, Protocol, Host, HasTE, Value);
        false ->
            {error, protocol_error}
    end;
validate_request_headers([{<<"content-length">>, Value} | Rest], _Phase,
                         Method, Scheme, Path, Authority, Protocol, Host, HasTE, Value) ->
    %% RFC 9110 §8.6 / RFC 9113 §8.1.1: identical duplicate Content-Length
    %% values collapse into one.
    validate_request_headers(Rest, regular, Method, Scheme, Path,
                             Authority, Protocol, Host, HasTE, Value);
validate_request_headers([{<<"content-length">>, _} | _], _Phase,
                         _Method, _Scheme, _Path, _Authority, _Protocol, _Host, _HasTE, _CL) ->
    {error, protocol_error};
validate_request_headers([{Name, Value} | Rest], _Phase,
                         Method, Scheme, Path, Authority, Protocol, Host, HasTE, CL) ->
    case is_banned_conn_header(Name)
         orelse not valid_name_bytes(Name)
         orelse bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_request_headers(Rest, regular, Method, Scheme, Path,
                                          Authority, Protocol, Host, HasTE, CL)
    end.

validate_request_pseudos(undefined, _Scheme, _Path, _Authority, _Protocol, _Host) ->
    {error, protocol_error};
validate_request_pseudos(<<"CONNECT">>, Scheme, Path, Authority, undefined, Host) ->
    %% Vanilla CONNECT (RFC 9113 §8.5): `:authority` required,
    %% `:scheme` and `:path` MUST be omitted.
    case {Authority, Scheme, Path} of
        {undefined, _, _} -> {error, protocol_error};
        {_, undefined, undefined} -> check_host_consistency(Authority, Host);
        _ -> {error, protocol_error}
    end;
validate_request_pseudos(<<"CONNECT">>, Scheme, Path, Authority, Protocol, Host) ->
    %% Extended CONNECT (RFC 8441 §4): `:method=CONNECT` plus `:protocol`
    %% (RFC 9110 §5.6.2 token), `:scheme`, `:path`, `:authority` all REQUIRED.
    case valid_token(Protocol) of
        false ->
            {error, protocol_error};
        true ->
            case {Scheme, Path, Authority} of
                {undefined, _, _} -> {error, protocol_error};
                {_, undefined, _} -> {error, protocol_error};
                {_, <<>>, _} -> {error, protocol_error};
                {_, _, undefined} -> {error, protocol_error};
                _ -> check_host_consistency(Authority, Host)
            end
    end;
validate_request_pseudos(_Method, _Scheme, _Path, _Authority, Protocol, _Host)
  when Protocol =/= undefined ->
    %% `:protocol` without method CONNECT is malformed.
    {error, protocol_error};
validate_request_pseudos(Method, Scheme, Path, Authority, undefined, Host) ->
    case {Scheme, Path} of
        {undefined, _} -> {error, protocol_error};
        {_, undefined} -> {error, protocol_error};
        {_, <<>>} -> {error, protocol_error};
        _ ->
            case check_path_value(Method, Scheme, Path) of
                ok -> check_host_consistency(Authority, Host);
                Err -> Err
            end
    end.

check_path_value(Method, Scheme, Path)
  when Scheme =:= <<"http">>; Scheme =:= <<"https">> ->
    case Path of
        <<$/, _/binary>> -> ok;
        <<"*">> when Method =:= <<"OPTIONS">> -> ok;
        _ -> {error, protocol_error}
    end;
check_path_value(_Method, _Scheme, _Path) ->
    ok.

check_host_consistency(undefined, _Host) -> ok;
check_host_consistency(_Authority, undefined) -> ok;
check_host_consistency(Same, Same) -> ok;
check_host_consistency(Authority, Host) ->
    case string:equal(Authority, Host, true) of
        true  -> ok;
        false -> {error, protocol_error}
    end.

%% Single-pass validator for response HEADERS (RFC 9113 §8.2, §8.3.2;
%% RFC 9110 §8.6).
validate_response_headers([], _Phase, true, _HasTE, _CL) ->
    ok;
validate_response_headers([], _Phase, false, _HasTE, _CL) ->
    {error, protocol_error};
validate_response_headers([{<<":status">>, Value} | Rest], pseudo, false, HasTE, CL) ->
    case bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_response_headers(Rest, pseudo, true, HasTE, CL)
    end;
validate_response_headers([{<<$:, _/binary>>, _} | _], _Phase, _HasStatus, _HasTE, _CL) ->
    {error, protocol_error};
validate_response_headers([{<<>>, _} | _], _Phase, _HasStatus, _HasTE, _CL) ->
    {error, protocol_error};
validate_response_headers([{<<"te">>, <<"trailers">>} | Rest], _Phase, HasStatus, false, CL) ->
    validate_response_headers(Rest, regular, HasStatus, true, CL);
validate_response_headers([{<<"te">>, _} | _], _Phase, _HasStatus, _HasTE, _CL) ->
    {error, protocol_error};
validate_response_headers([{<<"content-length">>, Value} | Rest], _Phase,
                          HasStatus, HasTE, undefined) ->
    case is_valid_content_length(Value) of
        true  -> validate_response_headers(Rest, regular, HasStatus, HasTE, Value);
        false -> {error, protocol_error}
    end;
validate_response_headers([{<<"content-length">>, Value} | Rest], _Phase,
                          HasStatus, HasTE, Value) ->
    validate_response_headers(Rest, regular, HasStatus, HasTE, Value);
validate_response_headers([{<<"content-length">>, _} | _], _Phase,
                          _HasStatus, _HasTE, _CL) ->
    {error, protocol_error};
validate_response_headers([{Name, Value} | Rest], _Phase, HasStatus, HasTE, CL) ->
    case is_banned_conn_header(Name)
         orelse not valid_name_bytes(Name)
         orelse bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_response_headers(Rest, regular, HasStatus, HasTE, CL)
    end.

%% Single-pass validator for trailer HEADERS (RFC 9113 §8.1, §8.2).
validate_trailer_headers([], _HasTE) ->
    ok;
validate_trailer_headers([{<<$:, _/binary>>, _} | _], _HasTE) ->
    {error, protocol_error};
validate_trailer_headers([{<<>>, _} | _], _HasTE) ->
    {error, protocol_error};
validate_trailer_headers([{<<"te">>, <<"trailers">>} | Rest], false) ->
    validate_trailer_headers(Rest, true);
validate_trailer_headers([{<<"te">>, _} | _], _HasTE) ->
    {error, protocol_error};
validate_trailer_headers([{Name, Value} | Rest], HasTE) ->
    case is_banned_conn_header(Name)
         orelse not valid_name_bytes(Name)
         orelse bad_value(Value) of
        true  -> {error, protocol_error};
        false -> validate_trailer_headers(Rest, HasTE)
    end.

%% RFC 9113 §8.2.2: connection-specific header fields are forbidden in HTTP/2.
is_banned_conn_header(<<"connection">>) -> true;
is_banned_conn_header(<<"proxy-connection">>) -> true;
is_banned_conn_header(<<"keep-alive">>) -> true;
is_banned_conn_header(<<"transfer-encoding">>) -> true;
is_banned_conn_header(<<"upgrade">>) -> true;
is_banned_conn_header(_) -> false.

%% RFC 9110 §5.6.2 `tchar` restricted to lowercase for HTTP/2 field names
%% (RFC 9113 §8.2): lowercase ALPHA, DIGIT, and !#$%&'*+-.^_`|~
is_lower_tchar(C) when C >= $a, C =< $z -> true;
is_lower_tchar(C) when C >= $0, C =< $9 -> true;
is_lower_tchar($-) -> true;
is_lower_tchar($_) -> true;
is_lower_tchar($.) -> true;
is_lower_tchar($!) -> true;
is_lower_tchar($#) -> true;
is_lower_tchar($$) -> true;
is_lower_tchar($%) -> true;
is_lower_tchar($&) -> true;
is_lower_tchar($') -> true;
is_lower_tchar($*) -> true;
is_lower_tchar($+) -> true;
is_lower_tchar($^) -> true;
is_lower_tchar($`) -> true;
is_lower_tchar($|) -> true;
is_lower_tchar($~) -> true;
is_lower_tchar(_) -> false.

%% RFC 9110 §5.6.2 `tchar` (case-insensitive token alphabet, used for
%% RFC 8441 `:protocol`).
is_tchar(C) when C >= $A, C =< $Z -> true;
is_tchar(C) -> is_lower_tchar(C).

%% Allowed bytes in a header field name: lowercase ALPHA, DIGIT, and
%%   !#$%&'*+-.^_`|~
valid_name_bytes(<<>>) -> true;
valid_name_bytes(<<C, Rest/binary>>) ->
    case is_lower_tchar(C) of
        true  -> valid_name_bytes(Rest);
        false -> false
    end.

%% RFC 9110 §5.6.2 `token` — same alphabet as a header field name but
%% case-insensitive (uppercase also allowed). Used for RFC 8441 `:protocol`.
valid_token(<<>>)       -> false;
valid_token(Bin) when is_binary(Bin) -> valid_token_bytes(Bin);
valid_token(_)          -> false.

valid_token_bytes(<<>>) -> true;
valid_token_bytes(<<C, Rest/binary>>) ->
    case is_tchar(C) of
        true  -> valid_token_bytes(Rest);
        false -> false
    end.

%% RFC 9113 §8.2.1: a field value must not contain NUL/CR/LF nor have leading
%% or trailing SP/HTAB.
bad_value(<<>>) -> false;
bad_value(<<C, _/binary>>) when C =:= $\s; C =:= $\t -> true;
bad_value(Bin) ->
    case binary:last(Bin) of
        $\s -> true;
        $\t -> true;
        _ -> has_bad_value_byte(Bin)
    end.

has_bad_value_byte(<<A, B, C, D, Rest/binary>>)
  when A =/= 0, A =/= $\r, A =/= $\n,
       B =/= 0, B =/= $\r, B =/= $\n,
       C =/= 0, C =/= $\r, C =/= $\n,
       D =/= 0, D =/= $\r, D =/= $\n ->
    has_bad_value_byte(Rest);
has_bad_value_byte(<<A, Rest/binary>>)
  when A =/= 0, A =/= $\r, A =/= $\n ->
    has_bad_value_byte(Rest);
has_bad_value_byte(<<>>) -> false;
has_bad_value_byte(_) -> true.

extract_request_headers(Headers) ->
    extract_request_headers(Headers, undefined, undefined, []).

extract_request_headers([], Method0, Path0, Acc) ->
    Method = case Method0 of undefined -> <<"GET">>; M -> M end,
    Path = case Path0 of undefined -> <<"/">>; P -> P end,
    {Method, Path, lists:reverse(Acc)};
extract_request_headers([{<<":method">>, V} | Rest], undefined, Path, Acc) ->
    extract_request_headers(Rest, V, Path, Acc);
extract_request_headers([{<<":method">>, _} | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, Acc);
extract_request_headers([{<<":path">>, V} | Rest], Method, undefined, Acc) ->
    extract_request_headers(Rest, Method, V, Acc);
extract_request_headers([{<<":path">>, _} | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, Acc);
%% Strip pseudo-headers from the user-visible list, except `:protocol`
%% (RFC 8441), `:authority` and `:scheme`. Adapters need these to
%% reconstruct the request authority/scheme for virtual hosting and
%% reverse-proxy use; a compliant client may send `:authority` without a
%% `host` header, so it is not always recoverable otherwise. Consumers
%% that forward or reflect the header list MUST strip these pseudo-headers
%% first. `:method` and `:path` are already exposed as separate fields.
extract_request_headers([{<<":protocol">>, _} = H | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, [H | Acc]);
extract_request_headers([{<<":authority">>, _} = H | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, [H | Acc]);
extract_request_headers([{<<":scheme">>, _} = H | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, [H | Acc]);
extract_request_headers([{<<$:, _/binary>>, _} | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, Acc);
extract_request_headers([H | Rest], Method, Path, Acc) ->
    extract_request_headers(Rest, Method, Path, [H | Acc]).

%% RFC 9113 §8.3.2: :status MUST be present on a response HEADERS, exactly
%% three ASCII digits in the range 100..599. Anything else is a malformed
%% response and must trigger a stream PROTOCOL_ERROR.
parse_status(Headers) ->
    case proplists:get_value(<<":status">>, Headers) of
        %% RFC 9113 §8.6: HTTP/2 MUST NOT accept 101 Switching Protocols.
        <<"101">> -> malformed;
        <<D1, D2, D3>> when D1 >= $1, D1 =< $5, D2 >= $0, D2 =< $9, D3 >= $0, D3 =< $9 ->
            {ok, (D1 - $0) * 100 + (D2 - $0) * 10 + (D3 - $0)};
        _ ->
            malformed
    end.

%% RFC 9113 §6.5.2 / RFC 7541 §4.1: per-header overhead is 32 bytes plus the
%% name and value octets. Returns the advisory "header list size" sum.
header_list_size(Headers) ->
    header_list_size(Headers, 0).

header_list_size([], Acc) -> Acc;
header_list_size([{N, V} | Rest], Acc) ->
    header_list_size(Rest, Acc + 32 + byte_size(N) + byte_size(V)).

%% RFC 9113 §8.1.1, §8.2: validate every outbound header block.
%% The existing Mode parameter of validate_initial_headers refers to the
%% *receiver*'s role (server validates requests, client validates responses),
%% so for outbound validation we flip: sending a request → server rules,
%% sending a response → client rules.
validate_outbound_request(Headers) ->
    validate_initial_headers(server, Headers).

validate_outbound_response(Headers) ->
    %% Status 101 already rejected before calling.
    validate_initial_headers(client, Headers).

is_pseudo_header(<<$:, _/binary>>) -> true;
is_pseudo_header(_) -> false.

%% RFC 9110 §6.4.1: a final response to HEAD, and any 204 or 304, has no
%% content. A 1xx is interim and never ends the stream (§15.2).
no_content_status(ReqMethod, Status) ->
    Status >= 200 andalso
        (ReqMethod =:= <<"HEAD">> orelse Status =:= 204 orelse Status =:= 304).

%% RFC 9110 §8.6: a server MUST NOT send Content-Length in a 1xx or 204
%% response. Drop it if the caller set one; 304 and HEAD keep theirs.
outbound_response_headers(Status, Headers) when Status < 200; Status =:= 204 ->
    [H || {Name, _} = H <- Headers, Name =/= <<"content-length">>];
outbound_response_headers(_Status, Headers) ->
    Headers.

%% RFC 9113 §8.5: forbidden on a 2xx CONNECT response.
has_banned_tunnel_header(Headers) ->
    lists:any(fun({Name, _}) ->
        Name =:= <<"content-length">> orelse Name =:= <<"transfer-encoding">>
    end, Headers).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

parse_status_test_() ->
    [?_assertEqual({ok, 200}, parse_status([{<<":status">>, <<"200">>}])),
     ?_assertEqual({ok, 100}, parse_status([{<<":status">>, <<"100">>}])),
     ?_assertEqual({ok, 599}, parse_status([{<<":status">>, <<"599">>}])),
     ?_assertEqual(malformed, parse_status([{<<":status">>, <<"abc">>}])),
     ?_assertEqual(malformed, parse_status([{<<":status">>, <<"2000">>}])),
     ?_assertEqual(malformed, parse_status([{<<":status">>, <<"99">>}])),
     ?_assertEqual(malformed, parse_status([{<<":status">>, <<"600">>}])),
     ?_assertEqual(malformed, parse_status([{<<":status">>, <<>>}])),
     ?_assertEqual(malformed, parse_status([]))].

parse_content_length_test_() ->
    [?_assertEqual({ok, undefined}, parse_content_length([])),
     ?_assertEqual({ok, 0},  parse_content_length([{<<"content-length">>, <<"0">>}])),
     ?_assertEqual({ok, 42}, parse_content_length([{<<"content-length">>, <<"42">>}])),
     %% Duplicate with same value collapses.
     ?_assertEqual({ok, 42}, parse_content_length([{<<"content-length">>, <<"42">>},
                                                    {<<"content-length">>, <<"42">>}])),
     %% Mismatched duplicates → malformed.
     ?_assertEqual({error, protocol_error},
                   parse_content_length([{<<"content-length">>, <<"1">>},
                                         {<<"content-length">>, <<"2">>}])),
     %% Non-numeric.
     ?_assertEqual({error, protocol_error},
                   parse_content_length([{<<"content-length">>, <<"abc">>}])),
     %% Negative and signed values (RFC 9110 §8.6 requires 1*DIGIT).
     ?_assertEqual({error, protocol_error},
                   parse_content_length([{<<"content-length">>, <<"-1">>}])),
     ?_assertEqual({error, protocol_error},
                   parse_content_length([{<<"content-length">>, <<"+1">>}])),
     ?_assertEqual({error, protocol_error},
                   parse_content_length([{<<"content-length">>, <<"+0">>}])),
     ?_assertEqual({error, protocol_error},
                   parse_content_length([{<<"content-length">>, <<>>}])),
     ?_assertEqual({ok, 0}, parse_nonneg_integer(<<"0">>)),
     ?_assertEqual({ok, 0}, parse_nonneg_integer(binary:copy(<<"0">>, 10000))),
     ?_assertEqual({ok, 42}, parse_nonneg_integer(<<"42">>)),
     ?_assertEqual({ok, 42}, parse_nonneg_integer(<<(binary:copy(<<"0">>, 10000))/binary, "42">>)),
     ?_assertEqual({ok, binary_to_integer(binary:copy(<<"9">>, 20000))},
                   parse_nonneg_integer(binary:copy(<<"9">>, 20000))),
     ?_assertEqual(error, parse_nonneg_integer(<<"+1">>)),
     ?_assertEqual(error, parse_nonneg_integer(<<"0+1">>)),
     ?_assertEqual(error, parse_nonneg_integer(<<"0000+1">>)),
     ?_assertEqual(error, parse_nonneg_integer(<<"00000-1">>)),
     ?_assertEqual(error, parse_nonneg_integer(<<"-0">>)),
     ?_assertEqual(error, parse_nonneg_integer(<<>>)),
     ?_assert(is_valid_content_length(<<"0">>)),
     ?_assert(is_valid_content_length(binary:copy(<<"9">>, 20000))),
     ?_assertNot(is_valid_content_length(<<"+1">>)),
     ?_assertNot(is_valid_content_length(<<>>))] ++
    %% Verify every non-digit byte is rejected at every offset across the 4-byte unroll.
    [?_assertEqual(error,
                   parse_nonneg_integer(
                       <<(binary:copy(<<"1">>, Offset))/binary, Bad, "9">>))
     || Offset <- lists:seq(0, 7), Bad <- [$+, $-, $\s, $\t, $/, $:, $a, 0]].

header_value_validation_test_() ->
    [?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<"a", 0, "b">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<"a\nb">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<"a\rb">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<" lead">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<"trail ">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<"\tlead">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x">>, <<"trail\t">>}], true)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<>>, <<"v">>}], true)),
     ?_assertEqual(ok,
                   validate_trailers([{<<"x">>, <<"ok">>}], true))] ++
    %% Bad bytes (NUL, CR, LF) caught at every byte offset across 4-byte chunks
    [?_assertEqual({error, protocol_error},
                   validate_trailers(
                       [{<<"x">>, <<(binary:copy(<<"a">>, Offset))/binary, Bad, "z">>}],
                       true))
     || Offset <- lists:seq(0, 7), Bad <- [0, $\r, $\n]].

%% Exhaustively verify is_lower_tchar/1 and is_tchar/1 across all 256 byte
%% values against RFC 9110 §5.6.2.
tchar_exhaustive_test_() ->
    Special = "!#$%&'*+-.^_`|~",
    RefLower = fun(C) ->
        (C >= $a andalso C =< $z)
        orelse (C >= $0 andalso C =< $9)
        orelse lists:member(C, Special)
    end,
    RefToken = fun(C) ->
        (C >= $A andalso C =< $Z) orelse RefLower(C)
    end,
    [?_assertEqual(RefLower(C), is_lower_tchar(C)) || C <- lists:seq(0, 255)] ++
    [?_assertEqual(RefToken(C), is_tchar(C)) || C <- lists:seq(0, 255)].

validate_initial_headers_request_test_() ->
    Base = [{<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"https">>},
            {<<":authority">>, <<"example.com">>},
            {<<":path">>, <<"/">>}],
    [?_assertEqual(ok, validate_initial_headers(server, Base)),
     %% Pseudo after regular
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<"x">>, <<"1">>} | Base])),
     %% Duplicate pseudos
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":method">>, <<"GET">>} | Base])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":path">>, <<"/a">>} | Base])),
     %% Unknown pseudo
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":status">>, <<"200">>} | Base])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":">>, <<"x">>} | Base])),
     %% Uppercase and invalid name chars
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"X-Test">>, <<"1">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"a:b">>, <<"1">>}])),
     %% Connection-specific headers
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"connection">>, <<"keep-alive">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"proxy-connection">>, <<"keep-alive">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"keep-alive">>, <<"timeout=5">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"transfer-encoding">>, <<"chunked">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"upgrade">>, <<"h2c">>}])),
     %% TE header rules
     ?_assertEqual(ok,
                   validate_initial_headers(server,
                       Base ++ [{<<"te">>, <<"trailers">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"te">>, <<"gzip">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"te">>, <<"trailers">>}, {<<"te">>, <<"trailers">>}])),
     %% Authority vs Host & userinfo
     ?_assertEqual(ok,
                   validate_initial_headers(server,
                       Base ++ [{<<"host">>, <<"EXAMPLE.COM">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       Base ++ [{<<"host">>, <<"other.com">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"https">>},
                        {<<":authority">>, <<"user@example.com">>}, {<<":path">>, <<"/">>}])),
     %% OPTIONS * vs GET *
     ?_assertEqual(ok,
                   validate_initial_headers(server,
                       [{<<":method">>, <<"OPTIONS">>}, {<<":scheme">>, <<"https">>},
                        {<<":path">>, <<"*">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":method">>, <<"GET">>}, {<<":scheme">>, <<"https">>},
                        {<<":path">>, <<"*">>}])),
     %% Vanilla CONNECT and Extended CONNECT
     ?_assertEqual(ok,
                   validate_initial_headers(server,
                       [{<<":method">>, <<"CONNECT">>}, {<<":authority">>, <<"example.com:443">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":method">>, <<"CONNECT">>}, {<<":scheme">>, <<"https">>},
                        {<<":authority">>, <<"example.com:443">>}])),
     ?_assertEqual(ok,
                   validate_initial_headers(server,
                       [{<<":method">>, <<"CONNECT">>}, {<<":protocol">>, <<"WebSocket">>},
                        {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/ws">>},
                        {<<":authority">>, <<"example.com:443">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":method">>, <<"CONNECT">>}, {<<":protocol">>, <<"bad proto">>},
                        {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/ws">>},
                        {<<":authority">>, <<"example.com:443">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(server,
                       [{<<":protocol">>, <<"websocket">>} | Base]))].

validate_initial_headers_response_and_trailers_test_() ->
    [?_assertEqual(ok, validate_initial_headers(client, [{<<":status">>, <<"200">>},
                                                         {<<"content-type">>, <<"text/plain">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(client, [{<<"content-type">>, <<"text/plain">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(client, [{<<":status">>, <<"200">>},
                                                     {<<":status">>, <<"200">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(client, [{<<"x">>, <<"1">>},
                                                     {<<":status">>, <<"200">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_initial_headers(client, [{<<":status">>, <<"200">>},
                                                     {<<"connection">>, <<"close">>}])),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<"x-ok">>, <<"1">>}], false)),
     ?_assertEqual({error, protocol_error},
                   validate_trailers([{<<":status">>, <<"200">>}], true)),
     ?_assertEqual(ok,
                   validate_trailers([{<<"grpc-status">>, <<"0">>}], true))].

extract_request_headers_test_() ->
    Req = [{<<":method">>, <<"GET">>},
           {<<":scheme">>, <<"https">>},
           {<<":authority">>, <<"example.com:443">>},
           {<<":path">>, <<"/index">>},
           {<<":protocol">>, <<"websocket">>},
           {<<"accept">>, <<"text/html">>}],
    {Method, Path, Other} = extract_request_headers(Req),
    [%% :method and :path become separate fields.
     ?_assertEqual(<<"GET">>, Method),
     ?_assertEqual(<<"/index">>, Path),
     %% :authority/:scheme/:protocol survive for adapters.
     ?_assertEqual(<<"example.com:443">>, proplists:get_value(<<":authority">>, Other)),
     ?_assertEqual(<<"https">>, proplists:get_value(<<":scheme">>, Other)),
     ?_assertEqual(<<"websocket">>, proplists:get_value(<<":protocol">>, Other)),
     %% :method/:path are stripped from the header list.
     ?_assertEqual(undefined, proplists:get_value(<<":method">>, Other)),
     ?_assertEqual(undefined, proplists:get_value(<<":path">>, Other)),
     %% Regular headers pass through.
     ?_assertEqual(<<"text/html">>, proplists:get_value(<<"accept">>, Other)),
     %% Defaults when :method/:path absent.
     ?_assertEqual({<<"GET">>, <<"/">>, []}, extract_request_headers([]))].

-endif.
