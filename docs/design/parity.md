# reqwest parity

The features an application expects from a reqwest-level client, so euripos can replace it (#8). Each section cites the RFC its behaviour follows. None of them is adaptive: each behaves the same on every network, so none departs from the baseline in a way Principle 3 of [docs/scope.md](../scope.md) gates, and the baseline's plain request path is unchanged when a caller uses none of them. The public API they add is recorded in [api.md](api.md) and in the snapshot.

Proxy authentication, the last item of #8, needed a proxy path to authenticate on; both are designed in [proxy.md](proxy.md) (#49).

Every feature here is in the public API on every platform and in every feature set: `cfg(feature)` on a public item is the same violation as `cfg(target_os)` (CONTRIBUTING.md, "Feature flags"), and `mise run api:cfg` renders each feature set to prove it. A Cargo feature therefore only ever adds behaviour behind an API that is always there.

`tests/parity` runs each feature's tests twice, over HTTP/1.1 on TCP and over HTTP/2 on TLS, so what a section says under "Validated by" holds for both unless it names one. The exception is `tests/parity/headers.rs`, which runs over HTTP/1.1 only.

## Streaming bodies

### Problem

A request body that is produced while it is sent (a file, a generated stream, another response) must not have to sit in memory whole, and a response body has to be readable piece by piece or whole without the caller polling `http_body::Body` by hand.

### Constraints

- `Body` stays `Send + Sync + Unpin` and not `UnwindSafe` (api.md, "Requests, responses and bodies").
- No second runtime or stream abstraction: `http_body::Body` is already a public dependency; `futures`' `Stream` is not.
- RFC 9112 §6: a body whose length is known is sent with `Content-Length`; otherwise HTTP/1.1 sends it chunked (§7.1).

### Alternatives

1. `Body::wrap(impl http_body::Body<Data = Bytes>)`, the constructor api.md anticipated, plus `chunk`, `bytes` and `text` readers on `Body`.
2. `Body::from_stream(impl Stream<Item = Result<Bytes, E>>)`, as reqwest does.
3. Accept any `http_body::Body` in `Client::send`.

### Choice

1. `Body::wrap<B>(B) -> Body` for `B: http_body::Body<Data = Bytes> + Send + Sync + 'static` whose error converts into a boxed error. `Body::chunk(&mut self) -> Result<Option<Bytes>, Error>`, `Body::bytes(self) -> Result<Bytes, Error>` and `Body::text(self) -> Result<String, Error>`. Two error kinds are added: `ErrorKind::Body` when a wrapped source fails (its error is the `source()`), and `ErrorKind::Decode` when a body is not what the caller asked for (`text` on bytes that are not UTF-8).

### Rationale

`http_body::Body` is the trait hyper and tower already use, so any of their bodies wraps directly, and a `Stream` adapts through `http_body_util::StreamBody` without euripos depending on `futures` (option 2). The `Sync` bound keeps `Body: Sync` without an unsafe wrapper; a source that is not `Sync` can be wrapped in a mutex or a channel. Option 3 is the alternative api.md already rejected. A wrapped body's size hint is passed through, so an exact one becomes `Content-Length` and an unknown one is sent chunked, which is hyper's behaviour (RFC 9112 §6.3). `text` decodes UTF-8 only: charset sniffing from `Content-Type` is an encoding dependency with no request behind it. A failure of the caller's source is not a protocol error, so it gets its own kind with the source preserved. The client keeps that error itself as the body yields it: hyper hands it back over HTTP/1.1, but over HTTP/2 it only resets the stream, and the request would fail as `ErrorKind::Protocol` with the cause lost. `bytes` holds the body in memory, bounded in time by the total timeout and not in size, as reqwest's is.

### Validated by

`tests/parity/body.rs`: a wrapped body of unknown length arrives chunked, or over HTTP/2 with no length, and of exact length with `Content-Length`; its trailers arrive; a response's trailers are skipped by `chunk` and read as a frame; a failing source fails the request as `ErrorKind::Body` with its error in the chain; `chunk` yields pieces then `None`; `text` on non-UTF-8 fails as `ErrorKind::Decode`.

## JSON

### Problem

Most API traffic is JSON: a caller should send a value as a JSON body and read a response body into a value without serializing by hand or setting the media type itself.

### Constraints

- RFC 8259: JSON exchanged between systems is UTF-8 (§8.1), and its media type is `application/json` with no `charset` parameter (§11).
- No `cfg(feature)` on a public item, so a JSON method cannot exist only behind a feature.
- serde is the ecosystem's serialization trait; its 1.x is stable (C-STABLE).

### Alternatives

1. `Body::from_json(&T) -> Result<Body, Error>` and `Body::json::<T>(self)`, always present, with serde and serde_json as dependencies of every build.
2. The same methods behind a `json` feature, as reqwest does.
3. The methods always present but returning an error unless a `json` feature is on.
4. No JSON helpers: callers serialize into `Vec<u8>` and parse `bytes()` themselves.

### Choice

1. `Body::from_json<T: Serialize + ?Sized>(&T) -> Result<Body, Error>` serializes with serde_json and fails as `ErrorKind::Body` when the value cannot be serialized; a request sent with that body carries `Content-Type: application/json` unless the request sets its own. `Body::json<T: DeserializeOwned>(self) -> Result<T, Error>` reads the body to its end and fails as `ErrorKind::Decode` when it is not JSON that fits `T`. serde (with only `std`) becomes a public dependency.

### Rationale

Option 2 is the `cfg(feature)` on a public item that the API gates forbid and `api:cfg` rejects; option 3 turns a build-time choice into a runtime failure a caller can only find by sending a request. The cost of option 1 is compile time: serde_json's code is generic, so a binary that never calls these methods links none of it, and the `size` job's minimal client is unchanged. The media type travels with the body rather than through a request builder: `Body` is what knows what it holds, and a caller who sets `Content-Type` (for example `application/vnd.api+json`) keeps it. `json` ignores the response's `Content-Type`, because servers mislabel JSON often enough that refusing it would only push callers back to parsing by hand.

### Validated by

`json::tests` (the media type, a map with non-string keys failing as `Body`, a mismatched shape failing as `Decode`); `tests/parity/json.rs`: a JSON body arrives as `application/json` and the response is read back into a value, and a caller's own `Content-Type` is kept.

## URL-encoded forms

### Problem

Logins and OAuth 2.0 token requests (RFC 6749 §4.1.3) are `application/x-www-form-urlencoded`. A caller who joins the pairs with `format!` gets a `&`, a `+` or a non-ASCII character in a password wrong, and has to set the media type too (#159).

### Constraints

- The URL Standard's `application/x-www-form-urlencoded` serializer is the format: names and values are UTF-8, a space is `+`, and every byte but ASCII letters, digits, `*`, `-`, `.` and `_` is percent-encoded. The media type has no parameters.
- No `cfg(feature)` on a public item, so whatever encodes is in every build's dependency graph.
- The value may hold a password, so the encoder's own errors must not quote it.

### Alternatives

1. `Body::from_form(&T)` for a serde value, with an encoder of our own.
2. The same method over `serde_urlencoded`, which reqwest uses.
3. The same method over `form_urlencoded`, with a serde serializer of our own.
4. A constructor that takes an iterator of string pairs instead of a serde value.

### Choice

1. `Body::from_form<T: Serialize + ?Sized>(&T) -> Result<Body, Error>`, beside `from_json`, with no new dependency. The value is a list of pairs, or a map or a struct whose entries are the pairs; names and values are strings, numbers, booleans, characters and enum variants without data. Pairs are sent in the order the value gives them, repeated names included. A pair whose value is `None` is left out, and an empty list, map or struct is an empty body that still names its media type. A floating-point number is written as Rust's `{:?}` writes it: `1.0` stays `1.0`, and a very large or very small one has an exponent (`1e20`). Anything else fails as `ErrorKind::Body`, with a source that says which part did not fit. A request sent with the body carries `Content-Type: application/x-www-form-urlencoded` unless it sets its own, by the same path as JSON's: a redirect that drops the body drops the header, and one that resends the body, or a retry, sends both again.

A list or a map as a value is refused rather than flattened, because servers disagree on how to write one (`a=1&a=2`, `a[]=1`, `a=1,2`); a caller who wants the first repeats the name in a list of pairs.

A unit is refused, as the whole form as well as a value: it is what `serde_json::Value::Null` serializes as, so a missing value would otherwise be sent as an empty form without a word. An infinite number or a NaN is refused too: a form has no `null` to send for it, as `from_json` does, and no text for it that servers agree on. `serde_urlencoded` accepts both, sending an empty body for a unit and `NaN` or `inf` for the number; a caller moving from it passes an empty list, or the text as a string. Finite numbers compared with `serde_urlencoded` 0.7.1 differ in two ways, neither of which changes the value. Some sizes have an exponent in one and not the other: from 1e-5 up to 1e-4 (from 1e-6 for an `f32`) this encoder writes `1e-5` where it writes `0.00001`, and for an `f32` from 1e13 up to 1e16 this encoder writes `10000000000000.0` where it writes `1e13`. Rarely, the last digit differs, where two shortest texts are equally close to the number (`203985.63` here, `203985.62` there, for an `f32`).

### Rationale

What a dependency would supply is one `match` over a byte: the format is fixed, and one test covers its whole ASCII range. The rest is a serde `Serializer`, most of it signatures. `serde_urlencoded` (option 2) has both, but its last release is from January 2022, and it brings `ryu` to every build and `form_urlencoded` and `percent-encoding` to those for Android, Apple and Windows, which have none of them. `form_urlencoded` (option 3) is already in the Linux graph through hickory, but not in the others, and it leaves the serializer, the larger part, to us. Option 4 needs no serializer, but a caller with a struct or a number converts it by hand, and it would take another kind of argument than `from_json` does. Like JSON's, the entry point is generic, so a program that never calls it links none of the serializer.

### Validated by

`urlencoded::tests`: every ASCII character; reserved characters, spaces and non-ASCII text; repeated names; maps, structs and lists; `None`; an empty form; the text of floating-point numbers; and what is refused, each failing as `Body` with its reason: values that are not lists of pairs, a unit, numbers that are not finite, enum variants with data, and a `Serialize` implementation that fails. `tests/parity/form.rs`: a form arrives encoded with its media type, a caller's own `Content-Type` is kept, a `303` drops the body and the header, and a `307` and a retry send both again.

## Multipart forms

### Problem

File uploads and HTML-style form posts are `multipart/form-data` (RFC 7578): named parts separated by a boundary, each with its own disposition and media type. Building one by hand means choosing a boundary, escaping names and getting the framing right.

### Constraints

- RFC 7578: each part has `Content-Disposition: form-data; name="..."` and optionally a `filename` (§4.2) and a `Content-Type`, `text/plain` when absent (§4.4); names and file names may be UTF-8 (§5.1).
- RFC 2046 §5.1.1: the boundary is at most 70 characters and must not occur in any part.
- A part may be large: it streams, like any `Body`.
- No `cfg(feature)` on a public item (see "JSON").

### Alternatives

1. `Form` and `Part` built in-house over `Body`: no dependency, the parts chained into one streaming body.
2. A multipart crate (`multer` parses; `common-multipart-rfc7578` and `mpart-async` build) behind a `multipart` feature.
3. No helper: callers frame the body themselves.

### Choice

1. `Form::new()`, `Form::text(name, value)`, `Form::part(name, Part)` and `Form::boundary()`; `Part::new(impl Into<Body>)`, `Part::file_name(name)` and `Part::content_type(HeaderValue)`; `impl From<Form> for Body`. A part without `content_type` is sent with the media type its body names (`application/json` for `Body::from_json`), and otherwise with none. The body is the parts in order, each head then its body, sent as one stream whose size is exact when every part's is (so HTTP/1.1 sends `Content-Length`), and the request carries `Content-Type: multipart/form-data; boundary=...` unless it sets its own. The boundary is `euripos-` and 32 hexadecimal digits drawn from the standard library's randomly keyed hasher. `"`, CR and LF in a name or file name are percent-encoded, as HTML's form submission does and RFC 7578 §2 allows; other characters, including non-ASCII ones, are sent as UTF-8.

### Rationale

The encoder is about a hundred lines, so a dependency would cost more API, licence and graph review than it saves, and option 2's feature gate is the `cfg(feature)` the API gates reject. A boundary needs to be unguessable to an attacker who controls a part's content, not cryptographically strong: 128 bits from `RandomState`, which the standard library keys from the operating system's randomness, does that without a `rand` or `getrandom` dependency. Checking parts for the boundary (RFC 2046's "must not occur") is impossible for a streaming part without buffering it, so the random boundary is what meets it, as in every streaming encoder. Percent-encoding keeps a name from breaking out of its quoted-string, which is the injection the framing has to prevent.

### Validated by

`multipart::tests` (exact framing and size, escaping, a fresh valid boundary per form, a streaming part leaving the size unknown, a part taking its body's media type unless it sets one); `tests/parity/multipart.rs`: a form with a text field and a file part arrives byte for byte with its media type and boundary.

## User information and ports in the URL

### Problem

`http::Uri` accepts `https://user:password@host/` and any text as the port. HTTP/2 copied the whole authority into `:authority`, password included, and a port that is not a number (`http://host:99999/`) connected to the scheme's default port instead (#115).

### Constraints

- RFC 9110 §4.2.4 and RFC 9113 §8.3.1: neither a target URI in a message nor `:authority` holds user information.
- RFC 3986 §3.2.3: an empty port (`http://host:/`) means the scheme's default.
- The request URI is the caller's `http::Uri`, already parsed, so it cannot be refused before `send`.

### Alternatives

1. Each protocol's sender removes the user information as it writes the request, and the origin is refused when its port is not a number from 0 to 65535.
2. Refuse a URL that holds user information.
3. Turn the user information into `Authorization` in the same change.

### Choice

1. Any port but an empty one is digits from 0 to 65535, in the request URI and in a proxy's; anything else fails as `ErrorKind::Connect` before a connection is opened. A `Location` with such a port is followed and fails the same way.

### Rationale

Connecting to a port the URL does not name sends the request to another service. The senders already give the request its protocol's form, so removing the user information there covers every request on every route. Refusing it (option 2) breaks a URL that HTTP/1.1 accepts today. Sending it as credentials (option 3) is #160's decision ("Remaining reqwest gaps").

### Validated by

`pool::tests`: an HTTP/2 server receives the authority without user information, a proxy receives the absolute URI without it, and an invalid port fails as `ErrorKind::Connect` while an empty one is the default; `proxy::tests`: an invalid port in a proxy URI fails as `ErrorKind::Connect`.

## Redirects

### Problem

Servers move resources and answer POSTs with `303 See Other`. A plain hyper client returns every `3xx` to the caller, who then has to resolve `Location`, pick the method, decide what to resend and avoid leaking credentials to another origin.

### Constraints

- RFC 9110 §15.4: a client may follow `301`, `302`, `303`, `307` and `308` automatically. `303` is fetched with `GET` (§15.4.4); `307` and `308` keep the method and body (§15.4.8, §15.4.9); `301` and `302` may turn `POST` into `GET` (§15.4.2, §15.4.3). When it follows, it should remove headers it generated, consider removing `Authorization` and `Cookie`, and remove headers the method change invalidates.
- RFC 3986 §5: `Location` is a URI reference resolved against the request's URI.
- A streaming request body cannot be sent twice.
- The total timeout bounds the whole request, so it bounds the whole chain.

### Alternatives

1. Follow by default, up to `ClientBuilder::max_redirects(u32)` (default 10, `0` to follow none), with `ErrorKind::Redirect` past the limit.
2. A policy type (`Policy::none()`, `Policy::limited(n)`, `Policy::custom(closure)`), as reqwest has.
3. Never follow: leave redirects to the caller, as hyper does.

### Choice

1. `301`, `302`, `303`, `307` and `308` with an `http` or `https` `Location` are followed, `Location` resolved by RFC 3986 §5.2 (its fragment dropped, since the request URI has none). A character its path or query may not hold, such as a space, is percent-encoded first, by the URL Standard's percent-encode sets; escapes already there are kept (#115). `303`, and `301` or `302` to a `POST`, become a `GET` (`HEAD` stays `HEAD` on `303`) with no body and without the `Content-*` and `Transfer-Encoding` headers; the others resend the method and body. A body held in memory (bytes, JSON, a form of in-memory parts) is copied before each hop that may need it; a streaming one cannot be, so the `307` or `308` that would need it is returned as the response. When the scheme, host or port changes, `Authorization`, `Proxy-Authorization`, `Cookie`, `Host` and every header with a value marked sensitive are dropped, for the rest of the chain. `300`, `304`, `305`, `306`, a missing `Location`, one that is not `http` or `https`, and one with a scheme but no `//` and host after it, such as `https:b/c`, which is not a valid `http` or `https` URI (RFC 9110 §4.2), are returned as the response. More than `max_redirects` hops fail as `ErrorKind::Redirect`; `max_redirects(0)` returns the first redirect as it is. Each hop's response body is dropped unread, and the whole chain runs under the one total timeout.

### Rationale

Following is what reqwest, curl's `-L` and every browser do, so a caller replacing reqwest expects it; the limit of 10 is reqwest's default and bounds a redirect loop. One integer covers reqwest's `none` and `limited` policies; a custom policy (option 2) is a public trait or closure type to keep stable, and nobody has asked for it. The `ClientBuilder` gains the knob because the right limit is the caller's (an API that never redirects wants `0`); api.md's Configuration table records it. Dropping credentials on an origin change is the safe reading of §15.4's "consider removing": a token for one origin must not reach another, and a cookie the store generated is regenerated for the new origin ("Cookies"). A credential in a header of another name (`X-Api-Key`) cannot be recognised by that name, so the mark `http` has for such a value, `HeaderValue::set_sensitive`, decides; reqwest forwards it. Downgrading `https` to `http` is followed, as reqwest and curl do, with credentials dropped since the origin changed. Dropping an intermediate body unread closes an HTTP/1.1 connection rather than reusing it, unless the redirect has no body and its request's body was sent in full (#113); redirect bodies are small and rare enough that draining them is not worth a new wait. Servers send file names with spaces unencoded, and browsers and reqwest encode and follow them, so returning such a redirect would surprise a caller. A non-ASCII `Location` is returned rather than percent-encoded: no server in the tests sends one, and RFC 9110 requires ASCII.

### Validated by

`redirect::tests` (every RFC 3986 §5.4 example an HTTP URI can meet, the characters encoded in a path and in a query, the method rule per status, unfollowed statuses and locations, credential, sensitive-value and body-header stripping); `tests/parity/redirect.rs`: `303` and `302`-to-`POST` arrive as a bodiless `GET`, `307` and `308` resend method and body, a `307` with a streaming body is returned, a `Location` with spaces is followed, `Authorization`, `Proxy-Authorization`, `Cookie` and a caller's `Host` do not reach another origin and do reach the same one, a chain past the limit fails as `ErrorKind::Redirect`, and `max_redirects(0)` returns the redirect.

## Final URL and remote address

### Problem

After redirects a caller could not learn which URL answered, which it needs to resolve the relative links of a page, or to refuse an answer from another host. Nor could it see the address of the server, which a log of a failing service needs (#122). reqwest has `Response::url` and `Response::remote_addr`.

### Constraints

- The response is `http::Response` ([api.md](api.md), "Requests, responses and bodies"), so there is no type of euripos's to put methods on.
- The address may be unknown: a proxy alone knows the server it reached, and Network.framework may name none.
- A URL may hold a password, and a caller logs what it is given.

### Alternatives

1. One type in the response's extensions, `ResponseInfo`, with a getter for each.
2. Two types in the extensions, one for the URL and one for the address.
3. An extension trait on `http::Response`.
4. Behind a proxy, report the proxy's address.

### Choice

1. `Client::send` puts a `ResponseInfo` in the extensions of every response. `uri()` is the URL of the last hop, without user information. `remote_addr()` is `Option<SocketAddr>`: the address and port the connection was made to, read once when it opens, and `None` through a proxy, forwarded or tunnelled, and where the platform reports none.

### Rationale

One type is one lookup, always present, and a later fact is one more getter. Two types (option 2) make an unknown address a missing extension, which looks the same as a response of another client. A trait (option 3) would be the API's first public one. The proxy's address (option 4) would be taken for the server's: the caller configured the proxy, and learns nothing from it. The user information is dropped because a password in a log is worse than one the caller has to add back; the query stays, since it is part of which URL answered. The address is a fact of the connection, so a response on a reused connection has it too, at no cost to the request. On Apple an IPv6 address comes without its zone, which matters only to a link-local one.

### Validated by

`crates/euripos/tests/response_info.rs`, on every platform's CI job that runs integration tests: the URL and address with no redirect, after one, for a redirect that is not followed, on a reused connection, and over HTTP/2; the user information is removed; and through a proxy, forwarded and tunnelled, the URL is the origin's and the address unknown. On Apple, a test in `platform/apple/connection.rs` compares the address and port with the peer's socket.

Coverage gap: no test reaches a link-local IPv6 address.

## Default headers and User-Agent

### Problem

An app that sends the same header on every request (a language, an API key, its own name) has to add it to each one, and the client sends no `User-Agent`, which some servers refuse (#121).

### Constraints

- RFC 9110 §10.1.5: a client should send `User-Agent` in each request unless it is configured not to, and should not name more than identifies the product.
- A plain client's requests are the baseline's: a feature nobody uses adds nothing to them.
- A default may be a credential, so the rules of "Redirects" hold for it, and `Debug` must not print it.
- `ClientBuilder::build` cannot fail, so a setting takes values that are already valid.

### Alternatives

For the setting:

1. `ClientBuilder::default_headers(HeaderMap)` and `ClientBuilder::user_agent(HeaderValue)`, over one map, as reqwest has.
2. Defaults per origin.
3. No setting: callers wrap `send`.

For the `User-Agent` of a client that sets none:

1. None, as reqwest sends none.
2. `euripos/VERSION`.

For the `CONNECT` that opens a tunnel:

1. No default header.
2. The `User-Agent` alone, as reqwest sends.

### Choice

The first of each. A default is added where the request has no header of that name, with all its values; one the request sets is sent with the request's values alone. The media type a body names is part of the request, so it wins over a default `Content-Type`. Apart from that a default is treated as the caller's own header: a default `Cookie` or `Accept-Encoding` turns off what the client would send, and a default `Proxy-Authorization` wins over the proxy's credentials on a request in absolute form. Defaults are added once, before the first hop of a redirect chain. Each later hop carries what "Redirects" leaves of them, so one that was stripped does not come back. Within the map the last call that names a header wins, `user_agent` included. `Debug` on the builder and the client prints the names and no value.

### Rationale

Only the client knows when a redirect leaves the origin, but it already strips the request's headers there, so adding the defaults to those headers needs no second rule; adding them on each hop would. Defaults per origin (option 2) would keep a credential from a request to the wrong host, but a client per credential does that today, and the setting can be added later.

Sending no `User-Agent` keeps a plain request the same as the baseline's and as reqwest's. The product a server wants to know is the app, and only the app knows its name; `euripos/VERSION` would let servers block or fingerprint every app by the library it uses. The cost is that an app which sets none is still refused by the servers that require one, which `user_agent`'s documentation says.

The `CONNECT` is sent in clear to a proxy that is not the server the headers are for, and a default may be a credential. This differs from reqwest for the `User-Agent`; a proxy that needs a header there is the deferred "Proxy headers" row of "Remaining reqwest gaps".

### Validated by

`tests/parity/headers.rs`: a plain client sends no `User-Agent`; the defaults arrive with all their values, from a clone too; a request's header and a body's media type replace the default; a default `Accept-Encoding` and `Cookie` replace the client's own; a later call replaces what it names and keeps the rest; defaults follow a redirect within the origin, and `Authorization` and a sensitive `X-Api-Key` reach neither another origin nor the hop after it. `tests/proxy/connect.rs`: a `CONNECT` carries no default. `client::tests`: `Debug` prints names and no value.

## Cookies

### Problem

Sessions behind a login keep their state in cookies. A caller replacing reqwest's `cookie_store(true)` needs the client to keep what servers set and send it back, including across the redirect a login usually answers with.

### Constraints

- RFC 6265: parsing `Set-Cookie` (§5.2), dates by the algorithm of §5.1.1, domain and path matching (§5.1.3, §5.1.4), the storage model (§5.3) and the `Cookie` header (§5.4). §6.1 asks a store to hold at least 4096 bytes per cookie, 50 per domain and 3000 in all.
- A store must not let one site set cookies for another, or for a public suffix (§5.3 step 5, which defers to a public suffix list).
- No `cfg(feature)` on a public item (see "JSON").
- A plain client sends no cookie it was not given, and the baseline keeps that default.

### Alternatives

1. `ClientBuilder::cookie_store(bool)`, off by default, with an in-house RFC 6265 store shared by the client's clones.
2. The `cookie_store` crate behind a `cookies` feature, as reqwest does, with a public `CookieStore` trait for custom stores.
3. A public `Jar` type the caller can seed, read and share between clients.

### Choice

1. `ClientBuilder::cookie_store(bool)`, `false` by default. When on, every response's `Set-Cookie` headers, redirects included, are stored by §5.3, and each request (each hop of a redirect chain) carries the §5.4 `Cookie` header for its URI unless the caller set `Cookie` itself. The store is in memory, lives as long as the client and its clones, and holds at most 50 cookies a domain and 3000 in all, evicting the oldest, and refuses a cookie whose name and value exceed 4096 bytes. A name and a value are bytes: one that is not ASCII, in whatever encoding, is stored and sent back unchanged. A cookie whose `Domain` or `Path` is not UTF-8 is refused, since no request can be matched against it and ignoring the attribute would send the cookie where the server did not say; the value of any other attribute that is not UTF-8 is ignored. Dates parse by §5.1.1, which accepts IMF-fixdate, RFC 850, asctime and the dashed Netscape form; `Max-Age` wins over `Expires`; an expired cookie deletes its stored namesake. `HttpOnly` and `SameSite` are parsed and ignored: they govern scripts and sites, and a client has neither. A `Domain` must domain-match the host that set it, and a single-label one (`com`) is refused.

### Rationale

The store is the RFC's algorithms and a mutex, a few hundred lines with tests, against `cookie_store`'s graph (`url`, `idna`, `publicsuffix`, `time`, `cookie`), most of which is a public suffix list euripos would have to keep current. Without that list, a cookie for a multi-label public suffix such as `co.uk` is accepted, which the builder's documentation says; the single-label check stops the common case, and a client talks to the origins its caller chose, not to arbitrary sites as a browser does, so the cross-site leak a public suffix check prevents needs a hostile site the caller already trusts. A public store (options 2 and 3) is API to keep for features nobody has asked for yet; it can be added beside the switch without breaking it. Off by default keeps the baseline's behaviour and matches reqwest.

### Validated by

`cookies::tests` (every date format to the same instant and invalid dates refused, `Max-Age` precedence and deletion, ignored pairs, domain and path matching and default paths, host-only cookies, domain cookies kept from other and single-label domains, `Secure` and the §5.4 ordering, replacement and expiry, the per-domain, total and size limits, names and values that are not ASCII, a `Domain` or `Path` that is not UTF-8); `client::tests::the_cookie_store_is_off_by_default_and_shared_by_clones`; `tests/parity/cookies.rs`: a cookie set on a `303` reaches the next hop and a clone's later request, no cookie is kept without the store, and a caller's `Cookie` is sent alone.

## Response decompression

### Problem

Servers compress responses for clients that ask, which saves bytes on every slow or metered path. A caller should get the decoded body without decoding by hand, and a binary that never needs a coding should not carry its decoder.

### Constraints

- RFC 9110 §12.5.3: a client lists the codings it accepts in `Accept-Encoding`; §8.4: `Content-Encoding` names the codings applied, in order. gzip is RFC 1952 (§8.4.1.3, with `x-gzip` its alias), `br` is RFC 7932, `zstd` is RFC 8878 §7.2 with the 8 MB window RFC 9659 caps it at.
- §14.1.1: the bytes of a range request are bytes of the encoded representation.
- Decoding is behaviour, not API: a feature may add it, but no public item (CONTRIBUTING.md, "Feature flags").
- Default features stay the smallest working client, and the `size` budget holds.
- No C toolchain beyond ring's: the decoders must build for every target and render on every `api:cfg` host.

### Alternatives

1. One feature per coding, `gzip`, `brotli` and `zstd`, each adding a pure-Rust decoder (`flate2` on `miniz_oxide`, `brotli-decompressor`, `ruzstd`); none on by default; no knob.
2. The same codings with the C libraries (`zstd-sys`, `libz-sys`), or through `async-compression`, whose zstd is the C library.
3. Always decode, with every coding in the default build.
4. A `ClientBuilder` switch per coding, as reqwest's `no_gzip()` and friends.

### Choice

1. With a coding's feature on, a request that sets neither `Accept-Encoding` nor `Range` is sent with `Accept-Encoding` listing the enabled codings (`gzip, br, zstd` with all three), on every hop of a redirect chain. A response whose `Content-Encoding` is exactly one of them is decoded as its body is read, piece by piece, and loses its `Content-Encoding` and `Content-Length`, which described the encoded bytes; its trailers follow the decoded bytes. A gzip body may hold several members (RFC 1952 §2.2), and a zstd body several frames. A stream that is corrupt, fails its checksum, ends early or is followed by other data fails the body as `ErrorKind::Decode`. An encoded body of no bytes decodes to an empty body in every coding. A response to `HEAD`, a `204` or a `304`, one with an unknown coding, and one with several codings stacked are returned as sent. A request that sets `Accept-Encoding` gets the response as sent. With no coding feature on, nothing is asked for and nothing decoded. The decoded body hands out its output in steps of at most about 32 KiB, and reads the next encoded piece only once the bytes it holds have been decoded and handed out.

### Rationale

Each decoder is pure Rust, so every target builds it with the toolchain it already has, which option 2 would break for the `api:cfg` renders and the mobile jobs. Off by default (option 3) keeps the baseline and the minimal client as they are: asking for compression changes what the server sends, which is the kind of departure the baseline must not make on its own. A feature per coding lets a binary carry only the decoders its servers use. No knob (option 4): setting `Accept-Encoding` already says "give me the body as sent", and a per-coding switch would be API with no use the features do not cover. Asking for no coding on a range request keeps the client from decoding a slice of an encoded body. `ruzstd` decodes whole blocks from a reader, so the frame and block headers (RFC 8878 §3.1.1) are read here and only complete blocks handed to it, which keeps decoding incremental without buffering the body; frames may follow frames, skippable frames are skipped, and each frame's checksum is checked. A skippable frame may declare up to 4 GiB, so its content is dropped as it arrives, never held until the frame is whole. An empty body holds no stream that could be corrupt or cut short: servers and proxies label an empty `200` with the coding they would have used, and refusing it would fail a response that lost nothing. Brotli has no checksum, so a corrupted brotli body can decode to wrong bytes without an error, as in every brotli decoder. A few encoded bytes can expand a thousandfold or more (a 4-byte zstd RLE block is 128 KiB of output), so decoding everything one encoded piece holds at once would let a server make one poll allocate hundreds of megabytes that no timeout can interrupt; handing output out a step at a time keeps a caller who reads `chunk` by `chunk` within a few steps' memory: brotli writes into a 32 KiB buffer, `ruzstd` is read 32 KiB at a time with one block (at most 128 KiB) decoded ahead and its window (at most 8 MB) held, and flate2's gzip writer decodes through its own 32 KiB buffer. A body read whole with `bytes`, `text` or `json` still has no size bound beyond the total timeout, as reqwest's has none: there a compression bomb is bounded in time, not in memory.

### Validated by

`decompress::tests` (the `Accept-Encoding` each feature set sends; unknown and stacked codings left alone; each coding decoded fed one byte, seven bytes and 4 KiB at a time, and refused truncated or, for the checksummed codings, corrupted; an empty body decoded to an empty body in each coding; gzip member after member; data after the end of each coding refused; zstd frame after frame across many blocks; skippable frames before and after a frame skipped in pieces of any size and refused truncated, and one that declares 4 GiB held in no memory as it arrives; 4 MiB of zeros, a few bytes in each coding, arriving as one piece and read out in chunks of at most 64 KiB); `tests/parity/decompress.rs`: each enabled coding arrives decoded with its headers removed after the client asked for it, a corrupt gzip body fails as `Decode`, trailers follow the decoded data, an empty encoded `200` is an empty body in each enabled coding, a `HEAD` response, a `204` and a `304` with `Content-Encoding: gzip` are returned as sent, a caller's `Accept-Encoding` and a range request get the body as sent, and with no feature nothing is asked for. `mise run test` and `mise run lint` run with all features as well as the defaults, so CI reaches the feature-gated code.

## Addresses for a host

### Problem

A test, a split environment or a move to a new server needs a client to reach a server by a name that does not lead there yet (#123). Writing the address in the URL changes the `Host` header, the name TLS asks for and the name the certificate is checked for.

### Constraints

- It holds on every path that looks a name up: the plain connector, a race, HTTPS records, Android's lookup for one network, and Apple, where Network.framework connects by name.
- The pool key says where a connection goes, so two URLs that mean the same origin (`https://h/` and `https://h:443/`, RFC 9110 §4.2.3) go to the same place.
- `ClientBuilder::build` cannot fail.
- reqwest's `resolve` and `resolve_to_addrs` take a `SocketAddr`: port 0 is the port of the URL, and any port the URL names wins over the address's. Its URL parser drops a port that is the scheme's default, so the address's port replaces a default one, written or not.

### Alternatives

For what is given:

1. `ClientBuilder::resolve(&str, impl IntoIterator<Item = SocketAddr>)`, with reqwest's rule for ports.
2. The same with `IpAddr`, on the URL's port always.
3. A resolver trait, which is out of scope ("Remaining reqwest gaps").

For how several addresses are tried:

1. In `pool.rs`, one platform connection to each address, in turn or 250 ms apart.
2. Through `platform/race.rs`, with the addresses in place of its lookups.

For a host with no address:

1. The request fails.
2. The name is looked up.

### Choice

The first of each. The addresses become part of the pool key when the route of a request is chosen, and the connector gives the platform each address as an IP address, never the name. TLS keeps the name from the URL.

| Case | What happens |
|---|---|
| Several addresses | Tried in the order given, each once the one before has failed. With `happy_eyeballs`, each 250 ms after the one before, or at once when that fails; the first to connect wins. On macOS and iOS, one the system holds back lets the next start at once too, and goes on ([ADR 0003](../adr/0003-apple-network-framework.md), "Connections that wait"). `connect_timeout` bounds all of them |
| HTTPS records | Not asked for: a record would send the request elsewhere |
| Android | No lookup, so none on a network; the socket is bound to the network as always |
| macOS, iOS | The endpoint is the address, so Network.framework looks nothing up. It cannot race separate endpoints, so `happy_eyeballs` decides here too, its one effect on these platforms |
| Network change and measurements | The addresses, not the name, say whether a connection leaves this host. Only where all are loopback does it belong to no network and go unmeasured |
| Proxy | The client connects to the proxy, so the proxy's own name can be pinned. An origin behind a proxy is looked up by the proxy, and its addresses are not used, as in reqwest |
| Redirect | A redirect to a pinned host goes to its addresses |
| Host given | Matched without case or a final dot, and without subdomains. An internationalized name is given in its `xn--` form, the only one a URI holds. An IP address is not looked up, so it is not pinned |
| Same host twice | The last call wins |
| No address | `ErrorKind::Connect` |

Connections are not shared between clients, since each has its own pool, nor between two hosts pinned to one address, since the host is in the key.

### Rationale

With `IpAddr` alone (option 2) a test could not serve `https://api.example.com/` from a port it may bind, which reqwest allows. "The URL's port wins when it names one" would tell `https://h/` and `https://h:443/` apart; comparing with the default port gives the same result as reqwest and keeps them one origin.

The race in `platform/race.rs` exists to order answers that arrive at different times, takes one port for all of them, and is not built for Apple. Given addresses need none of that, and one small loop above the platform treats every platform alike. It takes them in the caller's order, not IPv6 first: the caller chose it. An attempt that failed before a suspend or a resume is not made again; those in progress start over, as in a race.

A pinned host that is looked up after all when its list is empty (option 2) could reach the server the caller meant to avoid.

### Validated by

`crates/euripos/tests/resolve.rs`, on every platform's CI job that runs integration tests: the address is used with the URL's `Host`; both port rules; the next address after one that refuses, with and without `happy_eyeballs`; no address; the last call; a redirect; a proxy's name; and TLS asks for and verifies the URL's host. `pool::tests`: name matching, HTTPS records, which connections belong to a network, IPv6 zones, and on a paused clock the order and times of the attempts.

Coverage gaps: no test connects to an address with an IPv6 zone, or meets a pinned address that drops packets outside the paused clock.

## Remaining reqwest gaps

### Problem

#8 closed the parity work with settings and helpers of reqwest's neither added nor ruled out (#102). A caller moving from reqwest could not tell a gap that will close from one that will not.

### Constraints

- The API is `http::Request` in and `http::Response` out ([api.md](api.md), "Requests, responses and bodies"), with no public traits and no platform type.
- A setting that tunes behaviour needs evidence; one that reqwest offers needs a design section (Principle 3).
- Every public item is kept: adding one later is a minor change, removing one is breaking.

### Alternatives

1. Add only what a caller cannot do from outside the client, or would get wrong by hand; exclude what the caller can already do or what the scope rules out; defer the rest, each with what would reopen it.
2. Match reqwest's builder setter for setter.
3. Add nothing until a user asks.

### Choice

1. **Add** has an issue, and its design section lands with its code. **Exclude** changes only with an argument this table does not answer. **Defer** has no issue: the reason names what reopens it. The gaps that already had issues when this was decided are custom roots and client certificates (#120), default headers and `User-Agent` (#121), the final URL and remote address (#122), name resolution overrides (#123) and per-request timeouts (#132).

| Gap | Decision | Reason |
|---|---|---|
| `client.get(url)` and a request builder | Exclude | `http::Request::get(url)` is that builder, re-exported as `euripos::http`; a second one duplicates it |
| Query helper | Exclude | The query is part of the URI the caller builds; `url` or `serde_urlencoded` encodes it in one line |
| URL-encoded form body | Add (#159) | Logins and OAuth token requests need it, and a body carries its media type, as JSON and multipart bodies do |
| Basic and bearer helpers | Exclude | Each is one `Authorization` header, on the request or in the default headers (#121), and there is no request builder to hold a helper |
| URL user information as `Authorization` | Add (#160) | No protocol turns it into credentials today, so the request goes out unauthenticated: the client drops it without a word. Only the caller's own URL counts, never a `Location` |
| `error_for_status` | Exclude | A `4xx` or `5xx` is a complete response, not a failed exchange. `Response` is the `http` crate's type, so the method would need a public trait; `status().is_success()` does it |
| URL on errors | Add (#161) | Only the client knows which hop of a redirect chain failed |
| Default `Accept` | Exclude | A request without it already accepts any media type (RFC 9110 §12.5.1), so `*/*` adds bytes and no meaning; #121 sets one |
| `Referer` on redirects | Exclude | It tells the next server where the caller came from, and an API client has no use for it; a caller can set the header |
| Bypass list for a fixed proxy | Add (#162) | Reaching internal hosts directly takes a second client, and so a second pool |
| Per-scheme or custom proxy | Defer | The platform's proxy already chooses by scheme, and by PAC script. Reopened by a caller whose routing neither that nor #162 can express |
| Proxy headers | Defer | Basic credentials are covered ([proxy.md](proxy.md), "Proxy authentication"). Reopened by a proxy that needs a token or another header on `CONNECT`, which a caller cannot set |
| SOCKS proxies, TLS to the proxy | Exclude | Confirms [proxy.md](proxy.md), "Proxy path": neither is in the scope. Each fails the request where it is the only route; a platform list that also names an `http` proxy or a direct route skips it for those |
| TLS version limits | Defer | rustls speaks only TLS 1.2 and 1.3, so there is no weak version to turn off. Reopened by a policy that requires 1.3 alone |
| SNI control | Exclude | A server with several names chooses its certificate by it, so turning it off breaks connections, and the address and the DNS query still tell the network where they go |
| Certificate revocation lists | Defer | Revocation is the platform verifier's concern. Reopened by a private CA (#120) that publishes a list |
| TLS key log | Defer | It writes out the keys to every connection, so it needs a design that keeps it out of a shipped app. Reopened by a debugging need a proxy with its own root (#120) cannot meet |
| Accept invalid certificates or host names | Exclude | It removes what TLS is for, and tends to ship by accident. A private or test CA is a custom root (#120) |
| `upgrade()` for WebSocket | Defer | An upgraded connection outlives the total timeout and the pool. A suspend would leave it alone, as it does a request in flight ([api.md](api.md), "Lifecycle"). The rule for a network change, to fail after three seconds without progress, does not fit a WebSocket, which may be silent and healthy for longer. Reopened by an app that needs a WebSocket on the client's route, proxy and trust; its design settles that rule first |
| `https_only` | Add (#163) | The client follows redirects itself, so only it can refuse one that leaves `https` |
| HTTP/1 only | Defer | ALPN already falls back to HTTP/1.1. Reopened by a server that offers HTTP/2 and serves it wrongly |
| HTTP/2 without TLS | Exclude | It serves traffic inside a cluster, not an app on a changing network; `http` stays HTTP/1.1 ([baseline.md](../baseline.md), "Transport") |
| Local address and interface | Exclude | Choosing the network is the client's job (`docs/scope.md`, "Why not reqwest"), and a fixed address or interface breaks at the first handover |
| Unix socket | Exclude | It reaches a local daemon, with no network to adapt to |
| Custom resolver trait | Defer | `ClientBuilder::resolve` pins a host to addresses ("Addresses for a host"). Reopened by a caller that must resolve names it does not know in advance; on Apple the platform connects by name, which a resolver would have to replace |
| Tower connector layers | Exclude | They make the connector and its stream type public, and both differ per platform |
| `deflate` | Exclude | Servers disagree on whether it means zlib or raw deflate (RFC 9110 §8.4.1.2), and gzip is the same compression without the doubt |
| HTTP/1 parser leniency | Exclude | Accepting malformed heads is how two parsers come to disagree about where a message ends, which is request and response smuggling |
| Manual HTTP/2 window and keepalive | Exclude | The right value changes with the path, so the client sizes them, off by default until there is evidence (`adaptive_http2`, #277; #104); a constant is right on one network |

### Rationale

The five additions share a cause: the client hides something the caller needs. It follows the redirect, chooses the route or leaves the user information unused as credentials, and no code around `send` can put that back; a form body is the exception, added because its media type belongs with its encoding, as JSON's does. Option 2 brings back the request and response types api.md rejected, and settings that work against the reason euripos exists (a fixed interface, a fixed window). Option 3 leaves a caller who drops to `http` on a redirect to find out in production. A deferral is not a refusal: each is additive, so waiting costs no breaking change, and naming what reopens it keeps the question from being asked again without news.

### Validated by

Not testable by itself: each addition's tests come with its issue. The exclusions already in force are covered where they are designed: `http` as HTTP/1.1 in `crates/euripos/tests/timeouts.rs`, and a SOCKS proxy failing rather than being ignored in `src/platform/linux/proxy.rs`.
