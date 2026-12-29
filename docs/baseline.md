# Baseline client

The plain client every euripos optimization is measured against (`docs/scope.md`, Principle 3, and "Development is driven by measured paths"). It implements the public API in [docs/design/api.md](design/api.md) on hyper 1.x and hyper-util, with no adaptive behaviour: nothing in it reacts to the path or the server beyond what HTTP and ALPN require, and to the network only by not using a connection whose network is gone ([network-context.md](design/network-context.md), "Connections across a network change") or that was idle while the platform blocked the app's traffic ([android.md](design/android.md), "Resume after Doze"). netlab runs it beside an unmodified hyper-util client and reqwest. A later optimization names its metric and shows its win over this revision; Principle 3 says what correctness fixes and parity settings need instead.

## Transport

### Problem

`Client::send` needs a transport: HTTP/1.1 and HTTP/2 over TCP, with TLS, that every later optimization can be compared with on equal terms.

### Constraints

- HTTP semantics run on hyper 1.x and hyper-util (scope); tokio only.
- No adaptive behaviour (#3): the baseline is what a careful user of hyper-util gets without tuning.
- The public API is fixed by #2; its snapshot must not change.
- One implementation per concern on each platform (Principle 2).

### Alternatives

1. hyper's `client::conn` handshakes, pooled by hyper-util's composable `client::pool` layers.
2. hyper-util's `client::legacy::Client` with its `HttpConnector`.
3. A pool of euripos's own over `client::conn`.

### Choice

1. `crates/euripos/src/pool.rs` builds the pool from hyper-util's `negotiate` and `cache`, its own `Shared` layer for HTTP/2 and its own map of origins (see "Connection pool" and "Idle connections") over a connector that resolves the host with `tokio::net::lookup_host`, connects to each returned address in order until one accepts, and runs TLS for `https`. On macOS and iOS the platform opens the TCP connection through Network.framework instead, by name ([ADR 0003](adr/0003-apple-network-framework.md)); TLS and everything above it are the same. Sockets keep the operating system's options: no `TCP_NODELAY`, no keepalive, no happy-eyeballs race unless `ClientBuilder::happy_eyeballs` turns one on ([happy-eyeballs.md](design/happy-eyeballs.md), which also says where that default is worse than reqwest's). HTTP/2 connections keep hyper's windows and have no keepalive, unless `ClientBuilder::adaptive_http2` sizes them ([ADR 0004](adr/0004-http2-flow-control.md)). `http` requests use HTTP/1.1 only; there is no HTTP/2 without TLS. HTTP/1.1 requests are sent in origin form with a `Host` header unless the caller set one; HTTP/2 requests keep their absolute URI. A URI that is not absolute `http` or `https` fails with `ErrorKind::Connect`, since there is nothing to connect to.

### Rationale

The composable pool is the hyper-util design meant to be extended layer by layer, which is how euripos will add network-keyed pools and alternative services later; the legacy client (option 2) is a closed box that would be replaced rather than extended, and it is already in netlab as the unmodified hyper-util comparison. Option 3 duplicates what hyper-util ships. Leaving socket options at their defaults and connecting in resolver order keep the baseline free of tuning a later change would have to show a win for: `TCP_NODELAY` and happy eyeballs are such changes.

### Validated by

`client::tests::tls::*` (HTTP/2 and HTTP/1.1 over loopback TLS), `pool::tests` (origin, request form and URI validation), and the last test in `crates/euripos/tests/timeouts.rs` (HTTP/1.1 over loopback TCP).

## Connection pool

### Problem

Requests to one origin should share connections: HTTP/2 multiplexes every request over one connection, and HTTP/1.1 reuses an idle connection rather than opening one per request.

### Constraints

- Which protocol a connection speaks is known only after its TLS handshake (ALPN).
- An HTTP/1.1 connection serves one exchange at a time, and is busy until the response body has been read.
- A connection that closed while idle must not fail the next request.
- `send` must not panic. hyper-util 0.1.21's `singleton` numbers the participants of each attempt to make the shared connection from 0, and a participant dropped after its attempt ended removes its number from the next attempt; with nobody left to take over, the next poll reaches `unreachable!` and poisons the lock for the origin (#37).

### Alternatives

1. One `negotiate` service per origin in a `map`: it connects, and ALPN sends the connection to a shared HTTP/2 connection or a `cache` (HTTP/1.1, a list of idle connections). The HTTP/2 side is either (a) hyper-util's `singleton` or (b) `Shared` in `pool.rs`: one async lock per origin over the optional connection, held while a request makes it.
2. HTTP/1.1 only, with one `cache` per origin.
3. One HTTP/2 connection per origin, with HTTP/1.1 opened per request.

### Choice

1, with `Shared` (b) on the HTTP/2 side. The key is the origin (scheme, lower-cased host and port, with the scheme's default port filled in), the proxy, the stay on a network the connection was made in ([network-context.md](design/network-context.md), "Connections across a network change"), and whether another route is left to try after this one (`gives_way`; [proxy.md](design/proxy.md), "Proxy path"). A connection is therefore not reused once its route becomes, or stops being, the last one. An HTTP/1.1 connection is leased to one request until its response body ends, then returns to the cache. A response with no body (a `204`, a `304`, the answer to a `HEAD`, `Content-Length: 0`) has ended when its head arrives, so its connection returns at once, read or not (#113). A response can also end before its request's body does, as an early `413` or `303` does: hyper goes on sending that body, and the next request on the connection would wait for it. Such a connection is marked unusable instead of returning; the upload counts as sent once hyper has taken the whole body and then flushed the connection. A flush says that the system accepted every byte, so up to a send buffer of them may still be unsent; on Apple platforms, where Network.framework buffers what it is given, that is just under 512 KiB ([ADR 0003](adr/0003-apple-network-framework.md)). On Windows a non-blocking send accepts a buffer of any size whole, so there each write to an HTTP/1.1 connection is at most 64 KiB (`platform::WRITE_LIMIT`). A body dropped or failed before its end, or a request abandoned before its head arrived, marks the connection unusable, so it is closed instead of being handed to the next request mid-exchange. Closed connections are pruned from the cache before each checkout, and `Shared` replaces a closed HTTP/2 connection at checkout under its lock, so a request holding the lock never shields a closed connection from the prune (#39); a reused connection that reports itself closed before anything was sent on it is replaced, up to three times. A request the connection did not process is sent again, up to three times and whatever its method (#112): one hyper gives back because a reused connection closed before any of it was written, and, over HTTP/2, one the server refused (`REFUSED_STREAM`, or a `GOAWAY` without an error that excludes its stream; RFC 9113 §8.7) whose body is held in memory. A connection made for the request that closes before the request is sent is not stale: the server closed it on purpose, as one that refuses the client's certificate over TLS 1.3 does, and would close the next one too, so the request fails, as it does in hyper-util's legacy client and so in reqwest. A request that may have reached the server is not sent again, unless the caller turned on the retry policy ([retry.md](design/retry.md)). An HTTP/2 connection on which a request reached the read-stall timeout takes no more requests, since it may be dead with nothing to say so; those already on it go on. With the default timeouts the total one ends a request first, and it does not retire the connection (#197). A connection idle for 90 seconds is closed, and an origin left without one leaves the pool ("Idle connections").

### Rationale

Option 1 is how the hyper-util pool layers are meant to compose for ALPN, and it is the plain behaviour of a browser or of hyper-util's legacy client: one HTTP/2 connection per origin, HTTP/1.1 connections reused. Option 2 gives up HTTP/2, which the scope requires; option 3 opens an HTTP/1.1 connection per request. `singleton` (a) breaks the no-panic constraint, and 0.1.21 is the newest hyper-util release. `Shared` (b) keeps its behaviour, one HTTP/2 connection per origin that concurrent requests wait for and share, without participant numbers: a request dropped while making the connection only releases the lock, and the next request makes it again. It is not a second pool implementation; it replaces one layer of the one pool. Leasing an HTTP/1.1 connection until its body ends keeps a concurrent request from queueing behind a body still being read. The retry is safe because no byte of the request was sent, or the server said it did not process it; it is not a retry policy, which is off by default ([retry.md](design/retry.md)), and hyper-util's legacy client, which reqwest uses, does the first too. What it cannot cover is a request written to a connection whose close had not yet been seen, or an HTTP/2 connection that ends without a `GOAWAY`: hyper cannot say the server never read the request, so repeating it depends on the method and belongs to that policy.

### Validated by

`client::tests::tls::alpn_h2_shares_one_connection_between_requests` (three sequential and four concurrent requests over one accepted connection), `concurrent_first_requests_to_an_h2_origin_all_succeed`, `pool::tests::a_finished_wait_for_the_h2_connection_dropped_late_spares_the_next` (the #37 sequence, which panics under `singleton`), `pool::tests::a_closed_h2_connection_is_replaced_even_when_the_lock_was_held` (#39), `without_alpn_h2_the_client_falls_back_to_http1_and_reuses_it`, and in `crates/euripos/tests/timeouts.rs` `a_request_within_every_timeout_completes_and_reuses_its_connection`, `a_connection_whose_request_timed_out_before_its_head_is_not_reused` and `a_connection_whose_body_stalled_is_not_reused`. hyper also closes an HTTP/1.1 connection whose exchange was abandoned, so those two tests pass without the unusable mark; the mark closes the window before hyper's connection task has noticed, in which the next request could be handed the connection. `crates/euripos/tests/empty_body.rs` covers a response with no body, and a response that ends before its request's body is sent; `pool::tests::a_write_takes_no_more_than_the_limit` covers the limit on a write. `client::tests::a_request_that_finds_its_reused_connection_closed_moves_to_a_new_one` covers a request given back unsent and `crates/euripos/tests/stale.rs` one that was sent, over HTTP/1.1, and `client::tests::tls::a_request_that_finds_its_h2_connection_closed_moves_to_a_new_one`, `a_refused_h2_request_is_sent_again`, `an_h2_request_refused_every_time_fails`, `an_h2_connection_a_request_stalled_on_is_not_reused` and `a_refused_h2_request_with_a_streaming_body_is_not_sent_again` cover HTTP/2. `client::tests::tls::a_connection_that_closes_between_the_cache_and_its_request_is_replaced` covers the `STALE_RETRIES` path: a connection handed out at checkout whose `poll_ready` then fails, before anything was sent on it, so the request moves to another connection. `an_h2_request_reset_before_its_head_fails_and_is_not_sent_again` and `an_h2_stream_reset_in_its_body_fails_it_and_no_other` there cover the resets that do not say the request was left unprocessed.

## Idle connections

### Problem

A pool that never closes a connection keeps an idle socket open until the server closes it, and one that never forgets an origin grows by an entry for every origin a long-running client visits (#117).

### Constraints

- No periodic wakeups on metered or constrained paths (`docs/scope.md`, "Why not reqwest").
- Never close a connection a request is using: over HTTP/1.1 until the exchange ends, over HTTP/2 while any request to the origin is in flight.
- Never forget an origin a request is in flight to, or the next request would open a second HTTP/2 connection beside the one being made.
- A client may outlive the runtime its last request ran on, or that runtime may still exist but not be driven, as a current-thread one between two `block_on` calls.

### Alternatives

1. A task that sleeps until the longest idle connection expires, one on each runtime that leaves a connection idle, started when one becomes idle and ended when none is, over a map of euripos's own that counts each origin's requests in flight.
2. The same task over hyper-util's `map`.
3. A timer in each connection's task.
4. A sweep at a fixed interval, as hyper-util's legacy client does.
5. No timer: drop expired connections only when the next request looks for one.

### Choice

1, with a timeout of 90 seconds, `POOL_IDLE` in `crates/euripos/src/timeout.rs`, which is reqwest's default. There is no setting for it. An HTTP/1.1 connection is idle from the end of its last exchange, and an HTTP/2 one from the end of the last request to its origin; a new request to either restarts its time. Closing means dropping the pool's handle, so hyper shuts the connection down in its own way, and an upload that outlived its response is still sent. hyper 1.12 does not always see the dropped handle at the end of such an upload (#150), so the connection's byte stream wakes hyper's task once when any upload's last byte is flushed, and the connection then closes.

When a request ends, the connections to its origin that closed or were abandoned are dropped, and the origin leaves the pool if none is left and no other request to it is in flight. An idle connection that the server closes is noticed at the next request to the origin or when the task next wakes, so its origin stays for at most the timeout. The same check runs before each checkout, so a connection whose timer is late is not handed out. The task also wakes when the network is left, and closes the connections made on it, and, on Apple, when a connection's own path is ([docs/design/network-context.md](design/network-context.md), "Connections whose own path changes"). On Android it wakes when Doze stops blocking the app's traffic too, and closes them all ([docs/design/android.md](design/android.md), "Resume after Doze"). A client that is suspended keeps no idle connection and has no such task ([docs/design/api.md](design/api.md), "Lifecycle").

The task runs on the runtime of the request that left the connection idle, and closes every idle connection of the pool, whichever runtime left it. A client used on one runtime has one task. A connection left idle on a runtime that is then not driven stays open until that runtime is driven again or a task on another one wakes.

### Rationale

The task has no timer while nothing is idle. While requests keep reusing a connection it can wake without closing anything, at most once per timeout on each runtime, because the time it was set for has moved; once they stop, it wakes only to close what they left. A wake touches memory and not the network, except to close a connection. Option 2 has no way to look an entry up without making it, nor to remove one without visiting all; the map is the thinnest of the hyper-util layers, a `HashMap` and a constructor. Option 3 cannot remove the origin, so it needs the shared state of option 1 as well. Option 4 is the periodic wakeup the scope rules out, and option 5 keeps the last sockets of a quiet client open forever. The value is not tuned: 90 seconds is what a reqwest user has now, and a different one is an optimization that needs evidence.

### Validated by

`crates/euripos/tests/idle.rs`: an idle connection closes at 90 seconds, each connection at its own time, not while its response is unread, with the client when that is dropped, and on a later runtime than the first, whether the first was dropped or is not driven; `an_expired_connection_is_not_reused_before_its_timer_fires` covers a late timer over HTTP/1.1. `an_upload_that_outlives_its_response_is_still_sent` in `crates/euripos/tests/empty_body.rs` covers the upload, and `a_connection_closes_once_an_upload_that_outlived_its_response_is_sent` in `idle.rs` the close after it. `pool::tests::an_h2_connection_closes_an_idle_timeout_after_its_last_request`, `pool::tests::an_origin_with_no_connection_and_no_request_leaves_the_pool` and `pool::tests::an_expired_connection_is_dropped_at_the_next_checkout`. The tests move tokio's clock forward, so none waits the 90 seconds.

## TLS and protocol negotiation

### Problem

`https` requests need TLS that trusts what the platform trusts, and a way to learn whether the server speaks HTTP/2.

### Constraints

- rustls with the platform verifier on every platform, over a Network.framework connection on macOS and iOS (scope, "Platform integration"; [ADR 0003](adr/0003-apple-network-framework.md)); one crypto provider, ring ([ADR 0001](adr/0001-crypto-provider.md)).
- ring's C code builds for a target only on a host with that target's toolchain, so `mise run api:cfg` renders each OS on its own host (#29).
- No platform type or call in the public API.

### Alternatives

1. rustls, tokio-rustls and rustls-platform-verifier, offering `h2` then `http/1.1` by ALPN, on the provider ADR 0001 specifies: ring through `crypto-ring`, or the process-wide default with no `crypto-*` feature.
2. The same, always on the process-wide default, leaving the application to install ring.
3. Each platform's native TLS.

### Choice

1. `crates/euripos/src/tls.rs` builds one rustls `ClientConfig` per client on its first `https` request: the platform verifier, the safe default protocol versions, and ALPN `h2`, `http/1.1`. With `crypto-ring` (a default feature) the provider is `rustls::crypto::ring::default_provider()`, whatever the process installed as its default (#32). With no `crypto-*` feature it is the process-wide default (`rustls::crypto::CryptoProvider::install_default`), the path ADR 0001 specifies for a build without one; with none installed, an `https` request fails with `ErrorKind::Tls`. A failure to build the configuration is not kept, so a provider installed later is used. A client given roots or a certificate of its own builds the configuration [tls.md](design/tls.md) designs instead.

### Rationale

Option 1 is what the scope and ADR 0001 fix. Option 2 was the state before #32, while ring could not be in the normal graph (#29); it makes every application call into rustls before its first `https` request, which the default features exist to spare it. Option 3 is a second TLS stack on the platforms where the scope names rustls. On Android the platform verifier needs the trust initialisation the Android integration (#12) adds; until then the verifier, uninitialised, would panic while verifying a certificate, so `crates/euripos/src/platform/android.rs` reports it unavailable and `tls.rs` fails `https` there with `ErrorKind::Tls` before calling it.

### Validated by

`tls::tests::alpn_offers_h2_before_http1`, `tls::tests::an_unavailable_platform_verifier_fails_as_tls`, `platform::android::tests::platform_verifier_is_unavailable_until_initialised` (the `android` CI job, on the emulator), `client::tests::tls::*`, `tls_timeout_fires_while_the_server_never_answers_the_client_hello` in `crates/euripos/tests/timeouts.rs` (its handshake starts with no provider installed for the process, so `crypto-ring` supplied one), and `mise run api:cfg` (the public API is the same on every target and feature set). That the platform verifier accepts a public server's certificate is checked by hand, not in CI, which has no internet dependency in tests (CONTRIBUTING.md, "Tests").

## Certificate verification

### Problem

rustls calls the certificate verifier synchronously, inside the poll that reads the server's certificate, and a platform's verifier may fetch revocation data over the network before it returns. Run inline, that call holds the runtime's thread: on a `current_thread` runtime no other request progresses, and the TLS timeout, a timer of the same runtime, cannot fire (#119). Building the configuration, on a client's first `https` request, held it too: on Linux that reads the system's root certificates from disk (#207).

### Constraints

- rustls-platform-verifier 0.7.1, read at the version `Cargo.lock` holds, can block. On Windows it calls `CertGetCertificateChain` with a revocation check of the server's certificate and a URL retrieval timeout of 10 s. On macOS and iOS it calls `SecTrustEvaluateWithError` and does not limit what that fetches. On Android it calls the trust manager through JNI, and its README says revocation data may be fetched there too. On Linux it is WebPKI over roots in memory, and does no I/O to verify; constructing it reads and parses those roots with `rustls_native_certs::load_native_certs`.
- rustls has no asynchronous certificate verification, and tokio-rustls builds its stream only from a handshake it ran itself.
- No client certificate and no request data are sent to a server before its certificate is verified, and no session is kept from one that was not. The `ClientHello`, with the server's name and the ALPN protocols, always goes first.
- The runtime may be `current_thread`, where `tokio::task::block_in_place` panics.

### Alternatives

1. Poll the handshake on tokio's blocking pool, one `spawn_blocking` per poll, and wait for the network on the runtime.
2. Run the whole handshake in one `spawn_blocking`, with `Handle::block_on`.
3. Accept the certificate during the handshake and verify it on the blocking pool afterwards, before the first request.
4. Offload on Windows, macOS and iOS only.

### Choice

1. `Trust::handshake` in `crates/euripos/src/tls.rs` does it through `poll_blocking`, for every verifier on every platform. The first of those polls also builds the client's configuration, or waits for another request's build of it, so neither holds the runtime. A handshake that times out or is dropped while the verifier blocks ends at once for its caller; the verifier's thread cannot be interrupted, and closes the connection when it returns. A build that outlives its request is likewise finished, and kept for the next one.

### Rationale

Option 2 holds a thread through the network's round trips as well, so a server that never answers costs one until the timeout, and it needs a cancellation of its own to end then. Option 3 finishes the handshake with a server nobody has verified: it presents the client's certificate to it, reports no alert when the verdict is a refusal, and lets rustls cache a session whose resumption skips verification. Option 4 needs a fact from each platform about how its verifier behaves inside, to spare Linux a thread hop on each new connection.

That hop is the cost: one per poll of the handshake, which is polled when it starts and when the server's bytes arrive, and none once the connection is open. It has not been measured. This is correctness, not an optimization (scope, Principle 3): a timeout that cannot fire is not a timeout.

The hop back also gives the server time to act on the end of the handshake before the first request is written. One that refuses the client's certificate over TLS 1.3 may have closed the connection by then, and hyper gives the request back unsent. The pool does not send it again on another new connection ("Connection pool"), which would be refused alike.

The build shares the first poll's thread, so it adds no hop. How long it takes has not been measured. Requests that arrive during a build each hold a thread of the blocking pool until it ends.

One limit remains. Dropping a runtime waits for the blocking calls it has started, so it may wait for a verifier or a build.

### Validated by

`client::tests::tls::a_verifier_that_blocks_does_not_stall_other_requests` and `client::tests::tls::the_tls_timeout_fires_while_the_verifier_blocks`, on a `current_thread` runtime with a verifier that blocks until the test releases it; both fail with the handshake inline. `a_refused_client_certificate_fails_the_request` in `crates/euripos/tests/tls.rs` checks that a refusal costs one connection. `tls::tests::polls_run_off_the_runtime_until_the_future_is_ready` and `tls::tests::a_panic_off_the_runtime_resumes_in_the_caller` cover the polling. `tls::tests::a_build_that_blocks_does_not_stall_the_runtime` covers the build: on a `current_thread` runtime, a timeout ends the request whose build blocks and one waiting for that build, and the configuration is built once. They run on every platform CI tests. No test makes a platform's own verifier fetch revocation data: that it blocks was read in its source.

## Default timeouts

### Problem

reqwest has no timeout by default and no stall timeout ([discussion #1776](https://github.com/seanmonstar/reqwest/discussions/1776)), so a request on a dead path hangs. The four timeouts in the public API need finite defaults and an exact meaning.

### Constraints

- Every timeout is finite and can be changed but not turned off ([docs/design/api.md](design/api.md), "Configuration").
- A default is a constant in one place, not repeated in code.
- Each fires as its own `TimeoutKind`.

### Alternatives

1. Connect 10 s, TLS 10 s, total 30 s, read stall 30 s.
2. reqwest's and hyper-util's: no timeouts.
3. Shorter defaults tuned for mobile paths.

### Choice

1. The constants are `DEFAULT_CONNECT`, `DEFAULT_TLS`, `DEFAULT_TOTAL` and `DEFAULT_READ_STALL` in `crates/euripos/src/timeout.rs`, crate-private; the builder's documentation states the values.

| Timeout | Default | Bounds | Fires as |
|---|---|---|---|
| connect | 10 s | name resolution and the TCP connection, for each new connection | `TimeoutKind::Connect` |
| TLS | 10 s | the TLS handshake, for each new `https` connection | `TimeoutKind::Tls` |
| total | 30 s | the whole request, from `send` to the end of the response body | `TimeoutKind::Total` |
| read stall | 30 s | a wait for the response with no progress: for its head once a connection is ready, and for each later body frame. Request body bytes the connection takes restart it; it does not run between the caller's reads | `TimeoutKind::ReadStall` |

The read stall measures lack of progress, in both directions (`timeout::Stall`):

- The clock starts when something waits: the request, for the head, or the caller, for a body frame that has not arrived. The time a caller spends on the frame before is its own.
- Each piece of the request body the connection takes restarts it, before the head and after it. Over HTTP/1.1 that is a write to the connection, which carries one request at a time; over HTTP/2 it is the request's own bytes leaving h2, which the stream's flow control paces.
- An upload whose source yields nothing makes no progress and fails as a stall, like one whose server stops reading.
- Bytes the system's send buffer takes count as sent, so the clock for the response starts while the last of them may still be on their way.
- A change of network, or of the connection's own path, does not restart it. A second clock of 3 s runs beside it while the connection's network is gone or the connection is not viable ([network-context.md](design/network-context.md), "Connections across a network change" and "Connections whose own path changes"), and the first of the two to end fails the request.

The total deadline also bounds connecting: when it falls before the connect or TLS timeout would, the request fails as `Total`. A duration too large to add to the clock is treated as about thirty years.

### Rationale

These are the defaults #3 asks for. A healthy connect or handshake is a few round trips, and ten seconds leaves far more than those need, so it should fire only on a dead or blocked path. That is reasoned from latency, not measured, and satellite is among the networks nobody has measured ([verification.md](design/verification.md#unmeasured-questions), "Unmeasured questions"). Thirty seconds of total time and of silence bound a hung request without cutting off ordinary pages and API calls. Option 2 is the gap the scope names. Option 3 is an optimization, so it waits for netlab evidence; a caller with a long transfer raises `total_timeout`. The read stall is measured on the request's own body bytes and frames, not on the socket, so another stream's bytes on a shared HTTP/2 connection do not keep a stalled request alive.

The first version counted sending the body as waiting for the head, and started the clock at each frame's arrival. An upload that took longer than the timeout then failed while its bytes flowed, and raising the timeout for it gave up stall detection for every request of the client; a caller slow to come back for the next frame got a stall the server never had (#114). A source that yields nothing still counts, because the client cannot tell a slow source from one that waits for a server that is gone.

### Validated by

`timeout::tests::defaults_are_the_documented_values`, and `crates/euripos/tests/timeouts.rs`: one loopback test per timeout at the point it bounds (connect against a listener whose accept queue is full, TLS against a server that never answers the ClientHello, read stall before the head, mid-body and on an upload the server stops reading, total before the head and on a body that trickles without end), each with a 300 ms timeout and a 10 s bound on its own runtime. Over HTTP/2: `client::tests::tls::the_total_timeout_bounds_an_h2_request`, `the_read_stall_timeout_bounds_an_h2_body` and, for the wait for the head, `an_h2_connection_a_request_stalled_on_is_not_reused`. That progress is not a stall: `an_upload_that_progresses_outlives_the_read_stall_timeout`, `an_upload_that_progresses_keeps_the_wait_for_the_body_alive` and `a_caller_that_pauses_past_the_read_stall_timeout_gets_the_next_bytes` there, `client::tests::tls::an_h2_upload_stalls_only_when_its_own_stream_stops`, and `timeout::tests::*` for the clock itself. That a path which comes and goes does not restart it: `pool::tests::an_exchange_fails_a_grace_period_after_its_connection_stops_being_viable`.

## Work done for each request

### Problem

A request pays for some work whether or not it uses it: a copy of its URI and headers, kept in case a redirect or a retry needs them, and a reading of the platform's proxy settings, made even when the connection it will use is pooled.

### Constraints

- A redirect or a retry sends the request again after hyper has consumed it. Redirects are followed by default; retries are off by default.
- A change of the system proxy applies from the next request ([proxy.md](design/proxy.md)).
- An optimization needs evidence of a win (scope, Principle 3).

### Alternatives

For the URI and headers:
1. Copy them for each request sent.
2. Copy them only while a redirect or a retry could still need them.

For the proxy settings:
1. Read them for each request.
2. Keep them until the platform says they changed.

### Choice

Option 1 in each.

### Rationale

A copy of a `HeaderMap` and a `Uri` is two allocations however many headers there are, because names and values share their bytes, and none for a request with no headers. In a loop on a shared virtual machine it took about 0.1 µs with 5 headers and 0.3 µs with 20. That is an order of magnitude, not a benchmark, and it is enough: the smallest exchange with a server costs many times that in system calls. Option 2 would spare it only for a client with both redirects and retries off.

The proxy is part of what a pooled connection is keyed by, so a request has to know it before it can look for one. On Linux it is a few `getenv` calls and on Android a value the callback keeps. On Windows and Apple it is a system call on a blocking thread, whose time the CI jobs print:

| CI job | Runner | Mean time a request waits for the settings |
|---|---|---|
| `test (aarch64-apple-darwin)` | `macos-15` | 23 to 95 µs |
| `ios` (simulator) | `macos-15` | 102 to 368 µs |
| `test (x86_64-pc-windows-msvc)` | `windows-2025` | 0.54 to 0.90 ms |
| `test (aarch64-pc-windows-msvc)` | `windows-11-arm` | 0.91 to 1.24 ms |

Each is the range of the means, each of 200 readings, that the [first](https://github.com/getkono/euripos/actions/runs/52404857049), [second](https://github.com/getkono/euripos/actions/runs/52421434889) and [third](https://github.com/getkono/euripos/actions/runs/52442146792) CI runs with the test printed: three means a run, and one a run on the simulator. The runners are shared, and one job's means differ up to fourfold, so these too are orders of magnitude. None is from a phone or a machine with a proxy.

On Apple the settings are read each time. The path monitor does not say when they change, so a copy could go stale, and tens of microseconds on macOS leave little to win. On Windows a request pays between half a millisecond and just over one, on a pooled connection too, where reqwest pays nothing because it reads the settings once. That is worth trying to remove, and the registry watch can say when the user's settings change. It is still not evidence of a win, and a copy that drops a change made just before a request would break the constraint above, so the settings are read each time there as well until #267 has measured a copy that keeps it.

### Validated by

`crates/euripos/tests/system_proxy.rs`, for a change that applies from the next request. `platform::windows::tests::the_time_to_ask_for_the_proxy_is_printed` and its namesake in `platform::apple::tests` print the time to the CI log and assert nothing of it.

## Baseline program

### Problem

netlab (#5) must run the baseline against a URL, under a workload, and read its results.

### Constraints

- The workload suite: bulk download, many small requests, long-poll, upload (scope, "Development is driven by measured paths", step 4).
- Machine-readable output; nothing in the public API exists only for netlab.

### Alternatives

1. An example binary in the facade crate that prints one JSON object.
2. A separate workspace crate with a binary.
3. A library hook netlab calls.

### Choice

1. `crates/euripos/examples/baseline.rs`, run as `cargo run --release --example baseline -- <workload> <url> [--requests N] [--concurrency C] [--upload-bytes B]`. The workloads are `download` (sequential GETs, each body read to its end; a long poll is a download from a URL that answers late), `small` (many GETs, `--concurrency` at a time) and `upload` (sequential POSTs of `--upload-bytes`). It uses `Client::new()`, so the defaults are what is measured. It prints one JSON object with `client`, `version`, `workload`, `url`, `requests`, `concurrency`, `completed`, `failed`, `errors` (by `ErrorKind`), `statuses`, `bytes_sent`, `bytes_received`, `elapsed_ms`, and the nearest-rank `p50`, `p90`, `p99` and `max` of `head_ms` (send to response head) and `complete_ms` (send to body end), each `null` when no request reached it. It exits 0 once the workload has run and 2 on a usage error.

### Rationale

An example builds with the crate at any revision, so netlab can build the baseline from its commit with nothing else, and it adds nothing to the published API. A separate crate (option 2) needs a CONTRIBUTING.md reason it does not have; a library hook (option 3) is public API for one consumer.

### Validated by

The example's unit tests (`cargo test --example baseline`: argument parsing and percentiles), and `cargo build --workspace --all-targets` in every CI job.

## Baseline revision

The baseline is the `v0.1.0` tag, `6e7fc7716f10d1be63984cba02d598c35aba5aa4`, the first release. Later changes are measured against that revision: netlab builds the baseline from it, and an optimization names its metric and shows its win over it. Correctness fixes and parity settings do not need that win (`docs/scope.md`, Principle 3).

It replaces `8c30f34b4edc20b6034ebbf3c8103aa2f7f860c0`, the commit that merged #33. That commit predates the Network.framework connection on macOS and iOS (#54, [ADR 0003](adr/0003-apple-network-framework.md)) that "Transport" describes, so a baseline built from it on Apple would connect through BSD sockets instead (#81). `v0.1.0` is still non-adaptive in the sense of "Transport": the network facts are reported through `Client::network_facts` but nothing in the request path reads them, the HTTPS-record resolver has no caller until #15, and per-network socket binding and the platform proxy are platform integration (`docs/scope.md`, "Platform integration"), not tuning.
