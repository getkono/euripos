# Public API

The public API of the `euripos` crate, and the static gates that keep it idiomatic and platform-agnostic. `docs/scope.md` Principle 1 (no `cfg` on a public item), Principle 3 (every tuning knob names its evidence) and Principle 4 (Unknown is not a default) bind every section. The baseline client ([docs/baseline.md](../baseline.md)) implements it, and the snapshot in `crates/euripos/tests/public-api/euripos.txt` is the contract every later transport meets.

## Client and builder

### Problem

Callers need one handle to send requests through, shared across tasks, and a way to change the few settings the client exposes.

### Constraints

- tokio only (scope); the handle is spawned into tasks, so it is `Send + Sync + 'static` and cheap to clone.
- No `cfg` and no platform type in any signature.
- Defaults are the product; a tuning setting exists only with the evidence that justifies it, and a parity setting only with a design section (see "Configuration").

### Alternatives

1. A `Client` with a consuming `ClientBuilder` whose `build` is infallible (`Client`).
2. The same, with `build` returning `Result<Client, Error>` as reqwest does.
3. Free functions over a global client.

### Choice

1. `Client::new()` and `Default` give the defaults; `Client::builder()` and `ClientBuilder::new()` start a builder whose setters take and return `self`, and `build(self) -> Client`. `Client` is `Clone + Debug + Send + Sync`; clones share connections. `Client` is neither `UnwindSafe` nor `RefUnwindSafe`. `Client::send` takes `&self`, so one client serves many concurrent requests.

### Rationale

Every setting is valid by its type: a `Duration`, a count, a switch, or a `Proxy`, `Certificate` or `Identity` whose own constructor reports what is wrong with it. So nothing the caller gave can fail at build time. Platform work that can fail (trust store initialisation on Android, network monitors) is initialised lazily and reports through the first request's `Error`, so the caller handles one failure path instead of two. Option 2 adds an error path no setting can reach; option 3 hides shared state and cannot be configured per use. Changing `build` to return a `Result` later is a breaking change, recorded in the pull request that adds this API. `Client` opts out of `UnwindSafe` and `RefUnwindSafe` through a private marker field: the pooled hyper-util client the transport (#3) puts behind it holds shared state that is neither, and removing an auto trait when it lands would be a breaking change, while adding the traits back later is not.

### Validated by

`client::tests::builder_records_each_timeout_and_leaves_the_rest_default` and `client_is_send_sync_and_static`; the auto-trait lines of the public API snapshot (`impl Send for euripos::Client`, ...) fail `mise run api:check` if a later field breaks them.

## Requests, responses and bodies

### Problem

Requests and responses need a representation that interoperates with the rest of the ecosystem (tower, axum, hyper users) without euripos re-inventing headers, methods or URIs.

### Constraints

- HTTP semantics run on hyper 1.x (scope), whose types are the `http` 1.x crate's.
- A response body streams; it is not buffered by default.
- Callers must not need to name a second crate's version to build a request.

### Alternatives

1. `http::Request<B>` in, `http::Response<euripos::Body>` out, with `http` re-exported as `euripos::http`.
2. Own `Request`/`Response`/`RequestBuilder` types wrapping `http`, as reqwest does.
3. Accept any `B: http_body::Body` for the request body.

### Choice

1. `Client::send<B: Into<Body>>(&self, Request<B>) -> impl Future<Output = Result<Response<Body>, Error>> + Send + 'static`. `Body` implements `http_body::Body<Data = Bytes, Error = euripos::Error>`, is `Send + Sync + Unpin` but neither `UnwindSafe` nor `RefUnwindSafe`, and converts from `Bytes`, `Vec<u8>`, `&'static [u8]`, `String`, `&'static str` and `()`; `Body::empty()` and `Default` give an empty body. The reqwest-parity additions to `Body` (`wrap` for a streaming request body, `from_json`, `from_form` for a URL-encoded form, `From<Form>` for a `multipart/form-data` body of `Part`s, and the `chunk`, `bytes`, `text` and `json` readers) are designed in [parity.md](parity.md). What `http::Response` has no field for, the URL that answered and the server's address, is a `ResponseInfo` in its extensions ([parity.md](parity.md), "Final URL and remote address").

### Rationale

The `http` types are what hyper speaks, so no conversion sits on the hot path and callers reuse what they know. Re-exporting `http` makes its major version part of euripos's API, which it already is through `send`'s signature; the re-export lets callers write `euripos::http::Request` without a matching dependency. `Into<Body>` keeps the request side simple (`Request::get(uri).body(())`) and keeps `http_body`'s generic bounds out of the signature. A streaming request body is the additive constructor `Body::wrap(impl http_body::Body)` ([parity.md](parity.md), "Streaming bodies"). Option 2 duplicates `http`; option 3 exposes `http_body`'s trait bounds and error conversion in every call. The future is `Send + 'static` so it can be spawned, which commits the transport to owning what it needs. There is no `client.get(url)` builder: `http::Request::get(url)` is one already ([parity.md](parity.md), "Remaining reqwest gaps", which decides the other gaps too). `Body` opts out of `UnwindSafe` and `RefUnwindSafe` through a private marker field, for the same reason as `Client`: hyper's `Incoming`, which the transport (#3) puts behind it, is neither, and removing an auto trait then would be breaking.

### Validated by

`body::tests` (bytes yielded once, exact size hints, empty bodies at their end, `Send + Sync + Unpin`); the crate-level doctest compiles a full request; the snapshot records `send`'s exact signature.

## Errors

### Problem

A caller deciding what to do about a failure needs to know what failed, not which dependency noticed it: hyper, rustls, a platform API and the pool all fail in ways the caller handles alike.

### Constraints

- One public `Error` per crate, `std::error::Error + Send + Sync + 'static`, with `kind()` returning a `#[non_exhaustive]` `ErrorKind` (CONTRIBUTING.md, "API style").
- Underlying error types are not part of the API: they change with dependency versions and differ per platform.
- A timeout says which timeout, since each has its own setter and its own remedy.

### Alternatives

1. An opaque `Error` with `kind() -> ErrorKind`; `ErrorKind` is a `Copy` enum whose `Timeout` variant carries a `TimeoutKind`; the cause is reachable through `source()` only.
2. A public `enum Error` with a variant per failure, carrying sources.
3. `is_connect()`, `is_timeout()`, ... predicates on an opaque `Error`, as reqwest does.

### Choice

1. `ErrorKind::{Connect, Tls, Timeout(TimeoutKind), Protocol, NetworkChanged, Cancelled}`, with `Body`, `Decode` and `Redirect` added for the bodies and redirects [parity.md](parity.md) designs, and `TimeoutKind::{Connect, Tls, Total, ReadStall}`, both `#[non_exhaustive]`, `Copy + Eq + Hash`. `Display` is a lowercase message with no trailing punctuation that names the kind (`"read timed out"`) and never repeats the source. No `is_retryable`-style predicate ships.

### Rationale

An opaque struct can carry a source and later context (the request's URI, the network it ran on) without a breaking change; a public enum (option 2) cannot. Matching on one `Copy` kind is exhaustive-checkable apart from the wildcard and needs no predicate per variant (option 3). Whether a request may be retried depends on the kind *and* the request's idempotency and how far it got, so no kind alone decides it, and no predicate is offered: a caller that wants retries turns on the client's own policy ([retry.md](retry.md)), which sees all three. `NetworkChanged` is its own kind because the remedy differs from `Connect`: the request may succeed at once on the new network. `Error` is not `UnwindSafe`, because its boxed source is not; adding it later is not breaking.

### Validated by

`error::tests` (message names the timeout, the cause is reachable through `source()` and not repeated, the bounds hold); the snapshot records the variants and their attributes.

## Network facts

### Problem

Callers adapt to the network too (defer a sync on a metered link, shrink an upload on a constrained one), and euripos already observes it per platform. A caller that holds bulk transfers on a metered network also has to act when the network changes: stop a running transfer before it spends the user's data, and start the held ones. Polling is late for the first and wakes the device for the second.

### Constraints

- Principle 4: a fact the platform cannot observe is `Unknown`, never its likely value.
- No platform type and no `cfg`: the same facts exist on every platform, with `Unknown` where one cannot be read (metered on Linux without NetworkManager, constraint off Apple).
- Facts will be added as platforms report more.
- An app's main thread must not block, and the first reading in a process takes up to 500 ms.
- Following the facts adds no public dependency and no second monitor ([network-context.md](network-context.md), "Change monitor").

### Alternatives

For the facts:
1. A `NetworkFacts` struct with private fields and a getter per fact, each fact an enum with an explicit `Unknown` variant.
2. `Option<T>` per fact, `None` meaning unknown.
3. A generic `Fact<T> { Known(T), Unknown }`.

For following them:
1. `Client::watch_network_facts(&self) -> NetworkFactsWatcher`, whose `async fn next(&mut self) -> Option<NetworkFacts>` gives the current facts and then each change.
2. Return the monitor's `tokio::sync::watch::Receiver`.
3. A `Stream` of facts.
4. A callback the caller registers.
5. A stream of events that name what changed, as the internal `NetworkEvent` does.

### Choice

Option 1 in each. `Client::network_facts(&self) -> NetworkFacts`, with `interface() -> InterfaceKind { Wifi, Cellular, Ethernet, Other, Unknown }`, `metering() -> Metering { Unmetered, TemporarilyUnmetered, Metered, Unknown }` and `constraint() -> Constraint { Unconstrained, Constrained, UltraConstrained, Unknown }`. Every enum is `#[non_exhaustive]`. `NetworkFacts` is `Clone` but not `Copy`, and has no public constructor. It also carries `network() -> Option<NetworkId>`, an opaque identity for the network, `ipv4()` and `ipv6() -> IpAvailability { Available, Unavailable, Unknown }` and `proxy() -> ProxyConfig { Direct, Manual, Automatic, Unknown }`, designed in [network-context.md](network-context.md). Linux, Windows, macOS, iOS and Android report them through their monitors; an Android app whose JVM euripos cannot reach ([android.md](android.md), "Embedding") reports every fact `Unknown` and `network()` `None`.

`watch_network_facts` starts the monitor and returns at once. The first `next` waits for the process's first reading without blocking the thread, so it is also the asynchronous form of `network_facts`; each later one waits for a change:
- A change of `network()` alone is reported.
- Facts equal to the ones returned last are not. The end of Doze on the same network is therefore not visible here, and neither is anything else that leaves the facts as they were.
- Changes that come faster than they are read are folded into the latest facts. A network left and returned to between two calls is no change.
- After the monitor has ended, or where the platform has none, `next` gives the current facts if it has given none yet, `Unknown` ones where nothing was read, and then `None`.

Dropping the watcher leaves the monitor as it was, and the watcher does not keep the client or its connections alive.

### Rationale

An explicit `Unknown` variant makes the caller name the unknown case where it matches, so it cannot be mistaken for absence the way `None` (option 2) is read as "no". Option 3 nests every match one level deeper for no gain. `TemporarilyUnmetered` is Android's `TEMPORARILY_NOT_METERED`, which a caller treats differently from `Unmetered`; `UltraConstrained` is Apple's ultra-constrained path. Private fields and getters let a fact be added without a breaking change; not being `Copy` lets a later fact hold data that is not.

A caller deciding whether to transfer needs only the latest facts, so nothing is queued and a slow reader costs nothing. The watcher is a type of its own because a `watch::Receiver` (option 2) would put tokio's version in the public API, start with a placeholder before the first reading, and wake for readings whose facts are equal. A `Stream` (option 3) needs `futures-core` as a public dependency, and can be implemented on the watcher later. A callback (option 4) runs on the monitor's thread, where one that blocks stops every consumer. Events (option 5) make each caller rebuild the facts, while comparing two `NetworkFacts` tells what changed. `next` ends with `None` rather than never resolving, so a caller can tell that polling is all it has left. The watcher is neither `Clone` nor `UnwindSafe`; adding either later is not breaking.

### Validated by

`facts::tests::unknown_facts_report_unknown_rather_than_a_likely_value`; in `monitor::tests`, `a_watcher_waits_for_the_first_reading_and_then_reports_each_change`, `a_watcher_reports_a_first_reading_that_knows_nothing`, `a_watcher_leaves_out_readings_whose_facts_are_the_same`, `a_slow_or_late_watcher_gets_the_latest_facts`, `a_dropped_watcher_leaves_the_monitor_and_other_watchers_as_they_were`, `a_watcher_ends_with_the_monitor_after_one_answer` and `a_watcher_needs_no_runtime`; `crates/euripos/tests/network_facts.rs`, `a_watcher_starts_with_the_facts_as_they_are`; `mise run api:cfg` shows the facts are the same on every platform.

## Cost class

### Problem

A caller that adapts to cost has to fold `metering()` and `constraint()` into one answer, and each will treat `Unknown`, `TemporarilyUnmetered` and `UltraConstrained` in its own way. The likely mistake is to read `Unknown` as free.

### Constraints

- Principle 4: unknown metering is never reported as unmetered.
- Linux never reports a constraint, so an unknown constraint must not hide a metering that is known.
- It states what the platform reports and chooses no behaviour for the caller; the two facts stay readable.

### Alternatives

1. `NetworkFacts::cost_class() -> CostClass`, computed from the two facts each time it is read.
2. The same, stored in `NetworkFacts` as a fact of its own.
3. A `bool`, such as `is_expensive()`.
4. No API: the documentation tells callers how to combine the two.
5. A class that also counts a path that keeps resetting or stalling.

### Choice

Option 1: `CostClass { Unmetered, Metered, Constrained, Unknown }`, `#[non_exhaustive]`. The first row that matches decides:

| `constraint()` | `metering()` | `cost_class()` |
|---|---|---|
| `Constrained`, `UltraConstrained` | any | `Constrained` |
| `Unconstrained`, `Unknown` | `Metered` | `Metered` |
| `Unconstrained`, `Unknown` | `Unmetered`, `TemporarilyUnmetered` | `Unmetered` |
| `Unconstrained`, `Unknown` | `Unknown` | `Unknown` |

The class cannot change unless one of the two facts does, so `watch_network_facts` reports a change of it as a change of the facts. The reverse does not hold: a caller that acts only on the class compares it with the last one.

### Rationale

This is in scope as a reading of facts, not policy: it holds no threshold or preference, and what to do on each class stays with the caller. A constraint decides first because it is a request to use less whatever the traffic costs. An unknown constraint leaves the class to the metering: reporting `Unknown` there would leave Linux without a known class even where NetworkManager reports the metering, and `constraint()` still says it is unknown.

Computing it (option 2) leaves no second copy that could disagree with the facts. A `bool` (option 3) has no place for unknown. Documentation alone (option 4) leaves each caller to repeat the mistake. Resets and stalls (option 5) are measured by the client rather than reported by the platform, and change on their own schedule; they are the estimator's (#21) and stay separate, since a path can be free and bad. The enum has no order, because `Unknown` has no place in one.

### Validated by

`facts::tests::every_metering_and_constraint_has_its_cost_class` checks all sixteen pairs, and the match in `cost_class` names every variant, so a new one does not compile until it is given a class. `unknown_facts_report_unknown_rather_than_a_likely_value` covers a network nothing is known about.

## Network quality

### Problem

A caller that sizes its transfers, picks an image quality or decides how long to wait needs to know how fast the network is, and the client has measured it. An app that starts again on a known network should not begin from nothing.

### Constraints

- Principle 4: an estimate nothing measured is unknown.
- An estimate belongs to a network, and the network may change between two calls.
- A `NetworkId` means nothing to another process.
- Estimates will be added.

### Alternatives

1. `Client::network_quality(&self, NetworkId) -> NetworkQuality` and `Client::seed_network_quality(&self, NetworkId, &NetworkQuality)`.
2. `Client::network_quality(&self)`, for the current network.
3. The estimates as facts of `NetworkFacts`.
4. A store the app implements and gives to the builder.

### Choice

Option 1. `NetworkQuality` has private fields, the getters `rtt() -> Option<Duration>` and `throughput() -> Option<u64>` (bytes per second), and `new`, `with_rtt` and `with_throughput` to build one from saved values. It is `Clone` but not `Copy`. Both methods return at once and need no runtime. What the estimates are is designed in [estimator.md](estimator.md).

### Rationale

Naming the network lets a caller save what it measured on the network it just left, and rules out giving a prior to the wrong one. Option 2 has to wait for the first reading of the network, as `network_facts` does, and is one call away: `client.network_quality(client.network_facts().network()?)`. The facts (option 3) are what the platform reports, once per process; an estimate is one client's measurement, and would make `watch_network_facts` report a change with each sample. A store (option 4) is weighed in [estimator.md](estimator.md), "Priors". An estimate is an `Option` because `None` has no likely value to be mistaken for.

### Validated by

`crates/euripos/tests/estimator.rs`; the snapshot records the signatures.

## Lifecycle

### Problem

Mobile apps are suspended. A client that keeps pools and timers alive in the background may waste radio time and wakes, which is not measured ([verification.md](verification.md)), and one that resumes with stale connections fails its first requests (scope: "pools suspended in the background").

### Constraints

- No platform type: the app, not euripos, observes its own lifecycle (UIKit, Android `Lifecycle`) and tells the client.
- Suspending pools is correctness, not an optimization, so it needs a deterministic test rather than a measurement (Principle 3).
- A connection can be dead and look alive: the system may close a frozen app's sockets, or the server or a NAT forget them, before the app can notice. A request already written to one fails with the default settings, because nothing says whether the server read it.
- The app calls from its own lifecycle callbacks, on a thread with no runtime that must not block.
- An app may still have work in the background: an upload under an iOS background task, an Android `WorkManager` job.

### Alternatives

For the shape:
1. `Client::suspend(&self)` and `Client::resume(&self)`, synchronous, idempotent, taking nothing platform-specific.
2. A lifecycle trait the app implements and registers.
3. Observe the app lifecycle inside euripos per platform.

For the pooled connections:
1. Close the idle ones at `suspend`, and let no later request use one made before the last `suspend` or `resume`.
2. Keep them, and probe each at `resume` (an HTTP/2 `PING`) before it is used.
3. Keep them, and use them after `resume` as before.

For a request in flight at `suspend`, or its response body:
1. It goes on.
2. It fails at once.
3. It goes on, and fails after `resume` once it has gone three seconds without progress, as after a network change.

For a request sent while suspended:
1. It is sent, and its connection is not kept.
2. It fails.
3. It waits for `resume`.

### Choice

Option 1 in each.

| When | What happens |
|---|---|
| `suspend` | Idle connections close, and the task that times them ends. With no request in flight, the client is left with no connection and no timer |
| A request in flight at `suspend` | It goes on under its four timeouts, and its connection closes when it ends. One that still races for a connection starts that over, here and at `resume` ([happy-eyeballs.md](happy-eyeballs.md)). The caller ends it sooner by dropping its future or its body |
| A request sent while suspended | It is sent. Over HTTP/2 it shares a connection with the others in flight to its origin. The connection closes once no request uses it |
| `resume` | Later requests make new connections. No connection is opened before one asks for it |
| A request in flight at `resume` | It goes on, on the connection it has, which no later request uses. If that one died, the request fails when the system reports it or a timeout ends it |
| `suspend` while suspended, `resume` while not | Nothing. Calls do not add up: one `resume` ends any number of `suspend`s. A `resume` without a `suspend` keeps the connections |
| Clones | They share one state: any of them suspends or resumes all |

`Origins::set_suspended` in `crates/euripos/src/pool.rs` does it. Each call that changes the state drops every entry of the pool and starts a new turn; a request counted into an earlier turn has no entry to give its connection back to, so the connection closes.

Both calls return at once and need no runtime. A closed connection's socket goes when the runtime it was used on next runs, so that runtime must run for a moment between `suspend` and the freeze; if it does not, the socket closes after `resume`, and is not used either way.

The network monitor is not suspended. It is one per process, serves other clients and `watch_network_facts` too, sets a timer only while a change settles, and has to have seen a change of network by the time the client resumes.

On Android the pool also drops its connections without a call from the app, when Doze or App Standby stops blocking its traffic ([android.md](android.md), "Resume after Doze"). That neither suspends nor resumes the client.

#### Calling them from an app

| Platform | `suspend` | `resume` |
|---|---|---|
| iOS | `didEnterBackgroundNotification`, or the scene's `sceneDidEnterBackground` | `willEnterForegroundNotification`, or `sceneWillEnterForeground` |
| Android | `ON_STOP` of `ProcessLifecycleOwner` ([android.md](android.md), "App lifecycle") | `ON_START` |
| Linux, macOS, Windows | Not needed for a window that loses focus or is hidden: the process keeps running. An app that is told of system sleep may call it then | On wake |

On iOS, not on `willResignActive`: that also fires for a call or the notification centre, over an app that keeps running. An app with several scenes calls `suspend` when the last one is in the background. iOS freezes the app soon after the callback returns, so an app that has requests to finish holds a background task (`beginBackgroundTask`) until they end, and one that has none holds it for the moment the connections take to close. Requests still in flight when the task expires are the app's to drop. A transfer that must outlive the app belongs to a `URLSession` background session (scope, "Out of scope").

#### On a `current_thread` runtime

The client needs only that its runtime is driven. On a `current_thread` runtime that is one thread inside `block_on`, so:

- Give the runtime a thread that stays in `block_on`, and call `suspend` and `resume` from any other. An app that enters `block_on` only for each request leaves the closing, and the idle timeout, to the next one.
- Do not block that thread: every connection, timeout and response waits while it is. The client itself runs certificate verification off it ([docs/baseline.md](../baseline.md), "Certificate verification").

### Rationale

Two methods on the shared handle need no platform type and no callback registration, and every platform's lifecycle maps onto them. Option 2 adds a trait and an object-safety contract for two calls; option 3 needs app-level platform hooks (an `Activity`, a `UIApplication`) a library linked into a Rust core does not have.

Closing the idle connections costs a handshake after `resume`. A probe (option 2) costs a round trip on a live connection and a timeout on a dead one, HTTP/1.1 has none, and the sockets would stay open in the background. Trusting them (option 3) is the failure this exists to prevent. The new turn at `resume` covers what `suspend` alone would miss: a connection that a request made or held while the client was suspended may have been through a freeze too.

A request in flight is left alone because euripos cannot tell a glance at another app, which freezes nothing, from an hour in the background, and the caller can: it drops what it no longer wants. Failing it at once (option 2) kills the upload the app holds a background task for. The three seconds of a network change (option 3) rest on knowing that the network is gone. Here nothing is known, and the bound would fail a `POST` whose server takes five seconds to answer because the user looked at a message. The cost is that a request on a connection that died silently waits for its timeout, at most the 30 seconds of the total one by default.

Refusing requests while suspended (option 2) would break background work, and every request of an app that misses one `resume`. Waiting (option 3) would turn the same mistake into timeouts. An unpaired `resume` keeps the connections because foreground callbacks also fire at launch and may repeat, when nothing has been frozen.

### Validated by

`crates/euripos/tests/lifecycle.rs`, each on a `current_thread` runtime against a loopback server on another:
- `a_suspended_client_has_no_connection_and_no_timer`: the server sees the connection close, and no task of the client is left on its runtime.
- `the_first_request_after_a_resume_does_not_use_a_connection_that_died`: one the server closed, and one that is silent.
- `a_request_in_flight_goes_on_through_a_suspend`, `a_connection_in_use_across_a_suspend_is_not_reused`, `a_connection_in_use_at_a_resume_is_not_reused`, `a_request_sent_while_suspended_succeeds_and_leaves_nothing_behind`, `a_repeated_or_unpaired_call_does_nothing`, `clones_are_suspended_and_resumed_together` and `neither_call_needs_a_runtime`.

`client::tests::tls::an_h2_connection_is_not_shared_across_a_suspend_or_a_resume` covers HTTP/2.

Coverage gaps: what a real freeze does to sockets, and the calls made from an app's lifecycle callbacks, on Android (#217) and iOS (#232, once the verification app makes the calls, #271). No test covers a request that waits for another one's HTTP/2 handshake while the client is suspended or resumed: it counts as in flight, and uses that connection.

## Configuration

### Problem

Every knob is API surface to keep and a default a caller may get wrong. Scope Principle 3 requires each that tunes behaviour to name the evidence that justifies it; one that reqwest offers is parity and needs a design section.

### Constraints

- Defaults are the product; knobs are the exception.
- scope, "Why not reqwest": finite defaults for connect, TLS, total time and per-read stall.

### Alternatives

1. The four timeouts and nothing else, each finite.
2. Also an option to disable a timeout (`Option<Duration>`).
3. reqwest's builder surface.

### Choice

1. `connect_timeout`, `tls_timeout`, `total_timeout` and `read_stall_timeout`, each taking a `Duration`. None can be turned off. The default values are named constants set by the baseline client: connect 10 s, TLS 10 s, total 30 s, per-read stall 30 s ([docs/baseline.md](../baseline.md), "Default timeouts").

| Knob | Evidence |
|---|---|
| `connect_timeout` | reqwest has no default and no separate connect bound; hangs on dead paths ([discussion #1776](https://github.com/seanmonstar/reqwest/discussions/1776)) |
| `tls_timeout` | A TLS handshake stalled by a middlebox outlives the connect bound; it is reported as its own `TimeoutKind::Tls` |
| `total_timeout` | The caller's own deadline for one request; the only bound on a slow but live transfer |
| `read_stall_timeout` | reqwest has no low-speed/stall timeout ([discussion #1776](https://github.com/seanmonstar/reqwest/discussions/1776)); transfers hang after a network switch ([#1775](https://github.com/seanmonstar/reqwest/discussions/1775)). It bounds lack of progress, so a slow but live transfer raises only `total_timeout` |

The reqwest-parity features (#8) add the knobs whose right value only the caller knows, each designed in [parity.md](parity.md):

| Knob | Evidence |
|---|---|
| `max_redirects` (default 10) | reqwest's redirect policy; an API client that must see every `3xx` sets `0` ([parity.md](parity.md), "Redirects") |
| `cookie_store` (default off) | reqwest's `cookie_store`; a session behind a login needs it, and a plain client sends no cookie it was not given ([parity.md](parity.md), "Cookies") |
| `default_headers` and `user_agent` (default: none) | reqwest's `default_headers` and `user_agent`; some servers refuse a request without a `User-Agent`, and only the app knows its name ([parity.md](parity.md), "Default headers and User-Agent") |
| `proxy(Proxy)` and `no_proxy()` (default: the platform's proxy) | reqwest's `proxy` and `no_proxy`; a network reachable only through a proxy, or a proxy that needs credentials, has no other way in ([proxy.md](proxy.md)) |
| `resolve` (default: every host is looked up) | reqwest's `resolve` and `resolve_to_addrs`; a test or a move to a new server has to reach a name where DNS does not lead yet, with TLS still checking that name ([parity.md](parity.md), "Addresses for a host") |
| `extra_root_certificates` and `only_root_certificates` (default: the platform's roots) | reqwest's `tls_certs_merge` and `tls_certs_only`; a server whose certificate a private CA issued has no other way in ([tls.md](tls.md), "Root certificates") |
| `identity(Identity)` (default: none) | reqwest's `identity`; a server that requires mutual TLS has no other way in ([tls.md](tls.md), "Client certificate") |

Three knobs tune behaviour and have no evidence yet, so they are off (Principle 3):

| Knob | Evidence |
|---|---|
| `max_retries` (default 0) | None yet: #199 measures it and sets the default. How many times a failed request that is safe to repeat is sent again; the marker `Idempotent`, in a request's extensions, says a `POST` is one ([retry.md](retry.md)) |
| `happy_eyeballs` (default `false`) | None yet: #242 measures it and sets the default. Whether the addresses of a server are tried a short while apart rather than each after the last has failed ([happy-eyeballs.md](happy-eyeballs.md)) |
| `adaptive_http2` (default `false`) | None yet: #277 measures it and sets the default. Whether a new HTTP/2 connection gets the windows and the keepalive its network asks for, by what the client measured there ([ADR 0004](../adr/0004-http2-flow-control.md)) |

### Rationale

Each of the four timeouts bounds a distinct failure the scope names, and each has a remedy only the caller knows (a long upload needs a longer total). An unbounded request is the reqwest gap the scope lists, so disabling one (option 2) is not offered: a caller who needs a very long bound sets one. Every other tuning knob waits for its evidence, or is off until it has some; a parity setting waits only for its design section.

### Validated by

The builder test here; each timeout fires on loopback in `crates/euripos/tests/timeouts.rs`.

## Static gates

### Problem

API quality and platform-agnosticism are checked statically (Principle 1), or they drift one pull request at a time.

### Constraints

- Every gate is a mise task that CI runs; `vibe-check.toml` adds what no task covers (CONTRIBUTING.md, "Tasks").
- A gate that never fails proves nothing: each is shown to reject a violation.
- `cargo public-api` reads rustdoc JSON, which needs a pinned nightly (`EURIPOS_API_NIGHTLY`). `cargo-semver-checks` reads it too, from a pinned stable release (`EURIPOS_SEMVER_TOOLCHAIN`).

### Alternatives

For the `cfg` lint:
1. Render the public API on one target per supported OS and on each feature set, and require every render to be identical.
2. Scan the source for `cfg` attributes on `pub` items.
3. Read `#[cfg]` attributes from `cargo public-api` output: it does not print them.

### Choice

| Gate | Task | CI job | Seeded violation (`mise run gates:selftest`) |
|---|---|---|---|
| clippy pedantic, warnings denied | `lint:clippy` | `check` | a public `fn -> u8` without `#[must_use]` (`must_use_candidate`, pedantic only) |
| rustdoc, warnings denied | `docs:check`; with all features, `rust.docs` in `vibe-check.toml` | `check`; `vibe-check` | (rustc's own `-D warnings`) |
| Public API snapshot | `api:check`; `api:bless` rewrites it | `check` | a new public function |
| No `cfg` on a public item | `api:cfg` (`scripts/lint-public-cfg`) for this host's OSes; `api:cfg:render` per host, then `api:cfg:diff` for every OS | `check`; `api-cfg-render` and `api-cfg` | a public function behind `cfg(target_os = "linux")`, and one behind `cfg(feature)`; across hosts, an iOS render with one more public function, and a missing Windows render |
| cargo-semver-checks | `api:semver [base]` | `semver` | a baseline with one more public function (`function_missing`) |

`api:semver` checks the change as the largest non-breaking release (patch before 1.0, minor after) unless a commit since the base declares a breaking change (`type!:` or a `BREAKING CHANGE:` footer), when it checks it as major. release-plz runs cargo-semver-checks again on the release pull request. `gates:selftest` copies the working tree for each case, appends the violation to the copy, runs the gate's own task there, and requires it to fail with the message naming the violation; it runs in the `gates` CI job.

### Rationale

Option 1 checks what the principle is about, a caller seeing a different API on another platform, and catches `cfg_attr`, `cfg`'d re-exports and features alike; options 2 and 3 cannot see through macros or re-exports, and 3 has nothing to read. Its gap is a `cfg` that holds on every target rendered (an architecture-only `cfg`, or `cfg(any(unix, windows))`); it changes nothing a caller on a supported platform sees. Seeding a copy rather than committing a red commit keeps every commit green and re-proves the gates on every change.

### Validated by

The `gates` CI job (`mise run gates:selftest`), and `mise run check` passing on the unseeded tree.

### Where each OS renders

**Problem.** Rendering a target runs every dependency's build script for it. Once ring is in the graph (the `crypto-ring` feature, #17), its build script compiles C and assembly for the target, and a Linux host with no cross toolchain fails it for macOS, iOS, Windows and Android (#29).

**Constraints.** One render per supported OS and per feature set, all identical, and `gates:selftest` still proves the lint rejects a seeded `cfg`. Apple SDKs exist only on macOS, and MSVC only on Windows.

**Alternatives.**
1. Render each OS on a host that has its C toolchain (Linux and Android on Linux with the NDK, macOS and iOS on macOS, Windows on Windows), and diff every host's renders in one job.
2. Render every OS from Linux with cross toolchains: the NDK for Android, `cargo-xwin` for MSVC, osxcross and an Apple SDK for macOS and iOS.
3. Keep rendering from Linux and stop C build scripts from running for rustdoc: no cargo mechanism does this for a dependency.

**Choice.** Option 1. `scripts/lint-public-cfg render` renders the OSes its host owns into `target/public-cfg/` (Linux and Windows for the host's own triple, Android for `aarch64-linux-android` with the C toolchain `cargo ndk-env --platform "$EURIPOS_ANDROID_API"` exports, the same NDK discovery and environment every other Android build here gets from `cargo ndk --platform`; `cargo ndk` cannot wrap `cargo public-api` itself, because it appends `--message-format`, which `cargo public-api` rejects). `scripts/lint-public-cfg diff DIR` requires exactly one render of each of the five OSes and three feature sets under `DIR` and diffs each against Linux's default render. CI's `api-cfg-render` job runs `api:cfg:render` on `ubuntu-24.04`, `macos-15` and `windows-2025` and uploads each host's renders; `api-cfg` downloads them all and runs `api:cfg:diff`. Locally, and in `check`, `api:cfg` renders and diffs the host's own OSes, so a Linux checkout still diffs two OSes and every feature set.

**Rationale.** Option 1 needs only what the hosted runners already ship (Xcode, MSVC, the Android NDK), the same toolchains the `test`, `ios`, `android` and `size` jobs build with. Option 2 needs an Apple SDK on Linux, which Apple's licence does not allow off Apple hardware, and a downloaded MSVC CRT. The cost is that a local run sees only its host's OSes, and a Linux checkout without an NDK renders Android only while no dependency compiles C; CI's diff is the complete check.

**Validated by.** `gates:selftest` seeds `cfg(target_os = "linux")` and `cfg(feature)` through `api:cfg` on Linux (Linux against Android), and gives `api:cfg:diff` a fabricated set of every host's renders in which iOS has one more public function, and one in which Windows' `--all-features` render is missing. The `api-cfg` CI job diffs the real renders of all three hosts.

## Rust API Guidelines checklist

Against the [checklist](https://rust-lang.github.io/api-guidelines/checklist.html), for the API above.

| Guideline | Status |
|---|---|
| C-CASE, C-CONV, C-GETTER, C-ITER, C-ITER-TY | Holds: RFC 430 naming, `kind()`/`interface()` getters with no `get_`; no iterators yet |
| C-FEATURE | Holds: `crypto-ring`, the default, names the provider it adds ([ADR 0001](../adr/0001-crypto-provider.md)); `gzip`, `brotli` and `zstd` name the content coding each decodes ([parity.md](parity.md)), with no `use-` or `with-` prefix; `api:cfg` renders every feature set |
| C-WORD-ORDER | Holds: `ErrorKind`, `TimeoutKind`, `InterfaceKind` |
| C-COMMON-TRAITS | Holds: `Debug` everywhere; `Clone`, `Eq`, `Hash` on the value types; `Copy` on the enums and `NetworkId`; `Default` on `Client`, `ClientBuilder`, `Body` |
| C-CONV-TRAITS | Holds: `From` into `Body` |
| C-SEND-SYNC | Holds: `Client`, `Body`, `Error` are `Send + Sync`; recorded in the snapshot |
| C-GOOD-ERR | Holds: `Error` implements `std::error::Error`, lowercase messages, cause through `source()` |
| C-NUM-FMT, C-SERDE | Not applicable yet: no public type is data a caller would serialize; `Body::from_json`, `Body::from_form` and `Body::json` take the caller's serde types |
| C-DEBUG, C-DEBUG-NONEMPTY | Holds |
| C-CRATE-DOC, C-EXAMPLE | Holds: crate example sends a request and matches on a timeout kind |
| C-QUESTION-MARK, C-FAILURE | Holds: `# Errors` and `# Panics` on `send` |
| C-LINK, C-METADATA | Holds: intra-doc links, rustdoc warnings denied; `Cargo.toml` metadata from #1 |
| C-HTML-ROOT | Not applicable: the crate is not published, and `html_root_url` is no longer needed by rustdoc |
| C-RELNOTES | Holds: release-plz's changelog |
| C-SMART-PTR, C-CONV-SPECIFIC, C-METHOD, C-OVERLOAD, C-DEREF, C-CTOR | Holds: no `Deref`; constructors are `new`/`builder`/`empty` |
| C-COLLECT, C-EXTEND, C-RW-VALUE, C-RW-REF | Not applicable |
| C-CALLER-CONTROL, C-INTERMEDIATE, C-OBJECT | Holds: `send` takes the request by value |
| C-BUILDER | Holds: consuming `ClientBuilder` |
| C-VALIDATE, C-DTOR-FAIL, C-DTOR-BLOCK | Holds: setters take only valid `Duration`s; no `Drop` |
| C-NEWTYPE, C-CUSTOM-TYPE, C-BITFLAG | Holds: enums, not `bool`s, for every fact; `NetworkId` is an opaque newtype |
| C-GENERIC | Holds: `B: Into<Body>` |
| C-SEALED, C-STRUCT-PRIVATE, C-NEWTYPE-HIDE, C-STRUCT-BOUNDS | Holds: every struct has private fields; no public traits |
| C-STABLE, C-PERMISSIVE | Holds: `http` 1.x, `http-body` 1.x, `bytes` 1.x and `serde` 1.x are the only public dependencies; MIT OR Apache-2.0 |
