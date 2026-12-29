# ADR 0004: HTTP/2 windows and keepalive sized when a connection opens

Status: accepted. Issue #22. The behaviour is off by default and **not measured**: #277 measures it, and decides the default and the constants.

## HTTP/2 flow control and keepalive

### Problem

An HTTP/2 stream receives at most one window per round trip. hyper's window is 2 MiB, so at 300 ms one response arrives at 56 Mbit/s at most, however fast the network is. The right window is the bandwidth-delay product of the path, which changes with the network. Likewise, how long a silent connection may be healthy depends on its round-trip time.

hyper takes both settings when a connection opens. h2, underneath, can change the windows of a live connection (`set_target_window_size`, `set_initial_window_size`), but hyper calls that only from its own adaptive window and offers it to nobody.

### Constraints

- HTTP semantics run on hyper (`docs/scope.md`, "What euripos is"), and one implementation serves each concern (Principle 2).
- A departure from plain hyper is off until netlab shows a win (Principle 3).
- What the client has not measured is unknown (Principle 4). The estimator ([estimator.md](../design/estimator.md)) says what it knows of each network. Its throughput is often too low: a slow server, a slow reader or a full window all lower it.
- No periodic wakeups on metered or constrained paths (scope, "Why not reqwest").
- The windows and the keepalive are not settings of their own ([parity.md](../design/parity.md)): one constant is right on one network.

### Alternatives

1. Set each connection up when it opens, from the estimate for its network, through the settings hyper has.
2. hyper's adaptive window, which measures each connection with PINGs.
3. A change to hyper that lets the owner of a connection resize its windows.
4. h2 driven directly for HTTP/2 connections, without hyper.

### Choice

Option 1 now, behind `ClientBuilder::adaptive_http2(bool)`, `false` by default. Option 3 for resizing a connection that is already open, which #278 tracks. `Sizing` in `crates/euripos/src/pool.rs` holds it.

| Setting | Value | When | Otherwise |
|---|---|---|---|
| Stream window | Twice round-trip time × throughput, at most 16 MiB | Both estimates exist, and it is over 2 MiB | hyper's 2 MiB |
| Connection window | The stream window plus 3 MiB | With the stream window | hyper's 5 MiB |
| PING | Once a connection with a request in flight has received nothing for 10 s, the time it was idle before the request included | The round-trip time is known, and `cost_class()` is `Unmetered` | None |
| Time for the answer | 5 s and ten round trips, at most 15 s | With the PING | |

The 10 s are hyper's to count, and it counts from the last part of a response, or answer to a PING, that the connection received, not from the request. The pool keeps an idle connection for 90 s ([baseline.md](../baseline.md), "Idle connections"), so a request on one that was idle for 10 s or more sends its PING at once. Where the path is dead, that request fails after the answer's time alone, 5 to 15 s; one sent just after the connection received something fails after 15 to 25 s.

A connection whose PING is not answered closes. Its requests fail as `ErrorKind::Protocol`, like those of any connection that breaks, so the retry policy ([retry.md](../design/retry.md)) may send them again.

**Known limits.**

- The first connection on a network the client knows nothing of has hyper's settings, and keeps them for as long as it lives, unless the app gave a prior (`Client::seed_network_quality`).
- On Windows the round-trip time is unknown, so only a prior turns any of it on.
- Where metering is unknown, as on Linux without NetworkManager, no PING is sent.
- A network that becomes metered without changing, as `TemporarilyUnmetered` allows, keeps the PINGs of the connections already open.
- hyper counts only what it receives. During a long upload the server may have nothing to say, so a PING is sent although the upload moves, and it waits behind what the system's send buffer holds. An uplink that takes longer than the answer may take to drain that buffer loses a healthy connection.
- A client may hold up to 19 MiB for each HTTP/2 connection whose responses nobody reads.

### Rationale

Option 1 needs nothing that does not exist, and covers the change that matters most: a device that moves to another network opens new connections, because the pool never reuses one across networks ([network-context.md](../design/network-context.md), "Connections across a network change"), and each takes the size of the network it is on.

Twice the product, because a window that was itself the limit measures as window / RTT. The next connection then gets twice that window, so the size can grow until something else is the limit. For the same reason the window is never smaller than hyper's. A smaller one could help small requests beside a bulk transfer on a slow path, but an estimate that is too low would hold a fast connection back for its whole life. That waits for option 3, with which a window can grow again. 16 MiB is the limit of hyper's adaptive window. The 3 MiB between the two windows is the difference hyper's defaults have: with none, one response nobody reads would stop every other on the connection.

Option 2 starts each connection at 64 KiB, below hyper's fixed window, and grows it over several round trips; a short response on a long path pays for that each time. It also sends PINGs while data arrives. In hyper 1.12.0, which `Cargo.lock` holds, an update that finds SETTINGS unacknowledged closes the connection with every request on it ([hyperium/hyper#4297](https://github.com/hyperium/hyper/issues/4297)). The fix is merged and was in no release when this was written. #277 compares it on a version with the fix.

Option 4 could resize a connection today. It would replace what hyper does around h2: sending request bodies within flow control, giving back a request the server did not process, turning a stream into a body, and closing in order. Response bodies are hyper's `Incoming`, which nothing outside hyper can build from an h2 stream, so the client's body would change too. That is a second HTTP/2 client beside the one the scope names, for one call hyper does not pass on. Option 3 is that call. Nobody had asked hyper for it when this was written. If hyper declines, that is a new fact and this decision is reopened.

The keepalive finds a connection that died without a word, which today holds a request until the read-stall or the total timeout, 30 s each. 10 s and at most 15 s stay below that, and a connection that was idle for long, the likeliest to be dead, is asked as soon as a request uses it. The answer's time grows with the round trip, so a satellite link is not taken for a dead one. A connection with no request in flight is not asked: that would be a periodic wakeup, and a keepalive for metered networks is #104's question. The interval does not follow the path, because nothing the client observes says how long a NAT keeps a mapping.

### Validated by

`pool::tests`:

- the sizes: `a_window_holds_twice_what_is_under_way_and_never_less_than_hypers`, `only_a_network_known_to_cost_nothing_has_its_connections_asked`, and hyper's own settings where the network is over or unknown: `a_network_that_is_over_or_unknown_sizes_nothing`;
- what a server receives: `a_server_is_told_the_windows_of_its_connection`, which also fails if hyper's defaults change;
- the keepalive, on a paused clock: `a_connection_that_gives_no_sign_of_life_is_closed`, `the_time_a_connection_was_idle_counts_as_silence`, `a_slow_answer_on_a_live_connection_is_waited_for`.

`crates/euripos/tests/adaptive_http2.rs` opens a connection through the public API with the setting on and off. It ends early on a host with no network.

Coverage gaps: no netlab result, so no claim that any of this is faster (#277), and no test sends a request on a dead connection through the public API: the keepalive tests drive hyper with the settings `Sizing` gives it.
