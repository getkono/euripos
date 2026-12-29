# Network context

The network context is what the client knows about the network it is on: an identity for it, and facts about it, every one of which may be `Unknown`. The network-keyed pool (#6), alternative-service and estimator state, and Happy Eyeballs history key on it. This document covers the model, the platform-agnostic monitor that keeps it current, and its Linux, Windows and Apple implementations; the Android one is in [android.md](android.md). The public facts are also described in [api.md](api.md), "Network facts".

## Network identity

### Problem

A connection belongs to the network it was made on (scope, "Why not reqwest": transfers hang after a Wi-Fi to cellular switch). Consumers need to tell one network from the next without knowing what a network is on each platform.

### Constraints

- No platform type and no `cfg` on a public item; the identity names no vendor, SSID or address (issue #4).
- It changes when the default route's interface or the network behind it changes, and not otherwise: a change evicts connections (#6), so a spurious one costs every open connection.
- Principle 4: where the platform cannot name a network, the client says so rather than guessing.

### Alternatives

1. An opaque `NetworkId(u64)` hashed from what the platform reports about the route out (on Linux, the interface index, next hop and source address of the routes to the internet), exposed as `NetworkFacts::network() -> Option<NetworkId>`.
2. A counter that advances on each confirmed change, so a network rejoined later gets a new identity.
3. A public enum or string naming the network (SSID, interface name).
4. An `Unknown` value of `NetworkId` itself, in place of `Option`.

For how the routes of the two IP versions combine into one key, on Linux and Windows:
1. The IPv4 route names the network; the IPv6 route does only where IPv4 has none.
2. Both routes, hashed together.
3. The reading before this one decides: the network is the same while the route of either version is unchanged.

### Choice

Option 1 for both. `NetworkId` is `Copy + Eq + Hash`, with a `Debug` that prints only the hash. The hash is keyed once per process (a `RandomState` held for the process's life), so equal keys give equal identities within a process and unrelated ones across processes: an identity in a log cannot be matched by hashing candidate interfaces, gateways and addresses, which a fixed-key hash over private address space would allow. `NetworkFacts::network()` returns `None` where the client cannot name a network: no route to the internet, or a platform with no monitor yet.

On Linux and Windows the key is the outgoing interface index, the gateway and the source address of one route: the system's IPv4 route to the internet, or its IPv6 route where it has no IPv4 one. An IPv6 source counts by its /64 prefix. So IPv6 that arrives, goes or is renumbered beside an unchanged IPv4 route keeps the identity. Arrival and loss change `ipv6()`, which the monitor reports as a changed fact; a renumbering that leaves IPv6 available changes neither the identity nor a fact, so the monitor publishes nothing. A new IPv4 gateway, source address or interface is a new network whatever IPv6 does. On an IPv6-only network the IPv6 route is the identity. Android names a network by its handle, which does not depend on IP versions; the Apple key is in "Apple monitor".

### Rationale

Option 1 gives equal identities for an unchanged route, so a reading that changes nothing compares equal and is never an event, and needs no state shared between the monitor's restarts. Option 2 makes every reading taken during a reconfiguration a new network. Option 3 is the vendor string the issue rules out, and leaks the SSID. `Option` (over option 4) is used because an identity has no likely value a caller could mistake absence for, which is what the explicit `Unknown` variants of the other facts guard against; two unknown identities comparing equal would also merge every unnamed network into one pool key.

The IPv6 source counts by prefix because temporary addresses (RFC 8981) rotate within a prefix every few hours without the network changing. An IPv4 source counts whole: connections bound to an address the host lost are dead, so a new address is a new network for the pool. Two networks with the same gateway address, reached through the same interface and handing out the same IPv4 address, share an identity. Where both also have IPv6, the reading may hold different IPv6 prefixes, but the key leaves them out: a different prefix beside the same IPv4 route is also what a renumbering on one network looks like. Nothing else in the reading on Linux tells them apart: an SSID is the vendor detail the issue rules out, and a gateway MAC needs a neighbour-table lookup that is itself racy.

IPv4 names the network because a router advertisement may land well after DHCPv4 and be lost or renumbered while IPv4 carries on; hashing both routes (option 2) made each of those a new network, which would evict healthy IPv4 connections. It is also the version `interface()` is read from. Three costs are accepted. IPv4 that arrives, or goes, beside an unchanged IPv6 route does change the identity, so connections made over IPv6 before DHCPv4 finishes are evicted once. And connections over an IPv6 address that was lost or renumbered keep the identity, so they are not evicted by it and fail as a connection to a dead peer does. The third is that two dual-stack networks alike in interface, IPv4 gateway and leased IPv4 address but with different IPv6 prefixes, which option 2 told apart, share an identity: moving between them evicts nothing, and connections made on the first fail the same way. Option 3 avoids the first cost, but shares the third and makes the identity depend on the order of past readings, so an unchanged route no longer gives an equal identity after a restart or an outage.

### Validated by

`facts::tests::a_network_id_is_equal_for_equal_keys_and_differs_otherwise`, `a_network_id_is_not_the_fixed_key_hash`, `a_network_id_debug_names_no_address`; `a_rotated_ipv6_temporary_address_keeps_the_network`, `a_new_ipv4_address_or_gateway_is_a_new_network` and `ipv6_names_the_network_only_where_ipv4_has_no_route` in `platform::linux::tests` and `platform::windows::tests`; `platform::linux::namespace_tests::ipv6_coming_and_going_beside_ipv4_is_not_a_new_network`, the monitor against a real kernel in a network namespace ("Linux monitor", "Validated by"). Windows has no such test: its hosted runners' routes are not the tests' to change.

## Network facts

### Problem

Consumers and callers adapt to the kind of network (metered, constrained, which IP versions route, whether a proxy is configured), and each platform reports a different subset.

### Constraints

- Every fact may be `Unknown`; nothing reports its likely value (Principle 4).
- A fact can be added without a breaking change.

### Alternatives

1. Add `ipv4()`, `ipv6()` (`IpAvailability { Available, Unavailable, Unknown }`) and `proxy()` (`ProxyConfig { Direct, Manual, Automatic, Unknown }`) to the existing `NetworkFacts` getters, each enum `#[non_exhaustive]`.
2. One `ip() -> IpVersions` fact holding both IP versions.
3. Leave the proxy to the proxy integration of each platform (#11, #12, #13) and add only what the Linux monitor reads.

### Choice

1. On Linux: `interface()` from the link the route to the internet leaves through; `metering()` from NetworkManager; `constraint()` `Unknown`, since Linux has no low-data mode; `ipv4()` and `ipv6()` `Available` when the kernel routes a public address of that version, `Unavailable` when it does not; `proxy()` `Manual` when `http_proxy`, `https_proxy` or `all_proxy` (either case) is set and not empty, `Direct` otherwise. On Windows, as "Windows monitor" sets out, on macOS and iOS as "Apple monitor" does, and on Android as [android.md](android.md), "Android monitor", does.

### Rationale

Two getters match `interface()`, `metering()` and `constraint()`, one enum per fact, and Happy Eyeballs (#15) asks for each version separately. The proxy fact lands now because the issue names it in the model and its Linux source (the environment, per scope) needs no new dependency; the other platforms fill it with their proxy integrations. `Direct` on Linux with no variable set is an observation, not a guess: the environment is where euripos reads the Linux proxy from (scope, "Platform integration"), so with none set it connects directly. Desktop proxy settings (GNOME, KDE) are not read, as the scope does not name them.

### Validated by

`facts::tests::unknown_facts_report_unknown_rather_than_a_likely_value`; `platform::linux::tests::any_proxy_variable_is_a_manual_proxy_and_none_is_direct`, `interfaces_are_classified_by_devtype_then_hardware`, `the_host_network_is_named_exactly_when_a_route_exists`; `crates/euripos/tests/network_facts.rs`; `mise run api:cfg` shows the facts are the same on every platform.

## Change monitor

### Problem

Consumers need to hear that the network changed, that a fact about it changed, or that no network is left, as soon as it is true and never when it is not. Platforms report changes noisily: Tailscale's monitor saw interface lists that briefly report nothing (tailscale#17523), and floods of route messages it took for link changes. Either, published, evicts every connection for nothing.

### Constraints

- Platform-agnostic: one decision procedure for what counts as a change; platforms only supply readings and signals (CLAUDE.md, "Rules").
- No `cfg` on the public API, and only the facts and their changes on it (api.md, "Network facts").
- tokio only; `Client::network_facts` is synchronous and may be called with or without a runtime.
- A timing test never sleeps the time it asserts (CONTRIBUTING.md, "Tests").

### Alternatives

For what a signal means:
1. A signal is only a reason to read again. The monitor waits for signals to settle, reads, and publishes only a reading that differs from the last one published. A reading that names another network, or none, is published only once a second reading, taken a confirmation interval later, names the same network.
2. Publish each platform event as it arrives, filtered by type.
3. Debounce signals but publish every differing reading at once.

For where the monitor runs:
1. One process-wide monitor on a thread of its own with a current-thread tokio runtime, started on first use.
2. A task per `Client` on the caller's runtime.
3. One task on whichever runtime first asks.

### Choice

Option 1 for both. Signals settle when the platform has been quiet for 50 ms, or after 1 s of continuous signals; a new network or a loss is confirmed by a reading 500 ms after the first. A reading on the same network that differs in another fact (metering, say) is published at once. The internal `NetworkMonitor` holds the published facts in a `watch` channel. The difference between two readings is a `NetworkEvent::{Changed(NetworkId), FactsChanged, Resumed, Lost}`: a `Lost`, or a `Changed` from a known network, ends the stay the pool's connections belong to, and the pool learns of a `Resumed` from the count of ended blocks, through `monitor::Resumes`. Only tests follow the events one by one, through `Changes::next`. `Resumed` is the end, on the same network, of a block the platform put on this process's traffic, which only Android reports: the source counts ended blocks, the monitor publishes the count beside the facts, and a reading with a new count is a resume ([android.md](android.md), "Resume after Doze"). The first request in a process, `Client::network_facts` or `Client::watch_network_facts` starts the monitor. `network_facts` waits up to 500 ms for its first reading, once per process; a request does not wait, and a watcher waits for it asynchronously. The monitor and its events are internal. The pool follows the network ("Connections across a network change"), and callers follow the facts through `NetworkFactsWatcher`, which leaves out a reading that differs only in its count of ended blocks ([api.md](api.md), "Network facts").

### Rationale

Comparing readings rather than events makes a flood of signals that change nothing publish nothing, however the platform phrases them, and the settle window bounds the readings a flood causes to about one per second. Confirming a new network or a loss makes a reading taken mid-change, the empty interface list among them, invisible unless it lasts. Option 3 would still publish the empty list. Option 2 trusts each platform's event taxonomy, which is where both Tailscale bugs came from. A fact change on the same network skips confirmation because it evicts nothing. A resume, which makes the pool drop its entries, skips it for another reason: the source counts the end of a block as the platform reports it, so a second reading could not take it back, and waiting for one would only lengthen the time in which a request can be given a connection from before the block.

The cost is latency: a real switch is published 550 ms or more after it happens. The pool reviewed that delay and keeps it: see "Connections across a network change", "Rationale". Its netlab comparison (#9) measures time to the first successful request after a change, which includes the delay; the constants are tuned there.

A thread of its own (where option 2 and 3 tie the monitor to a runtime that may shut down, as every `#[tokio::test]` does) keeps one monitor per process, which matches the platform state it reads, needs no runtime from the caller, and lets readings block briefly on a local system call. Network state is per process, so a per-client monitor (option 2) duplicates sockets and D-Bus connections for no gain.

### Validated by

`monitor::tests`, driven by a fake platform under paused tokio time: `a_brief_empty_reading_with_a_signal_back_is_not_a_change` and `a_brief_empty_reading_with_no_signal_back_is_not_a_change` (tailscale#17523), `a_signal_flood_that_changes_nothing_is_not_a_change` (100 000 signals over 10 s, at most 13 readings and no event), `a_brief_other_network_is_not_a_change`, `a_lasting_new_network_is_published_once_confirmed`, `a_lasting_loss_is_published_once_confirmed`, `a_fact_change_on_the_same_network_is_published_without_confirmation`, `the_settler_confirms_only_a_repeated_network`, `events_name_what_changed`, `the_end_of_a_block_on_the_same_network_is_a_resume`, `the_end_of_a_block_is_published_without_confirmation`, `a_block_ended_within_one_settle_window_is_a_resume`, `a_block_and_its_end_folded_into_one_change_are_a_resume`, `changes_fold_published_facts_into_events`.

## Connections across a network change

### Problem

A connection made on a network the device has left is usually dead, and nothing says so: the kernel keeps it, and what is sent on it is lost. A client that goes on using it waits for a timeout on every request ([reqwest discussion #1775](https://github.com/seanmonstar/reqwest/discussions/1775), [reqwest#1519](https://github.com/seanmonstar/reqwest/issues/1519)).

### Constraints

- Not using a connection whose network is gone is correctness, on by default, and needs a deterministic test (scope, Principle 3).
- A client used on several runtimes, or on one that is not driven, never hands such a connection out (`docs/baseline.md`, "Idle connections").
- The old network may still work: a cable plugged in beside Wi-Fi, or a VPN that starts, changes the default route and breaks nothing.
- No timer while no connection is idle and no request is in flight.
- Whether to send a failed request again is the retry policy's decision (#7). Apple's events on one connection are the next section's. `Client::suspend` and `Client::resume` do not: they drop the pool's entries and end no stay, so a request in flight does not fail for them ([api.md](api.md), "Lifecycle"). Neither does the end of a block on the app's traffic, which drops the entries too ([android.md](android.md), "Resume after Doze").

### Alternatives

For what a connection is keyed by, beside its origin and proxy:
1. The stay: a number the monitor raises each time it publishes that a known network was replaced or lost.
2. The `NetworkId`.

For a request in flight when its network is left:
1. It fails once it has gone 3 s without progress.
2. It fails 3 s after the change, whatever its progress.
3. It fails at once.

For who acts on the change:
1. The request in flight and the task that closes idle connections each wait for the end of the stay.
2. A task per client that follows the monitor's events.

### Choice

Option 1 in each. `monitor::Stay` is part of the pool key (`pool::Dst`). The protocol is not in the key, because it is known only once connected: one entry holds an origin's HTTP/2 connection or its HTTP/1.1 ones.

When the monitor publishes that a known network was replaced or lost, the stay ends:

- No later request finds the connections made during it, one sent as soon as a caller reads the new facts included: the stay ends before they can be read. Idle ones are closed by the task that closes them at their idle timeout.
- A request that has no connection yet stops connecting and starts again on the current network, with the proxy asked for again. None of it was sent.
- A request in flight keeps its connection while it progresses, as the read stall defines progress. After 3 s without any (`GRACE` in `crates/euripos/src/pool.rs`), or once its read-stall timeout ends if that is sooner, it fails as `ErrorKind::NetworkChanged`. So does one whose connection breaks after the change; a malformed response is still `ErrorKind::Protocol`. The connection closes when the request ends.

A network that becomes known where none was, at startup or after a loss, ends nothing. A direct connection to this host (`localhost`, a name under it, or a loopback address) belongs to no network, and neither does any connection on a platform that reports none. A connection to a proxy on this host does belong to one, because the proxy sends the request on over it.

### Rationale

A return to the same network has the same `NetworkId` (option 2), so connections from before the trip would be handed out again unless something had closed them meanwhile, which a runtime nobody drives does not do. The number is right whichever task ran.

Failing at once (option 3) would break every transfer when a cable is plugged in, and a fixed limit (option 2) every one longer than it, where a client that knew nothing of the network would have finished. Progress tells the two cases apart without asking the platform whether the old network still works. Three seconds lets TCP send a lost packet again twice (after 1 s, then 2 s; RFC 6298 §2). It is not tuned. The cost is a response the server takes longer than 3 s to start, on an old network that still works: it fails, and the caller sees that the network changed.

A task per client (option 2) would run while nothing is in flight or idle, and would still need the request to be told.

The confirmation delay stays at 550 ms. Without it a moment in which the platform reports no interfaces would cost every connection. During it a request can still be given a connection that is already dead, and fails about 3.5 s after the change rather than at a timeout. A connection made during it is on the new network but counted to the old one, so it is replaced once.

A change also evicts connections that did not depend on the default route, such as one to a printer on the local network, which costs a new handshake.

Coverage gaps: the tests that change a real route run on Linux only. On Windows, Apple and Android the pool's part is the same code, and what the platform reports is each monitor's section and the device checks (#218, #55, #232). On Apple, two networks alike in every part of the key are one network to the pool.

### Validated by

`crates/euripos/tests/network_change.rs`, in a network namespace with two uplinks to a server in another: `requests_leave_the_connections_of_a_network_the_device_left` (one connection idle and one with a request in flight; the request fails as `NetworkChanged` and the next one is answered over the second uplink, with every timeout longer than the test's bound), and `a_request_still_connecting_moves_to_the_new_network`. `monitor::tests::a_stay_ends_when_its_network_is_left_and_not_otherwise` and `a_stay_is_over_before_a_watcher_is_told_of_the_change`. `pool::tests::idle_connections_close_when_their_network_is_left`, `an_idle_connection_closes_when_its_network_is_left_at_once`, `a_request_for_a_network_that_was_left_comes_back_unsent`, `only_a_connection_that_leaves_the_host_belongs_to_a_network`, `an_exchange_fails_a_grace_period_after_its_network_is_left` and `a_connection_that_breaks_once_its_network_is_left_failed_for_that`.

## Connections whose own path changes

### Problem

On macOS and iOS, Network.framework also reports on each connection: whether it is viable, that is, has a route and can send and receive, and whether a better path than its own is available, such as Wi-Fi beside the cellular interface it uses. The monitor cannot say this. It follows the default path, 550 ms behind, and a connection may be on another one. A pool that ignores the reports puts requests on a connection the system has already called dead, and keeps using a costly path beside a better one.

### Constraints

- A better path means that the connection still works: it must not fail a request in flight.
- A connection that is not viable may become viable again, by Apple's documentation.
- A connection made because of a report must not itself be replaced for the same reason, or no connection would ever be reused.
- The pool branches on what the platform reports, never on `cfg`; the other platforms report nothing on a connection.
- No timer beside those the pool has.

### Alternatives

For what a report does:
1. It applies to its connection: that one takes no later request, and closes once it is idle.
2. It ends the stay, for every connection of the process.
3. It moves the request in flight to a new connection.

For a request in flight:
1. On a connection that is not viable it fails after 3 s without progress, counted while that lasts; a better path changes nothing for it.
2. It fails at once when the connection stops being viable.
3. Both reports start the 3 s.

For a connection that is viable again, or whose better path is gone:
1. It still takes no later request.
2. It takes requests again.

### Choice

Option 1 in each. `platform::connection_path` gives the pool a `ConnectionPath` for a connection it opened, or `None` where the platform reports nothing on it.

| | HTTP/1.1 | HTTP/2 |
|---|---|---|
| Idle | Closes at once | Closes at once |
| In use, better path | The exchange goes on; the connection closes when it ends | Every request on it goes on; the next one opens another connection, which later ones share; the old one closes with its last request |
| In use, not viable | As above, and the request fails as `ErrorKind::NetworkChanged` after 3 s (`GRACE`) without progress, or once its read-stall timeout ends if that is sooner | The same, for each request on it |

The read-stall clock runs on through all of this. A request whose connection is viable again within the 3 s has what is left of its read-stall timeout, and one whose path comes and goes fails when that ends, however short each loss was. A connection that breaks while it is not viable fails its request as `NetworkChanged` too. If the network is then found to be left, the 3 s do not start again. When the monitor finds that the better path is a new default network, the stay ends as well, and "Connections across a network change" holds for what is in flight.

What was reported before the connection is put to use, after its TLS handshake, does not count, unless it is not viable at that moment: it is then left, and stays so once it is viable again. A better path that was there when the connection was made is one the system did not take.

### Rationale

Both reports are about a network the connection should no longer be on, so they get the treatment of a network that was left: correctness, on by default (scope, Principle 3). A report on one connection says nothing of the others, which may be on another interface, so ending the stay (option 2) would close connections that work. Moving a request (option 3) is a retry, which the retry policy decides: it treats this `NetworkChanged` as any other.

A connection that is not viable has no route, and nothing sent on it arrives, but a walk through a lift or a change of access point looks the same. Failing at once would break requests that would have finished; the 3 s are those of a network that was left. Starting them on a better path would fail a slow response on a connection that works, for no gain.

Starting the read-stall timeout again each time the connection is viable would favour a request whose response was about to arrive. But on a weak signal the path can come and go every few seconds, and a request that receives nothing would then wait for the total timeout, which a caller with a long transfer raises. A path that works again delivers within seconds, and any byte of progress restarts the clock.

Taking requests again after a report would save a handshake where the network blinks. An idle connection was closed at the report, so only one in use could benefit, and it may have lost packets or its NAT mapping meanwhile. A single rule, as for a stall, is simpler.

Coverage gaps: no hosted runner can take a connection's path away, so the reports are tested by calling what the handlers call, and the pool on paths the tests set. Only a device shows when Network.framework makes each report in a handover, whether before or after the monitor's, and that a connection made on a better path is not itself told of a better one just after it is put to use, which would keep it from being reused (#240).

### Validated by

`pool::tests::an_idle_connection_closes_when_its_own_path_is_left`, `an_http1_exchange_outlives_a_better_path_and_its_connection_does_not`, `an_h2_connection_with_a_better_path_keeps_its_requests_and_takes_no_more`, `a_request_on_a_connection_that_is_not_viable_fails_as_a_network_change` (both protocols), `an_exchange_fails_a_grace_period_after_its_connection_stops_being_viable`, `a_connection_that_breaks_once_its_network_is_left_failed_for_that`, `a_connection_made_beside_a_better_path_is_reused`, `a_connection_put_to_use_while_not_viable_is_not_reused` and `an_http1_connection_whose_path_is_left_is_ready_only_for_its_first_request`, on every platform. On the macOS and iOS simulator jobs, `platform::apple::connection::tests::a_connection_over_loopback_stays_on_its_path`, `a_lost_or_a_better_path_is_reported_once_the_connection_is_ready` and `a_connection_that_is_not_ready_has_not_lost_its_path`. By hand, on a Mac: `a_change_of_network_is_reported_on_a_connection`, which is ignored elsewhere.

## Linux monitor

### Problem

The Linux kernel knows the route to the internet and the link it leaves through; whether the network is metered is known only to NetworkManager, where it runs.

### Constraints

- One implementation on Linux (Principle 2); scope names rtnetlink link, route, address and rule groups, and NetworkManager `Metered` over D-Bus, absent meaning `Unknown`.
- Policy routing (WireGuard and Tailscale use rule tables, and may add or remove only the rule that selects one) and split default routes (`0.0.0.0/1` with `128.0.0.0/1`, as OpenVPN installs) must resolve as a real connection would.
- The facts are read on a thread that also runs the D-Bus client.
- A netlink socket can fail, the kernel can be out of memory for an answer, and the system bus can restart; none of these says anything about the network.

### Alternatives

For the route to the internet:
1. Ask the kernel for the route to a public address (`RTM_GETROUTE` with `RTA_DST`, as `ip route get` does), once per IP version.
2. Dump the main routing table and pick the lowest-metric default route.

For the rtnetlink messages:
1. Encode and parse the four message layouts the monitor uses, over `netlink-sys` sockets.
2. `netlink-packet-route` and `rtnetlink`.

For D-Bus:
1. `zbus` with its tokio integration.
2. `dbus`, which links libdbus.

For a socket or a bus that fails:
1. Open it again, on a timer that doubles from 1 s to 1 min while it keeps failing. Keep the last facts through one failed reading, and report `Unknown` from the second in a row; a subscription that fails is not a failed reading.
2. Keep the last facts, and wait for the next notification.
3. Report `Unknown` at once.

### Choice

Option 1 in each. The monitor subscribes to `RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV6_IFADDR`, `RTMGRP_IPV4_ROUTE`, `RTMGRP_IPV6_ROUTE`, `RTMGRP_IPV4_RULE` and `RTNLGRP_IPV6_RULE`. A notification is a signal unless it is a wireless event on a link (scan results, which arrive in floods), a host- or link-scoped address, a cloned (cached) route, or a local, broadcast, anycast or multicast route or one in the local table; a lost notification (`ENOBUFS`) is a signal. A reading asks the kernel for its route to `8.8.8.8` and to `2001:4860:4860::8888`; no packet is sent. The interface kind comes from the link the route leaves through: sysfs `DEVTYPE` `wlan` (or a `wireless` directory) is Wi-Fi, `wwan` is cellular, Ethernet framing on a physical device is Ethernet, and anything else (loopback, tunnels, bridges, veth) is other; where sysfs cannot be read or does not describe the interface, the kind is `Unknown`. A next hop of the other IP version (`RTA_VIA`, an IPv4 route through an IPv6 router) is the route's next hop like any other.

The kernel answers that nothing routes to an address with one of several `errno`s: `ENETUNREACH`, that of an `unreachable`, `prohibit` or `blackhole` route, or `EOPNOTSUPP` where it has no such IP version. All of them are `Unavailable`. `ENOMEM`, `ENOBUFS` and `EINTR` say that it did not look, and fail the reading. A failed reading is tried again at once on a new request socket. A subscription that breaks is replaced by the next reading, which subscribes before it reads, so no change falls between. While either still fails, the timer brings the next reading; once both work there is no timer.

NetworkManager's `Metered` property on `/org/freedesktop/NetworkManager` maps `NM_METERED_YES` (1) and `NM_METERED_GUESS_YES` (3) to metered, `NM_METERED_NO` (2) and `NM_METERED_GUESS_NO` (4) to unmetered, and `NM_METERED_UNKNOWN` (0), an absent NetworkManager and an absent system bus to `Unknown`. The source follows the owner of NetworkManager's bus name: when the name loses its owner (NetworkManager exits or restarts) metering becomes `Unknown`, and each new owner is read through a fresh proxy, because a zbus proxy keeps its cached `Metered` after the owner leaves and its property stream never ends. Opening the source waits up to 250 ms for the first answer (NetworkManager's value, or `Unknown` at once where its name has no owner or there is no system bus), so the first reading, the one the 500 ms startup wait returns, carries metering; an answer slower than that arrives as a change. When a connection to the system bus fails, metering is `Unknown` until the same timer has made another. A host whose bus cannot be reached at first is not asked again.

### Rationale

Asking for the route applies policy rules and the longest-prefix match the way a connection will, which a table dump (option 2) re-implements and gets wrong for rule-based VPNs and split defaults. With the route asked for, every route change outside the filtered kinds may move it, so the filter drops only kinds that never carry traffic to the internet, and the monitor's comparison absorbs the rest. Every rule change is a signal, unfiltered: rules change rarely, and deciding which of them select the client's traffic would re-implement the lookup the kernel is asked for. Cloned routes and local-table routes are the Linux shape of a route-miss flood.

Two request types and four reply fields do not justify `netlink-packet-route`, which models the whole protocol; `netlink-sys` keeps the sockets free of `unsafe` here. `zbus` is pure Rust on the tokio runtime the monitor already runs; `dbus` needs libdbus and its headers on every Linux build host and cross target.

Waiting for a notification on a broken socket (option 2) is waiting for good, with facts that go stale without saying so. `Unknown` at once (option 3) would end the stay, and so evict every connection, for a shortage that is over a moment later. The cost of option 1 is that eviction when the failure lasts: `Unknown` names no network, and the monitor confirms that like any other loss. The timer runs only while something is broken. A host without a system bus is common (a container), and one that starts its bus after the process is not, so the first failure is taken as the answer rather than asked about every minute.

A guess counts as the value it guesses. NetworkManager guesses yes from evidence on the network itself (an Android hotspot's vendor DHCP option, a cellular or Bluetooth device). Treating a likely-metered link as unmetered spends the user's data, while treating a likely-unmetered one as metered only defers background work, so a guess of yes is followed; a guess of no is followed too, because NetworkManager guesses for every connection it has no explicit setting for, and reporting `Unknown` there would leave all of those without an answer. NetworkManager's global `Metered` is that of its primary connection, which on a host it manages carries the default route.

Coverage gaps: the hosted CI runners do not run NetworkManager, so in CI the D-Bus path is covered by its value mapping and by an owner that leaves a name on the session bus; a real NetworkManager was checked by hand, once (Validated by). A Wi-Fi or cellular interface is classified from fixtures, not from real hardware, and no real network has made NetworkManager guess yes; #205 tracks both.

### Validated by

`platform::linux::netlink::tests` (`cloned_local_and_multicast_routes_are_not_signals`, `a_flood_of_cloned_routes_in_one_datagram_is_not_a_signal`, `wireless_link_events_are_not_signals_and_other_link_events_are`, `only_global_address_changes_are_signals`, `a_rule_change_is_a_signal`, `an_ipv6_next_hop_of_an_ipv4_route_is_its_gateway`, `an_error_is_no_route_only_where_the_kernel_looked`, parsing of route and link replies, and `the_kernel_routes_loopback_through_lo` against the host kernel); `platform::linux::networkmanager::tests::networkmanager_metered_values_map_as_documented`, and `metering_is_answered_with_no_owner_and_unknown_once_the_owner_leaves` against a name the test owns on the session bus (it skips where there is no session bus, except under CI, where it fails; CI runs every Linux test job under `dbus-run-session`), `metering_is_followed_again_once_the_bus_is_back` on a `dbus-daemon` the test stops and starts, `a_bus_that_keeps_failing_is_tried_less_often_until_it_has_worked` in paused time, and `a_host_without_a_bus_is_not_asked_again`; `platform::linux::tests::a_broken_request_socket_is_replaced`, `a_broken_signal_socket_is_replaced`, `facts_that_cannot_be_read_twice_in_a_row_are_unknown`, `a_broken_subscription_is_not_a_failed_reading`, `retries_are_spaced_out_up_to_a_bound` and `an_interface_sysfs_does_not_describe_is_unknown`; `platform::linux::tests::the_host_network_is_named_exactly_when_a_route_exists` and `the_source_opens_with_the_first_metering_answer_and_reads` on the Linux CI runners.

`platform::linux::namespace_tests` runs the monitor against a real kernel, each test in a network namespace of its own: `a_route_change_is_followed`, `an_address_change_alone_is_followed`, `a_link_change_alone_is_followed`, `an_ipv4_rule_change_alone_is_followed`, `an_ipv6_rule_change_alone_is_followed`, `split_default_routes_are_followed`, `an_ipv6_next_hop_of_the_ipv4_route_is_followed`, `a_route_that_refuses_traffic_is_no_route`, `ipv6_coming_and_going_beside_ipv4_is_not_a_new_network`, and `a_lost_notification_is_a_signal`, which overflows the socket's buffer and loses a route change. They skip, and say so in the test output, where unprivileged namespaces are not permitted, except under CI, where they fail; CI's Linux test jobs permit them.

By hand, on 2026-12-27, against NetworkManager 1.58.1-4.fc45 on Fedora 45 (kernel 7.3.10, a virtual machine), at f0bbaad. NetworkManager ran on a `dbus-daemon` 1.16.6 of its own, in user, network, mount and PID namespaces with empty `/run`, `/etc/NetworkManager` and `/var/lib/NetworkManager` and a read-only sysfs, and activated a connection with a static IPv4 address and gateway on a veth link. One process, started before NetworkManager, printed `Client::watch_network_facts` throughout:

| Step | NetworkManager's `Metered` | `metering()` |
|---|---|---|
| NetworkManager not running | None | `Unknown` |
| `NetworkManager --no-daemon`, then `nmcli connection up uplink` | 4 (guess no) | `Unmetered` |
| `nmcli connection modify uplink connection.metered yes` | 1 | `Metered` |
| The same with `no` | 2 | `Unmetered` |
| The same with `unknown` | 4 | `Unmetered`, no change published |
| Set to `yes`, then `SIGTERM` to NetworkManager | None | `Unknown` |
| NetworkManager started again | 1 | `Metered` |
| Set to `no`, then `SIGTERM` | None | `Unknown` |
| NetworkManager started again | 2 | `Unmetered` |
| `SIGKILL` | None | `Unknown` |
| NetworkManager started again | 2 | `Unmetered` |

Each stop and start was published within 0.1 s of the process exiting or the bus name being owned. The route stayed in the kernel while NetworkManager was down, and the network identity did not change. `connection.metered` took effect on `modify` alone; `nmcli device reapply uplink` after it changed nothing. `verify metering`, in a process started while NetworkManager ran, passed with `Unmetered, then Metered`. NetworkManager was signalled directly, with the signal its systemd unit stops it with; `systemctl` was not used.

## Windows monitor

### Problem

Windows reports interface and route changes through IP Helper, how much traffic costs through the Network List Manager, and the proxy through WinHTTP, each its own API with its own change signal. The proxy is where reqwest goes wrong on Windows: it reads the system proxy once, when the client is built ([reqwest#2674](https://github.com/seanmonstar/reqwest/issues/2674)), and does not evaluate PAC scripts at all ([reqwest#2715](https://github.com/seanmonstar/reqwest/issues/2715)).

### Constraints

- One implementation on Windows (Principle 2); scope names `NotifyIpInterfaceChange`, `NotifyRouteChange2`, `INetworkCostManager`, WinHTTP's proxy with PAC and WPAD, and rustls with the platform verifier (`docs/scope.md`, "Platform integration").
- The same identity and facts as on Linux, so the monitor's decision procedure and the pool see one model.
- The cost is `Unknown` where the cost manager cannot be read; the proxy is re-read when it may have changed, not once.
- Callbacks arrive on system thread-pool threads; the monitor reads on its own thread.

### Alternatives

For the route to the internet:
1. `GetBestRoute2` to a public address per IP version, as Linux asks the kernel.
2. The lowest-metric default route from `GetIpForwardTable2`.

For the bindings:
1. The `windows` crate, which wraps COM interfaces and implements COM event sinks.
2. `windows-sys`, already in the graph through tokio and rustls-platform-verifier, which has no COM support, so `INetworkCostManager` would be called through a hand-written vtable.

For a change of proxy settings that is not a network change:
1. A registry change notification on the current user's `Internet Settings` key, which WinHTTP reads the settings from.
2. `WinHttpRegisterProxyChangeNotification`, which exists only from Windows 11 and Server 2022.
3. Re-read only on a network signal.

### Choice

Option 1 in each. Every IP Helper notification is a signal; the monitor's comparison absorbs those that change nothing. A reading asks `GetBestRoute2` for the route to `8.8.8.8` and to `2001:4860:4860::8888`; any failure is no route for that version. The network key is Linux's ("Network identity"): interface index, next hop and source address of the IPv4 route, or of the IPv6 route where there is no IPv4 one, an IPv6 source by its /64. The interface kind comes from `GetIfEntry2`: `IF_TYPE_IEEE80211` or the native 802.11 medium is Wi-Fi, `IF_TYPE_WWANPP`, `IF_TYPE_WWANPP2` or the wireless WAN medium is cellular, `IF_TYPE_ETHERNET_CSMACD` backed by hardware is Ethernet, and anything else (loopback, tunnels, VPN adapters, Hyper-V's virtual switch) is other.

The monitor's thread joins the multithreaded COM apartment and opens `INetworkCostManager`; a reading calls `GetCost` for the machine's connections, and the `CostChanged` and `DataPlanStatusChanged` events are signals. `NLM_CONNECTION_COST_UNRESTRICTED` is unmetered and `FIXED` or `VARIABLE` metered; over the data limit or roaming the constraint is `Constrained`, and any other known cost `Unconstrained`; a cost with no level, or one that cannot be read, is `Unknown` for both. Approaching the data limit and congestion change neither fact. The Network List Manager is a service, and once it has restarted, every call on an object it handed out fails. A reading that fails therefore opens a new `INetworkCostManager`, subscribes to it and reads again; one that finds the service still down leaves both facts `Unknown`, and the next reading tries again.

The proxy fact is read on every reading from `WinHttpGetIEProxyConfigForCurrentUser`: automatic detection or a PAC URL is `Automatic`, otherwise a proxy server is `Manual`, otherwise `Direct`; where the user has no settings (a service account), `WinHttpGetDefaultProxyConfiguration`, the machine's WinHTTP proxy, decides between `Manual` and `Direct`. A change under `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` is a signal: the notification is thread-agnostic and re-armed in its wait callback before the monitor is woken, so a change made between two notifications is still read.

An internal resolver evaluates the automatic configuration per URL with `WinHttpGetProxyForUrl` (WPAD by DHCP and DNS, then the PAC URL, each a call of its own so that the failure of one is known apart from the other's answer), and returns the ordered hops the script chose; discovery that finds no script returns none, and the caller falls back to the fixed proxy or goes direct, as WinHTTP and the browsers do. When it is asked on a network other than the last, it calls `WinHttpResetAutoProxy` so the session and the WinHTTP service discard the script and discovery they cached, and the proxy is re-read per network rather than once. A lookup that the network changed under may put the old script back in the cache, so the next request resets it again. Many requests share the WinHTTP session at once: a lock covers the memory of which sources failed on this network, and the reset, but never a lookup. How long a failure is remembered is in [proxy.md](proxy.md), "Platform proxy". It never offers the user's default credentials to the server the script is fetched from (`fAutoLogonIfChallenged` is off): WPAD lets whoever answers discovery on the local network name that server, so a script behind Windows authentication fails to resolve instead. Its caller is the platform proxy path ([proxy.md](proxy.md), "Platform proxy"), which also owns a fixed proxy's bypass list.

rustls-platform-verifier verifies through CryptoAPI on Windows and needs no initialisation, so the platform reports its verifier available, as on Linux.

### Rationale

`GetBestRoute2` applies the route table, interface metrics and the source address selection a connection gets, which a table scan (option 2) re-implements and gets wrong for VPNs that install more specific routes. The `windows` crate's COM support is what makes the cost manager's event sink a struct with two methods; with `windows-sys` it would be a hand-built vtable and reference count, the kind of `unsafe` the crate exists to remove. Both crates share `windows-link`, and the minimal client links the monitor, so the size budget on the Windows targets holds its cost (ADR 0001).

A proxy that changes without a network change is the case reqwest#2674 reports; re-reading only on network signals (option 3) would miss it. `WinHttpRegisterProxyChangeNotification` (option 2) would leave Windows 10 without one. The registry key is where WinHTTP and WinINet read the user's settings from, and the watch is noisy (other Internet Settings change under it), which costs a reading that compares equal and publishes nothing.

Over the data limit and roaming map to `Constrained` because Microsoft's guidance for those costs is that apps transfer only what the user asks for, the meaning `Constrained` has on every platform. A cost with flags but no level contradicts itself and is reported `Unknown`.

A restart of the Network List Manager sends no signal, so it is found at the next reading, which any route, interface or proxy change brings. A cost that changes between the two is missed until then. A timer would close that gap by waking every process on Windows for a service that hardly ever restarts.

Coverage gaps, tracked in #218: the hosted runners have one virtual wired adapter, an unrestricted cost and no proxy, so the interface kinds and the cost mapping are tested on fixtures, WPAD discovery and a reset on a real network change are not exercised, opening the cost manager again is tested on a stand-in rather than by restarting the service, and the settings watch is tested on a key the test owns rather than through Settings. The commands that close them on a laptop are in [verify.md](verify.md), "Windows session"; none has been run on one yet.

### Validated by

On the Windows CI runners (x86_64 and aarch64): `platform::windows::tests::the_host_network_is_named_exactly_when_a_route_exists` (IPv4 routed, a network named, the same one on a second reading, the cost manager open, or the cost `Unknown` where the edition provides no Network List Manager cost interface, failing with `REGDB_E_CLASSNOTREG` or `E_NOINTERFACE` as the hosted Windows Server 2025 runner does), `loopback_routes_through_loopback`, `the_platform_verifier_rejects_an_untrusted_certificate`; `platform::windows::change::tests::both_notifications_register_and_cancel`; `platform::windows::cost::tests::the_host_cost_opens_subscribes_and_reads` and `the_host_cost_opens_twice_on_one_thread`; `platform::windows::proxy::tests::a_pac_script_picks_the_hops_per_url` (WinHTTP fetches a PAC script from a loopback server and runs it per URL, then again after a network change), `a_change_under_the_watched_key_wakes_the_watch` (twice, so the re-arm holds), `a_pac_script_that_cannot_be_fetched_is_a_failed_source` and `the_host_configuration_reads`. On fixtures: `interfaces_are_classified_by_type_medium_and_hardware`, `cost_levels_and_flags_map_as_documented`, `a_manager_that_fails_is_opened_again`, `user_settings_map_to_the_configuration_they_describe`, `a_user_without_settings_falls_back_to_the_machine`, `proxy_lists_parse_in_order`, `no_automatic_configuration_gives_no_hops`, `parallel_requests_do_not_wait_for_each_others_lookup`, `a_failed_source_is_not_asked_again_until_the_network_changes`, `a_script_that_fails_for_one_url_is_asked_about_the_next`, `a_remembered_failure_expires_and_an_answer_clears_it`, `a_lookup_that_outlives_its_network_only_resets_the_cache_again`, `only_a_failure_of_the_script_itself_is_about_one_url`, `a_rotated_ipv6_temporary_address_keeps_the_network`, `a_new_ipv4_address_or_gateway_is_a_new_network`, `ipv6_names_the_network_only_where_ipv4_has_no_route`. `crates/euripos/tests/network_facts.rs` reads known IPv4 availability through the public API on Windows.

## Apple monitor

### Problem

On macOS and iOS the system decides which path a new connection takes, and Network.framework's path monitor reports that path: its interfaces, its gateways, and whether it is expensive, constrained (Low Data Mode) or ultra-constrained. Routes are not the model there: the system may bring an interface up on demand (VPN On Demand), and iOS exposes no routing table to an app.

### Constraints

- One implementation on Apple (Principle 2); scope names `nw_path_monitor` for expensive, constrained and ultra-constrained.
- The same identity and facts as on Linux and Windows.
- Ultra-constrained exists from macOS and iOS 26; the library must still load on earlier releases.
- The bindings are the ones [ADR 0003](../adr/0003-apple-network-framework.md) chose.

### Alternatives

For the identity:
1. The path's first interface (the one traffic leaves through), the addresses of its gateways (`nw_path_enumerate_gateways`), and the interface's own addresses (`getifaddrs`).
2. The first interface alone.
3. A routing-table read through `sysctl` (`NET_RT_DUMP`), as on the other platforms.
4. The first interface and its gateways, without its own addresses.

For which of the interface's own addresses count:
1. The IPv4 ones, or the /64 prefixes of the IPv6 ones where it has no IPv4 one.
2. The IPv4 ones and the IPv6 prefixes together.
3. The IPv4 ones, or one IPv6 prefix, such as the lowest.

For which of the path's gateways count:
1. The IPv4 ones, or the IPv6 ones where it has no IPv4 one.
2. Those of both versions together.

For ultra-constrained:
1. Look `nw_path_is_ultra_constrained` up at run time, and report constrained or not from `nw_path_is_constrained` where it is absent.
2. Link it weakly through the SDK.

### Choice

Option 1 in each. The monitor starts on the monitor's thread and delivers each path on the platform's serial dispatch queue; the handler copies what it needs out of the path and wakes the source, so no Network.framework object outlives the callback. Opening the source waits up to 250 ms for the first path, so the first reading names the network, as on Linux. A path that is not satisfied (unsatisfied, or satisfiable only once something such as VPN On Demand brings an interface up) names no network, and its interface, metering and constraint are `Unknown`. A satisfied path's identity is its first interface's index, its gateways' addresses and the interface's own addresses, each sorted. The gateways are the IPv4 ones, or, where there are none, the IPv6 ones; an IPv6 gateway's link-local address counts. The own addresses are the IPv4 ones whole, or, where there are none, the /64 prefixes of the IPv6 ones. Link-local own addresses do not count, and neither does any address in 192.0.0.0/29, an own one or a gateway's, which the system uses for 464XLAT on an IPv6-only network. The own addresses are read each time the monitor takes a reading, not in the handler; a read that fails keeps the last ones, and an interface that no longer exists has none. The interface kind is the first interface's type (Wi-Fi, cellular, wired as Ethernet, anything else, such as a VPN's `utun`, as other); expensive is metered and not expensive unmetered; ultra-constrained, then constrained, then neither. `ipv4()` and `ipv6()` are the path's `has_ipv4` and `has_ipv6` in every status, except that a satisfied path reporting neither (as the iOS simulator's does) leaves both `Unknown`: a satisfied path routes traffic, so it has not said which version does. The proxy fact is `Unknown`: the path does not carry it.

### Rationale

The path is what the system will use for the next connection, so reading it, rather than routes (option 3), agrees with what `nw_connection` does by construction, and works on iOS, where the routing table is not available to apps. The interface alone (option 2) would keep one identity across every Wi-Fi network joined through `en0`, which is exactly the switch the pool must see. Gateways alone (option 4) would keep one identity for a laptop that sleeps at home and wakes in a café where both routers are `192.168.1.1`. The path does not report the source address the other platforms key on, so the interface's own addresses stand in for it. Two networks alike in interface, IPv4 gateways and leased IPv4 address share an identity, as on Linux.

IPv6 addresses count only where there is no IPv4 one for the reason in "Network identity": IPv6 that arrives late or is renumbered beside IPv4 is the same network, and counting both (option 2) would evict healthy connections. They count by prefix so that a rotated temporary address does not read as a new network. A link-local address, or the 464XLAT one, is not given out by the network, so it cannot name it; the 464XLAT one would otherwise hide the IPv6 prefixes on every IPv6-only network.

The gateways follow the same rule for the same reason: a router advertisement that lands after DHCPv4, or expires, adds or removes an IPv6 gateway on one network, and counting both versions (option 2) made each a new network. The costs are the ones "Network identity" accepts: an IPv4 gateway that arrives or goes beside IPv6 changes the identity, and two networks alike in IPv4 but with different IPv6 routers share one. A router's link-local address is assigned by the router, not made up by this host, and is usually the only one it advertises, so it counts where the host's own does not. Whether the system lists a gateway in the 464XLAT range has not been observed; leaving one out keeps it from hiding the IPv6 gateways.

Every IPv6 prefix counts, which has a cost: on a network with no IPv4, a second prefix that arrives late or expires, such as a unique local one beside a global one, reads as a new network, and the pool (#6) would evict healthy connections. Linux and Windows avoid most of this by keying on the one source address the route selects, which the path does not report. Choosing one prefix by a rule over the addresses (option 3) moves the cost rather than removing it: a prefix that arrives late and wins the rule still changes the identity, and a move between networks that differ only in a prefix that loses goes unseen.

The addresses are read with each reading because the monitor confirms a new network with a second reading 500 ms after the first, which then sees an address that was assigned after the path changed. `getifaddrs` sends no signal of its own: an address that changes with no new path is seen at the next reading.

Expensive is the system's own judgement of cost (cellular, and a Wi-Fi network that is a personal hotspot), the meaning `Metered` has on every platform. A path that is not satisfied says nothing about the network it would use, so its flags are `Unknown` rather than a likely value (Principle 4). Looking ultra-constrained up at run time (option 1) keeps the minimum releases where they are; a weak link (option 2) needs an SDK that declares the symbol on every build host, and the hosted runners' Xcode may predate it. A system without the function has no ultra-constrained mode, so constrained or not is then the whole answer.

The path carries no proxy configuration. The system's proxy settings are a CFNetwork dictionary with no change signal on the path; the platform proxy path reads them for each request ([proxy.md](proxy.md), "Platform proxy"), and the fact stays `Unknown`, as a value read at the last path change could be stale.

The calls are made from tokio's threads, which have no autorelease pool. Apple asks for a pool on a thread that [makes Cocoa calls](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/MemoryMgmt/Articles/mmAutoreleasePools.html), and these are C interfaces: every object they return is the caller's to release (`NW_RETURNS_RETAINED` in Network.framework's headers, Core Foundation's create rule for CFNetwork's `Copy` and `Execute` functions), and `platform::apple` releases each one on drop. An object borrowed for a callback is on the dispatch queue's thread, whose pools libdispatch keeps. Whether the frameworks autorelease objects of their own inside a call is undocumented. Such an object stays until its thread ends, which for a runtime's worker may be the life of the process, so the macOS job looks for one: it runs this module's tests again in a process with `OBJC_DEBUG_MISSING_POOLS=YES`, in which the Objective-C runtime reports each object autoreleased on a thread with no pool, and fails on any report. The tests run on threads with no pool, as tokio's have none; a control that autoreleases objects on such a thread must be reported, or the check fails too.

The counts so far. The job runs the check for each of three feature sets; the first two runs failed at the first set, and the third passed all of them:

| Pools | Reported | macOS | Run |
|---|---|---|---|
| None | 4 | 15.8.3 | [first](https://github.com/getkono/euripos/actions/runs/52452298373/job/162261113212) |
| Around reading the proxy settings, and around reading a connection's address | 3 | 15.8.3 | [second](https://github.com/getkono/euripos/actions/runs/52456351005/job/162301334344) |
| Around reading the proxy settings, and around opening a connection | 0, in each feature set | 15.8.3 | [third](https://github.com/getkono/euripos/actions/runs/52467786854/job/162311889908) |

What the first two runs reported:

| Call | Reported | What that shows |
|---|---|---|
| Reading the system proxy settings | In the first run, `_NSSwiftProcessInfo`, `Swift.__SwiftDeferredNSArray` and `__NSCFCharacterSet`, at a process's first reading. In the second, nothing | The pool holds them. In the first run's other process, over 200 readings had no report, so it is probably not a leak for each request, but why that process's first reading had none either is not known |
| A test that connects to `127.0.0.1`, reads the address the connection sends to twice, and drops it | One `__NSCFString` each time the test ran: once in the first run, three times in the second, on the calling thread where the log names it | Something the test calls outside the reading of the address leaves it, because a pool around that reading did not hold it |

The string is left by opening a connection to an IP address. The job also opens a connection to an address and one to a name with no pool, one step at a time, and prints what each leaves on lines that start `opened with no pool`. In the third run, one `__NSCFString` was reported in each feature set, between the line for opening the connection to an address and the line for dropping it. The runtime reports an object only at the thread's next autorelease or pool (below), and a pool is pushed before each line, so what a step leaves is reported before the next step's line: the string is from opening, not from making the endpoint before it. Which of the calls that opening makes leaves it is not known. No report followed any step for the name. So without a pool, a request that opens a connection to an address leaves a string on a worker's thread, and one that opens a connection to a name was not seen to.

So `platform::apple` reads the proxy settings and opens a connection inside an autorelease pool (`with_autorelease_pool`), which is popped on the same thread when they return or panic. The pool wraps a closure, so it cannot be held across an `.await`: the wait for the connection comes after it. Only what euripos owns leaves it: the routes are Rust strings, a PAC script that did not answer is retained before it is kept, and the connection is one a create function returned. The pool around the settings spans the whole lookup, because a proxy list's entries are borrowed from objects the framework made, and the one around opening spans every call it makes, because which of them leaves the string is not known. Reading the address has no pool: in the third run, two readings in a row with none left nothing. The other calls have none because none was reported for them: a connection's exchange and its transfer reports, a DNS query and the path monitor. Nor was one for a PAC script, which runs inside the settings' pool.

What a count of zero proves is limited by how the runtime reports. On arm64 it sets aside the object a thread autoreleased last, in case the caller claims it, and reports it only at that thread's next autorelease or pool; a thread that ends first releases it unreported ([`prepareOptimizedReturn`](https://github.com/apple-oss-distributions/objc4/blob/objc4-940.4/runtime/objc-object.h) in objc4 940.4). So the check also makes one exchange over a connection, a reading of its round-trip time in steps (connecting to an address, reading the address, collecting a report, dropping the connection), one DNS query, one path reading, one PAC fetch and one reading of the proxy settings, each twice on a new thread. It pushes a pool before each of these and at the end, and names the call in the log first, so that a report follows the call that left the object. For those, zero means that the calling thread was left no autoreleased object. For the module's other tests it means at most one for each thread, which that thread's next autorelease or its end releases. Zero says nothing of calls no test makes, such as those on a cellular path, of an object autoreleased into a pool that a framework keeps itself, or of iOS, and it holds for the macOS release of the runner only.

Coverage gaps: the hosted macOS runner and the iOS simulator have one wired or virtual network, no cellular path, no Low Data Mode and no VPN, so the interface kinds, the expensive and constrained mapping and a change of network are tested on fixtures; ultra-constrained is untested on a system that has it. A new address on a real interface is not exercised either: the tests read the loopback interface's addresses, and the identity is tested on fixtures. The simulator's path reports no IP version, so the IPv4 and IPv6 mapping of a device's path is tested on fixtures only. The device lab (#10) measures a real handover.

### Validated by

On the macOS job and the iOS simulator job: `platform::apple::path::tests::the_host_network_is_named_and_its_flags_known` (a satisfied path names a network, the same on a second reading, with IPv4 available and the interface's addresses read on macOS, and IPv4 not reported unavailable on the simulator); on fixtures, `a_satisfied_path_reports_its_interface_flags_and_ip_versions`, `a_satisfied_path_with_no_ip_version_leaves_both_unknown`, `ultra_constrained_is_reported_where_the_system_has_it`, `an_unsatisfied_path_names_no_network_and_no_flags`, `the_network_is_the_interface_and_its_gateways`, `an_ipv6_gateway_beside_an_ipv4_one_does_not_change_the_network`, `ipv6_gateways_name_the_network_where_there_is_no_ipv4_one`, `a_new_ipv4_address_behind_the_same_gateway_is_a_new_network`, `ipv6_beside_an_ipv4_address_does_not_change_the_network`, `ipv6_names_the_network_by_prefix_where_there_is_no_ipv4_address`, `an_interface_reports_its_own_addresses` (loopback), `only_a_missing_interface_has_no_addresses`, `socket_addresses_parse_by_family`. `crates/euripos/tests/network_facts.rs` reads known IPv4 availability through the public API on macOS, and on the iOS simulator that IPv4 is not reported unavailable. On the macOS job, `platform::apple::tests::pools::no_framework_call_needs_an_autorelease_pool` checks for objects autoreleased with no pool.

On a physical iPhone or Mac, nothing has been run yet. #232 holds the command for each check below, and its result goes here with the OS version, the device and the revision its report names. CI's `verify-apple` job runs the same app on a hosted Mac and a simulator; it is not a device result.

| Check | What has run without a device | iPhone | Mac |
|---|---|---|---|
| A request sent after a move from Wi-Fi to cellular succeeds without waiting for a timeout | A change of network in a Linux network namespace ("Connections across a network change", above) | Not run | Not run |
| Metering and Low Data Mode are reported | The mapping, on fixtures | Not run | Not run |
| A request succeeds after a return from the background, or from sleep | The app stopped with `SIGSTOP` for 8 s, which closes no socket; on a simulator, also another app in front for 8 s, with the client suspended and resumed by the app's events | Not run | Not run |
| A Wi-Fi network's proxy and PAC script are followed | A proxy and a PAC script set on the hosted Mac's own network, which is not Wi-Fi | Not run | Not run |
| A VPN with split DNS works | Nothing | Not run | Not run |
