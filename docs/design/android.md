# Android

The Android integration: how euripos reaches the JVM it runs in, the monitor that follows the default network, sockets bound to that network, its proxy, the platform verifier's initialisation, the end of Doze, and the calls an app makes when it leaves and returns to the foreground. The facts it reports are the model of [network-context.md](network-context.md); the API floor is API 29.

## Embedding

### Problem

Everything Android reports about the network, and the trust store rustls-platform-verifier checks certificates against, is reached through Java. Native code can call Java only with the process's `JavaVM` and the application's `Context`, which an app holds and a library does not. reqwest leaves this to an undocumented initialisation call ([reqwest#2966](https://github.com/seanmonstar/reqwest/issues/2966)); scope ("Why not reqwest") asks for no platform-specific call in the public API.

### Constraints

- No `cfg` and no Android type on a public item (Principle 1).
- Scope names `ndk-context` as where the JVM comes from ("Platform integration").
- Callbacks need a Java class: `ConnectivityManager.NetworkCallback` is an abstract class, which JNI cannot subclass and `java.lang.reflect.Proxy` cannot implement.
- API 29 is the floor: per-network DNS (#14, `android_res_nquery`) and `onBlockedStatusChanged` need it.

### Alternatives

For the JVM and `Context`:
1. `ndk-context`, which `android-activity` and other app glue initialise, and an app embedding Rust through its own JNI initialises with one call.
2. A public `euripos::android::init(env, context)`.
3. `JNI_GetCreatedJavaVMs` and `ActivityThread.currentApplication()` by reflection.

For the callback's Java:
1. A dex compiled from Java in this repository, embedded in the library and loaded with an `InMemoryDexClassLoader` (API 26).
2. An Android library (AAR) the app adds to its Gradle build.
3. Compile the Java in `build.rs`.
4. Poll `ConnectivityManager` from native code instead of registering a callback.

### Choice

Option 1 in each. The JVM and `Context` are read from `ndk-context` on first use: by the first request, `Client::network_facts` or `Client::watch_network_facts`, which starts the monitor, and by the first `https` request, which initialises the verifier. `ndk-context` panics when asked before the app initialised it, and has no way to ask without; the panic is caught, so an app that never initialises it gets `Unknown` facts and an `ErrorKind::Tls` error. Built with `panic = "abort"`, the same app aborts with `android context was not initialized`. The answer is kept for the process's life, a missing JVM included: an app that initialises `ndk-context` only after that keeps `Unknown` facts, unbound sockets and `ErrorKind::Tls` until it restarts.

`NetworkMonitor.java` beside the platform module is compiled by `mise run android:dex` into `monitor.dex` (about 7 KB), which the library includes. The monitor loads it with an `InMemoryDexClassLoader` whose parent is the app's class loader, binds the class's one native method with `RegisterNatives`, and calls its `start`. The build pins the JDK, the SDK platform and the build-tools, and is reproducible; CI's `android` job rebuilds the dex and fails when the committed one differs from it.

What the embedding app provides:
- `ndk_context::initialize_android_context(vm, context)` before the first request, `network_facts` or `watch_network_facts` call, with the process's `JavaVM` and a global reference to its `Context`. Apps built on `android-activity` already have it.
- `android.permission.INTERNET` and `android.permission.ACCESS_NETWORK_STATE` in its manifest. Without the second the monitor does not start and the facts are `Unknown`; a later Data Saver or proxy broadcast can also crash the app, from its first request on (#135).
- rustls-platform-verifier's Kotlin component in its Gradle build, as [that crate's Android section](https://github.com/rustls/rustls-platform-verifier#android) describes. Without it, certificate verification fails as `ErrorKind::Tls`.
- A keep rule for that component, where R8 shrinks the app, as a release build usually does. euripos calls it over JNI, which R8 does not see, and the component's package carries no rule of its own. Without the rule R8 removes it, and every `https` request of the release build fails as `ErrorKind::Tls` while a debug build works:

  ```text
  -keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
  ```

  euripos's own Java needs no rule: it is in the library, where R8 does not look, and calls only the platform.

`apps/android` is an app that does all of this.

### Rationale

`ndk-context` is the convention Rust on Android already shares, so an app that uses another crate needing the JVM initialises it once for both, and the public API stays the same on every platform (option 2 would put an Android-only function on it). Reflection on `ActivityThread` (option 3) is hidden API that newer releases restrict.

The JVM is looked for once because looking raises `ndk-context`'s panic, and a caught panic still runs the process's panic hook: asking again on every call would hand a crash reporter that installs one a panic per request until the app initialises `ndk-context`. Initialising it before first use is the contract `android-activity` and rustls-platform-verifier already set.

The embedded dex (option 1) is the only way that needs nothing from the app's build: an AAR (option 2) is a second artifact to version alongside the crate, and `build.rs` (option 3) would need a JDK and the Android SDK on every machine that builds an app, not only on the one that changes the Java. Committing the dex costs a binary file in review, which the reproducibility check in CI answers. Polling (option 4) wakes the process periodically, which scope rules out on metered and constrained paths, and still misses changes between polls.

The rustls-platform-verifier component remains the app's: it is that crate's Kotlin, versioned with it, and folding it into this dex would fork it.

### Validated by

`platform::android::tests::without_an_android_context_nothing_is_observed_or_verified` on the emulator, where the test binaries run outside any app; the `android` CI job's dex check. Inside an app, as a debug build and minified by R8 with the keep rule above, on API 29 and the newest level: the `verify-android` CI job ([verify.md](verify.md), "Android app"), whose `late-context` scenario covers the app that initialises `ndk-context` too late. Without the keep rule its `trusted-certificate` check fails, seen by hand on API 29.

An app without `ACCESS_NETWORK_STATE` does not get `Unknown` facts yet: a broadcast crashes it (#135). `mise run verify:android --restricted` shows it.

## Android monitor

### Problem

The monitor ([network-context.md](network-context.md), "Change monitor") needs readings of the network traffic leaves through and a signal when it may have changed. On Android an app cannot read routes or interfaces itself: netlink route sockets are closed to apps targeting Android 11 and later, and the system decides which network an app's traffic uses.

### Constraints

- One implementation on Android (Principle 2); scope names `ConnectivityManager.NetworkCallback` over JNI with `NOT_METERED` and `TEMPORARILY_NOT_METERED`.
- The same identity and facts as on the other platforms, every fact `Unknown` until the platform reports it (Principle 4).
- Callbacks arrive on the platform's connectivity thread, broadcasts on the main thread; the monitor reads on its own.

### Alternatives

For which network:
1. `registerDefaultNetworkCallback`: the network the app's traffic uses, VPN included.
2. `registerNetworkCallback` for every network with `NET_CAPABILITY_INTERNET`, choosing among them.

For what crosses JNI:
1. The Java side flattens each callback into primitives (a handle, a transport bitmask, flag bits, the proxy's strings) and calls one native method; the mapping to facts is Rust.
2. The Java side passes the `Network`, `NetworkCapabilities` and `LinkProperties` objects, and Rust calls their getters.

For the identity:
1. `Network.getNetworkHandle()`.
2. The interface and gateway from `LinkProperties`, as the route key is on Linux.

For the constraint:
1. Data Saver: `getRestrictBackgroundStatus()` `ENABLED` on a metered network is `Constrained`.
2. `Unknown` always.

For ultra-constrained:
1. A network without `NET_CAPABILITY_NOT_BANDWIDTH_CONSTRAINED` from API 36, and before it one with `TRANSPORT_SATELLITE` and without that capability.
2. A network with `TRANSPORT_SATELLITE`.
3. A network without the capability, on every release.

For the IP versions:
1. The default network's routes: a version is available where they reach all of its internet, unavailable where the platform says it is, and `Unknown` where traffic may leave by a route the platform does not show.
2. A `/0` route or nothing.
3. Any route of the version beyond the network's own addresses.
4. A UDP socket connected to a public address, which sends nothing and fails where the kernel has no route.

### Choice

Option 1 in each. The callback keeps the default network's last `NetworkCapabilities`, `LinkProperties` and blocked status, forgets them when another network becomes the default or the network is lost, and reports after every callback; a receiver for `ACTION_RESTRICT_BACKGROUND_CHANGED` and `PROXY_CHANGE_ACTION` reports too, as Data Saver and a global proxy change without a callback. Each report replaces the last one and wakes the monitor. Opening the source waits up to 250 ms for the first report, as on Linux.

From a report:
- `network()`: the handle, hashed; `None` with no default network.
- `interface()`: a VPN is `Other`, as a tunnel is on Linux and Windows; otherwise `TRANSPORT_WIFI` is Wi-Fi, `TRANSPORT_CELLULAR` cellular, `TRANSPORT_ETHERNET` Ethernet, any other transport `Other`.
- `metering()`: `NOT_METERED` is unmetered, `TEMPORARILY_NOT_METERED` (API 30) temporarily unmetered, and neither metered, as `isActiveNetworkMetered` reads it.
- `constraint()`: `UltraConstrained` where the network is bandwidth-constrained, as above, whatever Data Saver and the metering say; otherwise `Constrained` where Data Saver is on for the app and the network is metered; `Unknown` while the metering or the Data Saver status is unknown; `Unconstrained` otherwise.
- `ipv4()` and `ipv6()`: `Available` where the routes of `LinkProperties` together reach every IPv4 address, or all of `2000::/3`, as one default route does and as `0.0.0.0/1` with `128.0.0.0/1` do. What a VPN excludes from those routes (`excludeRoute`, API 33) is not subtracted. Otherwise `Unavailable`, except where the platform does not say:
  - On a VPN, `Unknown`, unless the VPN has an unreachable default route of that version, which the system adds for one the VPN neither uses nor allows. From API 33 only a route of type `RTN_UNREACHABLE` counts as one: a VPN that excludes `::/0` has a `/0` route that passes the version to the network under it.
  - `ipv4()` on a network that reaches IPv6 and has a NAT64 prefix, `Unknown`: 464XLAT may carry IPv4 over it. API 29 does not tell the prefix, so there it is `Unknown` on every network that reaches only IPv6.
- `proxy()`: as "Proxy" below.

Until the capabilities or the link properties arrive, the facts they give are `Unknown`, and so is a version the routes do not reach while the capabilities have not said whether the network is a VPN; with no default network, both IP versions are `Unavailable` and the rest `Unknown`.

### Rationale

The default network is the one sockets use unless bound, so it is the one the pool's connections are on; choosing among all networks (option 2) re-implements the system's ranking and would disagree with it. Flattening in Java (option 1) keeps JNI to one call per change with primitive arguments and keeps the mapping in Rust, where it is tested without a JVM; option 2 would make the monitor's thread call back into Java on every reading.

The network handle names exactly one network for as long as it exists and a new one when the system brings a network up again, which is what the pool keys on; it carries no address or SSID. A route key (option 2) would merge two networks that hand out the same gateway, which the handle tells apart.

Data Saver is the Android form of the user asking apps to limit their traffic, which is what `Constrained` means on every platform, and it applies only to metered networks. Reporting `Unknown` (option 2) would discard a fact the platform states.

A bandwidth-constrained network is one that, in the platform's words, cannot support high-bandwidth transfers and whose use the system may block, which is what `UltraConstrained` means. The platform says so by leaving a capability out, so its absence can be read only where the release knows it: API 36 added the constant, and AOSP gives the capability to every network by default from API 35. Reading its absence everywhere (option 3) would report every network on API 29 to 34 as ultra-constrained. The transport alone (option 2) is wrong for a satellite network that is not constrained, but it is the only sign before API 36, unless an update of the connectivity module brought the capability, which then wins. A request for a network asks for the capability by default, so an app that has not opted in is not given such a network.

Traffic that matches none of a VPN's routes goes to the network the VPN runs over, for a socket bound to the VPN too, and the callback describes only the VPN. A `/0` route or nothing (option 2) therefore called both versions unavailable behind a split-tunnel VPN while both worked (#136). Counting any route (option 3) would call IPv4 available behind a VPN that routes only a company's prefix, over a network that may have no IPv4. `2000::/3` is all of IPv6 that is given out for the internet, and VPNs route it in place of `::/0`. A VPN that routes everything but the private ranges, as a list of prefixes, is `Unknown`: the rest is still not in its routes. One that routes the whole version and excludes some of it is `Available`, whatever it excludes: it does route that version to the internet, and what is excluded is usually a private range or the VPN's own server. Subtracting it would call IPv4 `Unknown` for one excluded server address, or need a list of which exclusions are too small to matter. So `0.0.0.0/0` without `128.0.0.0/1` is `Available` where `0.0.0.0/1` alone is `Unknown`, though they route the same addresses. A probe (option 4) would find the kernel's answer, but only at the moment it runs: nothing tells the app when the routes under the VPN change. The network 464XLAT adds is a link stacked on the one the callback describes, and no public method lists it.

Coverage gap: 464XLAT has not been seen on a device; it takes a phone on a carrier that uses it (#273). The Java that reads the routes has no automated test behind a VPN: its results there were checked by hand, as below (#274).

Coverage gap: no network without the capability, nor a satellite one, has been seen on a device (#257).

### Validated by

On the emulator: `platform::android::tests::no_default_network_routes_nothing_and_names_nothing`, `a_network_is_named_by_its_handle`, `facts_not_yet_reported_are_unknown`, `transports_map_to_interface_kinds`, `capabilities_map_to_metering`, `data_saver_constrains_metered_networks_only`, `a_satellite_or_bandwidth_constrained_network_is_ultra_constrained`, `default_routes_map_to_ip_availability`, `a_version_a_vpn_routes_in_part_or_not_at_all_is_unknown`, `ipv4_is_unknown_where_464xlat_may_carry_it`, `the_end_of_a_block_on_the_same_network_counts_as_a_resume`, `the_proxy_fact_follows_the_reported_settings`. Reports from a real callback, on the emulator: the `verify-android` CI job's `facts`, `metering`, `network-change` and `proxy` scenarios. On a phone: #55. Behind a `VpnService`, by hand on the emulator with a throwaway app, on API 29 and 37.2, as the `facts` scenario read them:

| The VPN routes | `ipv4()` | `ipv6()` |
|---|---|---|
| `0.0.0.0/1` and `128.0.0.0/1` | `Available` | `Unavailable` |
| `10.200.0.0/16` | `Unknown` | `Unavailable` |
| `10.200.0.0/16`, with `allowFamily(AF_INET6)` | `Unknown` | `Unknown` |
| `10.200.0.0/16`, `2000::/4` and `3000::/4` | `Unknown` | `Available` |
| `0.0.0.0/0` without `192.168.0.0/16`, on API 37.2 | `Available` | `Unavailable` |
| `0.0.0.0/1` without `128.0.0.0/1`, on API 37.2 | `Unknown` | `Unavailable` |
| `0.0.0.0/0` without `128.0.0.0/1`, on API 37.2 | `Available` | `Unavailable` |
| `10.200.0.0/16`, with an IPv6 address and without `::/0` or without `0.0.0.0/0`, on API 37.2 | `Unknown` | `Unknown` |

## Per-network sockets

### Problem

A connection belongs to the network it was made on (scope, "Why not reqwest"). An unbound socket takes whichever network is the default at the moment it connects, which may already differ from the network the client read; reqwest offers no binding at all ([reqwest#2571](https://github.com/seanmonstar/reqwest/issues/2571)).

### Constraints

- Scope names `android_setsocknetwork` on every socket before it connects.
- The other socket platforms connect as before.

### Alternatives

1. Bind each socket to the handle of the network the callback last reported; leave it unbound where none is reported.
2. Bind the process with `bindProcessToNetwork`.
3. Leave sockets unbound.

### Choice

Option 1. The socket connector creates each socket, asks the platform to bind it, then connects; only Android binds. A binding the platform refuses (the network was lost since it was reported) fails that address's attempt, and so the connect as `ErrorKind::Connect` once no address is left. Names are resolved by the system resolver on the process's default network; per-network resolution is #14.

### Rationale

Binding the socket makes the network it uses the one the facts named when it was made, which the pool (#6) keys on. Binding the process (option 2) would change the network every other library in the app uses. A refused binding is reported rather than retried unbound, because an unbound socket would land on a network the client has not yet read. The first request, `Client::network_facts` or `Client::watch_network_facts` starts the monitor. Until its first report nothing is known and sockets go out unbound, so the first connection of a process may be (#135).

### Validated by

On the emulator: `platform::android::tests::sockets_bind_to_a_network_by_handle` (the unspecified handle unbinds, a value that is not a handle and a handle naming no network are refused, the bound socket connects) and `an_unreported_network_leaves_sockets_unbound`; the socket platforms' connect tests on Linux and Windows.

## Proxy

### Problem

The proxy the platform's own HTTP stack uses on a network, including a PAC script, should be the one the client uses (#63), and should be re-read when it changes rather than once ([reqwest#2674](https://github.com/seanmonstar/reqwest/issues/2674)).

### Constraints

- Scope names the `LinkProperties` proxy.
- A PAC script must be honoured; the floor is API 29.

### Alternatives

For the source:
1. `ConnectivityManager.getDefaultProxy()`: a global proxy where a device policy set one, else the default network's `LinkProperties` proxy.
2. `LinkProperties.getHttpProxy()` alone.

For a PAC script:
1. Send requests to the platform's local PAC proxy (`localhost` at the port `ProxyInfo` reports), which runs the script per request.
2. Evaluate the script in process.
3. `PacProxyManager`.

### Choice

Option 1 in each. `proxy()` is `Automatic` with a PAC URL, `Manual` with a fixed host, and `Direct` with neither. An internal resolver gives the hop for a host: with a PAC URL, the local PAC proxy once it reports a port, and direct until then; with a fixed proxy, the proxy unless one of its exclusion patterns (`*` matches any run of characters, ASCII case ignored) matches the whole host. Its caller is the platform proxy path (#63).

### Rationale

`getDefaultProxy()` is what the platform's own Java stack routes through, so the client agrees with the rest of the app, and it honours a global proxy that the network's `LinkProperties` (option 2) do not carry. The platform's local PAC proxy is how Android runs a PAC script for every app; evaluating the script in process (option 2) would add a JavaScript engine, against the size budget, and `PacProxyManager` (option 3) needs API 33.

### Validated by

On the emulator: `platform::android::proxy::tests::settings_map_to_the_configuration_they_describe`, `a_fixed_proxy_carries_every_host_but_its_exclusions`, `a_pac_script_sends_every_host_to_the_local_pac_proxy_once_it_listens`, `an_ipv6_proxy_is_bracketed_and_no_port_is_direct`, `patterns_match_whole_hosts_with_stars_anywhere`. A global proxy, by address and by PAC script, set and removed while an app runs: the `verify-android` CI job's `configured-proxy` and `pac-script`. A proxy set on one Wi-Fi network: #55.

## Platform verifier

### Problem

rustls-platform-verifier on Android verifies through the platform's trust store over JNI, and panics while verifying when it was never given the JVM ([reqwest#2968](https://github.com/seanmonstar/reqwest/issues/2968)). It also takes no extra roots there, as it does on every other platform.

### Constraints

- Scope: rustls with the platform verifier, initialised through `ndk-context`, with no platform call in the public API.

### Alternatives

1. Initialise it on the first `https` request, from the `Context` "Embedding" reads, and report it unavailable where there is none.
2. Initialise it when a `Client` is built.

### Choice

Option 1, once per process, with `rustls_platform_verifier::android::init_with_env`. The `jni` dependency is the major version the verifier takes, so both share the one `JavaVM`.

Roots added with `ClientBuilder::extra_root_certificates` are checked by the client itself, after the platform: a certificate the platform's verifier reports as `UnknownIssuer` is verified by rustls's WebPKI verifier against the added roots alone. Its other errors stand: a server certificate that is expired or not meant for a server, and one its revocation check finds revoked, stay rejected.

`UnknownIssuer` covers more than a missing issuer. The verifier's Kotlin component returns the same status for every `CertificateException` from the trust manager's `checkServerTrusted`, and only logs the reason. So a mismatch with a pin in the app's network security configuration, a Certificate Transparency failure, and any other refusal the trust manager makes do not bind a chain an added root vouches for. They still bind every other chain. An app that needs its pins enforced must not add a root that can issue for the pinned hosts.

The platform still goes first, so without a `Context` or the Kotlin component every `https` request fails, added roots or not. A client built with `ClientBuilder::only_root_certificates` never asks the platform, so it needs neither. The design is in [tls.md](tls.md), "Root certificates".

### Rationale

`Client::new` cannot fail (api.md, "Client and builder"), and an app may build a client before it initialises `ndk-context`; platform work that can fail reports through the first request's error. Reporting the verifier unavailable without a JVM keeps the verifier from panicking.

### Validated by

`platform::android::tests::without_an_android_context_nothing_is_observed_or_verified` and `tls::tests::an_unavailable_platform_verifier_fails_as_tls`. `platform::tests::an_extra_root_is_asked_only_where_the_platform_knows_no_issuer` and `an_extra_root_vouches_only_for_its_own_certificates_and_names` cover the added roots behind a stand-in for the platform's verifier, on every platform, and `an_extra_root_completes_a_handshake_only_with_its_own_key` covers the handshake through it over TLS 1.2 and 1.3. Verification against Android's own trust store: the `verify-android` CI job's `trusted-certificate`, whose authority is one the user added to the device, and `untrusted-certificate`. Still open: #166, for added roots and what the trust manager's refusals do to them.

## Resume after Doze

### Problem

In Doze and App Standby the platform blocks the app's network traffic. Connections pooled before the block may be dead after it (NAT and server idle timeouts run on), and a request sent on one waits for the read-stall timeout before it fails.

### Constraints

- The monitor's events are internal. The pool follows the network (#6), and a caller of `Client::watch_network_facts` sees only facts that differ, so a resume on the same network does not reach it.
- What the pool does on a resume is correctness, on by default and tested deterministically (`docs/scope.md`, Principle 3).
- A request in flight may be on a connection that survived: a short block outlasts few timeouts of a server or a NAT.
- A runtime that is not driven closes nothing, and its connections must not be handed out all the same.

### Alternatives

For the signal:
1. `NetworkCallback.onBlockedStatusChanged` (API 29), whose end on the same network the monitor publishes as `NetworkEvent::Resumed`.
2. The `ACTION_DEVICE_IDLE_MODE_CHANGED` broadcast.

For how the monitor tells a resume:
1. A count of ended blocks, kept by the platform module as each report arrives and read with every reading; a reading whose count differs from the one published last is a resume.
2. A `blocked` state in each reading, compared between two readings.

For the pool's connections on a resume:
1. The pool drops every entry, as `Client::suspend` does.
2. The stay on the network ends, as when the network is left.
3. The pool probes each idle connection before it is used.

For a request that has no connection yet:
1. It starts over.
2. It goes on waiting for the connection it asked for.

### Choice

Option 1 in each. A block ends where a report on the same network clears the blocked status the report before it set, and every report is counted as it arrives. A reading with a new count on the same network is published at once, without the confirmation a new network needs, as any fact on the same network is; readings folded into one change carry the count, so a resume between them is still `Resumed`. The end of a block on another network, or with none, is that network's `Changed`, or `Lost`. The count is internal to the monitor and stays out of `NetworkFacts`, whose `Debug`, `PartialEq` and `Hash` cover only what its getters return.

The pool reads the count from the monitor's last reading (`monitor::Resumes`) each time it looks at its entries: before a connection is handed out, when a request ends, and when the task that closes idle connections wakes, which a resume makes it do. Where the count has moved, it drops every entry first:

| At the resume | What happens |
|---|---|
| Idle connections | They close, and no later request is given one |
| A request in flight, its response body included | It goes on under its timeouts, on the connection it has. No later request uses that connection, an HTTP/2 one included, and it closes when the last request on it ends |
| A request that has no connection yet | Its attempts and handshakes in progress stop, a race among them ([happy-eyeballs.md](happy-eyeballs.md)), and it starts over by the same route, with a new connect timeout. None of it was sent. The total timeout runs on |
| Later requests | They use connections made since |

This holds for every connection of the pool, one to this host included, and for a client that is suspended.

### Rationale

The blocked status is the platform's own statement that this app's traffic is blocked, and it covers Doze, App Standby and background restrictions alike, where the idle broadcast (option 2) covers Doze alone and says nothing about this app. Publishing the end as its own event lets the pool tell a resume from a metering change without comparing facts. An app that calls `Client::suspend` and `Client::resume` ("App lifecycle") has no connection idle through Doze to begin with: it is in the background by then.

A blocked state (option 2) is lost whenever a block and its end fall between two readings: within one 50 ms settle window, as when a frozen app thaws, the reading after the block equals the one before it, and two published readings folded into one change compare unblocked to unblocked. A count only grows, so neither hides it.

Closing the idle connections costs a handshake for each origin used again, where one that was dead costs the read-stall timeout. Ending the stay (option 2) would also fail each request in flight after 3 s without progress, a slow answer on a connection that works among them, and here the network is not gone. A probe (option 3) costs a round trip on a live connection and a timeout on a dead one, and HTTP/1.1 has none. The cost of leaving a request in flight alone is that one whose connection died silently waits for its timeout.

A request without a connection is not left alone, as it is at a `suspend` unless it is racing: there nothing says that traffic was stopped, and here the platform does. The packets of its attempt were dropped, and TCP sends the next one after a wait that doubles each time, so a new attempt is sooner. A connection another request was making may date from before the block. Nothing was sent, so starting over repeats nothing.

Coverage gaps: the failure has not been seen on a device or an emulator, and that the client closes its idle connections when Doze ends is not observed there; the tests stand in for the monitor (#183, #55). A resume is published at least 50 ms after the block ends, once the signals settle, and a request sent in that time can still be given a connection from before the block.

### Validated by

`monitor::tests::the_end_of_a_block_on_the_same_network_is_a_resume`, `the_end_of_a_block_is_published_without_confirmation`, `a_block_ended_within_one_settle_window_is_a_resume` and `a_block_and_its_end_folded_into_one_change_are_a_resume`; `platform::android::tests::the_end_of_a_block_on_the_same_network_counts_as_a_resume`. The `verify-android` CI job's `request-after-doze` forces Doze on the emulator, sees the app's traffic blocked, and sends a request on a connection from before it. That the monitor publishes `Resumed` then is not observed: the event is internal until #91 gives callers a way to see changes. Doze and App Standby on a phone: #55.

The pool, on every platform: `monitor::tests::only_the_end_of_a_block_is_a_resume_to_the_pool`, and with a stand-in for the monitor `pool::tests::a_connection_idle_through_a_block_is_not_used_after_it`, `an_idle_connection_closes_when_a_block_ends`, `an_http1_connection_in_use_when_a_block_ends_is_not_reused`, `an_h2_connection_in_use_when_a_block_ends_keeps_its_request_and_takes_no_more`, `a_request_still_connecting_when_a_block_ends_starts_over` and `a_connection_handed_out_as_a_block_ends_is_not_reused`, which ends 200 blocks while a request takes the idle connection.

## App lifecycle

### Problem

An app in the background may be frozen, and its process keeps its sockets while the servers and NATs at the other end forget them. The app has to tell the client when that may happen ([api.md](api.md), "Lifecycle"), and has to know where to call from.

### Constraints

- euripos has no Java of the app's to hook into, and ships no bindings (`docs/scope.md`, Principle 5): the call goes through the app's own JNI or uniffi layer.
- Turning the device stops and starts an activity, though the app never leaves the foreground.
- `suspend` and `resume` need the `Client` alone. The client needs what "Embedding" lists as well.

### Alternatives

1. `ProcessLifecycleOwner` (`androidx.lifecycle:lifecycle-process`), one lifecycle for the whole app.
2. Each activity's `onStop` and `onStart`.
3. `ComponentCallbacks2.onTrimMemory(TRIM_MEMORY_UI_HIDDEN)`.

### Choice

Option 1. The app registers an observer once, on the main thread, in `Application.onCreate`, after it has initialised `ndk-context`:

```kotlin
ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
    override fun onStop(owner: LifecycleOwner) = Core.suspendClient()
    override fun onStart(owner: LifecycleOwner) = Core.resumeClient()
})
```

`Core` stands for the app's own native layer; its two functions call `client.suspend()` and `client.resume()` on the `Client` it holds, and return at once, so the main thread may call them.

The manifest declares both permissions "Embedding" names:

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
```

Without `ACCESS_NETWORK_STATE` the client does not see the network change while the app is away, and the app can crash (#135).

A request made in the background, by a `WorkManager` job for example, is sent although the client is suspended, and leaves no connection behind. The job does not call `resume`.

### Rationale

`ProcessLifecycleOwner` reports a stop only once no activity has started again for a moment, so neither turning the device nor moving between two activities closes the connections. With option 2 the app has to count its activities to get the same. Option 3 says that the interface is hidden and has no counterpart for its return.

### Validated by

The behaviour of the two calls: [api.md](api.md), "Lifecycle". Nothing in this repository runs the snippet; the calls from an app on a device are #217.
