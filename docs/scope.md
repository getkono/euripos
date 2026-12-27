# Scope

This document is normative. A change follows it or changes it in the same pull request; a departure that is not a clarification gets an ADR in `docs/adr/`.

## What euripos is

An async Rust HTTP client at the level of reqwest: a library other Rust code links, not a stack apps talk to over FFI. It has a platform-agnostic public API and first-class integration with every platform it supports:

| Platform | Targets |
|---|---|
| Linux | x86_64, aarch64 |
| macOS | aarch64; macOS 14 and later |
| Windows | x86_64, aarch64; Windows 10 22H2 and later |
| iOS | aarch64 (device), aarch64 simulator; iOS 17 and later |
| Android | aarch64, x86_64; API 29 and later ([android.md](design/android.md)) |

The versions are floors: euripos must load and work on each of them. An API newer than its platform's floor is looked up at run time, never linked, and its absence is handled (`nw_path_is_ultra_constrained` in [network-context.md](design/network-context.md)). Builds in this repository target the Apple and Android floors, which `mise.toml` sets; Windows has no such setting, so there the rule rests on review. An app that embeds euripos sets its own deployment target, at the floor or above.

CI does not test every floor:

| Floor | Oldest version CI runs tests on | Gap |
|---|---|---|
| iOS 17 | An iOS 18 simulator | No hosted runner has an iOS 17 simulator. `apple:floor` checks only the version the binaries name |
| macOS 14 | macOS 15 | GitHub no longer hosts macOS 14. `apple:floor` checks only the version the binary names |
| Windows 10 22H2 | Windows Server 2025 (x86_64), Windows 11 (aarch64) | No hosted runner has Windows 10 |
| Android API 29 | An API 29 emulator (x86_64) | The test binaries run outside any app, where the platform verifier and the network callback are unavailable; the test app is #133 |

No check finds a linked Apple or Windows API that is newer than the floor: the runners' systems have it, so the tests pass.

HTTP semantics run on hyper 1.x and hyper-util (HTTP/1.1, HTTP/2) and h3 (HTTP/3). The client picks the protocol and tunes the transport from runtime cues:
- network and path changes;
- metered, constrained and ultra-constrained state;
- live telemetry (RTT, throughput, loss and reordering signals the transport exposes);
- what the server announces (ALPN, `Alt-Svc`, HTTPS/SVCB records).

## Who it is for

Apps on devices whose network changes: phones first, then laptops. A server or tool on a stable network is well served by reqwest. euripos still aims to be no worse than reqwest there, in correctness, speed and the features such users rely on, so that one implementation serves every target.

## Principles

1. **Platform-agnostic public API.** No `cfg` on a public item. A platform fact surfaces as a typed value that may be `Unknown`, never as a platform type. API quality is checked statically: clippy pedantic with warnings denied, the Rust API Guidelines checklist, a `cargo public-api` snapshot and `cargo-semver-checks`.
2. **One implementation per platform: the one that behaves correctly there.** A second implementation of the same concern on one platform needs an ADR showing that no single option is better in every way.
3. **An optimization ships only with evidence.** Every behaviour that departs from a plain hyper/hyper-util client names its metric and shows a win over that baseline, and over reqwest, on the trace-replay lab (netlab). Without that evidence it stays off or is removed. The platform's own HTTP client is measured beside them and reported, as a reference rather than a gate; [netlab.md](design/netlab.md) names each one and defines the variables, the comparison and the regression rule.
   Correctness is not an optimization. Not using a connection whose network is gone (#6), resending a request that never left the client because its reused connection was closed, or that the server states it did not process (an HTTP/2 stream it refused, or one above a GOAWAY's last stream) (#112), and suspending and resuming with the app (#16) are correctness: each is on by default once a deterministic test shows the failure and the fix. A comparison may still be measured, but it does not gate the change. Retry policy, hedging, racing and keepalive tuning stay evidence-gated. A setting or response detail that reqwest offers is parity, not an optimization, and needs a design section rather than a measurement.
4. **Unknown is not a default.** A fact the platform cannot observe is `Unknown` (for example, metered on a Linux host without NetworkManager), never "not metered".
5. **Rust API only.** Apps embed euripos in their own Rust core and wrap that in their own uniffi/JNI layer. The repository's own Kotlin and Swift apps exist to verify euripos on devices the way an app embeds it; they are not published and are not bindings.

## Why not reqwest

Each item is a gap documented in reqwest's own tracker. The claim euripos makes for each must be backed by what Principle 3 asks of it (netlab evidence for an optimization, a deterministic test for correctness) before it appears in the README.

| Gap in reqwest | euripos |
|---|---|
| Transfers hang after a Wi-Fi to cellular switch until the old network returns ([discussion #1775](https://github.com/seanmonstar/reqwest/discussions/1775), [#1519](https://github.com/seanmonstar/reqwest/issues/1519)) | Network-keyed connection pool, evicted or drained on network change |
| No timeouts by default and no low-speed/stall timeout ([discussion #1776](https://github.com/seanmonstar/reqwest/discussions/1776)) | Finite defaults for connect, TLS, total time and per-read stall |
| System proxy read once at build ([#2674](https://github.com/seanmonstar/reqwest/issues/2674)); Windows regression ([#2715](https://github.com/seanmonstar/reqwest/issues/2715)); no PAC | Live system proxy, PAC/WPAD on every platform |
| Android TLS needs an undocumented platform init ([#2966](https://github.com/seanmonstar/reqwest/issues/2966), [#2968](https://github.com/seanmonstar/reqwest/issues/2968), [#2924](https://github.com/seanmonstar/reqwest/issues/2924)) | Platform trust initialised internally; no platform-specific call in the public API |
| HTTP/3 behind `reqwest_unstable`, no `Alt-Svc` ([#1138](https://github.com/seanmonstar/reqwest/issues/1138)), no H3/H2 race ([#1810](https://github.com/seanmonstar/reqwest/issues/1810)) | HTTPS-record and `Alt-Svc` discovery, Happy Eyeballs v3 QUIC/TCP racing, per-network broken-alternative-service backoff, and a classifier that tells UDP blocked, UDP rate-limited and slow networks apart |
| No per-network socket binding ([#2571](https://github.com/seanmonstar/reqwest/issues/2571), [#2717](https://github.com/seanmonstar/reqwest/issues/2717)) | Connections bound to the network they were made on |
| No metered or constrained awareness | No periodic wakeups on metered or constrained paths, hedging off there, pools suspended in the background |
| reqwest 0.13 grew by about 3 MB ([#3009](https://github.com/seanmonstar/reqwest/issues/3009)) | One crypto provider in the dependency graph and a binary-size budget enforced in CI |

## Platform integration

One implementation per platform (Principle 2). The cells marked ADR are decided there, with evidence.

| Platform | Connection I/O under hyper | Network and path signals | DNS (system resolver first) | Proxy and trust |
|---|---|---|---|---|
| Linux | Sockets; `TCP_INFO` | rtnetlink link/route/address/rule; NetworkManager `Metered` over D-Bus (absent: `Unknown`) | hickory over the system configuration, HTTPS RR | Environment variables; rustls with the platform verifier |
| macOS, iOS | Network.framework `nw_connection` (TCP) as hyper's `Read`/`Write`: connect-by-name, VPN On Demand, MPTCP, viability and better-path events (Apple TN3151); TLS by rustls over it ([ADR 0003](adr/0003-apple-network-framework.md)) | `nw_path_monitor`: expensive, constrained, ultra-constrained | Network.framework resolution; dnssd for HTTPS RR | System proxy; Security.framework trust through rustls with the platform verifier |
| Android | Sockets bound with `android_setsocknetwork`; `TCP_INFO` | `ConnectivityManager.NetworkCallback` over JNI (`NOT_METERED`, `TEMPORARILY_NOT_METERED`) | `android_res_nquery` per network (honours Private DNS) | `LinkProperties` proxy; rustls with the platform verifier, initialised through `ndk-context` |
| Windows | Winsock sockets | `NotifyIpInterfaceChange`, `NotifyRouteChange2`; `INetworkCostManager` | `DnsQueryEx` ([ADR 0002](adr/0002-windows-dns.md)) | WinHTTP proxy with PAC/WPAD; rustls with the platform verifier |

HTTP/3 uses h3 over quinn on every platform except Apple, where the QUIC transport (Network.framework QUIC or quinn over UDP) is decided by an ADR on device-lab evidence. Only one is chosen.

## Out of scope

- **wasm and browsers.** A browser exposes no path signals and `fetch` owns the transport, so nothing here would apply.
- **FreeBSD and other unlisted targets.**
- **Background transfers that outlive the app.** Apple allows those only through `URLSession` background sessions, and Android through WorkManager/DownloadManager. Apps use those for that case; the docs say so.
- **A blocking API in 0.x.**
- **Swift and Kotlin bindings.**
- **Server-side HTTP.** getkono/kynos covers that.
- **Runtimes other than tokio.**

## Development is driven by measured paths

[PathTrace](https://github.com/justin13888/PathTrace) records what real paths do to packets into PTF traces. netlab replays them:

1. Capture PTF traces of representative challenging paths: tethered cellular, satellite, congested Wi-Fi, UDP-policed networks, and paths that change mid-session.
2. Export each trace to Rattan or netem and replay it between network namespaces on Linux.
3. Calibrate: an emulated path is used only if reference flows through it match the trace's own reference-flow (VALD) results.
4. Run the workload suite (bulk download, many small requests, long-poll, upload) for euripos, the plain hyper baseline, an unmodified hyper-util client and reqwest, with the platform's native client as a reference ([netlab.md](design/netlab.md)).
5. On iOS and Android, route the device through a Linux gateway (Wi-Fi AP or USB tether) running the same replay.
6. Score runtime classifiers and estimators against the trace's ground truth: the per-transport policy matrix, reordering, path changes, NAT binding lifetime and capacity.
