# ADR 0003: Network.framework connections on macOS and iOS

Status: accepted. Issue #11. The path monitor this ADR's bindings also serve is in [network-context.md](../design/network-context.md), "Apple monitor".

## Connection I/O

### Problem

The baseline client resolves a name with `getaddrinfo` and connects a BSD socket to each address in turn (`docs/baseline.md`, "Transport"). Apple's TN3151, "Choosing the right networking API", says a stack built that way on Apple platforms cannot trigger VPN On Demand, misses stack reconfigurations unless it watches each connection, and has no Multipath TCP. `docs/scope.md` therefore puts Network.framework's `nw_connection` under hyper on macOS and iOS. Two questions are open: how Rust reaches Network.framework, and whether the connection also runs TLS or carries the bytes TLS runs over.

### Constraints

- hyper runs over tokio's `AsyncRead` and `AsyncWrite` (through hyper-util's `TokioIo`), as on every platform; tokio only.
- The four finite timeouts each fire and report their own kind (`docs/baseline.md`, "Default timeouts"): connect and TLS separately. `crates/euripos/tests/timeouts.rs` runs on the macOS job and on the iOS simulator.
- One implementation per platform (Principle 2), and one crypto provider in the graph ([ADR 0001](0001-crypto-provider.md)).
- Trust is the system's: Security.framework decides, so user- and MDM-installed roots and revocation policy apply.
- No `cfg` on a public item; the platform shows only in what `NetworkFacts` reports.
- The library still type-checks and lints from Linux (`cargo clippy --target aarch64-apple-darwin`), where the Apple SDK cannot be used ([api.md](../design/api.md), "Where each OS renders"), and builds on the hosted macOS runners with the Xcode they ship.
- The stripped minimal client stays within its size budget on `aarch64-apple-darwin`, `aarch64-apple-ios` and `aarch64-apple-ios-sim` (ADR 0001).
- Multipath TCP is an optimization: off until netlab shows a win (Principle 3).

### Alternatives

For the bindings:

1. cidre's `nw` module.
2. Declarations of the C functions the client calls, written here, with `block2` for the block ABI the callbacks use.
3. A Swift shim, compiled by a build script and called over a C interface.

For TLS:

1. Network.framework's TLS: `nw_parameters_create_secure_tcp` with TLS options, ALPN through `sec_protocol_options_add_tls_application_protocol`.
2. Network.framework for TCP only, and rustls with rustls-platform-verifier over the connection, as on every other platform. The verifier evaluates the chain with Security.framework's `SecTrust`.

### Choice

Bindings option 2 and TLS option 2.

`crates/euripos/src/platform/apple/ffi.rs` declares the Network.framework and libdispatch functions the platform calls, and `connection.rs` wraps an `nw_connection` as a `Stream` the connector hands to TLS and hyper. `platform::connect(host, port)` creates an endpoint by name (`nw_endpoint_create_host`), so Network.framework resolves the host, races its addresses and brings up VPN On Demand, with TCP's default options and TLS disabled. The connection is ready when Network.framework says so; one that enters `waiting` or `failed` first fails as `ErrorKind::Connect` with Network.framework's error, its POSIX code kept as the `io::Error`'s OS error. The client does not wait for connectivity: the connect timeout bounds the attempt, and dropping it cancels the connection. TLS then runs in `crate::tls` over the stream, under the TLS timeout, exactly as over a socket.

The stream keeps one receive outstanding, up to 64 KiB, while a read waits. Its completion keeps the dispatch data it was given, and the reading task copies from it straight into the reader's buffer; every receive of a connection uses one completion block. A write copies all its pieces into one dispatch data object and hands that to `nw_connection_send`; once 256 KiB are handed over and not yet reported sent, a write waits. A flush is ready at once, as a socket's is: Network.framework already has every byte written and sends it unasked. A send that failed fails the next write, flush or shutdown. A shutdown waits for every send to complete, then sends the end of the stream (`NW_CONNECTION_FINAL_MESSAGE_CONTEXT`). A peer that closes its side reads as the end of the stream. Dropping the stream cancels the connection. Every connection and the path monitor deliver their callbacks on one serial dispatch queue; a callback only records what it was given and wakes a task.

Multipath TCP stays at Network.framework's default for new parameters, which is disabled; enabling it (`nw_parameters_set_multipath_service`) is an evidence-gated change. Each connection registers the viability and better-path handlers, and the pool acts on them as [network-context.md](../design/network-context.md), "Connections whose own path changes", sets out. Each connection also keeps a data transfer report running, from which the network quality estimator takes the round-trip time ([estimator.md](../design/estimator.md), "Apple").

### Rationale

**Bindings.** The client calls about thirty C functions of a stable API. cidre (option 1) builds Objective-C sources with `xcrun` in its build script, so the library could no longer be checked from Linux, and its `nw` feature pulls in its Foundation bindings; it is a large 0.x crate whose releases break its API. A Swift shim (option 3) puts `swiftc` into every Apple build, a second language into the crate, and a call through a C interface the shim would define anyway. Hand-written declarations need nothing beyond the frameworks every Apple build links; `block2`, from the objc2 project, implements the block ABI in Rust with no build script. The `unsafe` this costs is confined to `platform/apple`, with each call's contract stated where it is made.

**TLS.** Network.framework establishes TCP and TLS as one step and reports only that the connection is ready: no event marks the TCP handshake done. With its TLS (option 1), a handshake that stalls cannot be told from a connection that does not open, so the connect and TLS timeouts would merge into one and `tls_timeout_fires_while_the_server_never_answers_the_client_hello` would fail on Apple. Option 1 would also read ALPN through its own metadata and configure trust through its own verify block, a second path for HTTP/2 negotiation and for every TLS test, on two platforms only. Option 2 keeps one TLS stack and one provider everywhere, and leaves trust to Security.framework through the platform verifier.

What TN3151 names is the connection's: connect-by-name, VPN On Demand, reconfiguration, viability and better-path events, and Multipath TCP all belong to `nw_connection` with TLS disabled, and this keeps them. What option 2 gives up is what the system TLS stack adds on top: its session cache and App Transport Security's per-domain policy, which apply to URLSession and to Network.framework's TLS but not to rustls; and whatever proxy handling Network.framework applies to a TLS connection. Proxies are the client's own concern on every platform (#49), so the parameters also set `nw_parameters_set_prefer_no_proxy`: a system-configured proxy does not carry the TCP connection without the client knowing, and the client's proxy support, when it reads the system's settings (#63), decides the route.

**Flush, writes and reads.** Before #129 a flush waited for every send to complete, each piece of a write was a send of its own, and each receive made a completion block and a buffer and copied its bytes twice on the shared queue before the reader copied them again. Each change was compared alone, by putting that one behaviour back: 32 MiB HTTP/2 bodies over TLS on loopback, 15 interleaved rounds, a release build, on the hosted macOS runner (`macos-15-arm64`). The runs are the three sets the job printed, each with the rest of its test pass running beside it; throughput is the median in MiB/s, and allocations are the median per MiB for the whole process, server included.

| Direction | Stream | Throughput, runs 1 / 2 / 3 | Allocations | KiB allocated |
| --- | --- | --- | --- | --- |
| Upload | Before | 419 / 257 / 396 | 1992 / 1893 / 1971 | 8466 / 7217 / 8184 |
| Upload | After | 1543 / 647 / 1262 | 1106 / 1094 / 1105 | 5077 / 5543 / 5263 |
| Upload | After, flush as before | 437 / 300 / 431 | 1405 / 1327 / 1380 | 8435 / 7340 / 8084 |
| Upload | After, writes as before | 1383 / 490 / 864 | 1721 / 1770 / 1731 | 5130 / 5853 / 5283 |
| Upload | After, reads as before | 1600 / 631 / 1124 | 1113 / 1083 / 1108 | 5132 / 5393 / 5212 |
| Download | Before | 910 / 453 / 817 | 696 / 704 / 696 | 6687 / 6742 / 6689 |
| Download | After | 913 / 554 / 795 | 663 / 675 / 670 | 5658 / 5737 / 5701 |
| Download | After, flush as before | 889 / 540 / 878 | 663 / 678 / 664 | 5657 / 5758 / 5659 |
| Download | After, writes as before | 896 / 560 / 808 | 664 / 678 / 664 | 5659 / 5757 / 5659 |
| Download | After, reads as before | 777 / 558 / 688 | 695 / 700 / 696 | 6687 / 6710 / 6687 |

All three are kept. The flush gives most of the upload gain: 2.2 to 3.5 times the throughput. Vectored writes save 36 to 38% of an upload's allocations; their median throughput is higher in every run, by 12 to 46%, but the quartiles overlap. Keeping the dispatch data saves about 1 MiB allocated per MiB downloaded (15%) in every run; its effect on throughput is not established, with medians 18 and 16% higher in two runs and level in the third.

What a flush gives up is the word that Network.framework has sent the bytes. A write is accepted while less than 256 KiB are unsent and takes at most 256 KiB, so just under 512 KiB can be unsent after a flush, as up to a send buffer can be on a socket. Dropping the stream without a shutdown may lose them, and an HTTP/1.1 connection whose response ended before its upload can be reused while they are still going out ([baseline.md](../baseline.md), "Connection pool").

No option dominates. Network.framework's TLS would bring ATS and the system's session cache; it is not chosen because the separate TLS timeout and one TLS path are commitments of the baseline every platform shares.

### Validated by

On the macOS job (`aarch64-apple-darwin`) and the iOS simulator job (`mise run test:ios-sim`): `platform::apple::connection::tests::bytes_go_both_ways_and_each_end_sees_the_other_close` (a megabyte each way through a loopback server, more than the send window, and each end's close), `a_flush_is_ready_while_sends_are_outstanding`, `a_vectored_write_sends_its_pieces_in_order_up_to_the_window`, `a_receive_is_read_in_pieces_and_then_ends`, `a_reset_after_ready_fails_reads_then_writes_and_flushes` (a reset after the connection is ready fails the outstanding read, then a write or flush, and every flush and shutdown after that), `a_refused_connection_fails_as_connect`, `a_host_with_a_nul_fails_as_connect`, `dropping_a_connect_in_progress_cancels_it`, `dropping_a_stream_with_a_read_pending_closes_the_connection` and `dropping_a_stream_with_a_write_pending_closes_the_connection` (each of the three drops also releases the connection's callbacks), `a_peer_that_does_not_read_holds_writes_back_until_it_does`, `a_peer_that_closes_its_side_first_still_gets_what_is_written`; the viability and better-path handlers in `a_connection_over_loopback_stays_on_its_path`, `a_lost_or_a_better_path_is_reported_once_the_connection_is_ready` and `a_connection_that_is_not_ready_has_not_lost_its_path`; the data transfer reports in the tests [estimator.md](../design/estimator.md) names; `platform::apple::tests::errors_keep_their_posix_code_and_name_the_others`. `client::tests::tls::*` (ALPN, a shared HTTP/2 connection, HTTP/1.1 reuse) and `crates/euripos/tests/timeouts.rs` (each timeout, with connect and TLS told apart) run over Network.framework connections on those targets. `cargo clippy --target aarch64-apple-darwin` and `--target aarch64-apple-ios` check the library from Linux.

The comparison of flush, writes and reads: job `test (aarch64-apple-darwin)` of CI run 51978393903, at commit 3ff788f of pull request #168, which holds the measurement code; it was removed afterwards.

Coverage gaps: loopback has almost no round-trip time, so the comparison shows the cost per byte and per frame, not a real network's throughput, and no physical Mac has repeated it (#169). The hosted runners have one wired network and no VPN, so VPN On Demand, a Wi-Fi to cellular handover and Multipath TCP are not exercised; the netlab device-lab result (#10) measures the handover.
