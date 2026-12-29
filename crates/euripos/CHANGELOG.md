# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1](https://github.com/getkono/euripos/compare/v0.1.0...v0.1.1) - 2026-12-29

### Bug Fixes

- *(core)* reuse a connection whose response had no body ([#143](https://github.com/getkono/euripos/pull/143))
- *(core)* retry a request its connection never processed ([#142](https://github.com/getkono/euripos/pull/142))
- *(core)* close idle connections and forget unused origins ([#149](https://github.com/getkono/euripos/pull/149))
- *(platform)* keep the network identity when IPv6 comes or goes beside IPv4 ([#155](https://github.com/getkono/euripos/pull/155))
- *(core)* close a connection whose upload outlived its response ([#156](https://github.com/getkono/euripos/pull/156))
- *(dns)* keep alias targets, bound TTLs by CNAMEs and merge lookups in the HTTPS resolver ([#157](https://github.com/getkono/euripos/pull/157))
- *(platform)* go direct when a PAC server on Apple never answers ([#158](https://github.com/getkono/euripos/pull/158))
- *(platform)* follow routing-rule changes on Linux ([#167](https://github.com/getkono/euripos/pull/167))
- *(core)* decode empty encoded bodies and drop zstd skippable frames ([#170](https://github.com/getkono/euripos/pull/170))
- *(platform)* resolve Windows proxies in parallel and remember failures ([#178](https://github.com/getkono/euripos/pull/178))
- *(core)* measure the stall timeout by lack of progress, in both directions ([#180](https://github.com/getkono/euripos/pull/180))
- *(core)* require tokio 1.49 for the runtime ID APIs ([#192](https://github.com/getkono/euripos/pull/192))
- *(platform)* tell Apple networks with the same gateway apart ([#191](https://github.com/getkono/euripos/pull/191))
- *(core)* keep URL passwords out of HTTP/2, refuse invalid ports, follow a Location with spaces ([#194](https://github.com/getkono/euripos/pull/194))
- *(core)* leave the connections of a network the device left ([#198](https://github.com/getkono/euripos/pull/198))
- *(tls)* verify certificates off the async runtime ([#208](https://github.com/getkono/euripos/pull/208))
- *(platform)* keep the Apple network identity when an IPv6 gateway comes or goes ([#211](https://github.com/getkono/euripos/pull/211))
- *(tls)* build the TLS configuration off the runtime ([#229](https://github.com/getkono/euripos/pull/229))
- *(platform)* bound the wait for a silent PAC server on Windows ([#247](https://github.com/getkono/euripos/pull/247))
- *(core)* drop idle connections when Doze stops blocking the app's traffic ([#248](https://github.com/getkono/euripos/pull/248))
- *(core)* do not connect to a malformed redirect or proxy address ([#249](https://github.com/getkono/euripos/pull/249))
- *(platform)* repair the platform audit's minor follow-ups ([#258](https://github.com/getkono/euripos/pull/258))
- *(core)* report a failed request body over HTTP/2 and run the parity suite over both protocols ([#263](https://github.com/getkono/euripos/pull/263))
- *(platform)* keep an Apple connection the system may still let through ([#265](https://github.com/getkono/euripos/pull/265))
- *(platform)* release what Apple's frameworks autorelease in a call ([#268](https://github.com/getkono/euripos/pull/268))

### Build

- *(deps)* move zbus off RUSTSEC-2026-0724 ([#222](https://github.com/getkono/euripos/pull/222))

### CI

- *(size)* measure a client that sends an https request ([#184](https://github.com/getkono/euripos/pull/184))

### Documentation

- *(scope)* separate correctness from evidence-gated optimization ([#140](https://github.com/getkono/euripos/pull/140))

### Features

- *(api)* custom root certificates and client certificates ([#165](https://github.com/getkono/euripos/pull/165))
- *(core)* add an idempotency-gated retry policy, off by default ([#200](https://github.com/getkono/euripos/pull/200))
- *(core)* notify callers when network facts change ([#202](https://github.com/getkono/euripos/pull/202))
- *(core)* derive one cost class from metering and constraint ([#204](https://github.com/getkono/euripos/pull/204))
- *(core)* suspend and resume the client with the app ([#216](https://github.com/getkono/euripos/pull/216))
- *(core)* estimate round-trip time and throughput per network ([#225](https://github.com/getkono/euripos/pull/225))
- *(api)* add default headers and User-Agent ([#231](https://github.com/getkono/euripos/pull/231))
- *(platform)* leave a connection whose own path changed on Apple ([#241](https://github.com/getkono/euripos/pull/241))
- *(platform)* feed Apple's round-trip time to the estimator ([#246](https://github.com/getkono/euripos/pull/246))
- *(transport)* race TCP connection attempts, off by default ([#243](https://github.com/getkono/euripos/pull/243))
- *(api)* connect to given addresses for a host ([#250](https://github.com/getkono/euripos/pull/250))
- *(api)* send URL-encoded form bodies ([#266](https://github.com/getkono/euripos/pull/266))
- *(api)* tell a response's final URL and remote address ([#270](https://github.com/getkono/euripos/pull/270))

### Performance

- *(platform)* cut the Apple stream's flush wait and per-read copies ([#168](https://github.com/getkono/euripos/pull/168))

### Tests

- *(platform)* run the Android test binaries on the emulator ([#210](https://github.com/getkono/euripos/pull/210))
- *(platform)* cover cancellation, back-pressure, half-close and configured proxies on Apple and Windows ([#228](https://github.com/getkono/euripos/pull/228))
- *(verify)* check that the system returns HTTPS records ([#235](https://github.com/getkono/euripos/pull/235))
- *(estimator)* keep the tracing test's events whichever thread is first ([#239](https://github.com/getkono/euripos/pull/239))
- *(platform)* read acknowledged bytes without a non-zero round trip ([#254](https://github.com/getkono/euripos/pull/254))
- *(core)* measure the HTTP/2 idle timeout from before the last request ends ([#252](https://github.com/getkono/euripos/pull/252))
- *(core)* use a port the system never hands out as the closed one ([#260](https://github.com/getkono/euripos/pull/260))
- *(platform)* wait for the peer's close itself on Apple ([#269](https://github.com/getkono/euripos/pull/269))
- *(core)* run the default-header parity tests over HTTP/2 ([#280](https://github.com/getkono/euripos/pull/280))

## [0.1.0](https://github.com/getkono/euripos/releases/tag/v0.1.0) - 2026-11-07

### Bug Fixes

- *(core)* replace a closed shared HTTP/2 connection under its lock ([#44](https://github.com/getkono/euripos/pull/44))
- *(core)* keep a percent escape whose digits are not both hex ([#71](https://github.com/getkono/euripos/pull/71))

### Build

- *(repo)* ring as the one crypto provider and a binary-size budget ([#30](https://github.com/getkono/euripos/pull/30))

### CI

- *(platform)* run the Linux tests under a session bus and fail on skip ([#50](https://github.com/getkono/euripos/pull/50))

### Chores

- *(repo)* workspace, tooling and five-platform CI ([#25](https://github.com/getkono/euripos/pull/25))
- *(platform)* repoint the platform proxy consumer references from #49 to #63 ([#72](https://github.com/getkono/euripos/pull/72))

### Documentation

- *(repo)* scope, licenses and agent rules
- *(core)* say the read-stall clock covers writing the request body ([#42](https://github.com/getkono/euripos/pull/42))
- *(core)* name Shared in the Http2 doc comment ([#46](https://github.com/getkono/euripos/pull/46))

### Features

- *(api)* public API facade and its static gates ([#27](https://github.com/getkono/euripos/pull/27))
- *(core)* plain hyper client as the measured baseline ([#33](https://github.com/getkono/euripos/pull/33))
- *(platform)* network context model and the Linux monitor ([#43](https://github.com/getkono/euripos/pull/43))
- *(core)* reqwest-parity features ([#48](https://github.com/getkono/euripos/pull/48))
- *(platform)* Windows network monitor, connection cost and WinHTTP proxy with PAC ([#52](https://github.com/getkono/euripos/pull/52))
- *(platform)* Apple: Network.framework connections under hyper and path monitoring ([#54](https://github.com/getkono/euripos/pull/54))
- *(platform)* Android network callback, per-network binding, proxy and trust init ([#56](https://github.com/getkono/euripos/pull/56))
- *(platform)* HTTPS/SVCB resolution through the system resolver ([#59](https://github.com/getkono/euripos/pull/59))
- *(tls)* select ring through the crypto-ring feature ([#62](https://github.com/getkono/euripos/pull/62))
- *(core)* send requests through an HTTP proxy, with proxy authentication ([#64](https://github.com/getkono/euripos/pull/64))
- *(platform)* Windows: HTTPS records through DnsQueryEx ([#77](https://github.com/getkono/euripos/pull/77))
- *(platform)* route requests through the proxy Android, Windows and Apple report ([#78](https://github.com/getkono/euripos/pull/78))

### Tests

- *(proxy)* show each redirect hop choosing its own route ([#76](https://github.com/getkono/euripos/pull/76))
- *(core)* time out a CONNECT a silent proxy never answers ([#75](https://github.com/getkono/euripos/pull/75))
- *(core)* pin loopback test clients with no_proxy() ([#74](https://github.com/getkono/euripos/pull/74))
