# HTTPS records

HTTPS records (RFC 9460, type 65) tell a client, before it connects, which protocols an origin serves (`alpn`), on which endpoints and ports, with which address hints, and with which Encrypted Client Hello configuration (`ech`). This document covers how the client resolves them through each platform's own resolver, what it keeps of them, and what they decide today. A race for a connection reads them where the `https-records` feature is on ([happy-eyeballs.md](happy-eyeballs.md), "HTTPS records"), and HTTP/3 (#18) will; apart from those, only the tests and the device verification suite ("Device check") call the resolver (`crates/euripos/src/dns/mod.rs`).

## Record resolution

### Problem

The scope lists "what the server announces (ALPN, `Alt-Svc`, HTTPS/SVCB records)" among the cues the client picks a protocol from, and its "DNS (system resolver first)" column requires each platform's own resolver, so that VPN split DNS, DNS64, Android's Private DNS and enterprise DNS profiles keep working (issue #14). A query that bypasses the system resolver gets a different answer, or none, on exactly the networks those features exist for.

### Constraints

- One implementation per platform (Principle 2), the one the scope names: hickory over the system configuration on Linux, dnssd on macOS and iOS, `android_res_nquery` per network on Android, `DnsQueryEx` on Windows ([ADR 0002](../adr/0002-windows-dns.md)).
- No public item: the records are an input to transport decisions, not a fact a caller reads. The one entry point outside the crate is hidden ("Device check").
- An answer is valid only on the network that gave it, for its TTL.
- A missing, slow or failed answer must never stop a connection: without records, the client connects as it would without HTTPS records.
- Tests have no internet dependency (CONTRIBUTING.md, "Tests").

### Alternatives

1. **Each platform returns wire-format RDATA; one parser in shared code.** The platform module answers one query with `dns::Answer` (`Records` of RDATA and TTL, or `NoRecords` with an optional negative TTL); `dns::https_rr` parses RFC 9460's wire form, and `dns::Resolver` follows aliases and caches.
2. **Each platform parses with whatever its API offers**: hickory's `SVCB` type on Linux, `DNS_SVCB_DATA` on Windows, hand-parsing on Apple and Android.
3. **hickory on every platform**, sending its own queries to the servers the platform lists.

### Choice

1. Every platform hands back RDATA. Linux re-encodes the `SVCB` hickory decoded (with hickory's own cache off, so the only cache is the per-network one); Android reads the whole response `android_res_nresult` returns with `dns::message`, which takes the answer section's type-65 records and the negative TTL from the authority section's SOA (RFC 2308); dnssd's reply already carries RDATA, and so does `DnsQueryEx`'s flat record on Windows.

The lookup of origin `host:port` queries `host` on port 443 and `_PORT._https.host` otherwise (RFC 9460, section 9.1), and none for an IP address. It follows AliasMode records up to four hops; where a name's records hold an AliasMode record, its ServiceMode records are ignored (section 2.4.1); a record that is malformed, or that makes a key mandatory which the parser does not know, is ignored (section 8). The result is `HttpsRecords::Services`, the ServiceMode records lowest priority first with the name they were found at, `HttpsRecords::Alias`, or `HttpsRecords::Unknown`.

`HttpsRecords::Alias` is the result where at least one AliasMode record was followed and no usable ServiceMode record was found at the end. It holds the last alias's target, which RFC 9460 (section 3) makes an endpoint of its own: the target's addresses, on the origin's port and with no parameters, tried before the origin's own addresses. That covers a target without HTTPS records, one whose records are all ignored, one that aliases itself, one whose query failed (the target is returned, and nothing is cached), and a chain longer than four hops (the last target named). An alias to `.` says that no service exists, so a chain that ends there is `Unknown`, as is a chain in which nothing was followed.

### Rationale

Option 1 puts the RFC's validation rules (strictly increasing keys, `mandatory`, `no-default-alpn` without `alpn`, the value shapes) in one place with one set of tests, including the RFC's own test vectors, and makes every platform's answer mean the same thing. Option 2 has four parsers that would each need those rules, and on Windows a structure that only a newer request flag asks for (see "Windows"). Option 3 is the bypass the scope's column exists to prevent.

### Validated by

`dns::https_rr::tests` (RFC 9460 appendix D vectors, every malformed shape, truncation at every byte), `dns::message::tests`, `dns::tests::aliases_are_followed_with_the_least_ttl`, `an_alias_overrides_service_records_in_its_set`, `alias_chains_are_bounded`, `an_alias_to_a_name_without_records_keeps_its_target`, `an_alias_whose_target_cannot_be_queried_is_kept_but_not_cached`, `records_are_published_at_the_port_prefixed_name`, and per platform below.

## Cache

### Problem

A lookup costs a round trip to a resolver that is often across the access network. The answer must be reused, but only where it still holds.

### Constraints

- An answer from one network is not valid on the next: a VPN's split DNS, a captive portal or a different carrier's resolver answers differently (issue #14: "cached per `NetworkId` with their TTL").
- The cache is bounded.

### Alternatives

1. A cache keyed by `(Option<NetworkId>, name)`, each entry for its TTL.
2. One cache for all networks, cleared on a network change.
3. The platform resolver's own cache alone.

### Choice

1. `dns::cache::Cache` keys entries by the network the lookup ran under (where the platform names one) and the lowercase query name. An entry lives for the least TTL of the records along its alias chain, and of the CNAME records the resolver followed to reach them, capped at a day (RFC 8767). A CNAME bounds the absence of records at its target the same way. On Linux hickory drops the TTL of a CNAME that leads to no records, so there the absence is kept for 60 seconds at most, whatever the SOA says: a known gap for a CNAME with a shorter TTL. The absence of records is kept for the negative TTL where the platform reports one (an SOA on Android and Linux, and on Windows where the list holds one) and 60 seconds where it does not (dnssd), capped at three hours (RFC 2308). A failed or timed-out query is not kept. A zero TTL keeps nothing. At 256 entries, expired entries are dropped, then the one closest to expiring.

### Rationale

The key holds only as far as the query went to the network the key names, and that differs by platform. On Android the lookup's network is routed into the query: it is sent on that network's handle, and where the callback no longer reports that network the query is not sent and nothing is cached, so an answer there cannot cross networks whatever the ordering. On Linux, Windows and Apple platforms the system resolver answers for the network it is on and cannot be asked about another, so a lookup that straddles a change, or that runs after the change and before the client reports it, can cache the new network's answer under the old `NetworkId`. This is a known gap on those platforms: the entry serves lookups keyed to the old network, including after a return to it, for the entry's TTL at most (capped at a day). Answers cached under the new network's own `NetworkId` come from queries made after the client reported it, on the resolver the system then holds. Option 2 has the same straddling window, from its other side: an answer stored after the change but before its event is cleared with everything else, while one stored after the event but answered by the old network's resolver survives as the new network's. It also discards answers for a network the client returns to, which option 1 keeps for their TTL. Option 3 is not per network on Linux (hickory's cache, which is turned off) and is not observable on the other platforms. Failures are not cached, so a resolver that was briefly unreachable does not hide the records for the negative TTL.

### Validated by

`dns::cache::tests`, `dns::message::tests::a_cname_bounds_the_ttl_of_what_it_leads_to` and its counterpart in each of the other platforms' tests, `platform::linux::dns::tests::a_cname_to_no_records_is_kept_no_longer_than_the_default`, `dns::tests::cnames_bound_an_answer_from_above`, `answers_are_cached_per_network_for_their_ttl`, `no_records_are_cached_for_the_negative_ttl_and_failures_not_at_all`.

## Concurrent lookups

### Problem

A client that opens several connections to one origin at once looks its records up several times before the first answer reaches the cache, and each lookup costs a query.

### Constraints

- A lookup can be dropped at any point (a connection attempt that lost its race), and the lookups that wait on it must still get an answer.
- An answer from one network is not shared with another, as in "Cache".
- No task outlives the lookups that want its result.

### Alternatives

1. The first lookup of a name on a network runs the query, and the others wait on a shared `tokio::sync::OnceCell`. Where the first is dropped, one of the waiting lookups runs the query itself.
2. The query runs on a spawned task that every lookup waits on.
3. No merging: the platform's resolver may merge or cache.

### Choice

1. `dns::Resolver` keeps the lookups in progress by `(Option<NetworkId>, name)`. The result is shared with every lookup that was waiting for it, a failure or a zero TTL included; one that starts after the result is in asks the cache, and otherwise queries again.

### Rationale

Option 1 needs no task and cancels with its callers: the platform query is dropped, and so cancelled, with the lookup that ran it. Its cost is a second query where that lookup is dropped while others wait, and that a lookup held without being polled holds up the ones waiting on it. Option 2 avoids both and needs its own cancellation once no lookup is left. Option 3 leaves the cost where the platform does not merge, as on Linux without a local stub.

### Validated by

`dns::tests::concurrent_lookups_of_a_name_share_one_query`, `a_failure_is_shared_with_the_lookups_that_waited_for_it_only`, `a_lookup_outlives_the_one_it_waited_for`.

## What the records decide

### Problem

The records' uses are protocol selection (`alpn`), alternative endpoints (target and `port`), address hints, and ECH. Each departs from a plain hyper client, so each is evidence-gated (Principle 3), except where RFC 9460 makes it a rule.

### Constraints

- Issue #14: a record that lists no `h3` means HTTP/3 is not attempted (Happy Eyeballs v3); ECH configuration is recorded, and enabling ECH in rustls is a separate, evidence-gated decision.
- Principle 4: no records is not the same as records without `h3`.

### Alternatives

1. A three-way answer, `Http3::{Offered, NotOffered, Unknown}`: `NotOffered` only where ServiceMode records exist and none lists `h3`, `Unknown` where none exist or none could be read, an alias to a name without them included.
2. A boolean "HTTP/3 allowed", false without records.

### Choice

1. `HttpsRecords::http3()`. A record with no `alpn` offers `http/1.1` alone (RFC 9460, section 7.1.1), so it counts as not offering `h3`; a draft identifier such as `h3-29` is not `h3`. `ServiceRecord::ech` keeps the `ECHConfigList` bytes as received and nothing reads them. Targets, ports and hints say where a raced connection goes ([happy-eyeballs.md](happy-eyeballs.md), "HTTPS records").

### Rationale

Option 2 would turn every origin without records, most of the web, into "no HTTP/3", where `Alt-Svc` should still decide (#18). With option 1 only the origin's own statement excludes HTTP/3.

### Validated by

`dns::tests::a_record_without_h3_means_http3_is_not_attempted`, `a_record_with_h3_offers_http3`, `no_records_and_failures_are_unknown`; `dns::https_rr::tests::mandatory_alpn_and_ipv4_hint_vector` (`h3-19` is not `h3`), `ech_is_recorded_as_received`.

## Linux

### Problem

Linux has no system API for arbitrary record types that honours the system's resolver configuration; `getaddrinfo` answers addresses only.

### Constraints

The scope names hickory over the system configuration. The answer must follow `/etc/resolv.conf` as a network change rewrites it (NetworkManager, systemd-resolved's stub at 127.0.0.53, a VPN client).

### Alternatives

1. hickory-resolver with `system-config`, built for each query from a fresh read of `/etc/resolv.conf`, its cache off.
2. One hickory resolver for the process.
3. glibc's `res_nquery`.

### Choice

1. `platform::linux::dns::query_https`, with `hickory-resolver` 0.26 (`system-config`, `tokio`; no DNSSEC, no encrypted transport of its own). A name with no records (`NoRecordsFound`) is `NoRecords` with hickory's negative TTL (see "Cache" for one behind a CNAME); any other error is no answer.

### Rationale

Option 2 keeps the servers it read at startup after a network change. Option 3 is not on musl and blocks a thread. Building the resolver costs a file read and no I/O beyond the query; behind systemd-resolved the stub then applies the per-link DNS servers and split-DNS routing domains a VPN configured.

### Validated by

`platform::linux::dns::tests::records_come_back_as_their_wire_rdata`, `no_records_and_nxdomain_are_no_records` and `a_server_failure_is_no_answer`, against a loopback name server the test runs; `the_system_configuration_is_queried_without_panicking`, against one that only a `/etc/resolv.conf` of the test's own names, in a namespace.

## macOS and iOS

### Problem

Network.framework resolves addresses as part of a connection and exposes no query for other record types.

### Constraints

The scope names dnssd for HTTPS records. Issue #14 leaves open whether dnssd returns HTTPS records to third-party callers on every supported iOS version.

### Alternatives

1. `DNSServiceQueryRecord` (type 65, any interface) with `kDNSServiceFlagsReturnIntermediates` and `kDNSServiceFlagsTimeout`, its socket registered with tokio and `DNSServiceProcessResult` called when it is readable.
2. `DNSServiceSetDispatchQueue`, with replies sent to the async side over a channel.

### Choice

1. `platform::apple::dnssd::query_https`. A reply that adds an HTTPS record in class `IN` is kept, and one that adds any other record is not, except that a CNAME on the way to it lends its TTL as a bound; `kDNSServiceErr_NoSuchRecord` is no records (no negative TTL is reported, so it is kept for 60 seconds); any other error is no answer. The answer is taken once a reply arrives without `kDNSServiceFlagsMoreComing`. Dropping the lookup deallocates the query, after its socket is deregistered.

The open question is settled for this run as **no HTTPS record means `Unknown`**: if some iOS version withholds type 65 from apps, the lookup sees no records, the origin's records are `Unknown`, and connections fall back to A/AAAA exactly as without HTTPS records. Nothing is lost against a client without HTTPS records; the feature is absent on such a version. Whether any version does is not known: no device has been checked (#233).

### Rationale

Option 1 needs no dispatch queue and no thread hop, and its replies are processed on the task that awaits them, so the context the callback writes to is borrowed for the call only. Option 2 adds a queue and a channel to the same effect. Treating an absent answer as `Unknown` rather than probing some other way keeps one implementation (Principle 2) and cannot make a connection worse.

### Validated by

`platform::apple::dnssd::tests` on the macOS runner and the iOS simulator: the reply bookkeeping on constructed replies, and a real query that completes, one that is refused before it starts, and one dropped mid-flight. Records from a public origin on a device are "Device check", not yet run on one (#233).

## Device check

### Problem

Whether a system gives HTTPS records to an app shows only on a device, against a name that publishes them. The lookup is crate-private, and it reports an answer of no records and no answer alike, as `Unknown`, so neither an app nor the verification suite ([verify.md](verify.md)) could tell a system that withholds the records from a query that failed.

### Constraints

- No public item ("Record resolution"), and no `cfg` on one, a feature included.
- One run on a device settles it: records with or without `h3`, no records, or no answer, and how long an answer of no records took.
- A network without internet is not the system's failure.
- CI has no internet dependency, and the suite has no public host built in.

### Alternatives

For the way in:
1. A `#[doc(hidden)]` module of the facade.
2. A feature, or a `cfg` the suite's build sets, that makes the lookup public.
3. The dns and platform modules compiled into the suite by path.

For the hosts:
1. Two settings, `records_host` and `recordless_host`, each a host the operator knows.
2. The host of the `origin` setting.

### Choice

Option 1 and option 1. `euripos::__verify::https_answer(network, host)` runs the client's own lookup, uncached, and returns `HttpsAnswer`: `Http3`, `WithoutHttp3`, `NoRecords` or `NoAnswer`. An alias that leads to no service is `WithoutHttp3`, since records did come. The module is documented as outside the public API.

The scenario `https-records` has a check for each host. `https-records` passes on records with `h3`; no records is `withheld` and fails. `no-https-records` passes when the system answers within a second that there are none, and is skipped when the host has some. Where the system answered that there are none, or gave no answer, the suite requests `https://HOST/` without a proxy. If that fails, the check is skipped as `no internet`. Any status is an answer. The certificate tells the host from a captive portal.

### Rationale

`cargo public-api` leaves hidden items out of the snapshot and `cargo-semver-checks` does not hold them to semver. Option 2 changes the public API between builds, which `api:cfg` rejects. Option 3 would test a copy built outside the crate it belongs to.

The operator's `origin` need not publish records, so with option 2 a run made for another scenario would fail on it. With settings of its own, the scenario is skipped wherever nobody named a host, as in every CI job.

An answer over a second is a failure although a slow network can cause it, because one second is what separates an answer from dnssd's wait for a record to appear. The detail gives the time.

### Validated by

`dns::tests::an_answer_without_records_is_told_from_no_answer`; `scenarios::https_records::tests` in `crates/verify`, with each answer on a network that reaches the host and on one that does not. The API gates show that the snapshot is unchanged.

Coverage gap: no iPhone or Mac has run the scenario, so no result per OS version is recorded here, nor one over a VPN with split DNS or with a profile's encrypted DNS. #233 has the commands.

## Android

### Problem

Android's resolver answers per network, honouring Private DNS (DNS over TLS) and each network's own servers; a query from the process's default network is wrong when the client's connections are bound to another one (`android_setsocknetwork`, [android.md](android.md)).

### Constraints

API 29 is the floor (#12), the level `android_res_nquery` arrived at.

### Alternatives

1. `android_res_nquery` on the network the callback last reported (`NETWORK_UNSPECIFIED` where none is), its descriptor registered with tokio, `android_res_nresult` when it is readable.
2. `DnsResolver.rawQuery` over JNI.

### Choice

1. `platform::android::dns::query_https`. It is sent only where the network the lookup names is still the one the callback reports, on that network's handle, and otherwise is not sent, which is no answer. The response is read by `dns::message`; `NXDOMAIN` and `NOERROR` without records are no records, with the SOA's negative TTL; any other response code, a message without the QR bit, a truncated response (the TC bit, whose missing records would otherwise read as none), or an error from the platform, is no answer. Dropping the lookup calls `android_res_cancel`.

### Rationale

Option 2 is the same resolver behind a JNI call, a Java callback and an `Executor`, and needs the app's `Context`, which test binaries and some embedders lack. The C API needs none of them.

### Validated by

`platform::android::dns::tests` on the emulator: a query sent only to the network it names (`a_query_goes_only_to_the_network_it_names`), a query on the default network that completes, a value that is not a network handle refused, a name that cannot be sent, and a query dropped mid-flight; the response reading is `dns::message::tests` on every platform. Records from a public origin on a device, over Private DNS, are not exercised by CI.

## Windows

### Problem

`DnsQueryEx` is the source ([ADR 0002](../adr/0002-windows-dns.md)), and it does not hand back a response message: it returns a list of `DNS_RECORD`s, whose `Data` takes one of two shapes for type 65. One is the parsed `DNS_SVCB_DATA` (priority, target, and a `DNS_SVCB_PARAM` per key); the other is the flat `DNS_UNKNOWN_DATA` (a byte count and the RDATA as received). The shared parser reads RDATA.

### Constraints

- The hosted runners (Windows Server) cannot show what client builds return, so the shape must follow from documented behaviour, not from what one build was seen to do.
- The lookup is asynchronous, and dropping it cancels the query, as on the other platforms.
- The memory `DnsQueryEx` writes to (the result and the cancel handle) must outlive both the completion callback and any `DnsCancelQuery`.

### Alternatives

1. **Ask for the flat shape and pass its bytes through.** A `DNS_QUERY_REQUEST_VERSION1` request without `DNS_QUERY_PARSE_ALL_RECORDS`.
2. **Ask for `DNS_SVCB_DATA` and re-encode it to RDATA.** A `DNS_QUERY_REQUEST3` with `DNS_QUERY_PARSE_ALL_RECORDS`.
3. **Accept either shape and tell them apart per record.**

### Choice

1. `platform::windows::dns::query_https`. Microsoft's DNS constants reference documents the shape as set by the caller rather than by the build: without `DNS_QUERY_PARSE_ALL_RECORDS`, `DnsQueryEx` parses only a fixed list of types (type 65 is not among them) and returns every other type "in flat format", and "for backward compatibility, you must set `DNS_QUERY_PARSE_ALL_RECORDS` in order to parse `DNS_TYPE_SVCB` and `DNS_TYPE_HTTPS`". The request never sets it, so the flat shape is the one that occurs, on builds that predate `DNS_SVCB_DATA` and on builds that have it.

A record is read where its type is 65, its section is the answer (or unset, as a cached record may leave it), and its byte count with the count's own four bytes fits in `wDataLength` (`DNS_NULL_RECORD_LENGTH`); any other record is skipped, so a record in an unexpected shape is never read past its data. `ERROR_SUCCESS` with such records is `Records`; `ERROR_SUCCESS` without them, `DNS_ERROR_RCODE_NAME_ERROR` and `DNS_INFO_NO_RECORDS` are `NoRecords`, with the lesser of an SOA's TTL and its minimum as the negative TTL where the list holds an SOA; any other status, cancellation included, is no answer. As on Linux and Apple platforms, the query goes to the network the system is on, not to the `NetworkId` the lookup names.

The query is asynchronous. Its name, result, cancel handle, and the channel its answer is sent on live in one reference-counted allocation that the callback holds a reference to; a query that completes without the callback (`DnsQueryEx` not returning `DNS_REQUEST_PENDING`) has its answer read at once and that reference released. Dropping the lookup calls `DnsCancelQuery` where the callback has not started; the callback then runs with `ERROR_CANCELLED`, frees the records and releases the allocation. Every record list is freed with `DnsFree(..., DnsFreeRecordList)` once read.

### Rationale

Option 1 is the documented default, needs only `DNS_QUERY_REQUEST` (Windows 8), and gives the parser the bytes the server sent, so RFC 9460's validation stays in one place. Option 2 is the four-parsers problem of "Record resolution" in reverse: an encoder for each `DNS_SVCB_PARAM` kind, keys the structure may not carry (an unknown key, or one Windows adds later), and a request version older builds refuse. Option 3 needs a discriminator `DnsQueryEx` does not provide (the documented one, `DnsIsFlatRecord`, is not in the `windows` crate's bindings), for a shape that the request already rules out.

### Validated by

`platform::windows::dns::tests` on the Windows runner: answer-section HTTPS records in the flat shape read as their RDATA beside a CNAME and an additional-section record that are not (`https_records_of_the_answer_section_come_back_as_their_rdata`), a record whose byte count runs past its data skipped (`a_flat_record_is_read_only_within_its_data`), every no-records status with and without an SOA (`no_records_and_nxdomain_are_no_records_with_the_soa_negative_ttl`), other statuses as no answer, a real query that completes, one refused before it starts, and one dropped while a silent name server on loopback holds it, whose callback gets `ERROR_CANCELLED` and releases the query (`a_lookup_dropped_in_flight_cancels_and_releases_its_query`). The record lists are constructed as `DnsQueryEx` lays them out. Records from a public origin are not exercised by CI (tests have no internet dependency), and split DNS under NRPT rules on a device is #218.
