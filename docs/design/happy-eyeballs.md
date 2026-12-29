# Happy Eyeballs

How the client connects to a server that has several addresses, some of which may not work (#15). It follows draft-ietf-happy-happyeyeballs-v3-06 for TCP, except that it always starts with IPv6 ("Which family is first"). Racing is evidence-gated ([scope.md](../scope.md), Principle 3), so it is **off by default** until netlab shows a win (#242). QUIC, and an attempt delay taken from measured round-trip times, are not built; #242 holds both.

## Racing TCP attempts

### Problem

A name often has an IPv6 and an IPv4 address, and a phone's network may carry only one of them well. When the family tried first is broken so that packets are dropped, nothing fails: the kernel sends its SYN again for minutes.

By default the client tries addresses in the resolver's order, each once the one before has failed ([baseline.md](../baseline.md), "Transport"). With a broken first family it stays on the first address until `connect_timeout` (10 s) fails the request, and the address that works is never tried. The next request does the same.

**This default is worse than reqwest's.** reqwest connects through hyper-util's `HttpConnector`, which starts on the other family 300 ms after the first (`happy_eyeballs_timeout`, `client/legacy/connect/http.rs` in hyper-util 0.1.21) and uses whichever connects. On that network reqwest answers after about 300 ms and euripos fails. The scope asks for no worse than reqwest, and also for evidence before racing is turned on; the default stays off until #242 settles it with the evidence.

### Constraints

- Off by default, and without the option nothing about a connection changes.
- One implementation per platform (Principle 2). Names go through the system's resolver, so `/etc/hosts`, mDNS and split DNS hold.
- An attempt that loses leaves nothing: no connection in the pool, no measurement, no task.
- Attempts belong to the network they were made on ([network-context.md](network-context.md), "Connections across a network change"), and to the time between a suspend and a resume ([api.md](api.md), "Lifecycle").

### Alternatives

For the setting:
1. `ClientBuilder::happy_eyeballs(bool)`, `false` by default.
2. The delays as settings.
3. No setting: the code lands with its evidence.

For the lookups:
1. `getaddrinfo` once per family, at the same time.
2. `getaddrinfo` once for both, as the default does, and a race over its list.
3. Queries for `AAAA` and `A` through each platform's DNS API, as for HTTPS records.

For when an attempt has won:
1. When TCP is connected.
2. When the TLS handshake is complete, as the draft says a client SHOULD.

### Choice

Option 1 in each. `crates/euripos/src/platform/race.rs` holds the race, one future that owns every lookup and attempt.

1. The IPv6 and the IPv4 addresses are looked up at the same time, and the HTTPS records where they are read (below).
2. The first attempt starts once the IPv6 addresses and the records are in and there is an address, or 25 ms after the first address came, whichever is sooner (section 4.2).
3. Addresses are taken one of each family in turn, IPv6 first (section 5.3; "Which family is first" below). An answer that comes later takes its place among those not tried yet.
4. The next attempt starts 250 ms after the latest, or at once when the latest fails (section 6). Another attempt failing does not hurry it.
5. The first to connect is used, and dropping the race closes the others.

`connect_timeout` bounds all of it. When every address fails, the error is the last attempt's. A URI with an IP address has nothing to race.

The pool sees only the connection that won, and the estimator measures only that one. When the network is left, the request leaves with its race and starts again on the next network. A `suspend` or a `resume` closes the attempts in progress and the race starts over from the name, since one made before a freeze may never end; the request itself goes on.

| Platform | Lookup of one family | Race |
|---|---|---|
| Linux, Android | `getaddrinfo` with `ai_family` (`platform/addresses.rs`) | as above; on Android each socket is bound to the network first |
| Windows | `GetAddrInfoW` with `ai_family` (`platform/windows/dns.rs`) | as above |
| macOS, iOS | none | for a name, the option changes nothing: Network.framework resolves it and races its addresses itself, with the option on or off ([ADR 0003](../adr/0003-apple-network-framework.md)). For a host given addresses with `resolve`, the option decides whether the client races them ([parity.md](parity.md), "Addresses for a host") |

A connection to a proxy is raced too, over the proxy's addresses.

### Rationale

The switch lets an app that meets broken IPv6 opt in now, and gives netlab two sides to compare. The delays are the draft's, and settings for them (option 2) would be API to remove once they come from measurements.

One lookup for both families returns when the slower answer is in, so a resolver that drops `AAAA` queries holds the connection for seconds: the resolution delay needs them apart. Option 3 would answer differently from the system for every name DNS does not serve. The cost is a second thread of the blocking pool while the lookups run, and the order across families (next).

**Which family is first.** The draft says a client MUST sort the addresses by Destination Address Selection (RFC 6724, section 6) before it takes the families in turn (section 5.3), and the race does not do so across families. Within a family the system's order holds; across them IPv6 is first. So a system set to prefer IPv4, through `gai.conf` on Linux or the prefix policy table on Windows, is overridden while racing is on: IPv6 is used unless its addresses come over 25 ms after the IPv4 ones, or IPv4 connects first in spite of starting 250 ms later. Where IPv6 is broken, each connection costs one attempt's delay, or none where there is no IPv6 route and the attempt fails at once.

The system tells its order across families only in one lookup for both, which waits for the slower answer, and it does not sort a record's hints. Asking for it as well would hold every race for that answer, or change the first family from one connection to the next by which lookup won. Sorting here would mean reading each platform's policy, a second copy of what the system does. IPv6 first is also what the draft assumes for progress where both families have a default route (section 4.2). The default, without racing, keeps the system's order.

Waiting for TLS (option 2) would also get past a middlebox that accepts TCP and passes nothing on. It is left out because `connect_timeout` and `tls_timeout` bound the two steps apart, and a handshake that loses costs the server more than a SYN. #242 decides whether it is worth it.

### Validated by

- `platform::race::tests`, on a paused clock: the order and times of the attempts, late and missing answers, failures, and that no attempt is left when a race ends or is dropped. `the_system_resolves_each_family_apart` runs on Linux, Android and Windows.
- `crates/euripos/tests/happy_eyeballs.rs`, in a network namespace where IPv6 packets vanish: with the option a request is answered over IPv4, and by default it fails at the connect timeout; a proxy's addresses are raced (`the_addresses_of_a_proxy_are_raced`); a suspend and a resume each replace the attempt in progress, and a dropped request leaves none.
- `crates/euripos/tests/network_change.rs`, `a_request_still_connecting_moves_to_the_new_network`, with and without the option.

Coverage gaps: no netlab result (#242), so no claim that racing is faster. No test runs against a broken family on Windows, Android, macOS or iOS.

## HTTPS records

### Problem

A server's HTTPS records may name other hosts and ports for it, with address hints, and the protocols each speaks ([https-svcb.md](https-svcb.md)). The draft puts them before the origin's own addresses.

### Constraints

- A missing, slow or failed answer never stops a connection.
- A protocol an endpoint does not list is not attempted there (#15).
- The minimal client has a size budget ([ADR 0001](../adr/0001-crypto-provider.md)).

### Alternatives

1. Read them in a race where the `https-records` feature is on; off by default.
2. Read them in every race.
3. Leave them until HTTP/3 (#18).

### Choice

1. With the feature, a race for an `https` origin, reached directly and not on this host, looks its records up through `dns::Resolver`. Without it a race uses addresses alone. On macOS and iOS the feature does nothing.

- Endpoints are tried by priority, at most four, and then the origin itself. An alias's target comes before the origin.
- An endpoint is skipped when its protocols include neither `h2` nor `http/1.1`. Where all are skipped, the origin's own addresses are used, as if there were no records (RFC 9460, section 3).
- A record's hints stand in for a family until its lookup answers, and stay where that gives nothing.
- The certificate is checked for the request's host, whatever the endpoint. TLS offers the same protocols as ever; the records do not narrow it.

### Rationale

Until now nothing in the client called the resolver, so the linker left hickory out. Reading the records in every race (option 2) links it: the minimal client on x86_64 Linux grows from 6,020,416 to 7,543,192 bytes, past the budget of 6,348,928, for everyone who leaves racing off. The race alone costs 97 kB (5,923,480 before it). Option 3 leaves out what lets a server move its clients elsewhere. HTTP/3 needs the records too; #242 decides whether the feature stays.

Endpoints are limited because each may cost two more lookups, on two threads, and a zone may list any number.

A lookup still running when a connection is made is dropped with the race, and its answer is not cached: a resolver that is slower than connecting is asked again for the next connection.

### Validated by

`platform::race::tests` (`the_endpoints_of_the_records_come_before_the_origin`, `no_more_than_four_endpoints_are_tried_before_the_origin`, `an_alias_is_tried_before_the_origin`, `an_origin_whose_records_offer_only_http3_is_still_reached`, `hints_stand_in_until_the_addresses_come`, `records_that_do_not_come_hold_the_race_a_moment`), and `the_records_say_where_to_connect` in `crates/euripos/tests/happy_eyeballs.rs`: a real query, and a server only its record leads to. Which origins are asked about: `only_a_direct_https_origin_off_this_host_reads_https_records` in `pool.rs`, and `records_are_asked_for_only_for_https_without_a_proxy`, which counts the queries a name server receives.
