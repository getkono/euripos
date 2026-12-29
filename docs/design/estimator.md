# Network quality

What the client has measured on each network it was on (#21): the round-trip time and the rate at which responses arrive. HTTP/2 window sizing (#22), the connection attempt delay (#242) and protocol selection (#20) are to read it. Only the first does yet, and only where `ClientBuilder::adaptive_http2` is on, which it is not by default ([ADR 0004](../adr/0004-http2-flow-control.md)).

The estimator **only observes**. By default no request, connection or timer depends on an estimate, so nothing here departs from a plain hyper client in the sense of `docs/scope.md` Principle 3, and no netlab win gates it. A consumer that acts on an estimate is gated.

Its accuracy is **not measured**, and its constants are placeholders until #224 measures it against netlab's profiles.

## Estimates

### Problem

The right HTTP/2 window, attempt delay or protocol depends on the round-trip time and rate of the network the device is on. The platforms report neither, or only a nominal link speed. The client's own connections show both.

### Constraints

- Principle 4: what nothing measured is unknown, never a likely value.
- It costs next to nothing when nobody reads it: no probe traffic, no timer, and no wake, with one exception. On macOS and iOS the round-trip time comes later, so a measured connection's task is woken once more for each one it asks for: at most once a second, and only while bytes arrive ("Cost").
- An estimate belongs to one network ([network-context.md](network-context.md), "Network identity"). One from the network the device left is wrong for the next.
- A connection moves into hyper's task, so whatever measures it moves with it.
- Network.framework (#103) feeds the same estimator, and quinn (#223) later does.
- Network.framework gives its values to a callback, some time after it is asked. No request may wait for them.

### Alternatives

For the round-trip time:
1. The transport's own: `tcpi_rtt` of `TCP_INFO` on Linux and Android, Apple's data transfer report, quinn's path statistics (#223).
2. The time from sending a request to its response head.
3. The time a connection takes to open.

For the throughput:
1. The bytes a connection receives while a response body arrives on it, over the time they take.
2. The same per response body, without what shares its connection.
3. The same for the whole client, over all its connections together, as Chromium does.
4. `TCP_INFO`'s delivery rate.

For combining samples:
1. A mean in which a sample's weight halves with a fixed time.
2. A weighted median of the last samples, as Chromium takes.
3. A fixed fraction of the old value per sample, as TCP does.

For a network with no identity:
1. Its samples are dropped.
2. They go to one shared unnamed entry.

### Choice

Option 1 in each. `crates/euripos/src/estimator.rs` holds it.

**Input.** `Estimator::record(&Stay, Sample)` takes a `Sample::Rtt` or a `Sample::Throughput` from any transport. It drops a sample when the current network has no identity or the stay the connection was made in is over, so a connection that outlives its network adds nothing to the next one. "Known limits" has the exception.

**TCP.** `Observed` wraps the stream the platform opened, below TLS and below a proxy's tunnel, and passes every call on unchanged. It measures only a connection that belongs to a stay: one to this host has none, and is not measured.

| Estimate | Sample | Rules |
|---|---|---|
| Round-trip time | `platform::round_trip_time`: the system's smoothed value on Linux, Android, macOS and iOS, none on Windows | Read when bytes arrive, at the first ones and then at most once a second. It is a sample only if the peer has acknowledged sent bytes (`tcpi_bytes_acked`; "Apple" below for macOS and iOS) since the last one taken from the connection. None from a peer on this host, such as a local proxy |
| Throughput | Bytes received on the connection from a response's head to the end of its body, TLS records included, over the time until the last of them | At least 64 KiB over 50 ms to 10 s. The stream waited for the network at least half of that time. A longer body gives a sample each second. Responses that share an HTTP/2 connection are one run |

**Apple.** `nw_data_transfer_report` covers a span of a connection. One report runs at all times. When a round-trip time is due, that one is collected and the next one starts. The read that asks for it does not wait: the callback leaves the values with the stream and wakes the task that reads it, and that task takes the sample. A connection that receives its only bytes in one read therefore still gives one.

| `TCP_INFO` | Report | Used as |
|---|---|---|
| `tcpi_rtt`, in microseconds | `transport_smoothed_rtt_milliseconds` | The sample. Below a millisecond it is 0, which is no measurement |
| `tcpi_bytes_acked` | none | A report is a new measurement if transport bytes were sent while it ran (`sent_transport_byte_count`), or if its time differs from the last one |
| peer address | the remote endpoint of the connection's current path | None from a peer on this host |

The report has a minimum, a variance and the retransmitted bytes too. The estimator takes none of them on any platform, so they are not read.

**Per network.** Each estimate is a mean in which a sample counts half as much for every 60 s since it was taken. Time alone does not change it. A client remembers the 16 networks it measured or was given last. Clones share the estimates; separate clients do not.

| Platform | Round-trip time | Throughput |
|---|---|---|
| Linux, Android | `TCP_INFO` | yes |
| macOS, iOS | data transfer report, in whole milliseconds | yes |
| Windows | unknown | yes |
| Android app whose JVM euripos cannot reach | unknown: no network identity | unknown |

**Cost.** On an x86_64 VM, for a connection that is measured:

| When | What | Measured |
|---|---|---|
| Each read, with the wait before it | Two clock reads and two uncontended locks | 75 ns |
| Each second a connection receives | One `getsockopt`, one `getpeername` and one update | 104 ns, without the system calls |
| The same, on macOS and iOS | Copies of the path and its endpoint, one report made and one collected, one block on the shared queue, one wake of the connection's task and one update | not measured |
| Each connection | One allocation | |
| Each connection on macOS and iOS, measured or not | One report made | not measured |
| Each request | Two uncontended locks and one clock read | |
| No traffic | Nothing | |

A connection to this host pays one branch per read. The stripped minimal client grows by 26,392 bytes on `x86_64-unknown-linux-gnu` (5,854,664 to 5,881,056, 0.5%), inside its budget ([ADR 0001](../adr/0001-crypto-provider.md)).

**Known limits.**

- *Just after a network change.* The current network is the one the monitor published last. It publishes another only after the platform has been quiet for 50 ms (1 s at most) and a second reading 500 ms later agrees. Until then a connection opened on the new network belongs to the old stay, and what it measures counts for the network the device left. That is normally the first round-trip time of each such connection, and the throughput of a response that arrives in that time. Nothing removes them: they halve with time like any other sample. Once the change is published, the stay is over and the connection adds nothing to either network.
- *A connection that only receives.* The kernel measures a round trip when sent bytes are acknowledged, so a long HTTP/1.1 download adds one round-trip time and then none until the connection sends again. The estimate can be as old as the last request.
- *Apple's whole milliseconds.* On a network with a round trip of a few milliseconds the value is coarse, and below one there is none.
- *Bytes sent on Apple platforms but not yet acknowledged.* If bytes already under way arrive before the acknowledgement, a report takes the older time for a new one.
- *Linux before 4.1*, which some devices updated to Android 10 may still run, does not report the acknowledged bytes. Each connection then gives one round-trip time.

### Rationale

The kernel keeps reporting its last round-trip time while a connection only receives. Taken each second, that one measurement would count as a new one each time, defeat the decay, and outweigh what other connections measure. `tcpi_bytes_acked` moves exactly when sent bytes are acknowledged. Watching for the client's own writes instead would take the old value when bytes already under way arrive before the acknowledgement, and `tcpi_last_ack_recv` moves with received data too.

A report does not say what was acknowledged, so on Apple platforms bytes sent stand in for it. The cost is small: a sample is only due when bytes arrive, and an answer carries the acknowledgement of its request. Counting every report instead would repeat one measurement for as long as a download lasts. The callback does not update the estimator itself: it runs on the queue all connections share, and the update runs a subscriber's code.

Samples from just after a network change could be held until the monitor has had time to publish it. Then no estimate would be there right after a request, on every network, to keep out a few samples on one the device has left; and a monitor that is slower still would let them through.

The transport times its own packets. A request's time to its head (option 2) includes the server's, and the time to connect (option 3) includes name resolution and addresses that did not answer. Reported as a round trip, either is a guess, so a platform that has only those reports none. Windows could supply one through `SIO_TCP_INFO`; no issue asks for it.

The throughput is timed by the client, so every platform has it. It is taken on the connection because that is what a window is sized for and because streams of one HTTP/2 connection share its rate: measuring each body alone (option 2) divides it by their number. The whole client (option 3) would be closer to what the network carries when several connections share it, but one idle response keeps such a measurement open; #224 decides whether that is worth it. The delivery rate (option 4) is that of what the client sends.

The rules leave out samples that say nothing about the network. A few packets measure how they were batched. A reader that rarely waits is reading what had already arrived, so it measures itself. A body that takes over ten seconds for 64 KiB is a server that sends as it goes, such as an event stream. What remains is still often too low, never knowingly too high: TCP starts slowly, a server may be slower than the network, and so may an HTTP/2 reader, whose full window looks like a network with nothing to send.

Decay by time (option 1) makes the first sample after a pause count for most of the value, and many samples in one second no more than the time they cover. A fixed fraction (option 3) has no notion of age. A median (option 2) has to keep the samples; it resists outliers better, and #224 can show whether that matters. 60 s is Chromium's half-life.

Dropping samples of an unnamed network (option 1) keeps two unknown networks from being taken for one. It also drops the first round-trip time of a process whose monitor has not read the network yet; the connection is read again a second later.

### Validated by

`estimator::tests`, on a paused clock and an in-memory stream:
- the mean: `a_sample_counts_half_after_each_half_life`, `a_sample_from_a_network_that_is_gone_or_has_no_name_is_dropped`, `the_network_left_alone_the_longest_is_forgotten`;
- the throughput: `throughput_is_the_rate_a_response_arrives_at`, `a_long_response_is_sampled_while_it_arrives`, `responses_that_share_a_connection_are_measured_together`, `a_response_that_tells_no_rate_is_left_out`, `a_reader_slower_than_the_network_is_not_measured`;
- the round-trip time: `the_round_trip_time_is_read_once_a_second_while_bytes_arrive`, `a_round_trip_time_counts_once_until_it_is_measured_again`, `a_round_trip_time_dropped_before_the_network_is_known_is_read_again`, and in `platform::tcp_info::tests` `a_peer_on_this_host_has_no_round_trip_time` and `only_an_acknowledgement_of_sent_bytes_counts_as_a_new_measurement`, against the kernel;
- one that comes later, as Apple's does: `a_round_trip_time_that_comes_later_is_taken_without_more_bytes`, and against Network.framework over loopback in `platform::apple::connection::tests` `each_report_covers_what_was_sent_since_the_one_before`, `a_peer_on_this_host_has_no_round_trip_time`, `only_a_report_with_bytes_sent_or_another_time_is_a_new_measurement` and `dropping_a_stream_whose_report_is_being_collected_releases_it`;
- `a_connection_with_no_network_to_measure_is_not_measured`.

`crates/euripos/tests/estimator.rs` sends real requests over HTTP/1.1, and over HTTP/2 in a tunnel, on the host's own network identity. On a host with no network these tests end early.

Coverage gaps: the accuracy of both estimates (#224); an Apple round-trip time above zero, since loopback's is below a millisecond (#245, with the ignored test `a_connection_over_a_real_network_has_a_round_trip_time`); and Android's `TCP_INFO`, which is compiled in CI while the `android` job runs no test (#182).

## Priors

### Problem

An app that starts on a network it knows begins from nothing, though its last run measured that network.

### Constraints

- A `NetworkId` means nothing outside its process: its hash is keyed per process so that a log cannot be matched to an address ([network-context.md](network-context.md), "Network identity"). It cannot be the key of anything stored.
- euripos writes nothing to disk on its own.
- Storage may block, and a request must not.

### Alternatives

1. Values in and out: `Client::network_quality(NetworkId)` to save, `Client::seed_network_quality(NetworkId, &NetworkQuality)` to give back. The app stores them, under its own name for the network.
2. A store trait the app implements, which the client calls to load and save.
3. A stable identity for a network, and a file euripos keeps.

### Choice

Option 1. A seeded estimate counts as one sample taken when it was given, so it halves with time and measurements soon outweigh it. It fills only an estimate the client does not have; it never replaces a measurement, or an earlier seed. Zero is no estimate.

### Rationale

Only the app can name a network across runs: by the SSID it has permission to read, by the kind of interface, or by where the user is. Every design therefore leaves the naming to it. A trait (option 2) adds a contract about threads, blocking and errors for what two calls do, and the client would have to guess when to save; the app knows, since it is told when it goes to the background ([api.md](api.md), "Lifecycle"). A stable identity (option 3) undoes the choice the identity rests on, and would not work on Android, whose network handle is new for each connection.

### Validated by

`estimator::tests::a_prior_gives_way_to_measurements_and_never_replaces_one`, `a_zero_is_no_estimate` and `the_largest_prior_is_read_back_without_a_panic`; `a_prior_is_what_the_client_knows_until_it_has_measured` in `crates/euripos/tests/estimator.rs`; the doctest of `seed_network_quality` compiles an app's save and restore.

## Tracing

### Problem

Someone who asks why a request was slow, or came over HTTP/1.1, needs to see what the client measured and chose.

### Constraints

- It costs next to nothing without a subscriber.
- No event names a host, an address or a URL.

### Alternatives

1. Events through the `tracing` crate.
2. The `log` crate.
3. A callback, or a list of decisions on `Client`.

### Choice

Option 1, with the target `euripos::estimator`:

| Event | Level | Fields |
|---|---|---|
| `network quality sampled` | trace | `network`, `sample`, and the estimates after it: `rtt`, `throughput` |
| `network quality seeded` | debug | `network`, `rtt`, `throughput` |
| `protocol chosen`, for each new connection | debug | `protocol`, `reason` |

The only protocol decision today is the server's, by ALPN; #20 adds its own reasons. The estimates are read through `Client::network_quality`, and a response's protocol through its `version()`. Events are for people: their names and fields are not part of the stable API.

### Rationale

`tracing` is in the dependency graph already, through h2, so this adds no crate, and an event without a subscriber is one load and a branch. `log` has no fields. A list on `Client` would be public API for decisions that do not exist yet.

### Validated by

`estimator::tests::samples_priors_and_protocols_are_traced`.
