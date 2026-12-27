# netlab methodology

What a netlab measurement varies, what it holds fixed, what it reports, and when a difference counts as a win or a regression (#82). `docs/scope.md` (Principle 3 and "Development is driven by measured paths") says *that* every optimization is measured; this document says *how*, so a result from one run can be compared with a result from another. It does not repeat what is defined elsewhere:

- the runtime cues the client adapts to: [scope.md](../scope.md), "What euripos is";
- the network facts and the rule that an unobserved fact is `Unknown`: [network-context.md](network-context.md);
- the workloads and the JSON a client prints: [baseline.md](../baseline.md), "Baseline program";
- the baseline revision: [baseline.md](../baseline.md), "Baseline revision";
- binary size: the `size-budget` workflow and [ADR 0001](../adr/0001-crypto-provider.md), "Binary-size budget".

The numbers below marked *initial* are a starting point. The A/A check in #83 (one revision measured against itself) confirms or replaces them on the lab machine, and the change that replaces one says what was measured.

## Variables

### Problem

A difference between two results means something only if the two runs differed in the variable under test and in nothing else that moves the metric.

### Constraints

- netlab replays paths between Linux network namespaces (scope, step 2); devices go through a Linux gateway (#10).
- Nothing in the public API exists only for netlab ([baseline.md](../baseline.md), "Baseline program", Constraints).
- A network fact the platform cannot observe is `Unknown` (scope, Principle 4).

### Alternatives

1. Name every variable as independent, controlled or measured, and record the controlled ones with each result.
2. Hold the environment fixed by convention (one lab machine) and record only the variables under test.

### Choice

1. Every run belongs to one cell, keyed by its independent variables, and every result carries the environment record.

**Independent variables** (what a comparison varies, one at a time):

| Variable | Values |
|---|---|
| Client | euripos at a revision; the baseline (`v0.1.0`); unmodified hyper-util; reqwest; the platform's native client (below) |
| Revision pair | the two git revisions of an A/B run, for example `v0.1.0` and `HEAD` |
| Path | a fixed netem profile (#83) or a replayed PathTrace trace that passed calibration (#5) |
| Protocol | HTTP/2 or HTTP/1.1, chosen by the origin the client is sent to ("Fixed profiles and workloads") |
| Workload | `download`, `small`, `upload`, and a long poll as a late-answering download ([baseline.md](../baseline.md)) |
| Network facts | interface kind, metering, constraint, set through the platform's own source (NetworkManager on Linux), never through a test-only hook |

**Controlled variables**, held fixed within a comparison and written to the environment record: CPU model and core count; frequency governor; turbo and SMT state; the cores the client, server and path namespaces are pinned to, and IRQ affinity; kernel version; NIC offloads (GSO, GRO, TSO) inside the namespaces; the qdisc layout, with delay and jitter in a different qdisc from rate (#5, Notes); the TCP congestion control; rustc version; build profile (`--release`); the test server's implementation, version, certificate and TLS session-ticket setting; the workload arguments (`--requests`, `--concurrency`, `--upload-bytes`).

The `Cargo.lock` hash of each client built is recorded with its side and is not a controlled variable: a client is built with the lockfile of its own revision, which is part of what the revision pair varies. The report says when the two differ.

**Measured variables**: the fields `examples/baseline.rs` prints (`completed`, `failed`, `errors`, `bytes_sent`, `bytes_received`, `elapsed_ms`, and the `p50`, `p90`, `p99` and `max` of `head_ms` and `complete_ms`), plus timer wakeups and bytes on the wire measured outside the client. #83's harness reads bytes on the wire from the client interface's counters; it does not measure timer wakeups, which #5 lists. Every reference client prints the same schema (#84, #85).

### Rationale

Option 2 hides the variables most likely to move a latency quantile, such as the governor, offloads and qdisc layout, and makes a result from a second machine uncomparable. Setting facts through the platform source keeps the measured path the one a user runs, which a hook would bypass, and is the only option Principle 4 and the no-netlab-API constraint allow.

### Validated by

#83: every results file carries the environment record, and a comparison whose two sides differ in a controlled variable is refused.

## Comparison and the regression rule

### Problem

Repeated runs of one client on one path differ. A difference smaller than that spread is noise, and calling it a win or a regression is wrong in both directions.

### Constraints

- Principle 3: an optimization shows a win over the baseline and over reqwest on a named metric.
- Before and after: a change is compared with the revision it replaces as well as with the baseline.

### Alternatives

1. Repeated, interleaved runs per cell; the difference of medians with a bootstrap confidence interval; a threshold on the size of the difference.
2. One run per cell, compared directly.
3. A significance test (Mann-Whitney U) with no threshold on size.

### Choice

1. *Initial values:* 10 runs per cell after one discarded warm-up run, with the two sides interleaved (A B A B …) so drift during a batch falls on both. The statistic is the median across runs of each measured variable. A difference is the difference of the two medians, with a 95% bootstrap confidence interval (10 000 resamples). A difference is a **win** or a **regression** when its interval excludes zero *and* it is at least 2% of the baseline's median for a latency or throughput metric, or at least 1 percentage point for completion rate. Anything else is reported as **no difference**. A result names the metric, path, protocol, workload and both revisions.

### Rationale

One run (option 2) cannot tell a change from noise. A test with no size threshold (option 3) calls a 0.1% shift a win once there are enough runs, which is not a difference a user sees. Medians and a bootstrap interval assume no distribution, and latency quantiles are not normal.

### Validated by

#83's A/A check: `v0.1.0` measured against itself on every profile and workload reports no difference. If it reports one, the run count or threshold is wrong and is raised in the change that shows it.

## Quiet machine

### Problem

Other load on the lab machine (a build, a browser, a cron job, thermal throttling) moves latency quantiles by more than the differences netlab is meant to find.

### Constraints

- Hosted CI runners share hardware and cannot be made quiet, so netlab results come from a dedicated machine and not from CI.

### Alternatives

1. A preflight before each batch, and a check after it, that abort the batch when the machine is not quiet.
2. Trust the operator to keep the machine idle.

### Choice

1. *Initial values:* the preflight requires the `performance` governor on the pinned cores, turbo off, at least 95% idle CPU on every core over a 10-second sample with the lab's own processes stopped, and no more than half a core of work on the whole machine in that sample. It refuses a virtual machine, whose host cannot be seen. A batch is discarded if any thermal-throttle counter of the pinned cores rises during it. A discarded batch is reported, never silently rerun. Where the kernel exposes no throttle counter (AMD), the results say that throttling is unknown.

### Rationale

An unattended check makes the condition reproducible and records why a batch was thrown away. Option 2 cannot be verified after the fact. The idle share is per core because a share over the whole machine does not see one busy core among many: a loaded core of 32 leaves the machine 97% idle. The limit on the total catches the same load when the scheduler moves it between cores.

### Validated by

#83: the preflight refuses to start under a synthetic load (`stress-ng` on a non-lab core), and the A/A check above passes on an idle machine.

## Reference clients

### Problem

Beating hyper and reqwest says nothing about whether euripos is as good as the HTTP stack each platform already ships, which is what an application developer would otherwise use.

### Constraints

- Principle 3's gate is the plain hyper baseline and reqwest. A native client is not available on every platform in the same form, and some (URLSession, Cronet) run their own transport, so they cannot be a uniform gate.
- Each reference prints the [baseline.md](../baseline.md) JSON schema and runs the same workloads.

### Alternatives

1. Native clients measured and reported beside every result, not gating.
2. Native clients as a third gate: no worse than the native client on the named metric.
3. No native clients.

### Choice

1. The references, outside the `euripos` crate's dependency graph:

| Platform | Reference | Where |
|---|---|---|
| all | unmodified hyper-util `client::legacy::Client`, reqwest | #84 |
| Linux | libcurl (Linux has no OS-native HTTP client) | #85, in the namespaces |
| macOS | URLSession | #85, through the gateway (#10) |
| Windows | WinHTTP | #85, through the gateway (#10) |
| iOS | URLSession | #10 |
| Android | Cronet and HttpURLConnection | #10 |

### Rationale

Option 2 would make an optimization's merge depend on a stack euripos does not control and cannot match feature for feature, such as URLSession's own HTTP/3. Option 3 hides the comparison an adopter asks first. Reporting without gating keeps that comparison visible and the gate the scope sets.

### Validated by

#84 and #85: each reference produces a results file in #83's format, and #9's comparison table cites them. `netlab run --references` measures the Rust programs as sides of a batch ("Harness"): `crates/netlab`'s unit tests hold what each side is compared with, and a smoke run with `--references hyper-util,reqwest --protocols h2,http/1.1` writes a results file with a side for each over both protocols. A citable result needs the lab machine.

## Rust reference programs

### Problem

Principle 3 compares every optimization with an unmodified hyper-util client and with reqwest, so each needs a program that runs the workloads of [baseline.md](../baseline.md), "Baseline program", and prints its object.

### Constraints

- What the programs depend on stays out of the `euripos` crate's dependency graph, so its binary-size budget does not see it.
- `deny.toml` bans aws-lc-rs across the workspace, and reqwest's default TLS feature brings it.
- The programs measure the client and not a difference between two programs: the same workload loop, clock and statistics.
- `examples/baseline.rs` builds alone at any revision, so it cannot share code with another crate.

### Alternatives

1. One unpublished workspace crate with a program per client over one shared workload loop.
2. A Cargo workspace of its own in a netlab directory, with its own lockfile.
3. A program per client among the examples of `crates/euripos`.

### Choice

1. `crates/netlab-reference`, with the programs `reference-hyper-util` and `reference-reqwest`. They take the arguments of `examples/baseline.rs` and print its fields. `cargo build --release --locked -p netlab-reference` builds both.

| Field | In a reference program |
|---|---|
| `client` | the package measured, `hyper-util` or `reqwest` |
| `version` | that package's version in the `Cargo.lock` the program was built from |
| `errors` | `Connect` (no connection, or a failed TLS handshake), `Request` (a failure after that and before the response head) or `Body` (the response body broke off) |

Both clients keep their defaults, so what they do differently from the baseline is part of what is measured:

| | hyper-util | reqwest |
|---|---|---|
| Built with | `client::legacy::Client::builder`, over hyper-rustls's connector | `Client::builder`, with the default features except the crypto provider |
| `TCP_NODELAY` | off | on |
| TCP keepalive | off | after 15 s idle, then every 15 s, 3 probes |
| `TCP_USER_TIMEOUT` (Linux and Android) | the system's | 30 s |
| Happy eyeballs, on a host with IPv6 and IPv4 addresses | the other family is tried too after 300 ms | the same |
| Request timeout | none | none |
| Retries | a request a reused connection closed on before sending it | that, and up to 2 more of a request the server refused unprocessed over HTTP/2 (`REFUSED_STREAM`, or a `GOAWAY` with `NO_ERROR`) |
| Redirects | not followed | followed, up to 10 |
| System proxy | not read | used |

The defaults are those of hyper-util 0.1.21 and reqwest 0.13.5. The baseline has no keepalive and no happy-eyeballs race where it opens the socket itself, which is everywhere but on macOS and iOS ([baseline.md](../baseline.md), "Transport").

TLS is the baseline's in both: rustls on ring, with the platform verifier, offering HTTP/2 and HTTP/1.1.

### Rationale

The workspace's lockfile, lints, licence and advisory checks and CI jobs cover option 1 with nothing added, and the references get the same hyper, h2 and rustls versions as the euripos of the same revision, so a difference is not a dependency's. Option 2 needs a second lockfile kept in step and its own CI steps. Its one gain, reqwest on its default aws-lc-rs, would make a comparison with euripos also one between crypto providers, which is #60's question. Option 3 puts reqwest among the library's development dependencies.

The loop and the statistics repeat `examples/baseline.rs`, which the last constraint forces; a test holds the field names. The two programs share one build, so Cargo gives hyper-util the features both need. Features of these crates add items and change no default.

### Validated by

`crates/netlab-reference`'s unit tests (argument parsing, percentiles, the locked version) and `tests/loopback.rs`, which runs each client against a loopback server and checks the object, its counts and its error kinds. It also starts both programs and checks the object on stdout and the exit codes; exit code 1, a client that could not be built, is checked on Linux only. CI builds and runs the tests on every platform with the rest of the workspace, except that the iOS and Android jobs do not start the programs. The tests use plain HTTP. Every workload over HTTPS against netlab's own server, and that both clients choose HTTP/2 when it is offered, were checked by hand.

## Fixed profiles and workloads

### Problem

A comparison needs paths that are the same in every batch, and workloads long enough to time on the fastest path and short enough to repeat on the slowest.

### Constraints

- Delay and jitter in a different qdisc from the rate (#5, Notes).
- The workloads and arguments of `examples/baseline.rs`, which `v0.1.0` already fixes.
- Both sides of a comparison meet the same path.

### Alternatives

1. netem for delay, loss and jitter, with jitter as delivery slots (`slot`), and a `tbf` child for the rate.
2. The same, with jitter as netem's `delay TIME JITTER`.
3. One netem qdisc for everything.

### Choice

1. Each direction of the path has that qdisc tree, with a buffer of 100 ms at the profile's rate. A packet waits up to the jitter for its slot, in each direction, so the round trip is the RTT plus zero to two jitters.

| Profile | RTT | Jitter | Loss, each direction | Down | Up | Requests of `download` and `upload` |
|---|---|---|---|---|---|---|
| `lan` | 1 ms | none | none | 1 Gbit/s | 1 Gbit/s | 50 |
| `broadband` | 20 ms | none | none | 100 Mbit/s | 20 Mbit/s | 10 |
| `wifi` | 30 ms | 4 ms | 0.5% | 50 Mbit/s | 20 Mbit/s | 5 |
| `lte` | 60 ms | 10 ms | 0.1% | 20 Mbit/s | 8 Mbit/s | 5 |
| `weak-cellular` | 200 ms | 30 ms | 2% | 1.5 Mbit/s | 750 kbit/s | 2 |

| Workload | What it runs |
|---|---|
| `download` | GETs of 1 MiB, one after another |
| `small` | 100 GETs of 4 KiB, 8 at a time |
| `upload` | POSTs of 256 KiB, one after another |
| `long-poll` | 2 GETs answered after 1 s |

All are HTTPS. The server process holds one origin per protocol, with the same certificate and answers, and a cell's protocol says which one its client is sent to:

| Protocol | Port | Offered by ALPN |
|---|---|---|
| `h2` | 8443 | `h2`, then `http/1.1` |
| `http/1.1` | 8444 | `http/1.1` |

The client programs run unchanged, those of `v0.1.0` included: they offer both versions and the origin settles which one is used. netlab does not observe what a client negotiated, so a revision that no longer offered HTTP/2 would run its `h2` cells over HTTP/1.1.

The queues are emptied before each run, and netem's loss is seeded with the number of the repetition, so both sides of one repetition draw from the same loss sequence. Slots are not seeded. The kernel's per-destination TCP metrics are off, so a run inherits nothing from the one before it. Offloads are off, so netem delays and drops packets and not batches of them.

### Rationale

On a 60 ms, 20 Mbit/s path, a 2 MB TCP download over option 2 with 5 ms of jitter was reordered 448 times by the kernel's `TCPSACKReorder` counter, and over option 1 with 10 ms slots twice. Wi-Fi and cellular links deliver in order, so option 2 would measure loss recovery that no phone runs. Option 3 is what #5 rules out.

An option of the client program would choose the protocol only from the revision that added it, and `v0.1.0` has none.

The profiles are round figures for a kind of path, not measurements of one; #5's replayed traces are.

### Validated by

`crates/netlab`'s unit tests hold the `tc` arguments and check that a client offering both protocols negotiates each origin's own; `mise run netlab:smoke` runs two profiles end to end, and with `--protocols h2,http/1.1` both protocols.

## Harness

### Problem

A batch needs network namespaces, pinned cores and CPU settings that only root may change, and has to leave the machine as it found it.

### Constraints

- One command does everything (#83): it checks the tools, sets the governor and turbo and restores them on exit, runs the A/A check and the batch, and writes the results file.
- The harness is built and tested in a virtual machine, where it must not produce a result anyone can cite.
- No CI job: hosted runners are not quiet machines.

### Alternatives

1. An unpublished workspace crate that runs unprivileged, with one helper process under `sudo`.
2. The same crate, run whole as root.
3. Shell scripts over `ip netns`.

### Choice

1. `crates/netlab`, which does not depend on `euripos`: it exports each revision with `git archive` and builds the client programs there, with that revision's lockfile and this checkout's toolchain.

- **Namespaces.** Client, path and server are network namespaces inside a user namespace, held open by processes that end with the harness, as the client and the server do. Nothing is left behind however it ends, and no root is needed.
- **The root helper** sets the governor and turbo, and has each interface's packets processed on the core of the role that receives them (RPS), so the path's work is not done on the client's core. It restores the CPU settings when its standard input closes, which happens however the harness ends. It ignores the signals Ctrl-C and a closed terminal send.
- **Cores.** One physical core per role, the fastest there are, leaving out the one holding CPU 0 where there are more than three. `--cores` overrides it. The client therefore runs on one core.
- **Interrupts.** The default IRQ affinity is recorded and not changed. The lab's packets cross no hardware interface.
- **A/A in the same batch.** The baseline runs twice, as `a` and as `control`, interleaved with the candidate `b` (a, control, b, a, control, b, …). A batch whose control differs from its baseline is not citable. This costs half as much again as the A/B runs alone, where a separate A/A batch costs as much again and checks a different hour.
- **References.** `--references hyper-util,reqwest`, or one of the two, adds a side for each reference program, named for its client and interleaved with the others (a, control, b, hyper-util, reqwest, a, …). The candidate is compared with each by the regression rule. A reference is built at the candidate's revision, so the two share their hyper, h2 and rustls versions; a candidate older than `crates/netlab-reference` is refused, and so is `--aa`, which has no candidate. A reference gets the arguments every other side gets and meets the same origins, so it runs each protocol the batch selects. References are off by default, because each adds the runs of a whole side.
- **Smoke runs** (`--smoke`) go ahead on a machine the preflight refuses, list its refusals, and are never citable. They use the root helper only where `sudo` needs no password. A batch with fewer than 10 runs per cell is not citable either.

### Rationale

Option 2 runs two revisions of a client as root for no gain, and leaves root-owned files in the checkout. Option 3 leaves namespaces and a changed governor behind when it is killed, and puts the statistic in a second language. A restore through a second `sudo` at the end of a batch could need a password nobody is there to type.

### Validated by

Unit tests of the preflight, the restore and the refusals, over made-up `/sys` and `/proc` files. On the virtual machine it was built on, whose CPUs offer no governor or turbo, a batch was refused with and without `stress-ng`, and a smoke run ended by SIGINT, SIGTERM or SIGKILL left no process behind. The checks on an idle machine (the preflight accepts it, and refuses it under `stress-ng`; the A/A check agrees) need the lab machine.

## Results file

### Problem

An `evidence-gated` issue cites a result, and a reader has to be able to check what was measured and under what conditions.

### Constraints

- The environment record and the refusal rule of "Variables".
- The reference clients (#84, #85) produce the same file.

### Alternatives

1. One JSON file per batch, with every run as the client printed it and the comparisons made from them.
2. The comparisons alone.

### Choice

1. `target/netlab/results/<start time>.json`:

| Field | Holds |
|---|---|
| `format` | `3`; another version is refused |
| `started_at` | Unix time in seconds |
| `citable`, `not_citable_because` | whether it may be cited, and each reason it may not |
| `notes` | facts that do not disqualify it |
| `environment` | the controlled variables, by name |
| `sides` | for `a`, `control`, `b` and each reference (`hyper-util`, `reqwest`): the client and its version as its program printed them on the warm-up run (a program that does not print both stops the batch there), and the revision it was built at, with its commit and its `Cargo.lock` hash |
| `cells` | per profile, protocol and workload: the profile, the protocol by its ALPN name, the client's arguments, and each side's runs, the client's object beside its bytes on the wire |
| `comparisons` | `control` and `b` against `a`, and `b` against each reference, each naming both its sides: per cell (profile, protocol and workload) and metric, the medians, their difference, its interval and the verdict |

`netlab compare FILE[:SIDE] FILE[:SIDE]` compares two sides, of one file or of two. It refuses sides whose environments or cells differ, a cell's protocol included, and names what differs. Sides of two batches were not interleaved, so their comparison is not citable. A metric some run did not measure (no request completed) is reported as not measured.

### Rationale

With the runs in the file, a comparison can be made again when the rule changes. A file of format 1 does not record its protocol, and one of format 2 does not record each side's client, so both are refused like any other version rather than converted. The bootstrap is seeded, so the same file always gives the same report.

### Validated by

`crates/netlab`'s unit tests of the comparison and its refusals.

## Running a batch

On the lab machine, after a reboot, with nothing else running:

1. `mise run netlab` compares `v0.1.0` with `HEAD` on every profile and workload over HTTP/2. It says how long that takes before it starts, and what is missing if a tool is. `sudo` asks for a password once.
2. Options go after the task name: `--baseline REV`, `--candidate REV`, `--aa` (no candidate), `--references` with `hyper-util`, `reqwest` or both, `--repetitions N`, `--profiles`, `--protocols` and `--workloads` with comma-separated names, `--cores CLIENT,PATH,SERVER`, `--out FILE`. `--protocols h2,http/1.1` runs every selected profile and workload over each protocol, which doubles the cells and the stated duration: the default batch goes from about 33 minutes to about 66. `--protocols http/1.1` alone takes as long as HTTP/2 alone. A result that shows an optimization's win over reqwest (scope, Principle 3) needs `--references hyper-util,reqwest`, which takes the default batch from about 33 minutes to about 55.
3. It prints the report as Markdown and exits 0 only when the batch is citable. Attach the results file to the issue that cites it.
