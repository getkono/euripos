# Retries

When the client sends a failed request again on its own, how long it waits, and how much it may add to the load of a server that is failing (#7). `docs/scope.md` (Principle 3) keeps the retry policy evidence-gated, so it is **off by default** and its constants are placeholders until #199 measures them.

Three things look like it and are not. All are correctness and always on:

- a request the server did not process, on a stale connection or a refused HTTP/2 stream, is sent again by the pool ([baseline.md](../baseline.md), "Connection pool");
- a request with no connection yet moves to the network the device moved to ([network-context.md](network-context.md), "Connections across a network change");
- a route that cannot be connected to gives way to the next one the platform's proxy settings list ([proxy.md](proxy.md)).

## Retry policy

### Problem

A request on a phone fails for reasons that pass: the network was left while it was in flight, the server closed an idle connection just as the request was written to it, a connection could not be made for a moment, a busy server asked to be tried later. The caller sees one error and sends the request again by hand, usually at once, without knowing whether that is safe, and every client does so together when a server is struggling.

### Constraints

- A request that may have reached the server is repeated only when a repeat does no harm (RFC 9110 §9.2.2).
- Retries must not multiply the load on a server during an outage.
- A retry does not outlive the request's total timeout, and the caller never waits for one that cannot be sent.
- No timer while no request is waiting.
- Off by default, with nothing presented as evidence, until netlab shows a win (Principle 3).

### Alternatives

For the setting:
1. `ClientBuilder::max_retries(u32)`, 0 by default.
2. A public policy type with the backoff, the budget and the statuses as settings.
3. No setting: the policy lands with its evidence.

For what may be repeated:
1. Idempotent methods, and requests the caller marks with `Idempotent` in their extensions.
2. The same, and any method where no connection was made or the server answered `429` or `503`.
3. The same as 1, with an `Idempotency-Key` header as the mark.

For the budget:
1. A bucket of the client's own, filled by requests and by time.
2. tower's `TpsBudget`.
3. None: the number of retries per request is the only limit.

### Choice

Option 1 in each. `crates/euripos/src/retry.rs` holds the policy, and `Client::execute` applies it around each attempt.

**What is sent again.** A request whose method is idempotent (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`) or that carries `Idempotent`, whose body is held in memory, and that has retries left. The count covers the request and the redirects it follows. A retry repeats the last hop, with the cookies stored since. The mark holds for every hop, at another origin too, although a redirect drops the request's other extensions.

A `429` or `503` with no body gives its connection back before the wait, so the retry can use it ([baseline.md](../baseline.md), "Connection pool"). One with a body is not read to its end, so over HTTP/1.1 its connection is closed.

| Outcome | Sent again | Wait |
|---|---|---|
| `NetworkChanged` | yes | none |
| `Timeout` of kind `Connect`, `Tls` or `ReadStall` | yes | backoff |
| `Connect`, `Tls` or `Protocol`, when an I/O error, an early close or an HTTP/2 PING that was not answered ([ADR 0004](../adr/0004-http2-flow-control.md)) is the cause | yes | backoff |
| `429` or `503` | yes | `Retry-After`, then backoff |
| `Connect`, `Tls` or `Protocol` for another reason: an unusable URI or proxy, a refused tunnel, an untrusted certificate, a malformed response | no | |
| `Timeout(Total)`, `ProxyAuthRequired`, `Body`, `Redirect`, `Decode`, `Cancelled` | no | |
| Any other status | no | |
| A failure while the response body is read | no: the caller has the head, and maybe part of the body | |

When the policy does not send the request again, the caller gets the last error or response as it is, `Retry-After` included.

**`Retry-After`** is read in seconds and as an HTTP date (RFC 9110 §10.2.3), with the parser the cookie store uses for the same three formats. A date is compared with the response's `Date`, and with the device's clock only when there is none.

**Backoff.** The wait before the first retry is at most `BACKOFF_BASE`, 500 ms, doubled for each later one up to `BACKOFF_CAP`, 10 s. The first half of each is fixed and the second random. A `Retry-After` is added to it. A wait that would reach the total deadline is not started.

**Budget.** The client and its clones share a bucket that holds ten retries and starts full. Each retry takes one; each new request and each second put a tenth back. A retry after `NetworkChanged` takes none. An empty bucket ends the request with the failure it has.

### Rationale

*Setting.* The caller's one real choice is whether a repeat is worth it, and how often. Option 2 makes every placeholder constant public API, to be kept after a measurement replaces it. Option 3 leaves netlab, which measures what the public API can do ([netlab.md](netlab.md), "Variables"), with nothing to turn on.

*What may be repeated.* Option 2 is safe when no connection was made, but it repeats a `POST` on the strength of a status code, and #7 asks for idempotency as the one rule; a `POST` that can be repeated is marked. The mark is a type rather than a header (option 3) because whether a repeat is safe depends on the server honouring the key, which the header alone does not show. The mark follows a `307` or `308` because those resend the request as it was, key included, to the server the first one names for it, as a `PUT` is repeated there on the strength of its method; a caller who cannot vouch for that server follows no redirects. `429` and `503` are the statuses `Retry-After` is defined for; a `502` or `504` does not say the server wants the request again.

*Budget.* `TpsBudget` brings in tower, which nothing else in the crate needs, and its time-based reserve is a whole number of retries per second, more than a client that sends a few requests a minute should add; the bucket is about thirty lines. Time fills it as well as requests, or a client that sends one request a minute would wait hours to retry again after an outage. It is one per client and not per server, so a server that is down can use up the retries for the others: they then fail as they do with the policy off. `NetworkChanged` is free because it says nothing about the server: a device that moves fails all its requests in flight at once, more than ten of them perhaps, and each is sent once more over a network that has not failed. The retries per request still bound it.

*Backoff.* A retry that waits a random time from zero can land in the burst that lost the first attempt, so half is kept. The other half keeps clients that failed together apart; it is added to `Retry-After` for the same reason. A connection that broke waits too, although a stale one would succeed at once: the client cannot tell the two apart from the error.

*Clock.* A phone's clock can be wrong by hours, and `Date` puts both ends of the wait on the server's.

### Validated by

- `crates/euripos/tests/retry.rs`, over loopback: a broken connection, a refused one, `429` and `503`; a `POST` with and without the mark, a streaming body, a redirect, a marked `POST` redirected to another origin, cookies; the connection reused after an answer with no body; the last answer whole when the retries are spent or the wait is too long; and no retry by default.
- `client::tests::a_request_whose_network_changed_is_sent_again_on_the_new_one` and `client::tests::tls::a_request_whose_h2_connection_breaks_is_sent_again_only_by_policy`.
- `retry::tests`: the classification, `Retry-After`, the backoff's bounds and the budget.

These show what the policy does, not that it helps. Not covered: that it raises the completion rate or lowers a latency quantile on any path, which is #199.

## Hedging

### Problem

A request that is slow because one packet or one connection is unlucky could be overtaken by a second copy sent before the first has failed (#7).

### Constraints

- Every hedge is extra traffic, so none on a metered or constrained network (`docs/scope.md`, "Why not reqwest").
- Evidence-gated (Principle 3).

### Alternatives

1. Not built until a measurement asks for it.
2. Built and off, as the retry policy is.

### Choice

1. #199 measures it.

### Rationale

Hedging needs a latency percentile per origin, which nothing in the client records yet, and a rule for which of two responses wins. Over HTTP/2 both copies share the connection that may be the slow part, so whether it helps at all is the first question. Code that is off and unmeasured would answer none of that and would have to be kept.

### Validated by

Nothing to validate until #199.
