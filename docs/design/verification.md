# Open questions of device verification

What the device verification suite cannot answer, and what the docs may say about it meanwhile. The suite itself is designed in [verify.md](verify.md).

## Unmeasured questions

### Problem

The suite runs its scenarios one after another in a foreground app or a command-line runner, on an otherwise idle device. A passing report therefore says nothing about the questions below, and could be read as if it did.

### Constraints

- A claim is backed by netlab evidence or a deterministic test ([scope.md](../scope.md), "Why not reqwest"), and a fact the platform cannot observe is `Unknown` (Principle 4).
- Device-only behaviour is named as a coverage gap and tracked in an issue (CONTRIBUTING.md, "Tests").
- Nobody has the means to measure most of these today: a carrier, a satellite link, a range of vendors' phones, or a power measurement.

### Alternatives

1. An issue that stays open and lists the questions.
2. The list in this document, and an issue for a question once there is a way to measure it.
3. An issue for each question now.

### Choice

Option 2. No claim in the docs, the README or a release note rests on an answer to one of these; text that touches one says it is not measured.

| Question | Why the suite does not answer it | Where part of it is tracked |
|---|---|---|
| How background work, in this app or others, affects radio state, and so latency and energy | The app is in the foreground and nothing else is made to run | None |
| The energy cost of keepalive, reconnecting and the monitor | The report holds outcomes and durations, not energy | #104 for the policy, #10 for the measurement |
| Vendor power management that departs from stock Android | It differs per vendor and release; the emulator runs stock Android, and one phone stands for one vendor | #55 checks Doze and App Standby on one phone |
| Carrier behaviour: 464XLAT, NAT timeouts, proxies in the path | It belongs to the carrier, and no check identifies it | #136 for the facts reported behind 464XLAT |
| Satellite and ultra-constrained networks | No scenario or device reaches one | #187 for Apple, which reports `UltraConstrained` but has been tested on a fixture only; #105 for Android, which never reports it |
| Multipath TCP | It is off ([ADR 0003](../adr/0003-apple-network-framework.md)), and nobody is evaluating it | None |
| `Cellular` on Windows and Linux without a built-in modem | A USB-tethered phone probably appears as Ethernet; this has not been checked | #205 and #218, which need a modem |

When there is a way to measure a question, file an issue that names the device or network, the metric and the result that would answer it, and put its number in the last column. The row, and the rule above, stay until the result is recorded; only then is the row replaced with a link to where the answer is.

### Rationale

An open issue (option 1) has no condition that closes it, and a reader of the docs does not see it. An issue per question (option 3) adds several that nobody can start. A table beside the suite's design is found by whoever reads a report or writes a claim, and is changed in the pull request that answers a question.

This does not replace the rule that device-only behaviour is tracked in an issue. Where a question touches behaviour euripos already has, the last column names the issue that tracks it; the rest is about networks and devices, or about behaviour euripos does not have.

### Validated by

Review: nothing here is behaviour a test can check. A change that makes a claim about one of these questions is held to the table.
