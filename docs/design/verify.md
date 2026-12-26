# Device verification

`crates/verify` is one suite of scenarios that runs unchanged in an Android app (#133), an Apple app (#134) and a command-line runner for Linux and Windows (#131), and reports as JSON. It checks what loopback tests on hosted runners cannot: real networks changing, real trust stores, real proxy settings, a device that sleeps. The crate is unpublished and outside the facade's dependency graph.

## Suite

### Problem

Whether euripos works on a phone moving from Wi-Fi to cellular shows only on the phone. A check written per platform drifts from its siblings, and a check done by hand leaves no record of what ran, on which device, at which revision.

### Constraints

- Only euripos's public API: the suite sees what an app sees.
- An app holds no test logic (CONTRIBUTING.md, "Code layout"), so everything it needs crosses one call.
- A check that cannot run on a device is skipped with its reason, never passed.
- No internet dependency in CI (CONTRIBUTING.md, "Tests").
- The workspace is built and tested with `--no-default-features`, with `euripos` having no crypto provider; a member that depends on `euripos` with its default features would turn the provider back on for every crate.

### Alternatives

For how a step that needs a person ends:
1. The person confirms it: Enter in the runner, a button in the app.
2. The suite waits for the step's effect (another network named, a request answered by the proxy), up to a timeout.

For the fault server:
1. hyper, as the tests' loopback servers are.
2. HTTP/1.1 written on the socket.

For the server of the checks that leave the device:
1. An `origin` setting, a URL the operator supplies; without it those checks are skipped.
2. A public host built into the suite.

### Choice

Option 2, option 2 and option 1.

A run takes a scenario name (or `all`), settings, and optionally a way to announce an instruction. Without the last, nobody is at the device, and each check that needs someone is skipped. The checks run one after another on the calling thread, on a tokio runtime of their own; a check that panics fails and the run goes on.

| Scenario | What it checks | Needs |
|---|---|---|
| `facts` | A network is named exactly when an IP version routes; the facts are the ones `expect` gives | `expect` for the second |
| `metering` | Metering and constraint are the expected ones, or follow the device's settings | `expect` or a person |
| `stale-connection` | A request after the server closed or reset the idle connection succeeds on a new one; a reset in place of an answer and a stalled response fail as what they are | Nothing |
| `tls` | A self-signed certificate is refused; the origin's is accepted | An `https` `origin` for the second |
| `late-context` | On Android, facts stay `Unknown` and `https` stays refused as TLS where the app gives euripos its `Context` only after first use; plain `http` works | The app running it by name, in a new process |
| `https-records` | Skipped: nothing in the public API shows whether the records were read ([https-svcb.md](https-svcb.md)) | #15 |
| `network-change` | The facts name the new network; a request to the origin the client was connected to succeeds, and how long it took | A person; `origin` for the second |
| `suspend-resume` | A request on a connection from before a suspend succeeds after it, and how long it took | A person; `origin` for a connection that leaves the device, and always on iOS |
| | On Android, the origin is unreachable in Doze, and a request on a connection from before it succeeds after it | A person, and `origin` |
| `proxy` | A proxy wanting credentials gets them; a request goes through the device's manual proxy, and through its PAC script | A person, or a device configured beforehand and `proxy_port` |

The settings are one JSON object, every field optional and an unknown one an error: `origin`, `proxy_port`, `expect` (fact name to value, such as `{"metering": "Metered"}`), `step_timeout_secs` (120), `break`, `os_version` and `device`. The runner has an option for each of the first five.

The proxy checks ask for a host under `.invalid`, which only the proxy answers for, so an answer proves the route. Once it is proven, the `proxy` fact fails a check only by contradicting it: Apple platforms report `Unknown`, and Windows reports `Automatic` for a manual proxy while automatic detection is on. A person who set the proxy is then asked to take it out, and the check waits until requests bypass it. The scenario runs last, so that a device left on the suite's proxy, which stops with its check, fails nothing after it. `proxy_port` says that the device is configured beforehand: the checks that use `origin` then go direct. On Linux the proxy is the process's environment: start the runner with `http_proxy=http://127.0.0.1:PORT` and `--proxy-port PORT`.

The origin has answered when its status is a success (2xx), so an error from something in front of it fails the check. A captive portal that answers 200 in place of an `http` origin passes; an `https` origin rules that out.

`late-context` must be the first use of euripos in its process, as the `Context` is looked for once ([android.md](android.md), "Embedding"). `all` skips it, and an app runs it by name.

iOS may close a suspended app's sockets, the fault server's among them, so `suspend-resume` is skipped there without `origin` rather than blame the client for it.

The report holds the platform, its version, the device, the architecture, the revision, the start time, the outcome, and each check with its scenario, outcome, detail, duration and timings. The run failed if a check did, passed if none failed and one passed, and is skipped otherwise. A run that cannot start is a failed report with an `error`. iOS tells a process neither its version nor its model without Objective-C, so its app passes `os_version` and `device`. The revision is `EURIPOS_VERIFY_REVISION` when the suite is compiled; `mise run verify` sets it, and the apps' builds must too, or it is `unknown`.

`break` names a check to fail although it passes, which proves that a failure reaches the report and the exit code.

The crate's `crypto-ring` feature, on by default, passes on to `euripos`; its dependency on `euripos` enables nothing.

### Rationale

A confirmation says that the person believes the step is done, and a mistaken one turns into a result; an observed effect is the thing checked, needs no input channel in the apps, and lets a driver such as adb take the person's place. Its cost is that a person who does nothing and a client that notices nothing look the same: both fail, and the detail says what was waited for.

The faults are the connection's: closing once idle, resetting, stopping halfway. hyper owns its connections and lets none of them be timed, and a request here is a `GET` with no body, so the server is small. It keeps the shape of the tests' servers rather than sharing their code, which lives in another crate's test targets.

A built-in host would put a dependency on someone's server in every run and send it traffic nobody chose.

### Validated by

`crates/verify/tests/runner.rs`. On Linux it plays the person: it moves the default route of a network namespace (`a_network_change_is_followed_and_survived`), stops and continues the process for longer than counts as a suspend (`a_request_after_a_suspend_is_checked`, whose sleep is an exception to CONTRIBUTING.md, "Tests": the absence is the test's input; `a_suspend_right_after_the_instruction_is_seen`, a unit test, sleeps for the same reason), sets the environment's proxy (`requests_go_through_the_configured_proxy`) and the trusted roots (`a_certificate_the_device_trusts_is_accepted`). The Android checks run in the app ("Android app" below). `every_scenario_completes_unattended` and the other unit tests run on every platform's CI job.

Coverage gaps, which need a device or an app: outside Android, metering and constraint following a setting, and a proxy or a PAC script set while the suite runs; the detection of a real suspend, on any platform.

## Entry points

### Problem

A Kotlin app and a Swift app each call the suite, and must be told what to ask of the person.

### Constraints

- A scenario name and settings in, a JSON report out (#131).
- On Android, euripos needs the JVM and the application `Context` through `ndk-context` ([android.md](android.md), "Embedding").
- An app's callback may belong to the thread that made the call.

### Alternatives

1. One blocking call with an optional callback for instructions.
2. A handle: start, poll for an instruction or the end, free.

### Choice

Option 1. C: `euripos_verify_run(scenario, settings, announce, context)` and `euripos_verify_free(report)`, declared in `crates/verify/include/euripos_verify.h`. JNI: `org.getkono.euripos.verify.Verify.run(Context, String, String, Consumer<String>)`, a static native method declared in Kotlin as `crates/verify/src/jni.rs` shows; its first call initialises `ndk-context`, so the app must not. The callback runs on the calling thread. The library builds as a `cdylib` for Android and a `staticlib` for iOS and macOS.

### Rationale

One call leaves the apps a background thread and a text view to write. A handle (option 2) would let an app cancel a run, which the step timeout already bounds, for a protocol both apps would have to implement.

### Validated by

`ffi::tests::a_scenario_runs_through_the_c_entry_point`. The JNI entry point: the `verify-android` CI job.

## Runner

### Problem

Linux and Windows machines run the suite without an app, in CI and with a person.

### Constraints

- A step that needs a person prints what to do and waits (#131).
- The report must be readable by a program while instructions are read by a person.

### Alternatives

1. Expect a person unless `--unattended` is given.
2. Expect one only when stdin is a terminal.

### Choice

Option 1. `mise run verify [SCENARIO] [OPTIONS]` prints the report on stdout and instructions on stderr, and exits with 0 when nothing failed, 1 when a check did or the run could not start, and 2 on a bad command line.

### Rationale

Over SSH stdin is often no terminal although a person is there; guessing would skip the checks the session is for.

### Validated by

CI's `verify` job on Linux and Windows: `mise run verify --unattended` completes, `mise run verify:selftest` shows that a broken check fails the report, and the report is kept as an artifact.

## Android app

### Problem

On Android the callback, the JNI path, the platform verifier and the proxy exist only inside an app, and most checks need someone to change the device's settings.

### Constraints

- The app holds no test logic (CONTRIBUTING.md, "Code layout").
- One command, on whatever device adb sees; no internet dependency in CI.
- The emulator covers API 29, the floor, and the newest stable level, with a build minified as a release is.
- A shell on Android cannot set a PAC script, or trust an authority.

### Alternatives

For who does what the suite asks of a person:
1. A driver on the machine adb runs on, which reads each instruction from the app's log and answers it over adb.
2. UI Automator tests that go through the system's settings.

For a server whose certificate the device trusts:
1. An origin on the driver's machine, whose authority the driver adds to the emulator's user store as root.
2. A public host.
3. An authority in the app's network security configuration.

For the PAC script:
1. The app as the emulator's device owner, which may set a global proxy.
2. The global settings, and a restart of the Android framework, which reads them only when it starts.

### Choice

Option 1 in each. `apps/android` is one activity that passes a scenario and settings, from its fields or an intent, to `Verify.run`, writes instructions to the screen and the log, and writes the report to its external files directory. It contains rustls-platform-verifier's Kotlin component at the version in `Cargo.lock`, a device admin, and a receiver, open to adb alone, that sets the PAC script.

`mise run verify:android` (`apps/android/drive`) builds the library for the device's ABI and the app, installs it, runs every scenario, answers each instruction, runs `late-context` in a new process, and leaves the reports in `target/verify-android`. It fails when a check failed or, on an emulator, was skipped although the driver provides for it, which leaves `https-records`, and `late-context` within `all`; this holds for a scenario run by name too. It puts back the settings it changed. `--release` builds the app minified. `--restricted` builds it without `ACCESS_NETWORK_STATE` and expects unknown facts, which fails until #135.

On an emulator, `verify-origin` serves the origin at `10.0.2.2`, which every network of the emulator reaches. On a phone the driver takes `--origin`, and leaves to the person what needs root or a device owner: suspending the app, and the PAC script. The metering step changes the setting of the Wi-Fi network the device is connected to, and falls to the person when it is on none.

### Rationale

The instructions are the suite's, so the driver needs no second description of each scenario, and an instruction it does not know is shown to the person. Settings screens (option 2) differ by version and vendor.

The verifier builds its trust manager from the system's store and never reads the anchors of the network security configuration (option 3). A public host (option 2) is an internet dependency.

A device owner is set and removed over adb where the device has no accounts, and changes the proxy while the app runs, which is the case to check. A framework restart (option 2) ends the app.

### Validated by

CI's `verify-android` job, on API 29 and 37.2, each as a debug build and minified; it keeps the reports. The driver on a phone has not been run: #55.
