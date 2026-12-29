# Device verification

`crates/verify` is one suite of scenarios that runs unchanged in an Android app (#133), an Apple app (#134) and a command-line runner for Linux and Windows (#131), and reports as JSON. It checks what loopback tests on hosted runners cannot: real networks changing, real trust stores, real proxy settings, a device that sleeps. What it cannot answer is listed in [verification.md](verification.md#unmeasured-questions), "Unmeasured questions". The crate is unpublished and outside the facade's dependency graph.

## Suite

### Problem

Whether euripos works on a phone moving from Wi-Fi to cellular shows only on the phone. A check written per platform drifts from its siblings, and a check done by hand leaves no record of what ran, on which device, at which revision.

### Constraints

- Only euripos's public API: the suite sees what an app sees. The one exception is what the system's resolver answered for HTTPS records, which no app is told ([https-svcb.md](https-svcb.md), "Device check").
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
| `https-records` | The system returns the HTTPS records of a host that offers `h3`, and says within a second that another host has none ([https-svcb.md](https-svcb.md), "Device check") | `records_host`; `recordless_host` for the second |
| `network-change` | The facts name the new network; a request to the origin the client was connected to succeeds, and how long it took | A person; `origin` for the second |
| `suspend-resume` | A request on a connection from before a suspend succeeds after it, and how long it took, on a client that is told nothing; then on one that the app's own background and foreground events suspend and resume, and when each arrived | A person; `origin` for a connection that leaves the device, and always on iOS; `lifecycle_events` for the second |
| `doze` | On Android, the origin is unreachable in Doze, and a request on a connection from before it succeeds after it | A person, and `origin` |
| `wpad` | On Windows, requests go through the proxy of the PAC script the network names (WPAD), and directly after a move to a network that names none | A person, `proxy_port`, and both networks |
| `windows-settings` | On Windows, metering follows "Metered connection" and the `proxy` fact follows Settings through `Direct`, `Manual` and `Automatic`, each back to where it began, on one network | A person |
| `proxy` | A proxy wanting credentials gets them; a request goes through the device's manual proxy, and through its PAC script | A person, or a device configured beforehand and `proxy_port`, which passes only the check of its own configuration |

The settings are one JSON object, every field optional and an unknown one an error: `origin`, `proxy_port`, `records_host`, `recordless_host`, `expect` (fact name to value, such as `{"metering": "Metered"}`), `step_timeout_secs` (120), `break`, `os_version`, `device` and `lifecycle_events`. The runner has an option for each but the last three, which an app sets.

The proxy checks ask for a host under `.invalid`, which only the proxy answers for, so an answer proves the route. Once it is proven, the `proxy` fact fails a check only by contradicting it: Apple platforms report `Unknown`, and Windows reports `Automatic` for a manual proxy while automatic detection is on. A person who set the proxy is then asked to take it out, and the check waits until requests bypass it. The scenario runs last, so that a device left on the suite's proxy, which stops with its check, fails nothing after it. `proxy_port` says that the device is configured beforehand: the checks that use `origin` then go direct. On Linux the proxy is the process's environment: start the runner with `http_proxy=http://127.0.0.1:PORT` and `--proxy-port PORT`.

Where the fact is `Unknown`, a second request tells a manual proxy from the PAC script: the script sends `direct.euripos-verify.invalid` direct, and a manual proxy serves it like any other host. That holds when the system cached the script. The check of the other configuration is skipped, so covering both on a device configured beforehand takes two runs; `scripts/verify-apple --unattended`, which configures both itself, needs one. A PAC script other than the suite's that sends every host to the proxy looks like a manual proxy.

Where the fact is reported, `pac-script` passes only when `/proxy.pac` was fetched from the fault server during the check: Windows reports `Automatic` and uses the fixed proxy when automatic detection is on and finds nothing. A request that went through the proxy without a fetch skips the check. The system may also have cached the script in an earlier run on the same `proxy_port`, which looks the same to the suite, so it is not a failure; configuring the device for another port rules the cache out. Without `proxy_port` each check has a port of its own, and so a script URL that is almost always new.

`metering` and `proxy` take one change as proof, on any network. `windows-settings` also asks for the way back, and fails when the network changed meanwhile, because on Windows a setting and a network change reach the monitor by different signals. `wpad` needs the network to serve only the script's URL, by DHCP option 252: the script and its proxy are the fault server on `proxy_port`. It requires the `proxy` fact to be `Automatic` on both networks, so a script or a proxy left in the device's own settings, which the second network would not end, cannot pass for a discovered one. Direct means that the fault server saw a request in origin form and that no connection was made for a name under `.invalid`, which a proxy that loopback bypasses would have answered for.

The origin has answered when its status is a success (2xx), so an error from something in front of it fails the check. A captive portal that answers 200 in place of an `http` origin passes; an `https` origin rules that out.

`late-context` must be the first use of euripos in its process, as the `Context` is looked for once ([android.md](android.md), "Embedding"). `all` skips it, and an app runs it by name.

The end of an idle connection can reach the client late: a macOS runner took over 500 ms to report a reset (#212). A request written before then fails, because the client does not repeat what it may have sent ([retry.md](retry.md)). So `closed-while-idle` and `reset-while-idle` repeat the whole exchange, on a new server and with a new client, when the request after the end fails and no new connection carried it, up to five times in all. A client that never leaves a dead connection fails every attempt, and any other failure is not repeated. The checks leave `max_retries` off, which would hide such a client, and a longer wait alone would only make the failure rarer. A pass that took more than one attempt says so in its detail, with each earlier error, so that a system which reports ends slowly stays visible.

Both checks judge the connections that carried their requests, as the fault server recorded them: the requests before the end must share one connection, and the one after it must arrive exactly once, on a new one. The number of accepted connections does not decide, because one that carries no request may not be the client's: a hosted Windows runner once counted more than two, for a reason not established (#237). The client may also have dialled twice for one request, which the server cannot tell from an outside connection. So the detail always gives the number accepted and what each carried, in a pass too, and a connection with no request there is worth a look.

`https-records` never asks for a host nobody named. CI names none, so there both of its checks are always skipped, and neither the runner nor `scripts/verify-apple --unattended` fails for that: the script requires only the checks of the scenarios whose steps it takes, and the simulator's `trusted-certificate`. A hosted runner's network therefore cannot fail the job.

iOS may close a suspended app's sockets, the fault server's among them, so `suspend-resume` is skipped there without `origin` rather than blame the client for it.

`request-after-lifecycle-events` needs an app that passes its moves to the background and back on ("Entry points"), which it says with `lifecycle_events`; elsewhere it is skipped. Its timings are `suspend_arrived` and `resume_arrived`, counted from the instruction, `frozen`, and `recovery`. `frozen` is how long the process did not run, counting only gaps of 5 s or more, the least that counts as a suspend. At 0 no such freeze was seen: the events still arrived, but the pass then says nothing of a freeze. The step timeout counts only the time the process runs, because an event may arrive after the thread that waits for it does. Without `origin` the check also fails when the request after the resume used the connection from before, which only the suite's own server can tell.

The report holds the platform, its version, the device, the architecture, the revision, the start time, the outcome, and each check with its scenario, outcome, detail, duration and timings. The run failed if a check did, passed if none failed and one passed, and is skipped otherwise. A run that cannot start is a failed report with an `error`. iOS tells a process neither its version nor its model without Objective-C, so its app passes `os_version` and `device`. The revision is `EURIPOS_VERIFY_REVISION` when the suite is compiled; `mise run verify` sets it, and the apps' builds must too, or it is `unknown`.

`break` names a check to fail although it passes, which proves that a failure reaches the report and the exit code.

The crate's `crypto-ring` feature, on by default, passes on to `euripos`; its dependency on `euripos` enables nothing.

### Rationale

A confirmation says that the person believes the step is done, and a mistaken one turns into a result; an observed effect is the thing checked, needs no input channel in the apps, and lets a driver such as adb take the person's place. Its cost is that a person who does nothing and a client that notices nothing look the same: both fail, and the detail says what was waited for.

The faults are the connection's: closing once idle, resetting, stopping halfway. hyper owns its connections and lets none of them be timed, and a request here is a `GET` with no body, so the server is small. It keeps the shape of the tests' servers rather than sharing their code, which lives in another crate's test targets.

A built-in host would put a dependency on someone's server in every run and send it traffic nobody chose.

### Validated by

`crates/verify/tests/runner.rs`. On Linux it plays the person: it moves the default route of a network namespace (`a_network_change_is_followed_and_survived`), stops and continues the process for longer than counts as a suspend (`a_request_after_a_suspend_is_checked`, whose sleep is an exception to CONTRIBUTING.md, "Tests": the absence is the test's input; `a_suspend_right_after_the_instruction_is_seen`, a unit test, sleeps for the same reason), sets the environment's proxy (`requests_go_through_the_configured_proxy`) and the trusted roots (`a_certificate_the_device_trusts_is_accepted`). `scenarios::proxy::tests` stands in for a device that does not report its proxy; no Apple device configured beforehand has run the checks. `stale_connection::tests` holds a connection's end back from the client, keeps a client on a dead connection, resets the new connection under the request, and adds connections that carry no request; the first of these does not run on Apple platforms, where the system delivers the end on a queue of its own. `every_scenario_completes_unattended` and the other unit tests run on every platform's CI job. The Android checks run in the app ("Android app" below).

The steps of `wpad` and `windows-settings` run against a scripted device in their unit tests (`scenarios::wpad::tests`, `scenarios::windows_settings::tests`); neither has run on a real one (#218).

Coverage gaps, which need a device or an app: outside Android, metering and constraint following a setting, and a proxy or a PAC script set while the suite runs; the detection of a real suspend, on any platform. `scenarios::suspend_resume::tests` plays the app whose events suspend and resume the client, or do not arrive, and scripts the wall clock and the events for the wait: `frozen`, and the timeout counted in ticks. No run asserts `frozen` after a real freeze.

## Entry points

### Problem

A Kotlin app and a Swift app each call the suite, and must be told what to ask of the person.

### Constraints

- A scenario name and settings in, a JSON report out (#131).
- On Android, euripos needs the JVM and the application `Context` through `ndk-context` ([android.md](android.md), "Embedding").
- An app's callback may belong to the thread that made the call.
- An app is told of its lifecycle on its main thread, which must not block, while a run blocks another.

### Alternatives

1. One blocking call with an optional callback for instructions.
2. A handle: start, poll for an instruction or the end, free.

For the app's lifecycle:
1. One more call, which the app makes on each move to the background or back. The suite holds the client and calls `Client::suspend` and `Client::resume`.
2. The app holds a client of its own.
3. The suite registers with each platform's lifecycle.

### Choice

Option 1 in each. C: `euripos_verify_run(scenario, settings, announce, context)` and `euripos_verify_free(report)`, declared in `crates/verify/include/euripos_verify.h`. JNI: `org.getkono.euripos.verify.Verify.run(Context, String, String, Consumer<String>)`, a static native method declared in Kotlin as `crates/verify/src/jni.rs` shows; its first call initialises `ndk-context`, so the app must not. The callback runs on the calling thread. The lifecycle call is `euripos_verify_lifecycle(foreground)` in C and `Verify.lifecycle(Boolean)` in JNI. It takes any thread, returns at once, and does nothing while no check waits for it. An app that makes it says so with the setting `lifecycle_events`: a check could not otherwise tell an app that passes nothing on from an event that did not arrive. The library builds as a `cdylib` for Android and a `staticlib` for iOS and macOS.

### Rationale

One call leaves the apps a background thread and a text view to write. A handle (option 2) would let an app cancel a run, which the step timeout already bounds, for a protocol both apps would have to implement.

A client held by the app (option 2) would need an API of its own across the C boundary, and the app would hold test logic. Registering (option 3) needs each platform's own hooks in the crate, and would check something other than what [api.md](api.md), "Calling them from an app", asks of an app.

### Validated by

`ffi::tests::a_scenario_runs_through_the_c_entry_point` and `ffi::tests::an_app_s_events_arrive_through_the_c_entry_point`. The JNI entry point `run`: the `verify-android` CI job.

Coverage gap: `Verify.lifecycle` is only compiled. The Android app does not declare or call it, so `request-after-lifecycle-events` is skipped there (#217).

## Apple app

### Problem

iOS runs no command-line program, and what an app gets from the system (its bundle, its lifecycle, its settings) is not what a test binary started by `simctl spawn` gets. The checks must run in an app on an iPhone, on a simulator and on a Mac, by one command that also works over SSH (#134).

### Constraints

- The app holds no test logic (CONTRIBUTING.md, "Code layout"). iOS tells only an app its version and model.
- CI has no iPhone, no signing team and nobody at the device; the team is never committed.
- Nothing puts a changed setting back but whoever changed it.

### Alternatives

For how the script talks to the app:
1. Variables in the environment, and lines on standard output.
2. Launch arguments. AppKit opens one that is no option as a file, and reads an option's value as a property list, which `{}` is.
3. A UI test, which taps the app's button.

For the Xcode project:
1. One target for both systems, written by hand and committed.
2. A generator such as XcodeGen.

For the steps of a run with nobody there:
1. Skip them all.
2. Run every scenario with them skipped, then run again each scenario whose steps the script takes itself.

For the `https` origin a simulator needs:
1. A server the script starts on the Mac's loopback, with an authority the simulator is told to trust.
2. A public host.

### Choice

Option 1, option 1, option 2 and option 1.

`apps/apple` is one Swift file and one project. The app shows the scenario, the settings and a button, or starts at once when `EURIPOS_VERIFY_SCENARIO` is set; it adds `os_version`, `device` and `lifecycle_events` on iOS, shows and prints each instruction, and writes the report to `Library/Application Support/org.getkono.euripos.verify/report.json`. On iOS it passes `didEnterBackgroundNotification` and `willEnterForegroundNotification` on through `euripos_verify_lifecycle`, and holds a background task for a second after the first, in which the connections close. On a Mac it passes nothing on, because hiding a window stops nothing there. The project takes the suite's archive as the build setting `EURIPOS_VERIFY_LIB` and names the frameworks a static archive cannot. The deployment targets are iOS 17 and macOS 14.

`scripts/verify-apple`, run as `mise run verify:ios` and `mise run verify:macos`, builds both, installs and launches the app (`devicectl` for an iPhone, `simctl` for a simulator, directly on a Mac), and collects one report per run. It takes these steps itself and prints the others for the person:

| Step | iPhone | Simulator | Mac |
|---|---|---|---|
| HTTP proxy and PAC script | Person | `networksetup` on the Mac, whose proxies a simulator uses | `networksetup` |
| Another network | Person | Person | `networksetup` turns Wi-Fi off, then on, when it is in use and another network can take over |
| Suspend | Person | `SIGSTOP` for 8 s | Person; `SIGSTOP` with `--unattended` |
| Background and back | Person | `simctl` launches Settings, then the app again after 8 s | None: the check is skipped |
| Metering, Low Data Mode | Person | Person | Person |

It leaves the proxy steps to the person when a proxy is in use, whose password it could not put back, or when traffic leaves through no network service of the Mac's, as with some VPNs. It puts back what it changed when it ends. With `--unattended`, steps it cannot take on this Mac stay skipped, and a check in a scenario whose steps it takes fails the run when it is skipped, but for `request-after-lifecycle-events` on a Mac. The authority a simulator is told to trust is deleted from the Mac once it has signed the origin's certificate, and expires in two days.

### Rationale

Each launcher passes on the environment and standard output, so one protocol serves all three. A UI test needs a second target and a signed runner on the iPhone, and gives the script no way to answer a step. A generator is one more tool to install on the Mac for a project of one file.

Skipping every step would leave the proxy and the suspend, which the script can take, unchecked in CI. The suite takes one answer to whether someone is there, for a whole run, so they need runs of their own.

A frozen process is not a sleeping device: `SIGSTOP` closes no socket and stops no radio. It shows that the scenario works in the app, not that iOS lets a connection survive. Nor does another app in front on a simulator show what iOS does to one in the background: it shows that the events arrive, and that the client works after them.

### Validated by

CI's `verify-apple` job: `verify:ios --simulator --unattended`, `verify:macos --unattended`, and a broken check that fails the command. The reports are artifacts.

Coverage gaps, left to the session of #232, which needs the hardware and a person: a run started from the app's own fields and button; a run without `--unattended` on a Mac or a simulator, with the steps printed for the person; `verify:ios` on an iPhone, with its signing, `devicectl` and prompts; the Wi-Fi step on a Mac, as hosted runners have no Wi-Fi; any run over SSH. On an iPhone the proxy is set in Settings, which puts the app in the background: iOS may suspend it, and the suite's server with it, until the person returns.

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
1. A driver on the machine adb runs on, which reads each instruction from the app and answers it over adb.
2. UI Automator tests that go through the system's settings.

For a server whose certificate the device trusts:
1. An origin on the driver's machine, whose authority the driver adds to the emulator's user store as root.
2. A public host.
3. An authority in the app's network security configuration.

For the PAC script:
1. The app as the emulator's device owner, which may set a global proxy.
2. The global settings, and a restart of the Android framework, which reads them only when it starts.

### Choice

Option 1 in each. `apps/android` is one activity that passes a scenario and settings, from its fields or an intent, to `Verify.run`, writes instructions to the screen and to a file, and writes the report beside that file in its external files directory. It contains rustls-platform-verifier's Kotlin component at the version in `Cargo.lock`, a device admin, and a receiver, open to adb alone, that sets the PAC script.

`mise run verify:android` (`apps/android/drive`) builds the library for the device's ABI and the app, installs it, runs every scenario, answers each instruction, runs `late-context` in a new process, and leaves the reports in `target/verify-android`. It fails when a check failed or, on an emulator, was skipped although the driver provides for it, which leaves `https-records`, whose hosts the driver does not name, `request-after-lifecycle-events`, whose events the app does not pass on yet (#217), and, within `all`, `late-context` and the scenarios that are Windows's alone; this holds for a scenario run by name too. It puts back the settings it changed. `--release` builds the app minified. `--restricted` builds it without `ACCESS_NETWORK_STATE` and expects unknown facts, which fails until #135.

On an emulator, `verify-origin` serves the origin at `10.0.2.2`, which every network of the emulator reaches. On a phone the driver takes `--origin`, and leaves to the person what needs root or a device owner: suspending the app, and the PAC script. The metering step changes the setting of the Wi-Fi network the device is connected to, and falls to the person when it is on none.

### Rationale

The instructions are the suite's, so the driver needs no second description of each scenario, and an instruction it does not know is shown to the person. Settings screens (option 2) differ by version and vendor. The driver reads the instructions from a file because Android's log loses lines when the system is busy, without an error to the writer or the reader: with 12 processes writing to it on the API 37.2 emulator, `adb logcat` showed 90 of another's 200 lines. A lost instruction is never followed, and its check fails.

The verifier builds its trust manager from the system's store and never reads the anchors of the network security configuration (option 3). A public host (option 2) is an internet dependency.

A device owner is set and removed over adb where the device has no accounts, and changes the proxy while the app runs, which is the case to check. A framework restart (option 2) ends the app.

### Validated by

CI's `verify-android` job, on API 29 and 37.2, each as a debug build and minified; it keeps the reports. The driver on a phone has not been run: #55.

## Windows session

What a person does on a Windows 11 laptop with Wi-Fi (#218) to close the gaps of [network-context.md](network-context.md), "Windows monitor". Sign in at the laptop as the user who runs the commands: the proxy settings are that user's. A run over SSH as the same user should read them too, which nobody has tried; the WPAD run moves between networks and is started at the laptop. Each command prints what to do on stderr and leaves a report.

| Run | Command |
|---|---|
| On Wi-Fi | `mise run verify facts --unattended --expect interface=Wifi --out wifi.json` |
| On a built-in modem, or a USB-tethered phone, with Wi-Fi off | `mise run verify facts --unattended --expect interface=Cellular --out cellular.json` |
| A move to another network | `mise run verify network-change --origin https://example.com/ --out change.json` |
| Settings, on Wi-Fi | `mise run verify windows-settings --out settings.json` |
| WPAD, with a second network at hand | `mise run verify wpad --proxy-port 18080 --step-timeout 300 --out wpad.json` |
| Requests through a proxy and a PAC script set in Settings | `mise run verify proxy --out proxy.json` |

A tethered phone probably reads as `Ethernet`; without a built-in modem, `Cellular` is recorded as unverified. A roaming plan, or one over its data limit, needs a carrier and stays on fixtures.

For the network that serves WPAD, a Linux machine with NetworkManager and a hotspot is enough. Its DHCP server names a script on the laptop's own loopback, where the runner serves it:

```sh
echo 'dhcp-option=252,"http://127.0.0.1:18080/proxy.pac"' |
  sudo tee /etc/NetworkManager/dnsmasq-shared.d/wpad.conf
nmcli device wifi hotspot ssid euripos-wpad password euripos-wpad
```

Remove the file and take the hotspot down afterwards. Discovery through a DNS name (`wpad`) is not covered.
