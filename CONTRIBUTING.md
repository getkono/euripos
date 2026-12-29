# Contributing

[docs/scope.md](docs/scope.md) is normative: read it before any change. This file holds the conventions every change follows; [AGENTS.md](AGENTS.md) is the short form. A review checks the whole tree against both, and drift it finds is fixed in that pull request or filed as an issue.

## Setup

1. Install [mise](https://mise.jdx.dev) and [rustup](https://rustup.rs).
2. `mise trust && mise install` installs the tools pinned in `mise.toml`. `rust-toolchain.toml` names the Rust toolchain, the latest stable release, which rustup installs on first use; run `rustup update` when a lint CI reports does not show locally.
3. `hk install` installs the git hooks: formatting and clippy on pre-commit, convco on commit-msg.

## Tasks

mise is the task interface. CI runs these same tasks, so a green `mise run check` locally is the same gate CI's `check` job applies on the host.

The `vibe-check` job adds what no task covers. [vibe-check.toml](vibe-check.toml) lists its checks: rustdoc, the doctests and the MSRV build of the libraries and binaries with all features, and the branch's commit messages, which `mise run commits:check` checks locally. A check that another job makes stays off there, with that job named beside it.

| Task | What it runs |
|---|---|
| `mise run check` | `lint`, `test`, `docs:check` and `api` |
| `mise run fix` | `cargo fmt` and `cargo clippy --fix` |
| `mise run lint` | `cargo fmt --check`, clippy pedantic with warnings denied (default features, then all features), `cargo deny check` over all features |
| `mise run test` | Host unit, integration and doc tests, with default features and with all features |
| `mise run fuzz [target] [--seconds N]` | Fuzzes each parser of untrusted input, or one, for 30 seconds or N (see "Fuzzing"); not a gate |
| `mise run docs:check` | rustdoc with warnings denied |
| `mise run api` | `api:check` and `api:cfg` |
| `mise run api:check` | The facade crate's public API through `cargo public-api` (pinned nightly), diffed against `crates/euripos/tests/public-api/euripos.txt` |
| `mise run api:bless` | Rewrites that snapshot; commit it with the change that alters the API |
| `mise run api:cfg` | Fails when the public API differs between the platforms this host renders (Linux and Android, with an NDK, on Linux; macOS and iOS on macOS; Windows on Windows) or between feature sets; CI's `api-cfg` job diffs every platform (`api:cfg:render`, `api:cfg:diff DIR`) |
| `mise run api:semver [base]` | `cargo-semver-checks` (pinned stable) against `base` (default `origin/main`); breaking only where a commit declares it |
| `mise run gates:selftest` | Proves each API gate and clippy pedantic reject a seeded violation |
| `mise run msrv` | `cargo check` on the declared `rust-version`, read from `Cargo.toml`, with the committed lockfile and with a fresh MSRV-aware resolution |
| `mise run size [target]` | Stripped size of the minimal client for a target; CI holds it to a budget |
| `mise run commits:check [base]` | Conventional Commits on the branch since `base` |
| `mise run netlab [options]` | Compares two revisions, `v0.1.0` and `HEAD` by default, over emulated paths on a quiet Linux machine, and writes the results file an `evidence-gated` issue cites ([docs/design/netlab.md](docs/design/netlab.md), "Running a batch") |
| `mise run verify [scenario] [options]` | The device verification suite on this Linux or Windows machine ([docs/design/verify.md](docs/design/verify.md)) |
| `mise run verify:android [scenario] [options]` | The same suite in the app of `apps/android`, on the phone or emulator adb sees; the driver does over adb what the suite asks of a person |
| `mise run verify:ios [scenario] [options]` | The same suite in the app of `apps/apple`, on the connected iPhone, or with `--simulator` on a simulator |
| `mise run verify:macos [scenario] [options]` | The same app on this Mac |
| `mise run verify:selftest` | Proves that a broken check fails the verification report |
| `mise run netlab:smoke` | A short netlab batch on any Linux machine, to test the harness; its result is not citable |

`test:ios-sim` and `test:android` run the test binaries on a simulator or an emulator; CI uses them, and they work locally with Xcode or with an Android NDK and a device on adb.

`verify:android` needs `ANDROID_HOME` with the platform and build-tools that `mise.toml` pins and `platform-tools`, an NDK, and `rustup target add` for the device's ABI (`aarch64-linux-android` for a phone). Its options are in `apps/android/drive --help`.

`test:system-proxy` runs the test of a proxy and bypass list configured on the machine (`crates/euripos/tests/system_proxy.rs`). It changes the system's proxy settings and puts them back, so the test is ignored by default, which keeps it out of `mise run test`, and it refuses to run anywhere but on a GitHub-hosted macOS or Windows runner. CI's macOS and Windows `test` jobs run it.

`apple:floor TARGET` builds the minimal client for an Apple target triple, such as `aarch64-apple-ios`, and fails when the binary names another OS version than the floor `mise.toml` sets, or when the Xcode project or `scripts/verify-apple` names other floors ([docs/scope.md](docs/scope.md) states them). It needs a Mac with Xcode and `rustup target add` for that target; CI's `ios` and `verify-apple` jobs run it.

`verify:ios` and `verify:macos` need a Mac with Xcode 16 or later, `jq`, and `rustup target add` for `aarch64-apple-ios` or, with `--simulator`, `aarch64-apple-ios-sim`; `scripts/verify-apple --help` lists the options. Both are meant to run over SSH too, `verify:macos` while the same user is logged in at the Mac; neither has yet (#232). An iPhone needs:

- Developer Mode on, and the iPhone paired with the Mac (Xcode does both on first connection).
- `EURIPOS_APPLE_TEAM`, the identifier of the team that signs the app, in the environment or in an uncommitted `mise.local.toml`, and that team's account in Xcode's settings.
- Over SSH, `security unlock-keychain` first, or signing fails.

`android:dex` compiles the Android monitor's Java (`crates/euripos/src/platform/android/NetworkMonitor.java`) into the `monitor.dex` beside it, which the library embeds. It needs `ANDROID_HOME` with the platform and build-tools that `mise.toml` pins, and the JDK it pins. Commit the dex with the Java that produced it; CI's `android` job rebuilds it and fails when they differ.

## Commits and pull requests

- **Conventional Commits**, checked by convco against `.convco`. Types: `feat` `fix` `docs` `test` `refactor` `perf` `build` `ci` `chore` `revert`. A scope names the area: `feat(dns): ...`, `ci(repo): ...`.
- **Squash merge only.** The pull request title becomes the one commit on `main`, so the title is a Conventional Commit, and CI checks it. The release changelog is built from those titles.
- **Atomic commits within a pull request.** Every commit on the branch builds and passes tests, except a red test commit followed by its fix, and CI checks each commit message.
- **Breaking changes** use `!` after the type or scope and a `BREAKING CHANGE:` footer, in the commit and in the pull request title and body.
- **Bug fixes** start from a red test: a test that fails without the fix precedes the fix within the pull request. The test may be its own commit, pushed only together with the fix, or share one commit with it; either way every pushed head passes tests. Where they share a commit, the pull request body names the test and how it fails without the fix. Never bypass a hook to push a red commit.
- **Update a branch** from `main` by merging it; never force-push a branch under review.
- **No `TODO` without an issue**: write `TODO(#NN)`.

## MSRV

Edition 2024. The minimum supported Rust version is `rust-version` in the root `Cargo.toml`: the stable release two minor versions behind the current stable when it was last set (1.97 while 1.99 is stable). The `msrv` CI job checks it with default features, and the `vibe-check` job checks the libraries and binaries with all features.

Raising it is a minor change, not a breaking one: use `build(msrv): ...`, never `feat!`, and the changelog records it. The development toolchain in `rust-toolchain.toml` is separate: it floats on the latest stable release, and what a new release breaks is fixed in a pull request of its own.

## Design documents

Design precedes code. A change that adds or alters a behaviour lands a design section in `docs/` before or with the code, with these headings:

```markdown
## <Concern>

### Problem
### Constraints
### Alternatives
### Choice
### Rationale
### Validated by
```

`Validated by` names the test, CI job or netlab result that shows the choice holds. A second implementation of one concern on one platform, or a departure from `docs/scope.md` that is not a clarification, needs an ADR in `docs/adr/NNNN-<slug>.md` with the same headings.

## Code layout

- `crates/euripos` is the facade crate and the only published one. An internal crate is added only where a `docs/scope.md` principle needs it.
- `crates/verify` (#131) is the shared device verification suite, unpublished and outside the facade's dependency graph. The Kotlin and Swift apps that run it (#133, #134) live in `apps/` and hold no test logic: a scenario is written once, in the crate.
- `crates/netlab` is the A/B regression harness ([docs/design/netlab.md](docs/design/netlab.md)), unpublished and outside the facade's dependency graph. It runs on Linux and compiles everywhere.
- `crates/netlab-reference` holds the Rust reference clients netlab compares euripos with ([docs/design/netlab.md](docs/design/netlab.md), "Rust reference programs"), unpublished and outside the facade's dependency graph.
- Platform code lives in one internal module per platform behind `cfg(target_os = ...)`. Everything else branches on the capabilities that module reports, never on `cfg`.
- No `cfg` on a public item. A platform fact is a typed value that may be `Unknown`.

## Tests

- Unit tests sit beside the code in a `#[cfg(test)] mod tests`.
- Integration tests of the public API go in `crates/euripos/tests/`, one file per behaviour.
- Network tests use loopback servers the test starts; CI has no internet dependency in tests.
- Platform tests live in the platform module and run in that platform's CI job: native runners for Linux, macOS and Windows, the simulator for iOS, the emulator for Android. Device-only behaviour is named as a coverage gap and tracked in an issue.
- A timeout or timing test bounds its own runtime and never sleeps for the full duration it asserts.

### Fuzzing

A parser of bytes that a server or the network controls has a function `check`, which panics where what must hold for any input does not: it never panics itself, reads no more than its input, and gives back what was written. Three things run it:

- Property tests beside the parser, with [proptest](https://docs.rs/proptest), on arbitrary and on nearly valid inputs. Their seed is fixed, so every run tries the same cases.
- `mise run test`, on the committed seeds in `crates/euripos/fuzz/seeds`.
- The fuzz target of the same name in `crates/euripos/fuzz`, through `mise run fuzz`, on Linux or macOS. It is a workspace of its own, so its nightly toolchain and its dependencies are outside every other gate.

A new parser adds its `check` to `__fuzz` in `lib.rs`, which exists only in tests and under `cfg(fuzzing)`, with a fuzz target and seeds. An input a run finds is in `crates/euripos/fuzz/artifacts`: file it, and add it as a seed or a unit test with the fix. A parser of a format only one platform has lives outside that platform's module where it needs nothing of the platform, as `platform/proxy_list.rs` does, so that it is tested on every one.

## API style

The [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html) apply, checked by clippy pedantic, `cargo public-api` and `cargo-semver-checks`. [docs/design/api.md](docs/design/api.md) holds the public API's design, the checklist and the gates.

- **Naming** follows RFC 430: `UpperCamelCase` types, `snake_case` functions, `as_`/`to_`/`into_` conversions by cost, no `get_` prefix on getters.
- **Errors**: one public `Error` type per crate, implementing `std::error::Error + Send + Sync + 'static`, with a `kind()` returning a `#[non_exhaustive]` `ErrorKind`. Messages are lowercase with no trailing punctuation, and the cause is reachable through `source()` rather than repeated in the message. No `unwrap` or `expect` outside tests, except on an invariant a comment states.
- **Public enums and structs that may grow** are `#[non_exhaustive]`.
- Every public item is documented (`missing_docs` warns, CI denies warnings).

## Feature flags

- Features are additive and never change a public type or signature: no `cfg(feature)` on a public item, the same rule as `cfg(target_os)`.
- Feature names are kebab-case. A choice between implementations of one concern is `<concern>-<choice>`, for example `crypto-ring`; the concern stays open to a second choice without renaming the first.
- Default features are the smallest set that makes a working client on every supported platform.
- An optional behaviour is a feature named for what it adds, for example `gzip`, `brotli` and `zstd` for the response content codings ([docs/design/parity.md](docs/design/parity.md)). Code behind a feature is tested and linted by `mise run test` and `mise run lint`, which run with the defaults, with all features and with none, so code for a build without a feature (no `crypto-*` provider) is covered as well.
- One crypto provider (ring) and one runtime (tokio) are in the dependency graph; `deny.toml` bans the alternatives. Admitting another moves it out of the ban list in the change that adds its feature. [ADR 0001](docs/adr/0001-crypto-provider.md) sets how provider features combine.

## Dependencies

`cargo deny check` runs in `mise run lint`. It allows permissive licenses compatible with MIT OR Apache-2.0, crates.io as the only source, and no banned crate. A new dependency states in its pull request why it is needed.

The `size-budget` workflow fails when the stripped minimal client on any target exceeds its budget, the size measured when the budget was set plus 10%. Raising a budget needs a commit whose message says what grew, by how much and why; see [ADR 0001](docs/adr/0001-crypto-provider.md).

## Releases

release-plz opens or updates a release pull request on every push to `main`, once the release app below is set up, with the version bump, the changelog entry built from the Conventional Commits since the last tag, and a `cargo-semver-checks` report. A maintainer merges it; the release job then tags `vX.Y.Z` and creates the GitHub release. Nothing is published to crates.io until a maintainer enables it in `release-plz.toml`.

The release pull request is opened by a GitHub App, because one opened with `GITHUB_TOKEN` would not start CI. A maintainer sets it up once:

1. Create a GitHub App with the repository permissions "Contents: read and write" and "Pull requests: read and write", and install it on this repository only.
2. Set the Actions variable `RELEASE_APP_CLIENT_ID` to the app's client ID.
3. Set the Actions secret `RELEASE_APP_PRIVATE_KEY` to a private key generated for the app.

While `RELEASE_APP_CLIENT_ID` is unset, the `release-pr` job is skipped without a message and no release pull request is opened or updated. Tags and GitHub releases use `GITHUB_TOKEN` and need no app.

A new unpublished crate gets an entry in `release-plz.toml` with `release = false` and its own `git_tag_name`, as `verify` has. Without them release-plz releases it too, or fails because the last `vX.Y.Z` tag does not hold it.
