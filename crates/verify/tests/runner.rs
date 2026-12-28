//! The runner as its user sees it: its report on stdout, its instructions on
//! stderr, and its exit code. It is run on Linux and Windows.
#![cfg(any(target_os = "linux", target_os = "windows"))]

use std::process::{Command, Output};

use serde_json::Value;

fn verify(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_verify"));
    command.args(arguments);
    command
}

fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| panic!("{error}: {output:?}"))
}

/// The check called `name` in `report`.
fn check<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == name))
        .unwrap_or_else(|| panic!("no {name}: {report}"))
}

#[test]
fn an_unattended_run_reports_and_succeeds() {
    let output = verify(&["stale-connection", "--unattended"])
        .output()
        .expect("the runner starts");
    let report = report(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["outcome"], "passed");
    assert_eq!(report["platform"], std::env::consts::OS);
    for field in ["os_version", "device", "revision"] {
        assert!(report[field].is_string(), "{field}: {report}");
    }
    let check = check(&report, "stalled-response");
    assert!(check["duration_ms"].as_u64() >= Some(500), "{check}");
}

#[test]
fn a_broken_check_is_exit_code_1() {
    let output = verify(&[
        "stale-connection",
        "--unattended",
        "--break",
        "reset-while-idle",
    ])
    .output()
    .expect("the runner starts");
    let report = report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["outcome"], "failed");
    assert_eq!(check(&report, "reset-while-idle")["outcome"], "failed");
}

#[test]
fn a_bad_command_line_is_exit_code_2() {
    let output = verify(&["--nonesuch"]).output().expect("the runner starts");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, b"");
}

/// The checks that need the device to change, with the test as the person
/// who changes it.
#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use serde_json::Value;
    use tokio::net::TcpSocket;

    use super::{check, report, verify};

    /// Set in the process a namespace test runs its body in.
    const NAMESPACE: &str = "VERIFY_TEST_NAMESPACE";

    /// Answers every request on `stream` until the client closes it.
    fn answer(stream: &mut (impl std::io::Read + std::io::Write)) {
        let mut head = Vec::new();
        let mut byte = [0];
        while let Ok(1) = stream.read(&mut byte) {
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                head.clear();
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                let _ = stream.flush();
            }
        }
    }

    /// Starts an origin that serves each connection with `serve`.
    fn origin(serve: impl Fn(TcpStream) + Clone + Send + 'static) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let serve = serve.clone();
                thread::spawn(move || serve(tcp));
            }
        });
        address
    }

    /// A loopback port nothing listens on, and the socket that holds it.
    ///
    /// While that socket is open, Linux gives the port to no outgoing
    /// connection and to no socket that asks for any free one. The runner can
    /// still listen on it, because both sockets set `SO_REUSEADDR` and this
    /// one never listens.
    fn held_port() -> (TcpSocket, String) {
        let socket = TcpSocket::new_v4().expect("a socket");
        socket.set_reuseaddr(true).expect("SO_REUSEADDR");
        socket
            .bind((Ipv4Addr::LOCALHOST, 0).into())
            .expect("a free port");
        let port = socket.local_addr().expect("address").port();
        (socket, port.to_string())
    }

    /// Runs `command`, calls `act` once for each instruction it prints, and
    /// returns its report.
    fn attend(mut command: Command, mut act: impl FnMut(&Child)) -> Value {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the runner starts");
        let stderr = child.stderr.take().expect("piped");
        for line in BufReader::new(stderr).lines() {
            if line.expect("utf-8").starts_with("ACTION: ") {
                act(&child);
            }
        }
        report(&child.wait_with_output().expect("the runner ends"))
    }

    #[test]
    fn requests_go_through_the_configured_proxy() {
        let (_held, port) = held_port();
        let output = verify(&["proxy", "--unattended", "--proxy-port", &port])
            .env("http_proxy", format!("http://127.0.0.1:{port}"))
            .env_remove("no_proxy")
            .env_remove("NO_PROXY")
            .output()
            .expect("the runner starts");
        let report = report(&output);
        let configured = check(&report, "configured-proxy");
        assert_eq!(configured["outcome"], "passed", "{configured}");
        assert_eq!(check(&report, "pac-script")["outcome"], "skipped");
    }

    /// The `configured-proxy` check of an unattended run whose first request
    /// fails: the device's proxy closes its first connection unanswered, and
    /// serves each later one with `serve`, given the suite's proxy.
    fn configured_proxy_on_retry(serve: fn(TcpStream, SocketAddr)) -> Value {
        let (_held, port) = held_port();
        let suite = format!("127.0.0.1:{port}").parse().expect("an address");
        let failed = Arc::new(AtomicBool::new(false));
        let device = origin(move |tcp| {
            if failed.swap(true, Ordering::Relaxed) {
                serve(tcp, suite);
            }
        });
        let output = verify(&["proxy", "--unattended", "--proxy-port", &port])
            .env("http_proxy", format!("http://{device}"))
            .env_remove("no_proxy")
            .env_remove("NO_PROXY")
            .output()
            .expect("the runner starts");
        check(&report(&output), "configured-proxy").clone()
    }

    #[test]
    fn a_retried_request_the_proxy_answers_passes() {
        let check = configured_proxy_on_retry(|mut client, suite| {
            let mut proxy = TcpStream::connect(suite).expect("the suite's proxy");
            let mut requests = client.try_clone().expect("a handle");
            let mut upstream = proxy.try_clone().expect("a handle");
            thread::spawn(move || std::io::copy(&mut requests, &mut upstream));
            let _ = std::io::copy(&mut proxy, &mut client);
        });
        assert_eq!(check["outcome"], "passed", "{check}");
        // The first request did fail.
        let detail = check["detail"].as_str().expect("a detail");
        assert!(detail.contains("second try"), "{check}");
    }

    #[test]
    fn a_retried_request_something_else_answers_fails() {
        let check = configured_proxy_on_retry(|mut client, _| answer(&mut client));
        assert_eq!(check["outcome"], "failed", "{check}");
        assert_eq!(check["detail"], "the answer is not the proxy's: ok");
    }

    /// `SSL_CERT_FILE` is what the platform verifier reads its roots from
    /// on Linux, so the test's certificate is one the device trusts.
    #[cfg(feature = "crypto-ring")]
    #[test]
    fn a_certificate_the_device_trusts_is_accepted() {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use rustls::{ServerConfig, ServerConnection, StreamOwned};

        let issued = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).expect("issue");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![issued.cert.der().clone()],
                PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()).into(),
            )
            .expect("a certificate");
        let config = Arc::new(config);
        let address = origin(move |tcp| {
            let tls = ServerConnection::new(config.clone()).expect("a connection");
            answer(&mut StreamOwned::new(tls, tcp));
        });
        let roots = std::env::temp_dir().join(format!("verify-roots-{}.pem", std::process::id()));
        std::fs::write(&roots, issued.cert.pem()).expect("write the roots");
        let run = |trusted: bool| {
            let mut command = verify(&["tls", "--unattended", "--origin"]);
            command.arg(format!("https://{address}/"));
            // The suite's proxy is not running yet when this check does.
            let (_held, port) = held_port();
            command.env("https_proxy", format!("http://127.0.0.1:{port}"));
            command.env_remove("no_proxy").env_remove("NO_PROXY");
            command.args(["--proxy-port", &port]);
            if trusted {
                command.env("SSL_CERT_FILE", &roots);
            }
            report(&command.output().expect("the runner starts"))
        };
        let trusted = run(true);
        let untrusted = run(false);
        std::fs::remove_file(&roots).expect("remove the roots");
        for name in ["trusted-certificate", "untrusted-certificate"] {
            assert_eq!(check(&trusted, name)["outcome"], "passed", "{trusted}");
        }
        let check = check(&untrusted, "trusted-certificate");
        assert_eq!(check["outcome"], "failed", "{check}");
    }

    /// Stopping the process is a suspend as far as it can tell.
    ///
    /// An exception to CONTRIBUTING.md's "never sleeps for the full duration
    /// it asserts": the absence is the input, measured on the wall clock of
    /// another process, so it must last longer than the 5 s that count as a
    /// suspend.
    #[test]
    fn a_request_after_a_suspend_is_checked() {
        let signal = |child: &Child, name: &str| {
            let status = Command::new("kill")
                .args([name, &child.id().to_string()])
                .status()
                .expect("kill runs");
            assert!(status.success());
        };
        let report = attend(
            verify(&["suspend-resume", "--step-timeout", "30"]),
            |child| {
                signal(child, "-STOP");
                thread::sleep(Duration::from_secs(7));
                signal(child, "-CONT");
            },
        );
        let check = check(&report, "request-after-a-resume");
        assert_eq!(check["outcome"], "passed", "{check}");
        assert!(
            check["timings_ms"]["away"].as_u64() >= Some(5_000),
            "{check}"
        );
    }

    fn ip(arguments: &str) {
        let output = Command::new("ip")
            .args(arguments.split_whitespace())
            .output()
            .expect("ip runs");
        assert!(output.status.success(), "ip {arguments}: {output:?}");
    }

    /// In a network namespace whose default route the test moves to another
    /// gateway each time the runner asks for another network.
    ///
    /// Skips where unprivileged namespaces are not permitted, except in CI,
    /// whose Linux jobs permit them.
    #[test]
    fn a_network_change_is_followed_and_survived() {
        if std::env::var_os(NAMESPACE).is_some() {
            network_change();
            return;
        }
        let unshare = || {
            let mut command = Command::new("unshare");
            command.args(["--user", "--map-root-user", "--net", "--"]);
            command
        };
        let probe = unshare().args(["ip", "link", "set", "lo", "up"]).output();
        if !probe.as_ref().is_ok_and(|output| output.status.success()) {
            assert!(
                std::env::var_os("CI").is_none(),
                "no network namespace in CI: {probe:?}"
            );
            let skipped = format!("skipped: no network namespace: {probe:?}\n");
            // Not `eprintln!`, whose output the harness hides.
            let _ = std::io::stderr().write_all(skipped.as_bytes());
            return;
        }
        let output = unshare()
            .arg(std::env::current_exe().expect("this test"))
            .args(["--exact", "--nocapture"])
            .arg("linux::a_network_change_is_followed_and_survived")
            .env(NAMESPACE, "1")
            // The host's NetworkManager knows nothing of the namespace.
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent")
            .output()
            .expect("the test runs in a namespace");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn network_change() {
        ip("link set lo up");
        ip("link add uplink type dummy");
        ip("address add 192.0.2.2/24 dev uplink");
        ip("link set uplink up");
        ip("route add default via 192.0.2.1");
        let address = origin(|mut tcp| answer(&mut tcp));
        let mut command = verify(&["network-change", "--step-timeout", "30", "--origin"]);
        command.arg(format!("http://{address}/"));
        // A device configured beforehand for the proxy checks.
        let (_held, port) = held_port();
        command.env("http_proxy", format!("http://127.0.0.1:{port}"));
        command.env_remove("no_proxy").env_remove("NO_PROXY");
        command.args(["--proxy-port", &port]);
        let mut gateways = (2..).map(|n| format!("192.0.2.{}", n * 10));
        let report = attend(command, |_| {
            let gateway = gateways.next().expect("endless");
            ip(&format!("route replace default via {gateway}"));
        });
        for name in ["facts-follow-a-change", "request-after-a-change"] {
            let check = check(&report, name);
            assert_eq!(check["outcome"], "passed", "{check}");
        }
        assert_eq!(gateways.next().as_deref(), Some("192.0.2.40"), "two moves");
    }
}
