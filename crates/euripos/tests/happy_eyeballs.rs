//! `ClientBuilder::happy_eyeballs`: an address that does not answer holds a
//! request up only where it is off, and a server's HTTPS records say where to
//! connect.
//!
//! Each test runs in a network namespace whose IPv6 packets go nowhere, with
//! host names and a name server of its own.
#![cfg(target_os = "linux")]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use euripos::http::Request;
use euripos::{Client, ClientBuilder, Error, ErrorKind, Proxy, TimeoutKind};

/// Set in the process [`in_namespace`] starts.
const INSIDE: &str = "EURIPOS_TEST_ROLE";

/// Bounds what must not wait for a timeout.
const BOUND: Duration = Duration::from_secs(20);

/// The names of the namespace. `2001:db8::1` never answers.
const HOSTS: &str = "\
2001:db8::1 broken.test
127.0.0.1 broken.test
2001:db8::1 void.test
2001:db8::1 records.test
127.0.0.1 records.test
127.0.0.2 cdn.test
";

/// Run `test`, the body of the test function `name`, in a network and a mount
/// namespace of its own, as root there: the test binary runs `name` again in
/// it.
///
/// Skips where unprivileged namespaces are not permitted, except in CI, whose
/// Linux jobs permit them.
fn in_namespace(name: &str, test: impl AsyncFnOnce()) {
    if std::env::var_os(INSIDE).is_some() {
        set_up(name);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(test());
        return;
    }
    let unshare = || {
        let mut command = Command::new("unshare");
        command.args(["--user", "--map-root-user", "--net", "--mount", "--"]);
        command
    };
    let probe = unshare().args(["ip", "link", "set", "lo", "up"]).output();
    if !probe.as_ref().is_ok_and(|output| output.status.success()) {
        assert!(
            std::env::var_os("CI").is_none(),
            "no network namespace in CI: {probe:?}"
        );
        // Not `eprintln!`, whose output the harness hides when a test passes.
        let skipped = format!("{name}: skipped: no network namespace: {probe:?}\n");
        std::io::stderr()
            .write_all(skipped.as_bytes())
            .expect("stderr");
        return;
    }
    let output = unshare()
        .arg(std::env::current_exe().expect("the test binary"))
        .args(["--exact", "--nocapture", name])
        .env(INSIDE, "client")
        // The host's NetworkManager knows nothing of the namespace.
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent")
        .output()
        .expect("unshare runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run(command: &str) {
    let mut words = command.split_whitespace();
    let output = Command::new(words.next().expect("a program"))
        .args(words)
        .output()
        .expect("it runs");
    assert!(output.status.success(), "{command}: {output:?}");
}

/// The namespace's link, whose other end takes no packet, and its names.
fn set_up(name: &str) {
    for command in [
        "ip link set lo up",
        "ip link add uplink type veth peer name nowhere",
        "ip link set nowhere up",
        "ip link set uplink up",
        "ip address add 2001:db8::7/64 dev uplink nodad",
        "ip neighbour add 2001:db8::1 lladdr 02:00:00:00:00:01 dev uplink",
    ] {
        run(command);
    }
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&directory).expect("a directory");
    for (file, content) in [
        ("hosts", HOSTS),
        ("resolv.conf", "nameserver 127.0.0.1\n"),
        ("nsswitch.conf", "hosts: files\n"),
    ] {
        let ours = directory.join(file);
        std::fs::write(&ours, content).expect("written");
        // Resolved: `/etc/resolv.conf` is a link on many systems.
        let system = std::fs::canonicalize(format!("/etc/{file}")).expect("it exists");
        run(&format!(
            "mount --bind {} {}",
            ours.display(),
            system.display()
        ));
    }
}

/// A client with no timeout that fires within [`BOUND`].
fn client() -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .connect_timeout(BOUND * 3)
        .total_timeout(BOUND * 3)
}

async fn get(client: &Client, uri: &str) -> Result<String, Error> {
    let request = Request::get(uri).body(()).expect("request");
    tokio::time::timeout(BOUND, async {
        client.send(request).await?.into_body().text().await
    })
    .await
    .expect("it does not wait for a timeout")
}

/// Answers one request on each connection `listener` takes.
fn serve(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("a connection");
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello");
        }
    });
}

#[test]
fn an_address_that_does_not_answer_holds_up_only_a_client_that_does_not_race() {
    in_namespace(
        "an_address_that_does_not_answer_holds_up_only_a_client_that_does_not_race",
        async || {
            serve(TcpListener::bind("127.0.0.1:80").expect("bind"));
            let uri = "http://broken.test/";

            let racing = client().happy_eyeballs(true).build();
            assert_eq!(get(&racing, uri).await.expect("IPv4 works"), "hello");

            // The default never gets to the address that works.
            let default = client().connect_timeout(Duration::from_secs(1)).build();
            let error = get(&default, uri).await.expect_err("IPv6 is broken");
            assert_eq!(error.kind(), ErrorKind::Timeout(TimeoutKind::Connect));
        },
    );
}

#[test]
fn the_addresses_of_a_proxy_are_raced() {
    in_namespace("the_addresses_of_a_proxy_are_raced", async || {
        serve(TcpListener::bind("127.0.0.1:80").expect("bind"));
        let proxy = Proxy::new("http://broken.test").expect("a proxy");
        let client = client().proxy(proxy).happy_eyeballs(true).build();
        // Only the proxy is looked up: this name has no address.
        let answer = get(&client, "http://nowhere.test/").await;
        assert_eq!(answer.expect("the proxy's IPv4 works"), "hello");
    });
}

/// The local ends of the IPv6 connections being attempted.
fn attempts() -> Vec<String> {
    std::fs::read_to_string("/proc/self/net/tcp6")
        .expect("the connections")
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        // `TCP_SYN_SENT`.
        .filter(|fields| fields[3] == "02")
        .map(|fields| fields[1].to_owned())
        .collect()
}

/// Waits until the attempts in progress are one that `is_wanted`.
async fn attempt(is_wanted: impl Fn(&String) -> bool) -> String {
    tokio::time::timeout(BOUND, async {
        loop {
            if let [attempt] = &attempts()[..]
                && is_wanted(attempt)
            {
                return attempt.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("an attempt")
}

#[test]
fn a_suspend_and_a_resume_start_the_attempts_over() {
    in_namespace(
        "a_suspend_and_a_resume_start_the_attempts_over",
        async || {
            let client = client().happy_eyeballs(true).build();
            let sent = tokio::spawn({
                let client = client.clone();
                async move { get(&client, "http://void.test/").await }
            });
            let first = attempt(|_| true).await;
            client.suspend();
            let second = attempt(|attempt| *attempt != first).await;
            client.resume();
            attempt(|attempt| *attempt != first && *attempt != second).await;
            // The request goes on, until its caller drops it.
            assert!(!sent.is_finished());
            sent.abort();
            assert!(sent.await.is_err_and(|error| error.is_cancelled()));
            assert_eq!(attempts(), Vec::<String>::new());
        },
    );
}

#[cfg(feature = "https-records")]
mod records {
    use std::net::{TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use euripos::{Certificate, Proxy};
    use rustls::ServerConfig;
    use rustls::crypto::ring::default_provider;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::TlsAcceptor;

    use super::{client, get, in_namespace, serve};

    /// An HTTPS record's RDATA: `1 cdn.test. alpn=http/1.1,h2 port=8443`.
    const RDATA: &[u8] = b"\x00\x01\x03cdn\x04test\x00\
        \x00\x01\x00\x0c\x08http/1.1\x02h2\
        \x00\x03\x00\x02\x20\xfb";

    /// A name server that answers every query with [`RDATA`], and how many it
    /// has received.
    fn name_server() -> Arc<AtomicUsize> {
        let socket = UdpSocket::bind("127.0.0.1:53").expect("bind");
        let queries = Arc::new(AtomicUsize::new(0));
        let received = queries.clone();
        std::thread::spawn(move || {
            let mut query = [0; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut query) {
                received.fetch_add(1, Ordering::SeqCst);
                // The question ends after its name, a type and a class.
                let name = query[12..length].iter().position(|&byte| byte == 0);
                let end = 12 + name.expect("a name") + 5;
                let mut answer = query[..2].to_vec();
                answer.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                answer.extend_from_slice(&query[12..end]);
                // The name asked for, type 65, class IN, for 60 seconds.
                answer.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 0, 60]);
                let length = u16::try_from(RDATA.len()).expect("short");
                answer.extend_from_slice(&length.to_be_bytes());
                answer.extend_from_slice(RDATA);
                let _ = socket.send_to(&answer, peer);
            }
        });
        queries
    }

    /// The names of the namespace come from its hosts file, so a query is one
    /// for HTTPS records.
    #[test]
    fn records_are_asked_for_only_for_https_without_a_proxy() {
        let name = "records::records_are_asked_for_only_for_https_without_a_proxy";
        in_namespace(name, async || {
            let queries = name_server();
            serve(TcpListener::bind("127.0.0.1:80").expect("bind"));
            let racing = || {
                client()
                    .connect_timeout(Duration::from_secs(2))
                    .happy_eyeballs(true)
            };
            let direct = racing().build();
            let answer = get(&direct, "http://records.test/").await;
            assert_eq!(answer.expect("its own address"), "hello");
            assert_eq!(queries.load(Ordering::SeqCst), 0, "for http");

            let proxy = Proxy::new("http://broken.test").expect("a proxy");
            let proxied = racing().proxy(proxy).build();
            // The server is no proxy: TLS fails in the tunnel.
            let answer = get(&proxied, "https://records.test/").await;
            assert!(answer.is_err(), "{answer:?}");
            assert_eq!(queries.load(Ordering::SeqCst), 0, "through a proxy");

            // Nothing listens where the record leads.
            let answer = get(&direct, "https://records.test/").await;
            assert!(answer.is_err(), "{answer:?}");
            assert!(queries.load(Ordering::SeqCst) > 0, "for https");
        });
    }

    /// Nothing listens on `records.test:443`, so only the record leads to the
    /// server, whose certificate is for the name the request has.
    #[test]
    fn the_records_say_where_to_connect() {
        in_namespace("records::the_records_say_where_to_connect", async || {
            // For the client, in a build with no `crypto-*` feature.
            let _ = default_provider().install_default();
            name_server();
            let key = rcgen::generate_simple_self_signed(vec!["records.test".to_owned()])
                .expect("a certificate");
            let private = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
            let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                .with_safe_default_protocol_versions()
                .expect("ring supports the default versions")
                .with_no_client_auth()
                .with_single_cert(vec![key.cert.der().clone()], private.into())
                .expect("the key matches the certificate");
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.2:8443")
                .await
                .expect("bind");
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = listener.accept().await.expect("a connection");
                    let mut tls = acceptor.accept(tcp).await.expect("a handshake");
                    let mut head = [0; 1024];
                    assert!(tls.read(&mut head).await.expect("a request") > 0);
                    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello")
                        .await
                        .expect("answered");
                }
            });
            let roots = Certificate::from_pem(key.cert.pem().as_bytes()).expect("a root");
            let client = client()
                .only_root_certificates(roots)
                .happy_eyeballs(true)
                .build();
            let answer = get(&client, "https://records.test/").await;
            assert_eq!(answer.expect("the record's endpoint"), "hello");
        });
    }
}
