//! The device moves to another network: connections made on the one it left
//! are not used again, and a request in flight on one does not wait for a
//! timeout.
//!
//! Each test runs in a network namespace with two uplinks to a server in a
//! namespace of its own. The move changes the default route to the second
//! uplink and takes the first down, which says nothing to the connections made
//! over it: the kernel keeps them, and nothing they are sent arrives.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use euripos::http::Request;
use euripos::{Client, Error, ErrorKind};

/// Set in the processes [`in_namespace`] and [`Networks::new`] start, to what
/// each is.
const ROLE: &str = "EURIPOS_TEST_ROLE";

/// Bounds what must not wait for a timeout; those of [`client`] are longer.
const BOUND: Duration = Duration::from_secs(20);

/// The client's address on the first network and on the second.
const FIRST: &str = "192.0.2.7";
const SECOND: &str = "198.51.100.7";

/// Where the server is, from either network.
const ORIGIN: &str = "203.0.113.1";
/// The same, but its answers do not reach the first network.
const UNREACHABLE_ON_FIRST: &str = "203.0.113.2";

/// Run `test`, the body of the test function `name`, in a network namespace
/// of its own, as root there: the test binary runs `name` again in it.
///
/// Skips where unprivileged namespaces are not permitted, except in CI, whose
/// Linux jobs permit them.
fn in_namespace(name: &str, test: impl AsyncFnOnce(Networks)) {
    match std::env::var(ROLE).as_deref() {
        Ok("server") => serve(),
        // Its worker drives the client while the test blocks on a command.
        Ok(_) => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(test(Networks::new(name))),
        Err(_) => {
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
                // Not `eprintln!`, whose output the harness hides when a test
                // passes.
                let skipped = format!("{name}: skipped: no network namespace: {probe:?}\n");
                std::io::stderr()
                    .write_all(skipped.as_bytes())
                    .expect("stderr");
                return;
            }
            let output = this_test(unshare(), name, "client")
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
    }
}

/// `command`, running the test `name` as `role`.
fn this_test(mut command: Command, name: &str, role: &str) -> Command {
    command
        .arg(std::env::current_exe().expect("the test binary"))
        .args(["--exact", "--nocapture", name])
        .env(ROLE, role);
    command
}

/// Answers every request with the address it came from, except one for
/// `/hang`, which it only says it has.
fn serve() {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 80)).expect("bind");
    println!("\nlistening");
    for stream in listener.incoming() {
        let stream = stream.expect("a connection");
        std::thread::spawn(move || answer(stream));
    }
}

fn answer(mut stream: TcpStream) {
    let peer = stream.peer_addr().expect("the peer").ip().to_string();
    let mut head = Vec::new();
    let mut byte = [0];
    while let Ok(1) = stream.read(&mut byte) {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            if head.starts_with(b"GET /hang ") {
                println!("\nhanging");
            } else {
                let length = peer.len();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{peer}"
                );
            }
            head.clear();
        }
    }
}

/// Run `command`, and return what it prints.
fn run(command: &str) -> String {
    let mut words = command.split_whitespace();
    let output = Command::new(words.next().expect("a program"))
        .args(words)
        .output()
        .expect("it runs");
    assert!(output.status.success(), "{command}: {output:?}");
    String::from_utf8(output.stdout).expect("utf-8")
}

/// The two networks, with the client on the first, and the server.
struct Networks {
    server: Child,
    said: BufReader<std::process::ChildStdout>,
}

impl Networks {
    fn new(name: &str) -> Self {
        let mut unshare = Command::new("unshare");
        unshare.args(["--net", "--"]);
        let mut server = this_test(unshare, name, "server")
            .stdout(Stdio::piped())
            .spawn()
            .expect("the server starts");
        let said = BufReader::new(server.stdout.take().expect("piped"));
        let mut networks = Self { server, said };
        networks.wait_for("listening");

        let pid = networks.server.id();
        let there = format!("nsenter --target {pid} --net ip");
        for (link, client, router) in [
            ("first", FIRST, "192.0.2.1"),
            ("second", SECOND, "198.51.100.1"),
        ] {
            run(&format!(
                "ip link add {link} type veth peer name {link} netns {pid}"
            ));
            for (ip, address) in [(&*there, router), ("ip", client)] {
                run(&format!("{ip} address add {address}/24 dev {link}"));
                run(&format!("{ip} link set {link} up"));
            }
        }
        for origin in [ORIGIN, UNREACHABLE_ON_FIRST] {
            run(&format!("{there} address add {origin}/32 dev first"));
        }
        run(&format!(
            "{there} rule add from {UNREACHABLE_ON_FIRST} to {FIRST} blackhole"
        ));
        let start = Instant::now();
        for link in ["first", "second"] {
            while !run(&format!("ip -oneline link show {link}")).contains("state UP") {
                assert!(start.elapsed() < BOUND, "{link} is down");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        run("ip route add default via 192.0.2.1");
        networks
    }

    /// Blocks until the server prints `line`.
    fn wait_for(&mut self, line: &str) {
        let mut said = String::new();
        while said.trim_end() != line {
            said.clear();
            let read = self.said.read_line(&mut said).expect("utf-8");
            assert_ne!(read, 0, "the server ended before it said {line}");
        }
    }

    /// Moves the client to the second network.
    fn change() {
        run("ip route replace default via 198.51.100.1");
        run("ip link set first down");
    }
}

impl Drop for Networks {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

/// A client none of whose timeouts fires within [`BOUND`].
fn client() -> Client {
    Client::builder()
        .no_proxy()
        .connect_timeout(BOUND * 3)
        .read_stall_timeout(BOUND * 3)
        .total_timeout(BOUND * 3)
        .build()
}

async fn get(client: &Client, origin: &str, path: &str) -> Result<String, Error> {
    let request = Request::get(format!("http://{origin}{path}"))
        .body(())
        .expect("request");
    client.send(request).await?.into_body().text().await
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(BOUND, future)
        .await
        .expect("it does not wait for a timeout")
}

/// Nothing here asks for the network's facts: sending a request is what
/// starts watching the network.
#[test]
fn requests_leave_the_connections_of_a_network_the_device_left() {
    in_namespace(
        "requests_leave_the_connections_of_a_network_the_device_left",
        async |mut networks| {
            let client = client();
            let in_flight = tokio::spawn({
                let client = client.clone();
                async move { get(&client, ORIGIN, "/hang").await }
            });
            networks.wait_for("hanging");
            let idle = bounded(get(&client, ORIGIN, "/")).await;
            assert_eq!(idle.expect("the first network works"), FIRST);

            Networks::change();

            let error = bounded(in_flight)
                .await
                .expect("it does not panic")
                .expect_err("its answer cannot arrive");
            assert_eq!(error.kind(), ErrorKind::NetworkChanged, "{error:?}");
            // The idle connection is as dead as that one was.
            let next = bounded(get(&client, ORIGIN, "/")).await;
            assert_eq!(next.expect("the second network works"), SECOND);
        },
    );
}

/// A request that has no connection yet waits for one on the network the
/// device is on, not on the one it left.
#[test]
fn a_request_still_connecting_moves_to_the_new_network() {
    in_namespace(
        "a_request_still_connecting_moves_to_the_new_network",
        async |_networks| {
            let client = client();
            let racing = Client::builder()
                .no_proxy()
                .happy_eyeballs(true)
                .connect_timeout(BOUND * 3)
                .total_timeout(BOUND * 3)
                .build();
            // The monitor has seen the first network.
            assert!(client.network_facts().network().is_some());
            let connecting = async {
                tokio::join!(
                    get(&client, UNREACHABLE_ON_FIRST, "/"),
                    get(&racing, UNREACHABLE_ON_FIRST, "/"),
                )
            };
            tokio::pin!(connecting);
            tokio::select! {
                answers = &mut connecting => panic!("one connected: {answers:?}"),
                () = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            Networks::change();
            let (answer, raced) = bounded(connecting).await;
            assert_eq!(answer.expect("the second network works"), SECOND);
            assert_eq!(raced.expect("the second network works"), SECOND);
        },
    );
}
