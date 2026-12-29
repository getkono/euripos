//! Each reference client against a loopback server: the object it prints
//! holds the fields of docs/baseline.md, "Baseline program", and counts what
//! the server saw. Then the two programs themselves: their output and exit
//! codes.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use netlab_reference::{Args, HyperUtil, Reference, Reqwest, run};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The fields `crates/euripos/examples/baseline.rs` prints.
const FIELDS: [&str; 15] = [
    "bytes_received",
    "bytes_sent",
    "client",
    "complete_ms",
    "completed",
    "concurrency",
    "elapsed_ms",
    "errors",
    "failed",
    "head_ms",
    "requests",
    "statuses",
    "url",
    "version",
    "workload",
];

/// Answers a GET with 4096 bytes, and a POST with nothing once its body has
/// ended. Returns its address and the count of body bytes it received.
async fn server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            let counter = counter.clone();
            let answer = service_fn(move |request: Request<Incoming>| {
                let counter = counter.clone();
                async move {
                    let length = if request.method() == Method::GET {
                        4096
                    } else {
                        0
                    };
                    let body = request.collect().await.expect("a request body").to_bytes();
                    counter.fetch_add(body.len(), Ordering::Relaxed);
                    let body = Full::new(Bytes::from(vec![0; length]));
                    Ok::<_, Infallible>(Response::new(body))
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), answer),
            );
        }
    });
    (address, received)
}

async fn measure<C: Reference>(client: C, line: String) -> Value {
    let args = Args::parse(line.split_whitespace().map(str::to_owned)).expect("arguments");
    tokio::time::timeout(Duration::from_secs(30), run(client, args))
        .await
        .expect("the workload ends")
}

/// The object as a reader of the program's output gets it, with its fields
/// checked.
fn printed(object: &Value) -> Value {
    let object: Value = serde_json::from_str(&object.to_string()).expect("JSON");
    let fields: BTreeSet<_> = object
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(fields, BTreeSet::from(FIELDS));
    object
}

/// Holds `object` to each field of `expected`.
fn assert_holds(object: &Value, expected: &Value) {
    for (field, value) in expected.as_object().expect("an object") {
        assert_eq!(&object[field], value, "{field} of {object}");
    }
}

fn assert_percentiles(object: &Value) {
    for field in ["head_ms", "complete_ms"] {
        for rank in ["p50", "p90", "p99", "max"] {
            let value = object[field][rank].as_f64();
            assert!(value.is_some_and(|ms| ms > 0.0), "{field} of {object}");
        }
    }
}

async fn runs_every_workload<C: Reference>(client: C) {
    let (address, received) = server().await;
    let url = format!("http://{address}/");

    let small = format!("small {url} --requests 20 --concurrency 4");
    let small = printed(&measure(client.clone(), small).await);
    assert_holds(
        &small,
        &json!({
            "client": C::PACKAGE, "workload": "small", "url": url, "requests": 20,
            "concurrency": 4, "completed": 20, "failed": 0, "errors": {},
            "statuses": {"200": 20}, "bytes_sent": 0, "bytes_received": 20 * 4096,
        }),
    );
    assert_percentiles(&small);
    let version = small["version"].as_str().expect("the locked version");
    assert_eq!(version.split('.').count(), 3, "{version}");

    let download = printed(&measure(client.clone(), format!("download {url}")).await);
    assert_holds(
        &download,
        &json!({"workload": "download", "completed": 1, "bytes_received": 4096}),
    );

    let upload = format!("upload {url} --requests 2 --upload-bytes 100000");
    let upload = printed(&measure(client, upload).await);
    assert_holds(
        &upload,
        &json!({
            "workload": "upload", "completed": 2, "failed": 0,
            "bytes_sent": 200_000, "bytes_received": 0,
        }),
    );
    assert_percentiles(&upload);
    assert_eq!(received.load(Ordering::Relaxed), 200_000);
}

async fn reports_failures<C: Reference>(client: C) {
    // A response that ends before its body does.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.expect("a request"));
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc")
            .await
            .expect("answer");
    });
    let broken = printed(&measure(client.clone(), format!("download http://{address}/")).await);
    server.await.expect("the server answered");
    assert_holds(
        &broken,
        &json!({
            "completed": 0, "failed": 1, "errors": {"Body": 1}, "statuses": {"200": 1},
            "bytes_received": 3, "complete_ms": null,
        }),
    );
    assert!(broken["head_ms"]["p50"].is_f64(), "{broken}");

    // Nothing listens on port 1. The port just freed would not do: the system
    // may give it to a test that runs beside this one, or to the client's own
    // end of the connection, which then opens.
    let refused = printed(&measure(client, "download http://127.0.0.1:1/".to_owned()).await);
    assert_holds(
        &refused,
        &json!({
            "completed": 0, "failed": 1, "errors": {"Connect": 1}, "statuses": {},
            "head_ms": null, "complete_ms": null,
        }),
    );
}

/// reqwest without the proxy of the machine the test runs on, which would
/// take the requests elsewhere.
fn reqwest() -> Reqwest {
    Reqwest::from_builder(reqwest::Client::builder().no_proxy()).expect("a client")
}

#[tokio::test]
async fn hyper_util_runs_every_workload() {
    runs_every_workload(HyperUtil::new().expect("a client")).await;
}

#[tokio::test]
async fn hyper_util_reports_failures() {
    reports_failures(HyperUtil::new().expect("a client")).await;
}

#[tokio::test]
async fn reqwest_runs_every_workload() {
    runs_every_workload(reqwest()).await;
}

#[tokio::test]
async fn reqwest_reports_failures() {
    reports_failures(reqwest()).await;
}

/// The programs as a user runs them. The iOS and Android test tasks run test
/// binaries alone, with no program beside them to start.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod programs {
    use std::process::Output;
    use std::time::Duration;

    use serde_json::json;
    use tokio::process::Command;

    use super::{assert_holds, assert_percentiles, printed, server};

    /// Each program, with the package it measures.
    const PROGRAMS: [(&str, &str); 2] = [
        (env!("CARGO_BIN_EXE_reference-hyper-util"), "hyper-util"),
        (env!("CARGO_BIN_EXE_reference-reqwest"), "reqwest"),
    ];

    async fn output(command: &mut Command) -> Output {
        // `NO_PROXY` keeps reqwest off the proxy of the machine the test runs
        // on.
        let output = command.env("NO_PROXY", "*").kill_on_drop(true).output();
        tokio::time::timeout(Duration::from_secs(30), output)
            .await
            .expect("the program ends")
            .expect("the program starts")
    }

    /// Holds `output` to a failure that exits with `code`: a message naming
    /// the program on stderr, and nothing on stdout. Returns the message.
    fn failure(output: &Output, code: i32, package: &str) -> String {
        let message = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(code), "{package}: {message}");
        assert!(output.stdout.is_empty(), "{package}: {output:?}");
        assert!(
            message.starts_with(&format!("reference-{package}: ")),
            "{message}"
        );
        message
    }

    #[tokio::test]
    async fn print_the_object_of_their_client() {
        let (address, _) = server().await;
        let url = format!("http://{address}/");
        for (program, package) in PROGRAMS {
            let output = output(Command::new(program).args(["download", &url])).await;
            assert_eq!(output.status.code(), Some(0), "{package}: {output:?}");
            let object = serde_json::from_slice(&output.stdout).expect("one JSON object");
            let object = printed(&object);
            assert_holds(
                &object,
                &json!({
                    "client": package, "workload": "download", "url": url, "requests": 1,
                    "completed": 1, "failed": 0, "bytes_received": 4096,
                }),
            );
            assert_percentiles(&object);
        }
    }

    #[tokio::test]
    async fn exit_with_2_on_a_usage_error() {
        for (program, package) in PROGRAMS {
            // A URI whose port only the `url` crate rejects.
            let args = ["download", "http://127.0.0.1:99999/"];
            let output = output(Command::new(program).args(args)).await;
            let message = failure(&output, 2, package);
            assert!(message.contains("\nusage: "), "{message}");
        }
    }

    /// Only on Linux can the environment take the platform's roots away,
    /// without which neither client can be built.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exit_with_1_when_the_client_cannot_be_built() {
        for (program, package) in PROGRAMS {
            let mut command = Command::new(program);
            command
                .args(["download", "http://127.0.0.1/"])
                .env("SSL_CERT_FILE", "/dev/null")
                .env_remove("SSL_CERT_DIR");
            failure(&output(&mut command).await, 1, package);
        }
    }
}
