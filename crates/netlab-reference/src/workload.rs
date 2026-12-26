//! Running a workload, the same way for every client.

use std::error::Error;
use std::future::Future;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use serde_json::Value;

use crate::args::{Args, USAGE, Workload};
use crate::report::{Outcome, millis, report};

/// A client the workloads run on. Clones share their connections.
pub trait Reference: Clone + Send + Sync + 'static {
    /// The package measured, as `Cargo.lock` names it.
    const PACKAGE: &'static str;
    /// The client's own request type.
    type Request: Send;

    /// The client's form of `request`, made before the clock starts.
    fn request(request: Request<Bytes>) -> Self::Request;

    /// Sends `request` and reads the response to its end, reporting each part
    /// to `exchange` as it arrives. An error is its kind.
    fn exchange(
        &self,
        request: Self::Request,
        exchange: &mut Exchange,
    ) -> impl Future<Output = Result<(), &'static str>> + Send;
}

/// One request being timed.
#[derive(Debug)]
pub struct Exchange {
    start: Instant,
    outcome: Outcome,
}

impl Exchange {
    /// The response head arrived.
    pub fn head(&mut self, status: StatusCode) {
        self.outcome.head_ms = Some(millis(self.start.elapsed()));
        self.outcome.status = Some(status.as_u16());
    }

    /// Part of the response body arrived.
    pub fn data(&mut self, data: &Bytes) {
        self.outcome.received += data.len() as u64;
    }
}

async fn run_one<C: Reference>(client: &C, args: &Args) -> Outcome {
    let (method, body) = match args.workload {
        Workload::Download | Workload::Small => (Method::GET, Bytes::new()),
        Workload::Upload => (Method::POST, vec![0; args.upload_bytes].into()),
    };
    let request = Request::builder()
        .method(method)
        .uri(args.url.clone())
        .body(body)
        .expect("a request from a parsed URI");
    let request = C::request(request);
    let mut exchange = Exchange {
        start: Instant::now(),
        outcome: Outcome::default(),
    };
    match client.exchange(request, &mut exchange).await {
        Ok(()) => exchange.outcome.complete_ms = Some(millis(exchange.start.elapsed())),
        Err(kind) => exchange.outcome.error = Some(kind),
    }
    exchange.outcome
}

/// Runs the workload on `client` and returns the object a program prints.
///
/// # Panics
///
/// Panics when a request panicked.
pub async fn run<C: Reference>(client: C, args: Args) -> Value {
    let args = Arc::new(args);
    let next = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let workers: Vec<_> = (0..args.concurrency)
        .map(|_| {
            let (client, args, next) = (client.clone(), args.clone(), next.clone());
            tokio::spawn(async move {
                let mut outcomes = Vec::new();
                while next.fetch_add(1, Ordering::Relaxed) < args.requests {
                    outcomes.push(run_one(&client, &args).await);
                }
                outcomes
            })
        })
        .collect();
    let mut outcomes = Vec::with_capacity(args.requests);
    for worker in workers {
        outcomes.extend(worker.await.expect("a worker does not panic"));
    }
    report(C::PACKAGE, &args, &outcomes, start.elapsed())
}

/// A reference program: the workload of the command line on the client `new`
/// makes, on tokio's default runtime.
pub fn main<C: Reference>(new: impl FnOnce() -> Result<C, Box<dyn Error>>) -> ExitCode {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!(
                "reference-{package}: {error}\nusage: reference-{package} {USAGE}",
                package = C::PACKAGE
            );
            return ExitCode::from(2);
        }
    };
    match block_on(new, args) {
        Ok(object) => {
            println!("{object}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("reference-{}: {error}", C::PACKAGE);
            ExitCode::FAILURE
        }
    }
}

fn block_on<C: Reference>(
    new: impl FnOnce() -> Result<C, Box<dyn Error>>,
    args: Args,
) -> Result<Value, Box<dyn Error>> {
    let client = new()?;
    Ok(tokio::runtime::Runtime::new()?.block_on(run(client, args)))
}
