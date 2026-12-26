//! Connections that die or go quiet, against the local fault server.

use std::time::{Duration, Instant};

use euripos::{Client, ErrorKind, TimeoutKind};

use crate::check::{BOUND, Context, Verdict, describe, failed, get, loopback_client, passed};
use crate::server::FaultServer;

/// How long the end of a connection has to reach the client. The request
/// succeeds without it too, unless it is written before the end arrives.
const SETTLE: Duration = Duration::from_millis(500);

/// The read-stall timeout of the stall check.
const STALL: Duration = Duration::from_millis(500);

/// The server closed the idle connection: the next request succeeds.
pub(crate) async fn closed_while_idle(_: &Context<'_>) -> Verdict {
    next_request_moves("/then-close").await
}

/// The server, or a NAT that forgot it, reset the idle connection: the next
/// request succeeds.
pub(crate) async fn reset_while_idle(_: &Context<'_>) -> Verdict {
    next_request_moves("/then-reset").await
}

async fn next_request_moves(path: &str) -> Verdict {
    let server = FaultServer::start().await?;
    let client = loopback_client();
    // The connection is one the client reuses, or it would not be idle.
    for _ in 0..2 {
        get(&client, &server.url("/ok")).await?;
    }
    get(&client, &server.url(path)).await?;
    if server.connections() != 1 {
        return failed("the client did not reuse its connection");
    }
    if !server.ended(BOUND).await {
        return failed("the server did not end the connection");
    }
    tokio::time::sleep(SETTLE).await;
    let start = Instant::now();
    get(&client, &server.url("/ok")).await?;
    let taken = start.elapsed();
    if server.connections() != 2 {
        return failed("the request was not answered on a new connection");
    }
    Ok(passed("the next request was answered on a new connection").timing("recovery", taken))
}

/// A reset in place of an answer fails the request, and not by a timeout.
pub(crate) async fn reset_mid_request(_: &Context<'_>) -> Verdict {
    let server = FaultServer::start().await?;
    let start = Instant::now();
    match get(&loopback_client(), &server.url("/reset")).await {
        Ok(_) => failed("a reset connection answered"),
        Err(error) if matches!(error.kind(), ErrorKind::Timeout(_)) => failed(format!(
            "the reset went unnoticed until a timeout: {}",
            describe(&error)
        )),
        Err(error) => Ok(passed(describe(&error)).timing("error", start.elapsed())),
    }
}

/// A response that stops arriving fails by the read-stall timeout.
pub(crate) async fn stalled_response(_: &Context<'_>) -> Verdict {
    let server = FaultServer::start().await?;
    let client = Client::builder()
        .no_proxy()
        .total_timeout(BOUND)
        .read_stall_timeout(STALL)
        .build();
    let start = Instant::now();
    match get(&client, &server.url("/stall")).await {
        Ok(_) => failed("half a response was taken for a whole one"),
        Err(error) if error.kind() == ErrorKind::Timeout(TimeoutKind::ReadStall) => {
            Ok(passed(describe(&error)).timing("error", start.elapsed()))
        }
        Err(error) => failed(format!("not a read stall: {}", describe(&error))),
    }
}
