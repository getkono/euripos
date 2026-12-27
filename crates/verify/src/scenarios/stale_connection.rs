//! Connections that die or go quiet, against the local fault server.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use euripos::{Client, ErrorKind, TimeoutKind};

use crate::check::{BOUND, Context, Stop, Verdict, describe, failed, get, loopback_client, passed};
use crate::server::FaultServer;

/// How long the end of a connection has to reach the client. A request
/// written before the end arrives fails, as designed: the client does not
/// repeat what it may have sent. A busy system can take longer than this.
const SETTLE: Duration = Duration::from_millis(500);

/// How many exchanges may meet an end that arrives late. A client that never
/// leaves a dead connection fails all of them.
const ATTEMPTS: u32 = 5;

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

/// How the request after the end of its idle connection went.
enum Next {
    /// It was answered on a new connection, after this long.
    Moved(Duration),
    /// It failed on the ended connection, with this error.
    Stayed(String),
}

async fn next_request_moves(path: &str) -> Verdict {
    repeated(async || {
        let (server, client) = ended_while_idle(path).await?;
        tokio::time::sleep(SETTLE).await;
        next_request(&server, &client, "/ok").await
    })
    .await
}

/// Runs `exchange` until its request moves, at most [`ATTEMPTS`] times. Any
/// other failure ends the check at once. The detail names every request that
/// stayed, so that an end which arrives late is still seen.
async fn repeated(mut exchange: impl AsyncFnMut() -> Result<Next, Stop>) -> Verdict {
    let mut stayed = String::new();
    for attempt in 1..=ATTEMPTS {
        match exchange().await {
            Ok(Next::Moved(taken)) => {
                let mut detail = "the next request was answered on a new connection".to_owned();
                if attempt > 1 {
                    let _ = write!(detail, ", on attempt {attempt} of {ATTEMPTS}{stayed}");
                }
                return Ok(passed(detail).timing("recovery", taken));
            }
            Ok(Next::Stayed(error)) => {
                let _ = write!(
                    stayed,
                    "; attempt {attempt}: the request after the idle connection ended \
                     failed on that connection: {error}"
                );
            }
            Err(Stop::Failed(why)) => return failed(format!("{why}{stayed}")),
            Err(skipped) => return Err(skipped),
        }
    }
    failed(format!(
        "no request moved to a new connection in {ATTEMPTS} attempts{stayed}"
    ))
}

/// A server and a client whose one connection the server ended, as `path`
/// asks, while it was idle.
async fn ended_while_idle(path: &str) -> Result<(FaultServer, Client), Stop> {
    let server = FaultServer::start().await?;
    let client = loopback_client();
    // The connection is one the client reuses, or it would not be idle.
    for (request, path) in [("first", "/ok"), ("second", "/ok"), ("third", path)] {
        if let Err(error) = get(&client, &server.url(path)).await {
            return failed(format!(
                "the {request} request, before the connection was idle: {}",
                describe(&error)
            ));
        }
    }
    if server.connections() != 1 {
        return failed("the client did not reuse its connection");
    }
    if !server.ended(BOUND).await {
        return failed("the server did not end the connection");
    }
    Ok((server, client))
}

/// Sends the request that has to move to the server's second connection.
async fn next_request(server: &FaultServer, client: &Client, path: &str) -> Result<Next, Stop> {
    let start = Instant::now();
    match get(client, &server.url(path)).await {
        Ok(_) if server.connections() == 2 => Ok(Next::Moved(start.elapsed())),
        Ok(_) => failed("the request was not answered on a new connection"),
        // The server sends nothing after the end, so on the first connection
        // a protocol error is that end, whichever error the system names it.
        Err(error) if error.kind() == ErrorKind::Protocol && server.connections() == 1 => {
            Ok(Next::Stayed(describe(&error)))
        }
        Err(error) => failed(format!(
            "the request after the idle connection ended: {}",
            describe(&error)
        )),
    }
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use euripos::Client;

    use super::{ATTEMPTS, Next, SETTLE, ended_while_idle, next_request, repeated};
    use crate::check::{BOUND, Stop, get, loopback_client};
    use crate::server::FaultServer;

    /// The exchange of a client that does not leave its dead connection: the
    /// connection it reuses is reset under the request.
    async fn stays(client: Client, path: &str) -> Result<Next, Stop> {
        let server = FaultServer::start().await?;
        get(&client, &server.url("/ok")).await?;
        next_request(&server, &client, path).await
    }

    // Network.framework reports the end on a queue of its own, so a test
    // cannot hold it back there; the other tests run on Apple too.
    #[cfg(not(target_vendor = "apple"))]
    #[test]
    fn an_end_that_arrives_late_is_repeated_and_reported() {
        // Without a turn of the I/O driver between the end and the request,
        // the client cannot know of the end. The driver has one before
        // `block_on` polls its own future, hence the spawned task.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .event_interval(u32::MAX)
            .build()
            .expect("runtime");
        for path in ["/then-reset", "/then-close"] {
            let mut attempts = 0;
            let verdict = runtime.block_on(repeated(async || {
                attempts += 1;
                let late = attempts == 1;
                tokio::spawn(async move {
                    let (server, client) = ended_while_idle(path).await?;
                    if !late {
                        tokio::time::sleep(SETTLE).await;
                    }
                    next_request(&server, &client, "/ok").await
                })
                .await
                .expect("the exchange does not panic")
            }));
            let passed = format!("{:?}", verdict.expect("the second attempt moves"));
            assert!(passed.contains("on attempt 2 of 5"), "{path}: {passed}");
            assert!(passed.contains("attempt 1: the request after"), "{passed}");
        }
    }

    #[tokio::test]
    async fn a_client_that_stays_on_a_dead_connection_fails() {
        let mut attempts = 0;
        let verdict = repeated(async || {
            attempts += 1;
            stays(loopback_client(), "/reset").await
        })
        .await;
        assert_eq!(attempts, ATTEMPTS);
        assert!(
            matches!(&verdict, Err(Stop::Failed(why)) if why.contains("attempt 5: the request after")),
            "{verdict:?}"
        );
    }

    #[tokio::test]
    async fn a_request_that_times_out_is_not_repeated() {
        let mut attempts = 0;
        let verdict = repeated(async || {
            attempts += 1;
            let client = Client::builder()
                .no_proxy()
                .total_timeout(BOUND)
                .read_stall_timeout(Duration::from_millis(50))
                .build();
            stays(client, "/stall").await
        })
        .await;
        assert_eq!(attempts, 1);
        assert!(matches!(verdict, Err(Stop::Failed(_))), "{verdict:?}");
    }

    #[tokio::test]
    async fn another_failure_after_a_late_end_ends_the_check_and_keeps_the_earlier_error() {
        let mut attempts = 0;
        let verdict = repeated(async || {
            attempts += 1;
            if attempts == 1 {
                Ok(Next::Stayed("the late end".to_owned()))
            } else {
                Err(Stop::Failed("another failure".to_owned()))
            }
        })
        .await;
        assert_eq!(attempts, 2);
        let Err(Stop::Failed(why)) = verdict else {
            panic!("{verdict:?}");
        };
        assert!(why.starts_with("another failure; attempt 1: "), "{why}");
        assert!(why.ends_with(": the late end"), "{why}");
    }
}
