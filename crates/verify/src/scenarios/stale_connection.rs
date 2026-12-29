//! Connections that die or go quiet, against the local fault server.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use euripos::{Client, ErrorKind, TimeoutKind};

use crate::check::{BOUND, Context, Stop, Verdict, describe, failed, get, loopback_client, passed};
use crate::server::{Carried, FaultServer};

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
    /// It was answered on a new connection.
    Moved {
        taken: Duration,
        /// Every connection the server accepted, which may be more than the
        /// two that carried requests.
        connections: String,
    },
    /// It failed with this error, and no new connection carried it.
    Stayed(String),
}

async fn next_request_moves(path: &str) -> Verdict {
    repeated(async || {
        let server = FaultServer::start().await?;
        let client = ended_while_idle(&server, path).await?;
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
            Ok(Next::Moved { taken, connections }) => {
                let mut detail =
                    format!("the next request was answered on a new connection; {connections}");
                if attempt > 1 {
                    let _ = write!(detail, "; on attempt {attempt} of {ATTEMPTS}{stayed}");
                }
                return Ok(passed(detail).timing("recovery", taken));
            }
            Ok(Next::Stayed(error)) => {
                let _ = write!(
                    stayed,
                    "; attempt {attempt}: the request after the idle connection ended \
                     failed, and no new connection carried it: {error}"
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

/// A client whose one connection `server` ended, as `path` asks, while it was
/// idle.
async fn ended_while_idle(server: &FaultServer, path: &str) -> Result<Client, Stop> {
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
    let requests = server.requests();
    let mut used = requests
        .iter()
        .filter(|request| request.target == "/ok" || request.target == path)
        .map(|request| request.connection);
    let first = used.next();
    if used.any(|connection| Some(connection) != first) {
        return failed(format!(
            "the client did not reuse its connection; {}",
            server.describe_connections()
        ));
    }
    if !server.ended(BOUND).await {
        return failed("the server did not end the connection");
    }
    Ok(client)
}

/// How often `path` was asked for after the `earlier` of `requests`: on the
/// connections those came on, and on new ones.
fn carried(requests: &[Carried], earlier: usize, path: &str) -> (usize, usize) {
    let (earlier, since) = requests.split_at(earlier);
    let (old, new): (Vec<_>, Vec<_>) = since
        .iter()
        .filter(|request| request.target == path)
        .partition(|request| {
            earlier
                .iter()
                .any(|before| before.connection == request.connection)
        });
    (old.len(), new.len())
}

/// Sends the request that has to move to a new connection.
///
/// It is judged by the connections that carried it. How many were accepted is
/// only reported: one without a request may be anybody's.
async fn next_request(server: &FaultServer, client: &Client, path: &str) -> Result<Next, Stop> {
    let earlier = server.requests().len();
    let start = Instant::now();
    let answer = get(client, &server.url(path)).await;
    let taken = start.elapsed();
    let carried = carried(&server.requests(), earlier, path);
    let connections = server.describe_connections();
    match (answer, carried) {
        (Ok(_), (0, 1)) => Ok(Next::Moved { taken, connections }),
        (Ok(_), (1, 0)) => failed(format!(
            "the request was not answered on a new connection; {connections}"
        )),
        (Ok(_), _) => failed(format!(
            "the request did not arrive exactly once; {connections}"
        )),
        // The server sends nothing after the end, so on the first connection
        // a protocol error is that end, whichever error the system names it.
        (Err(error), (_, 0)) if error.kind() == ErrorKind::Protocol => {
            Ok(Next::Stayed(format!("{}; {connections}", describe(&error))))
        }
        (Err(error), _) => failed(format!(
            "the request after the idle connection ended: {}; {connections}",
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

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::{ATTEMPTS, Next, SETTLE, carried, ended_while_idle, next_request, repeated};
    use crate::check::{BOUND, Stop, get, loopback_client};
    use crate::server::{Carried, FaultServer};

    /// The exchange of a client that does not leave its dead connection: the
    /// connection it reuses is reset under the request. A connection that is
    /// not the client's must not pass for the one it moved to.
    async fn stays(client: Client, path: &str) -> Result<Next, Stop> {
        let server = FaultServer::start().await?;
        get(&client, &server.url("/ok")).await?;
        let _outside = TcpStream::connect(server.address).await?;
        next_request(&server, &client, path).await
    }

    /// What each connection carried that the first description in `detail`
    /// names, in order. Without their numbers and total, because a connection
    /// from outside the test changes both.
    fn described(detail: &str) -> Vec<&str> {
        let (_, connections) = detail
            .split_once("connections accepted: ")
            .expect("a description");
        let (_, each) = connections.split_once('(').expect("a list");
        let (each, _) = each.split_once(')').expect("its end");
        each.split(", ")
            .map(|connection| connection.split_once(": ").expect("a number").1)
            .collect()
    }

    /// As [`described`], without the connections that carried no request.
    fn carrying(detail: &str) -> Vec<&str> {
        let mut each = described(detail);
        each.retain(|carried| *carried != "no request");
        each
    }

    #[tokio::test]
    async fn a_connection_that_carries_no_request_is_reported_and_fails_nothing() {
        for path in ["/then-close", "/then-reset"] {
            let verdict = repeated(async || {
                let server = FaultServer::start().await?;
                let _before = TcpStream::connect(server.address).await?;
                let client = ended_while_idle(&server, path).await?;
                let _after = TcpStream::connect(server.address).await?;
                tokio::time::sleep(SETTLE).await;
                next_request(&server, &client, "/ok").await
            })
            .await;
            let passed = format!("{:?}", verdict.expect("the request moves"));
            let before = format!("/ok /ok {path}");
            assert_eq!(carrying(&passed), [before.as_str(), "/ok"], "{passed}");
            // The two of this test, at least.
            assert!(described(&passed).len() >= 4, "{passed}");
        }
    }

    #[tokio::test]
    async fn a_failure_on_the_new_connection_ends_the_check() {
        // `repeated` allows for an end that arrives late, as the check does.
        let verdict = repeated(async || {
            let server = FaultServer::start().await?;
            let client = ended_while_idle(&server, "/then-close").await?;
            tokio::time::sleep(SETTLE).await;
            next_request(&server, &client, "/reset").await
        })
        .await;
        let Err(Stop::Failed(why)) = verdict else {
            panic!("{verdict:?}");
        };
        assert!(
            why.starts_with("the request after the idle connection ended: "),
            "{why}"
        );
        assert_eq!(carrying(&why), ["/ok /ok /then-close", "/reset"], "{why}");
    }

    #[tokio::test]
    async fn an_answer_on_the_same_connection_fails() {
        let server = FaultServer::start().await.expect("a server");
        let client = loopback_client();
        get(&client, &server.url("/ok")).await.expect("an answer");
        let _outside = TcpStream::connect(server.address)
            .await
            .expect("a connection");
        let next = next_request(&server, &client, "/ok").await;
        let Err(Stop::Failed(why)) = next else {
            panic!("an answer on the connection used before passed for a new one");
        };
        assert!(why.contains("not answered on a new connection"), "{why}");
        assert_eq!(carrying(&why), ["/ok /ok"], "{why}");
    }

    #[tokio::test]
    async fn requests_on_two_connections_are_not_reuse() {
        let server = FaultServer::start().await.expect("a server");
        let mut other = TcpStream::connect(server.address)
            .await
            .expect("a connection");
        other
            .write_all(b"GET /ok HTTP/1.1\r\n\r\n")
            .await
            .expect("a request");
        other.read_u8().await.expect("an answer");
        let Err(Stop::Failed(why)) = ended_while_idle(&server, "/then-close").await else {
            panic!("two connections passed for a reused one");
        };
        assert!(why.contains("did not reuse its connection"), "{why}");
        assert_eq!(carrying(&why), ["/ok", "/ok /ok /then-close"], "{why}");
    }

    #[test]
    fn a_request_is_counted_on_each_connection_that_carried_it() {
        let requests = [
            (1, "/ok"),
            (1, "/ok"),
            (2, "/ok"),
            (3, "/other"),
            (4, "/ok"),
        ]
        .map(|(connection, target)| Carried {
            connection,
            target: target.to_owned(),
        });
        assert_eq!(carried(&requests, 1, "/ok"), (1, 2));
        assert_eq!(carried(&requests[..3], 2, "/ok"), (0, 1));
        assert_eq!(carried(&requests, 5, "/ok"), (0, 0));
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
                    let server = FaultServer::start().await?;
                    let client = ended_while_idle(&server, path).await?;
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
