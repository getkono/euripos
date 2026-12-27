//! The four timeouts, their defaults, and the futures that enforce them; and
//! how long the pool keeps an idle connection.
//!
//! See docs/baseline.md, "Default timeouts" and "Idle connections".

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

use crate::{Error, ErrorKind, TimeoutKind};

/// How long resolving the name and opening the transport connection may take.
pub(crate) const DEFAULT_CONNECT: Duration = Duration::from_secs(10);

/// How long the TLS handshake may take once the connection is open.
pub(crate) const DEFAULT_TLS: Duration = Duration::from_secs(10);

/// How long a whole request may take, from sending it to the end of the
/// response body.
pub(crate) const DEFAULT_TOTAL: Duration = Duration::from_secs(30);

/// How long an exchange may go without progress: no byte of the request body
/// sent, and none of the response arriving while the caller waits for it.
pub(crate) const DEFAULT_READ_STALL: Duration = Duration::from_secs(30);

/// How long a pooled connection may go unused before it is closed.
pub(crate) const POOL_IDLE: Duration = Duration::from_secs(90);

/// The four timeouts a client applies. Each is finite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timeouts {
    pub(crate) connect: Duration,
    pub(crate) tls: Duration,
    pub(crate) total: Duration,
    pub(crate) read_stall: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: DEFAULT_CONNECT,
            tls: DEFAULT_TLS,
            total: DEFAULT_TOTAL,
            read_stall: DEFAULT_READ_STALL,
        }
    }
}

/// The instant `after` from now, saturating far in the future rather than
/// overflowing, so a very long timeout means "practically never".
pub(crate) fn deadline(after: Duration) -> Instant {
    deadline_from(Instant::now(), after)
}

/// The instant `after` from `start`, saturating as [`deadline`] does.
fn deadline_from(start: Instant, after: Duration) -> Instant {
    start
        .checked_add(after)
        // About thirty years: a bound no request reaches, and one every
        // platform's monotonic clock can represent.
        .unwrap_or_else(|| start + Duration::from_hours(30 * 365 * 24))
}

/// When a request's bytes were last sent, recorded where they are written and
/// read by the request's [`Stall`].
#[derive(Debug)]
pub(crate) struct Progress {
    created: Instant,
    /// Nanoseconds from `created` to the last progress.
    last: AtomicU64,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            created: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
}

impl Progress {
    /// Bytes were sent now.
    pub(crate) fn record(&self) {
        // Five centuries fit.
        let since = u64::try_from(self.created.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last.store(since, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        deadline_from(
            self.created,
            Duration::from_nanos(self.last.load(Ordering::Relaxed)),
        )
    }
}

/// The read-stall clock of one exchange. It runs only while something waits
/// for the response, and starts again whenever the request progresses.
pub(crate) struct Stall {
    after: Duration,
    progress: Arc<Progress>,
    sleep: Pin<Box<Sleep>>,
    /// Whether the clock is running.
    waiting: bool,
}

impl Stall {
    /// A clock that is not running yet and allows `after` without `progress`.
    pub(crate) fn new(after: Duration, progress: Arc<Progress>) -> Self {
        Self {
            after,
            progress,
            sleep: Box::pin(tokio::time::sleep_until(deadline(after))),
            waiting: false,
        }
    }

    /// What was waited for arrived: the clock stops until the next wait.
    pub(crate) fn stop(&mut self) {
        self.waiting = false;
    }

    /// Ready once the wait, which this call starts if none is running, has
    /// lasted the timeout with no progress.
    pub(crate) fn poll_stalled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.waiting {
            self.waiting = true;
            self.sleep.as_mut().reset(deadline(self.after));
        }
        loop {
            ready!(self.sleep.as_mut().poll(cx));
            // Progress does not touch the timer, which is moved only here.
            let next = deadline_from(self.progress.last(), self.after);
            if next <= Instant::now() {
                return Poll::Ready(());
            }
            self.sleep.as_mut().reset(next);
        }
    }
}

/// Runs `future` until `deadline`, failing with a timeout of `kind` after it.
pub(crate) async fn until<T>(
    deadline: Instant,
    kind: TimeoutKind,
    future: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    match tokio::time::timeout_at(deadline, future).await {
        Ok(result) => result,
        Err(_elapsed) => Err(Error::new(ErrorKind::Timeout(kind))),
    }
}

#[cfg(test)]
mod tests {
    use super::{Progress, Stall, Timeouts, deadline, until};
    use crate::{ErrorKind, TimeoutKind};
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::{Instant, advance};

    /// How long `stall` takes to fire from now.
    async fn fires_after(stall: &mut Stall) -> Duration {
        let start = Instant::now();
        poll_fn(|cx| stall.poll_stalled(cx)).await;
        start.elapsed()
    }

    fn about(elapsed: Duration, expected: Duration) -> bool {
        // tokio's timer rounds up to its next millisecond.
        (expected..expected + Duration::from_millis(5)).contains(&elapsed)
    }

    #[tokio::test(start_paused = true)]
    async fn the_stall_clock_starts_with_each_wait() {
        let after = Duration::from_secs(10);
        let mut stall = Stall::new(after, Arc::default());
        advance(after * 3).await;
        let elapsed = fires_after(&mut stall).await;
        assert!(about(elapsed, after), "{elapsed:?}");
        stall.stop();
        advance(after * 3).await;
        let elapsed = fires_after(&mut stall).await;
        assert!(about(elapsed, after), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn progress_restarts_the_stall_clock() {
        let after = Duration::from_secs(10);
        let progress = Arc::<Progress>::default();
        let mut stall = Stall::new(after, progress.clone());
        let sending = async {
            for _ in 0..4 {
                tokio::time::sleep(after / 2).await;
                progress.record();
            }
        };
        let (elapsed, ()) = tokio::join!(fires_after(&mut stall), sending);
        assert!(about(elapsed, after * 3), "{elapsed:?}");
    }

    #[test]
    fn defaults_are_the_documented_values() {
        assert_eq!(
            Timeouts::default(),
            Timeouts {
                connect: Duration::from_secs(10),
                tls: Duration::from_secs(10),
                total: Duration::from_secs(30),
                read_stall: Duration::from_secs(30),
            }
        );
    }

    #[tokio::test]
    async fn a_huge_timeout_saturates_instead_of_overflowing() {
        let far = deadline(Duration::MAX);
        assert!(far > tokio::time::Instant::now() + Duration::from_hours(365 * 24));
    }

    #[tokio::test(start_paused = true)]
    async fn until_reports_the_kind_that_elapsed() {
        let error = until(
            deadline(Duration::from_secs(10)),
            TimeoutKind::Tls,
            std::future::pending::<Result<(), crate::Error>>(),
        )
        .await
        .expect_err("a pending future times out");
        assert_eq!(error.kind(), ErrorKind::Timeout(TimeoutKind::Tls));
    }
}
