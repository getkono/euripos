//! The retry policy: which failed requests are sent again, when, and how many
//! a client may send again before it stops.
//!
//! It is off unless [`ClientBuilder::max_retries`] turns it on. A request the
//! server did not process is sent again by the pool instead, whatever this
//! policy says. See docs/design/retry.md.
//!
//! [`ClientBuilder::max_retries`]: crate::ClientBuilder::max_retries

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use http::{Extensions, HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use tokio::time::Instant;

use crate::cookies::parse_date;
use crate::pool::broke;
use crate::{Error, ErrorKind, TimeoutKind};

/// The longest wait before the first retry; each later one doubles it. Not
/// measured yet (#199).
const BACKOFF_BASE: Duration = Duration::from_millis(500);

/// What the doubling stops at. Not measured yet (#199).
const BACKOFF_CAP: Duration = Duration::from_secs(10);

/// What a retry takes from the [`Budget`]. A request gives back 1, and so
/// does each second, so retries add at most a tenth to a client's requests,
/// or one every ten seconds. Not measured yet (#199).
const RETRY_COST: u64 = 10;

/// The most a [`Budget`] holds, and what it starts with: ten retries. Not
/// measured yet (#199).
const BUDGET_MAX: u64 = 10 * RETRY_COST;

/// Marks a request as safe to send more than once, whatever its method.
///
/// Add it to the request's extensions. A client that retries
/// ([`ClientBuilder::max_retries`](crate::ClientBuilder::max_retries)) then
/// treats the request as it does a `GET` or a `PUT`. Use it where the server
/// ignores a repeat, for example a `POST` that carries a key the server
/// recognises it by.
///
/// The mark holds for the redirects the request follows, one to another
/// origin included: a `307` or `308` resends the request as it was, and that
/// server may then get it more than once too. Where only the first server
/// ignores a repeat, follow no redirects
/// ([`ClientBuilder::max_redirects`](crate::ClientBuilder::max_redirects)).
///
/// ```
/// use euripos::Idempotent;
/// use euripos::http::Request;
///
/// # fn main() -> Result<(), euripos::http::Error> {
/// let request = Request::post("https://example.com/payments")
///     .header("idempotency-key", "5d2c1b9e")
///     .extension(Idempotent)
///     .body("amount=10")?;
/// # let _ = request;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Idempotent;

/// A client's retry policy, shared by its clones.
#[derive(Debug)]
pub(crate) struct Policy {
    max: u32,
    budget: Mutex<Budget>,
}

impl Policy {
    /// A policy of at most `max` retries for each request; none for 0.
    pub(crate) fn new(max: u32) -> Option<Self> {
        (max > 0).then(|| Self {
            max,
            budget: Mutex::new(Budget {
                held: BUDGET_MAX,
                refilled: Instant::now(),
            }),
        })
    }

    pub(crate) fn max(&self) -> u32 {
        self.max
    }

    fn with_budget<T>(&self, act: impl FnOnce(&mut Budget) -> T) -> T {
        act(&mut self.budget.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// What a client may still spend on retries, so that a server that is down
/// does not get a multiple of the client's usual load.
#[derive(Debug)]
struct Budget {
    held: u64,
    /// Up to when the passing of time has been counted in.
    refilled: Instant,
}

impl Budget {
    /// Counts a new request in.
    fn deposit(&mut self) {
        self.held = (self.held + 1).min(BUDGET_MAX);
    }

    /// Whether a retry may be sent now, which takes its cost.
    fn withdraw(&mut self, now: Instant) -> bool {
        // Whole seconds only: the rest counts next time.
        let seconds = now.saturating_duration_since(self.refilled).as_secs();
        self.refilled += Duration::from_secs(seconds);
        self.held = self.held.saturating_add(seconds).min(BUDGET_MAX);
        let allowed = self.held >= RETRY_COST;
        if allowed {
            self.held -= RETRY_COST;
        }
        allowed
    }
}

/// The attempts at one request, across the redirects it follows.
pub(crate) struct Attempts {
    policy: Option<Arc<Policy>>,
    /// Whether the caller marked the request [`Idempotent`]. It holds for
    /// every hop.
    marked: bool,
    /// When the request's total timeout ends.
    deadline: Instant,
    retries: u32,
}

impl Attempts {
    /// Those at a new request with `extensions` that must end by `deadline`.
    pub(crate) fn new(
        policy: Option<Arc<Policy>>,
        extensions: &Extensions,
        deadline: Instant,
    ) -> Self {
        if let Some(policy) = &policy {
            policy.with_budget(Budget::deposit);
        }
        Self {
            policy,
            marked: extensions.get::<Idempotent>().is_some(),
            deadline,
            retries: 0,
        }
    }

    /// Whether a request with `method` may be sent again if it fails now.
    pub(crate) fn may_retry(&self, method: &Method) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|policy| self.retries < policy.max)
            && (self.marked || method.is_idempotent())
    }

    /// How long to wait before the request, which [`may_retry`] allows, is
    /// sent again after `outcome`; `None` when `outcome` is final. A wait is
    /// counted as a retry.
    ///
    /// [`may_retry`]: Self::may_retry
    pub(crate) fn retry<T>(
        &mut self,
        outcome: Result<&Response<T>, &Error>,
        now: Instant,
    ) -> Option<Duration> {
        let policy = self.policy.as_ref()?;
        let backoff = backoff(self.retries, random());
        let (wait, charged) = match outcome {
            Ok(response) => {
                let asked = asked_wait(response, SystemTime::now())?;
                (asked.saturating_add(backoff), true)
            }
            // The device moved: the server is not to be spared, and the new
            // network is not the one that lost the request.
            Err(error) if error.kind() == ErrorKind::NetworkChanged => (Duration::ZERO, false),
            Err(error) if is_transient(error) => (backoff, true),
            Err(_) => return None,
        };
        // A wait past the deadline would only delay the answer there is.
        if now
            .checked_add(wait)
            .is_none_or(|sent| sent >= self.deadline)
        {
            return None;
        }
        if charged && !policy.with_budget(|budget| budget.withdraw(now)) {
            return None;
        }
        self.retries += 1;
        Some(wait)
    }
}

/// Whether the same request may succeed a little later: the connection could
/// not be made in time, broke, or went silent. A failure the server or the
/// caller decided, such as an untrusted certificate, is not.
fn is_transient(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Timeout(kind) => kind != TimeoutKind::Total,
        ErrorKind::Connect | ErrorKind::Tls | ErrorKind::Protocol => broke(error),
        _ => false,
    }
}

/// How long `response` asks the client to wait before it sends the request
/// again: zero when it does not say, and `None` when it does not ask for the
/// request again.
fn asked_wait<T>(response: &Response<T>, now: SystemTime) -> Option<Duration> {
    matches!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    )
    .then(|| retry_after(response.headers(), now).unwrap_or_default())
}

/// The wait `Retry-After` in `headers`, received at `now`, asks for, in
/// seconds or as a date (RFC 9110 §10.2.3).
///
/// A date is on the server's clock, so it is compared with the response's
/// `Date`, and with the device's clock, which may be wrong, only without one.
fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let text = |value: &HeaderValue| value.to_str().ok().map(|text| text.trim().to_owned());
    let value = headers.get(header::RETRY_AFTER).and_then(text)?;
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        // More seconds than fit are as good as never.
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    let at = parse_date(&value)?;
    let sent = headers
        .get(header::DATE)
        .and_then(text)
        .and_then(|date| parse_date(&date))
        .unwrap_or(now);
    Some(at.duration_since(sent).unwrap_or_default())
}

/// The wait before the retry after `retries` others, between half of its
/// longest and all of it as `random` goes from 0 to `u32::MAX`: long enough
/// to leave what lost the request, and spread, so clients that failed
/// together do not come back together.
fn backoff(retries: u32, random: u32) -> Duration {
    let longest = BACKOFF_BASE
        .saturating_mul(2_u32.saturating_pow(retries))
        .min(BACKOFF_CAP);
    let half = longest / 2;
    half + half.mul_f64(f64::from(random) / f64::from(u32::MAX))
}

/// A number no other client is likely to pick, from the keys the standard
/// library takes from the operating system.
fn random() -> u32 {
    let hash = RandomState::new().hash_one(());
    u32::try_from(hash >> 32).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        Attempts, BACKOFF_CAP, Budget, Idempotent, Policy, backoff, is_transient, random,
        retry_after,
    };
    use crate::timeout::deadline;
    use crate::{Error, ErrorKind, TimeoutKind};
    use http::{Extensions, HeaderMap, HeaderValue, Method, Response, StatusCode, header};
    use std::io;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::time::Instant;

    /// The attempts at a request with 30 seconds to complete.
    fn attempts(policy: &Arc<Policy>) -> Attempts {
        Attempts::new(
            Some(policy.clone()),
            &Extensions::new(),
            deadline(Duration::from_secs(30)),
        )
    }

    fn policy(max: u32) -> Arc<Policy> {
        Arc::new(Policy::new(max).expect("a policy that retries"))
    }

    fn reset() -> Error {
        Error::with_source(
            ErrorKind::Protocol,
            io::Error::from(io::ErrorKind::ConnectionReset),
        )
    }

    fn fail(attempts: &mut Attempts, error: &Error) -> Option<Duration> {
        attempts.retry(Err::<&Response<()>, _>(error), Instant::now())
    }

    fn answer(status: StatusCode, retry_after: Option<&'static str>) -> Response<()> {
        let mut response = Response::new(());
        *response.status_mut() = status;
        if let Some(value) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static(value));
        }
        response
    }

    #[test]
    fn only_idempotent_or_marked_requests_may_be_retried() {
        let policy = policy(1);
        let plain = attempts(&policy);
        for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
            assert!(plain.may_retry(&method), "{method}");
        }
        for method in [Method::POST, Method::PATCH] {
            assert!(!plain.may_retry(&method), "{method}");
        }
        let mut extensions = Extensions::new();
        extensions.insert(Idempotent);
        let far = deadline(Duration::from_secs(30));
        assert!(Attempts::new(Some(policy), &extensions, far).may_retry(&Method::POST));
        assert!(Policy::new(0).is_none());
        assert!(!Attempts::new(None, &extensions, far).may_retry(&Method::GET));
    }

    #[test]
    fn a_request_is_retried_no_more_than_the_policy_allows() {
        let mut attempts = attempts(&policy(2));
        for _ in 0..2 {
            assert!(attempts.may_retry(&Method::GET));
            assert!(fail(&mut attempts, &reset()).is_some());
        }
        assert!(!attempts.may_retry(&Method::GET));
    }

    #[test]
    fn only_a_transient_failure_is_retried() {
        let broken = io::ErrorKind::ConnectionReset;
        let invalid = io::ErrorKind::InvalidData;
        for (kind, io, transient) in [
            (ErrorKind::Connect, broken, true),
            (ErrorKind::Tls, broken, true),
            (ErrorKind::Tls, invalid, false),
            (ErrorKind::Protocol, broken, true),
            (ErrorKind::Protocol, invalid, false),
            (ErrorKind::Body, broken, false),
        ] {
            let error = Error::with_source(kind, io::Error::from(io));
            assert_eq!(is_transient(&error), transient, "{kind:?}, {io}");
        }
        for (kind, transient) in [
            (ErrorKind::Timeout(TimeoutKind::Connect), true),
            (ErrorKind::Timeout(TimeoutKind::Tls), true),
            (ErrorKind::Timeout(TimeoutKind::ReadStall), true),
            (ErrorKind::Timeout(TimeoutKind::Total), false),
            (ErrorKind::ProxyAuthRequired, false),
            (ErrorKind::Cancelled, false),
        ] {
            assert_eq!(is_transient(&Error::new(kind)), transient, "{kind:?}");
        }
        let unusable = Error::with_source(ErrorKind::Connect, "the proxy is not http");
        assert!(!is_transient(&unusable));
    }

    #[test]
    fn a_network_change_is_retried_at_once_and_costs_no_budget() {
        let policy = policy(1);
        let changed = Error::new(ErrorKind::NetworkChanged);
        for _ in 0..100 {
            let wait = fail(&mut attempts(&policy), &changed);
            assert_eq!(wait, Some(Duration::ZERO));
        }
        assert!(fail(&mut attempts(&policy), &reset()).is_some());
    }

    #[test]
    fn a_retry_waits_as_long_as_the_server_asks() {
        let policy = policy(1);
        let wait = |status, value| {
            let answer = answer(status, value);
            attempts(&policy).retry(Ok(&answer), Instant::now())
        };
        let least = Duration::from_secs(3);
        let most = least + Duration::from_millis(500);
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let asked = wait(status, Some("3")).expect("a retry");
            assert!((least..=most).contains(&asked), "{asked:?}");
            assert!(wait(status, None).expect("a retry") < least);
        }
        assert_eq!(wait(StatusCode::BAD_GATEWAY, Some("3")), None);
        assert_eq!(wait(StatusCode::OK, None), None);
    }

    #[test]
    fn a_wait_past_the_total_timeout_is_not_started() {
        let policy = policy(1);
        for value in ["30", "99999999999999999999999"] {
            let answer = answer(StatusCode::SERVICE_UNAVAILABLE, Some(value));
            let mut attempts = attempts(&policy);
            assert_eq!(attempts.retry(Ok(&answer), Instant::now()), None);
            assert!(attempts.may_retry(&Method::GET), "no retry was counted");
        }
    }

    #[test]
    fn retry_after_is_read_in_seconds_and_as_a_date() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_777);
        let read = |value: &'static str, date: Option<&'static str>| {
            let mut headers = HeaderMap::new();
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static(value));
            if let Some(date) = date {
                headers.insert(header::DATE, HeaderValue::from_static(date));
            }
            retry_after(&headers, now)
        };
        let seconds = |seconds| Some(Duration::from_secs(seconds));
        assert_eq!(read("120", None), seconds(120));
        assert_eq!(read("0", None), seconds(0));
        assert_eq!(read("Sun, 06 Nov 1994 08:49:47 GMT", None), seconds(10));
        assert_eq!(read("Sunday, 06-Nov-94 08:49:47 GMT", None), seconds(10));
        assert_eq!(read("Sun Nov  6 08:49:47 1994", None), seconds(10));
        // The device's clock is ten years off.
        assert_eq!(
            read(
                "Mon, 06 Nov 2034 08:49:47 GMT",
                Some("Mon, 06 Nov 2034 08:49:40 GMT")
            ),
            seconds(7)
        );
        assert_eq!(read("Sun, 06 Nov 1994 08:49:07 GMT", None), seconds(0));
        for invalid in ["", "-5", "1.5", "soon"] {
            assert_eq!(read(invalid, None), None, "{invalid:?}");
        }
        assert_eq!(retry_after(&HeaderMap::new(), SystemTime::now()), None);
    }

    #[test]
    fn the_backoff_doubles_to_its_cap_and_keeps_at_least_half() {
        for (retries, longest) in [(0, 500), (1, 1000), (2, 2000), (4, 8000), (5, 10_000)] {
            let longest = Duration::from_millis(longest);
            assert_eq!(backoff(retries, 0), longest / 2);
            assert_eq!(backoff(retries, u32::MAX), longest);
        }
        assert_eq!(backoff(u32::MAX, u32::MAX), BACKOFF_CAP);
        assert!((0..8).any(|_| random() != random()));
    }

    #[test]
    fn the_budget_allows_a_burst_then_a_tenth_of_the_requests() {
        let start = Instant::now();
        let mut budget = Budget {
            held: super::BUDGET_MAX,
            refilled: start,
        };
        let spend = |budget: &mut Budget, now| (0..1000).filter(|_| budget.withdraw(now)).count();
        assert_eq!(spend(&mut budget, start), 10);
        for _ in 0..50 {
            budget.deposit();
        }
        assert_eq!(spend(&mut budget, start), 5);
        // Time alone gives one back every ten seconds, parts of a second
        // included.
        let mut sent = 0;
        for step in 1..=40 {
            sent += spend(&mut budget, start + Duration::from_millis(500) * step);
        }
        assert_eq!(sent, 2);
        assert_eq!(spend(&mut budget, start + Duration::from_hours(1)), 10);
    }

    #[test]
    fn a_client_out_of_budget_returns_the_failure() {
        let policy = policy(1);
        // Each request gives back a tenth of what its retry takes.
        let retried = (0..100)
            .filter(|_| fail(&mut attempts(&policy), &reset()).is_some())
            .count();
        assert!((10..=22).contains(&retried), "{retried}");
    }
}
