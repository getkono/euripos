//! What a check is, how it runs, and what the scenarios share.

use std::collections::BTreeMap;
use std::error::Error as _;
use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use euripos::http::{Request, StatusCode};
use euripos::{Client, IpAvailability, NetworkFacts};

use crate::report::millis;
use crate::{CheckReport, Outcome, Settings};

/// The most any request in the suite may take.
pub(crate) const BOUND: Duration = Duration::from_secs(10);

/// How often a wait looks again.
const POLL: Duration = Duration::from_millis(100);

/// How long the platform may take to report on the network it is on.
const SETTLE: Duration = Duration::from_secs(1);

/// What a run's checks are given.
pub(crate) struct Context<'a> {
    pub(crate) settings: &'a Settings,
    pub(crate) announce: Option<&'a dyn Fn(&str)>,
    /// Gives euripos the Android `Context`, where the app has yet to.
    pub(crate) hand_over: Option<&'a dyn Fn() -> Result<(), String>>,
}

/// A check that held, and what it saw.
#[derive(Debug)]
pub(crate) struct Passed {
    detail: String,
    timings: BTreeMap<&'static str, u64>,
}

/// A check that ended without holding.
#[derive(Debug)]
pub(crate) enum Stop {
    Failed(String),
    Skipped(String),
}

pub(crate) type Verdict = Result<Passed, Stop>;

pub(crate) fn passed(detail: impl Into<String>) -> Passed {
    Passed {
        detail: detail.into(),
        timings: BTreeMap::new(),
    }
}

impl Passed {
    pub(crate) fn timing(mut self, name: &'static str, taken: Duration) -> Self {
        self.timings.insert(name, millis(taken));
        self
    }
}

pub(crate) fn failed<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Failed(why.into()))
}

pub(crate) fn skipped<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Skipped(why.into()))
}

impl From<euripos::Error> for Stop {
    fn from(error: euripos::Error) -> Self {
        Self::Failed(describe(&error))
    }
}

impl From<std::io::Error> for Stop {
    fn from(error: std::io::Error) -> Self {
        Self::Failed(format!("the suite's own server: {error}"))
    }
}

/// `error` and everything that caused it.
pub(crate) fn describe(error: &euripos::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let _ = write!(text, ": {cause}");
        source = cause.source();
    }
    text
}

/// Whether `error` is the verifier's word on the server's certificate, rather
/// than its failure to give one.
pub(crate) fn refuses_certificate(error: &euripos::Error) -> bool {
    let mut source = error.source();
    while let Some(cause) = source {
        // An I/O error's source leaves out the error it wraps.
        let wrapped = cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        let tls = match wrapped {
            Some(wrapped) => wrapped.downcast_ref(),
            None => cause.downcast_ref(),
        };
        if let Some(rustls::Error::InvalidCertificate(_)) = tls {
            return true;
        }
        source = cause.source();
    }
    false
}

type Run = for<'a> fn(&'a Context<'a>) -> Pin<Box<dyn Future<Output = Verdict> + 'a>>;

/// One check of a scenario.
pub(crate) struct Check {
    pub(crate) scenario: &'static str,
    pub(crate) name: &'static str,
    pub(crate) run: Run,
}

impl Check {
    /// Runs the check. A panic in it is its failure, not the run's end.
    pub(crate) async fn run(&self, context: &Context<'_>) -> CheckReport {
        let start = Instant::now();
        let mut check = (self.run)(context);
        let verdict =
            poll_fn(
                |cx| match catch_unwind(AssertUnwindSafe(|| check.as_mut().poll(cx))) {
                    Ok(poll) => poll,
                    Err(_) => Poll::Ready(failed("the check panicked")),
                },
            )
            .await;
        let (outcome, detail, timings_ms) = match verdict {
            Ok(_) if context.settings.break_check.as_deref() == Some(self.name) => (
                Outcome::Failed,
                "broken on purpose by the `break` setting".into(),
                BTreeMap::new(),
            ),
            Ok(passed) => (Outcome::Passed, passed.detail, passed.timings),
            Err(Stop::Failed(why)) => (Outcome::Failed, why, BTreeMap::new()),
            Err(Stop::Skipped(why)) => (Outcome::Skipped, why, BTreeMap::new()),
        };
        CheckReport {
            scenario: self.scenario,
            name: self.name,
            outcome,
            detail,
            duration_ms: millis(start.elapsed()),
            timings_ms,
        }
    }
}

impl Context<'_> {
    /// How to tell someone what to do, or a skip when nobody is there.
    pub(crate) fn someone(&self) -> Result<&dyn Fn(&str), Stop> {
        self.announce
            .ok_or_else(|| Stop::Skipped("needs someone at the device".into()))
    }

    /// The server off the device, or a skip when none is set.
    pub(crate) fn origin(&self) -> Result<&str, Stop> {
        self.settings
            .origin
            .as_deref()
            .ok_or_else(|| Stop::Skipped("needs the `origin` setting".into()))
    }

    /// A client as an app would build it. With the `proxy_port` setting the
    /// device's proxy is the suite's, which runs only during the proxy
    /// checks, so it goes direct.
    pub(crate) fn app_client(&self) -> Client {
        self.app_client_within(BOUND)
    }

    /// [`Self::app_client`], whose requests may take `bound`.
    pub(crate) fn app_client_within(&self, bound: Duration) -> Client {
        let builder = Client::builder().total_timeout(bound);
        match self.settings.proxy_port {
            Some(_) => builder.no_proxy().build(),
            None => builder.build(),
        }
    }

    /// Waits until `holds`, or fails once the step timeout has passed.
    pub(crate) async fn wait_until(
        &self,
        what: &str,
        mut holds: impl AsyncFnMut() -> bool,
    ) -> Result<(), Stop> {
        let start = Instant::now();
        while !holds().await {
            if start.elapsed() >= self.settings.step_timeout() {
                return failed(format!(
                    "{what} was not seen within {} s of the instruction",
                    self.settings.step_timeout_secs
                ));
            }
            tokio::time::sleep(POLL).await;
        }
        Ok(())
    }
}

/// The facts as they are now.
pub(crate) fn facts() -> NetworkFacts {
    Client::new().network_facts()
}

/// [`facts`], once the platform has said whether IP routes. The first ones
/// may precede that, and it may never say.
pub(crate) async fn settled_facts() -> NetworkFacts {
    let start = Instant::now();
    loop {
        let facts = facts();
        let known = ![facts.ipv4(), facts.ipv6()].contains(&IpAvailability::Unknown);
        if known || start.elapsed() >= SETTLE {
            return facts;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// A client for the suite's own loopback server, whatever proxy the device
/// is configured with.
pub(crate) fn loopback_client() -> Client {
    Client::builder().no_proxy().total_timeout(BOUND).build()
}

/// `GET url`, its body read to the end so that its connection is reusable.
pub(crate) async fn get(
    client: &Client,
    url: &str,
) -> Result<(StatusCode, String), euripos::Error> {
    let request = Request::get(url)
        .body(())
        .expect("the settings' and the server's URLs are valid");
    let response = client.send(request).await?;
    let status = response.status();
    let body = response.into_body().bytes().await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// [`get`], failing on any status but a success: an error page may come from
/// something in front of the server.
pub(crate) async fn get_ok(client: &Client, url: &str) -> Result<StatusCode, Stop> {
    let (status, _) = get(client, url).await?;
    if status.is_success() {
        Ok(status)
    } else {
        failed(format!("{url} answered {status}, not a success"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Check, Context, Stop, get_ok, loopback_client, passed};
    use crate::server::FaultServer;
    use crate::{Outcome, Settings};

    #[tokio::test]
    async fn a_panic_fails_its_check() {
        let check = Check {
            scenario: "test",
            name: "test",
            run: |_| Box::pin(async { panic!("on purpose") }),
        };
        let context = Context {
            settings: &Settings::default(),
            announce: None,
            hand_over: None,
        };
        assert_eq!(check.run(&context).await.outcome, Outcome::Failed);
    }

    #[tokio::test]
    async fn an_error_status_is_not_an_answer() {
        let server = FaultServer::start().await.expect("a server");
        let client = loopback_client();
        assert!(get_ok(&client, &server.url("/ok")).await.is_ok());
        let missing = get_ok(&client, &server.url("/nonesuch")).await;
        assert!(matches!(missing, Err(Stop::Failed(why)) if why.contains("404")));
    }

    #[tokio::test]
    async fn timings_reach_the_report() {
        let check = Check {
            scenario: "test",
            name: "test",
            run: |_| {
                Box::pin(async {
                    Ok(passed("ok").timing("taken", std::time::Duration::from_millis(7)))
                })
            },
        };
        let context = Context {
            settings: &Settings::default(),
            announce: None,
            hand_over: None,
        };
        assert_eq!(check.run(&context).await.timings_ms["taken"], 7);
    }
}
