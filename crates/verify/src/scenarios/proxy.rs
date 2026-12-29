//! Proxies: one that wants credentials, and the one the device is configured
//! with, by address or by a PAC script. Each is the local fault server.

use std::io;
use std::time::{Duration, Instant};

use euripos::http::StatusCode;
use euripos::{Client, ErrorKind, Proxy, ProxyConfig};

use crate::check::{BOUND, Context, Stop, Verdict, describe, facts, failed, get, passed, skipped};
use crate::server::{FaultServer, SCRIPT_DIRECT, VIA_PROXY};

/// A name no resolver knows (RFC 6761 §6.4): only the proxy answers for it.
const UNRESOLVABLE: &str = "http://euripos-verify.invalid/";

/// `verify:verify`, as RFC 7617 encodes it.
const CREDENTIALS: &str = "Basic dmVyaWZ5OnZlcmlmeQ==";

/// Bounds one try while waiting for the device to be configured.
const TRY: Duration = Duration::from_secs(5);

/// How long the facts may trail the settings; the monitor waits for them to
/// settle, for a second at most, before it reads them.
const FACT: Duration = Duration::from_secs(5);

/// The device whose proxy is checked.
trait Device {
    /// The `proxy` fact as it is now.
    fn reported(&self) -> ProxyConfig;

    /// Whether someone can change the proxy while the suite runs.
    fn changeable(&self) -> bool;

    /// `GET url` by the route the device's settings give it.
    async fn get(&self, url: &str) -> Result<(StatusCode, String), euripos::Error>;
}

/// The device the suite runs on, seen by a client as an app would build it.
struct ThisDevice(Client);

impl Device for ThisDevice {
    fn reported(&self) -> ProxyConfig {
        facts().proxy()
    }

    /// A Linux process's proxy is its environment, which nobody changes from
    /// outside, and which names no PAC script.
    fn changeable(&self) -> bool {
        std::env::consts::OS != "linux"
    }

    async fn get(&self, url: &str) -> Result<(StatusCode, String), euripos::Error> {
        get(&self.0, url).await
    }
}

/// A proxy that wants credentials refuses a request without them, by an
/// error that says so, and serves one with them.
pub(crate) async fn credentials(_: &Context<'_>) -> Verdict {
    let server = FaultServer::start_on(0, Some(CREDENTIALS)).await?;
    let proxy = Proxy::new(&format!("http://{}", server.address))?;
    let through = |proxy| Client::builder().total_timeout(BOUND).proxy(proxy).build();
    match get(&through(proxy.clone()), UNRESOLVABLE).await {
        Ok((status, _)) => return failed(format!("answered {status} without credentials")),
        Err(error) if error.kind() == ErrorKind::ProxyAuthRequired => {}
        Err(error) => return failed(format!("without credentials: {}", describe(&error))),
    }
    let client = through(proxy.basic_auth("verify", "verify"));
    let (_, body) = get(&client, UNRESOLVABLE).await?;
    if body == VIA_PROXY {
        Ok(passed("refused without credentials, served with them"))
    } else {
        failed("the answer is not the proxy's")
    }
}

/// Requests go through the proxy the device is configured with.
pub(crate) async fn configured(context: &Context<'_>) -> Verdict {
    let device = ThisDevice(Client::builder().total_timeout(TRY).build());
    let server = suite_proxy(context);
    platform(context, &device, ProxyConfig::Manual, server, |server| {
        format!(
            "Set the device's HTTP proxy to {}, port {}",
            server.address.ip(),
            server.address.port()
        )
    })
    .await
}

/// Requests go through the proxy the device's PAC script picks.
pub(crate) async fn pac_script(context: &Context<'_>) -> Verdict {
    let device = ThisDevice(Client::builder().total_timeout(TRY).build());
    let server = suite_proxy(context);
    platform(context, &device, ProxyConfig::Automatic, server, |server| {
        format!(
            "Set the device's proxy configuration URL (PAC) to {}",
            server.url("/proxy.pac")
        )
    })
    .await
}

/// Starts the server that is the device's proxy, on the port the settings
/// name, or on any free one.
async fn suite_proxy(context: &Context<'_>) -> io::Result<FaultServer> {
    FaultServer::start_on(context.settings.proxy_port.unwrap_or(0), None).await
}

/// Checks `device` for `configuration`. `server` starts the suite's proxy,
/// and is awaited only when the check is not skipped for want of a device.
async fn platform(
    context: &Context<'_>,
    device: &impl Device,
    configuration: ProxyConfig,
    server: impl Future<Output = io::Result<FaultServer>>,
    instruction: fn(&FaultServer) -> String,
) -> Verdict {
    let port = context.settings.proxy_port;
    let reported = device.reported();
    let announce = context.announce.filter(|_| device.changeable());
    // Where the fact is unknown, `attributed` tells the configurations apart.
    let ready = port.is_some() && (reported == configuration || reported == ProxyConfig::Unknown);
    if !ready && announce.is_none() {
        return skipped(format!(
            "needs a device whose {configuration:?} proxy is this suite's, named by the \
             `proxy_port` setting; its proxy is {reported:?}"
        ));
    }
    let server = server.await?;
    let through =
        async || matches!(device.get(UNRESOLVABLE).await, Ok((_, body)) if body == VIA_PROXY);
    // Whatever was configured beforehand; with any free port, nothing was.
    let configured = port.is_some() && through().await;
    if ready && configured {
        match attributed(configuration, &server, device).await {
            Ok(()) => {
                return Ok(passed(format!(
                    "a request went through the {configuration:?} proxy"
                )));
            }
            Err(stop) if announce.is_none() => return Err(stop),
            // Someone is there to configure the device for this check.
            Err(_) => {}
        }
    }
    let Some(announce) = announce else {
        // Finding the proxy may have outlasted the first try. A second one
        // is judged like it, and names the error if there is one.
        let (_, body) = device.get(UNRESOLVABLE).await?;
        if body != VIA_PROXY {
            return failed(format!("the answer is not the proxy's: {body}"));
        }
        attributed(configuration, &server, device).await?;
        return Ok(passed(format!(
            "a request went through the {configuration:?} proxy, on the second try"
        )));
    };
    let remove = async || {
        announce(&format!(
            "Take the suite's proxy ({}, port {}) out of the device's proxy settings, and put \
             back what was there before",
            server.address.ip(),
            server.address.port()
        ));
        context
            .wait_until("a request that bypasses the removed proxy", async || {
                !through().await
            })
            .await
    };
    // Configured in another way than the one checked here, which the request
    // below could not tell apart.
    if configured {
        remove().await?;
    }
    announce(&instruction(&server));
    // The request going through is what is waited for, not the fact, which
    // another proxy may have set already.
    context
        .wait_until("a request through the proxy", through)
        .await?;
    // Each request reads the settings; the facts follow a moment later.
    let start = Instant::now();
    let mut reported = device.reported();
    while !agrees(configuration, reported) && start.elapsed() < FACT {
        tokio::time::sleep(Duration::from_millis(100)).await;
        reported = device.reported();
    }
    // While the proxy is still configured.
    let attribution = attributed(configuration, &server, device).await;
    remove().await?;
    if !agrees(configuration, reported) {
        return failed(format!(
            "a request went through the {configuration:?} proxy, which is reported {reported:?}"
        ));
    }
    attribution?;
    Ok(passed(format!(
        "a request went through the {configuration:?} proxy, reported {reported:?}"
    )))
}

/// Whether a request of `device` that went through `server` may be put down to
/// `configuration`; a skip when it may not.
///
/// Where the fact is unknown, as on Apple platforms, a second request
/// decides: the suite's PAC script sends [`SCRIPT_DIRECT`] around the proxy,
/// also when the system cached the script, and a fixed proxy serves it.
///
/// Elsewhere the fact decides, and a PAC script must have been fetched: with
/// automatic detection on, Windows reports `Automatic` and still uses the
/// fixed proxy when it detects nothing. A script cached by an earlier run
/// looks the same from here, so this is not a failure.
async fn attributed(
    configuration: ProxyConfig,
    server: &FaultServer,
    device: &impl Device,
) -> Result<(), Stop> {
    if device.reported() == ProxyConfig::Unknown {
        let used = match device.get(&format!("http://{SCRIPT_DIRECT}/")).await {
            Ok((_, body)) if body == VIA_PROXY => ProxyConfig::Manual,
            // A resolver that answers for every name leads to something else.
            Ok(_) => ProxyConfig::Automatic,
            // The name does not resolve; the proxy just answered.
            Err(error) if error.kind() == ErrorKind::Connect => ProxyConfig::Automatic,
            Err(error) => {
                return skipped(format!(
                    "a request went through the proxy, but not whether a PAC script picked it: \
                     the platform does not report it, and the request the script sends direct \
                     ended with: {}",
                    describe(&error)
                ));
            }
        };
        if used == configuration {
            return Ok(());
        }
        return skipped(format!(
            "needs a device whose proxy is {configuration:?}; a request went through the proxy, \
             which is {used:?}: the platform does not report it, but the suite's PAC script sends \
             one host direct, and a fixed proxy none. A device configured beforehand is checked \
             for one of the two, so the other needs a run of its own"
        ));
    }
    if configuration == ProxyConfig::Automatic && !server.script_fetched() {
        return skipped(
            "a request went through the proxy, but nothing fetched the PAC script during this \
             check: either the device has a fixed proxy, or it cached the script in an earlier \
             run, which configuring it for another `proxy_port` rules out",
        );
    }
    Ok(())
}

/// Whether `reported` may describe a device on which a request went through
/// a proxy configured as `configuration`. Apple platforms do not report the
/// configuration, and Windows reports `Automatic` for a manual proxy while
/// automatic detection is on as well.
fn agrees(configuration: ProxyConfig, reported: ProxyConfig) -> bool {
    reported == configuration
        || reported == ProxyConfig::Unknown
        || (configuration == ProxyConfig::Manual && reported == ProxyConfig::Automatic)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use euripos::ProxyConfig::{self, Automatic, Direct, Manual, Unknown};
    use euripos::http::StatusCode;
    use euripos::{Client, Proxy};

    use super::{Device, agrees, attributed, platform};
    use crate::Settings;
    use crate::check::{Context, Stop, Verdict, get, loopback_client};
    use crate::server::{FaultServer, SCRIPT_DIRECT};

    /// A device whose proxy is the server on `port`, configured as `actual`;
    /// `Direct` for none.
    struct StandIn {
        port: u16,
        actual: Cell<ProxyConfig>,
        reported: ProxyConfig,
        /// Where a request that no proxy takes ends up.
        direct: String,
    }

    /// Nothing listens there, as nothing resolves the suite's names.
    const NOWHERE: &str = "http://127.0.0.1:1/";

    impl Device for StandIn {
        fn reported(&self) -> ProxyConfig {
            self.reported
        }

        fn changeable(&self) -> bool {
            true
        }

        /// Fetches no PAC script, as a system that cached it.
        async fn get(&self, url: &str) -> Result<(StatusCode, String), euripos::Error> {
            let actual = self.actual.get();
            if actual == Direct || (actual == Automatic && url.contains(SCRIPT_DIRECT)) {
                return get(&loopback_client(), &self.direct).await;
            }
            let proxy = Proxy::new(&format!("http://127.0.0.1:{}", self.port))?;
            get(&Client::builder().proxy(proxy).build(), url).await
        }
    }

    /// The check for `wanted` on a platform that does not report the proxy,
    /// of a device configured beforehand as `before`. Someone who configures
    /// it as `asked` when told to is there, or nobody is.
    async fn unreported(
        wanted: ProxyConfig,
        before: ProxyConfig,
        asked: Option<ProxyConfig>,
    ) -> Verdict {
        // Already serving: a port chosen now and bound later could be taken in
        // between, which `platform` reports as a failed check.
        let server = FaultServer::start().await.expect("a server");
        let port = server.address.port();
        let settings = Settings {
            proxy_port: Some(port),
            step_timeout_secs: 10,
            ..Settings::default()
        };
        let device = StandIn {
            port,
            actual: Cell::new(before),
            reported: Unknown,
            direct: NOWHERE.into(),
        };
        let follow = |instruction: &str| {
            let set = asked.filter(|_| !instruction.starts_with("Take"));
            device.actual.set(set.unwrap_or(Direct));
        };
        let context = Context {
            hand_over: None,
            settings: &settings,
            announce: asked.is_some().then_some(&follow as &dyn Fn(&str)),
        };
        let server = std::future::ready(Ok(server));
        platform(&context, &device, wanted, server, |_| "Set".into()).await
    }

    #[tokio::test]
    async fn an_unreported_proxy_passes_the_check_of_its_own_configuration_only() {
        for actual in [Manual, Automatic] {
            for wanted in [Manual, Automatic] {
                let verdict = unreported(wanted, actual, None).await;
                if wanted == actual {
                    assert!(verdict.is_ok(), "{actual:?}: {verdict:?}");
                } else {
                    assert!(
                        matches!(&verdict, Err(Stop::Skipped(why)) if why.contains("one of the two")),
                        "{wanted:?} on {actual:?}: {verdict:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn an_unreported_proxy_set_in_another_way_than_asked_is_not_checked() {
        for (before, asked, passes) in [
            (Direct, Manual, true),
            (Direct, Automatic, false),
            (Automatic, Manual, true),
        ] {
            let verdict = unreported(Manual, before, Some(asked)).await;
            assert_eq!(
                verdict.is_ok(),
                passes,
                "{before:?}, {asked:?}: {verdict:?}"
            );
            assert!(!matches!(verdict, Err(Stop::Failed(_))), "{verdict:?}");
        }
    }

    #[tokio::test]
    async fn an_unreported_proxy_that_no_request_goes_through_fails_unattended() {
        for wanted in [Manual, Automatic] {
            let verdict = unreported(wanted, Direct, None).await;
            assert!(
                matches!(verdict, Err(Stop::Failed(_))),
                "{wanted:?}: {verdict:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_resolver_that_answers_for_every_name_does_not_hide_the_pac_script() {
        let server = FaultServer::start().await.expect("a server");
        let device = StandIn {
            port: server.address.port(),
            actual: Cell::new(Automatic),
            reported: Unknown,
            direct: server.url("/ok"),
        };
        let verdict = attributed(Automatic, &server, &device).await;
        assert!(verdict.is_ok(), "{verdict:?}");
        let verdict = attributed(Manual, &server, &device).await;
        assert!(matches!(verdict, Err(Stop::Skipped(_))), "{verdict:?}");
    }

    #[tokio::test]
    async fn a_route_is_the_pac_scripts_only_once_the_script_was_fetched() {
        let server = FaultServer::start().await.expect("a server");
        let device = StandIn {
            port: server.address.port(),
            actual: Cell::new(Automatic),
            reported: Automatic,
            direct: NOWHERE.into(),
        };
        let client = loopback_client();
        get(&client, &server.url("/ok")).await.expect("an answer");
        assert!(matches!(
            attributed(Automatic, &server, &device).await,
            Err(Stop::Skipped(why)) if why.contains("PAC script")
        ));
        assert!(attributed(Manual, &server, &device).await.is_ok());
        let (_, script) = get(&client, &server.url("/proxy.pac"))
            .await
            .expect("the script");
        assert!(script.contains(&format!("host == \"{SCRIPT_DIRECT}\" ? \"DIRECT\"")));
        assert!(attributed(Automatic, &server, &device).await.is_ok());
    }

    #[test]
    fn only_a_fact_that_contradicts_the_route_disagrees() {
        for (configuration, reported, expected) in [
            (Manual, Manual, true),
            (Manual, Automatic, true),
            (Manual, Unknown, true),
            (Manual, Direct, false),
            (Automatic, Automatic, true),
            (Automatic, Unknown, true),
            (Automatic, Manual, false),
            (Automatic, Direct, false),
        ] {
            assert_eq!(
                agrees(configuration, reported),
                expected,
                "{configuration:?} reported {reported:?}"
            );
        }
    }
}
