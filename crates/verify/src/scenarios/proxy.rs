//! Proxies: one that wants credentials, and the one the device is configured
//! with, by address or by a PAC script. Each is the local fault server.

use std::time::{Duration, Instant};

use euripos::{Client, ErrorKind, Proxy, ProxyConfig};

use crate::check::{BOUND, Context, Stop, Verdict, describe, facts, failed, get, passed, skipped};
use crate::server::{FaultServer, VIA_PROXY};

/// A name no resolver knows (RFC 6761 §6.4): only the proxy answers for it.
const UNRESOLVABLE: &str = "http://euripos-verify.invalid/";

/// `verify:verify`, as RFC 7617 encodes it.
const CREDENTIALS: &str = "Basic dmVyaWZ5OnZlcmlmeQ==";

/// Bounds one try while waiting for the device to be configured.
const TRY: Duration = Duration::from_secs(5);

/// How long the facts may trail the settings; the monitor waits for them to
/// settle, for a second at most, before it reads them.
const FACT: Duration = Duration::from_secs(5);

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
    platform(context, ProxyConfig::Manual, |server| {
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
    platform(context, ProxyConfig::Automatic, |server| {
        format!(
            "Set the device's proxy configuration URL (PAC) to {}",
            server.url("/proxy.pac")
        )
    })
    .await
}

async fn platform(
    context: &Context<'_>,
    configuration: ProxyConfig,
    instruction: fn(&FaultServer) -> String,
) -> Verdict {
    let port = context.settings.proxy_port;
    let reported = facts().proxy();
    // A Linux process's proxy is its environment, which nobody changes from
    // outside, and which names no PAC script.
    let announce = context.announce.filter(|_| std::env::consts::OS != "linux");
    let ready = port.is_some() && reported == configuration;
    if !ready && announce.is_none() {
        return skipped(format!(
            "needs a device whose {configuration:?} proxy is this suite's, named by the \
             `proxy_port` setting; its proxy is {reported:?}"
        ));
    }
    let server = FaultServer::start_on(port.unwrap_or(0), None).await?;
    let client = Client::builder().total_timeout(TRY).build();
    let through =
        async || matches!(get(&client, UNRESOLVABLE).await, Ok((_, body)) if body == VIA_PROXY);
    // Whatever was configured beforehand; with any free port, nothing was.
    let configured = port.is_some() && through().await;
    if ready && configured {
        match attributed(configuration, &server) {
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
        let (_, body) = get(&client, UNRESOLVABLE).await?;
        if body != VIA_PROXY {
            return failed(format!("the answer is not the proxy's: {body}"));
        }
        attributed(configuration, &server)?;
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
    let mut reported = facts().proxy();
    while !agrees(configuration, reported) && start.elapsed() < FACT {
        tokio::time::sleep(Duration::from_millis(100)).await;
        reported = facts().proxy();
    }
    remove().await?;
    if !agrees(configuration, reported) {
        return failed(format!(
            "a request went through the {configuration:?} proxy, which is reported {reported:?}"
        ));
    }
    attributed(configuration, &server)?;
    Ok(passed(format!(
        "a request went through the {configuration:?} proxy, reported {reported:?}"
    )))
}

/// Whether a request that went through `server` may be put down to
/// `configuration`; a skip when it may not. A PAC script must have been
/// fetched: with automatic detection on, Windows reports `Automatic` and
/// still uses the fixed proxy when it detects nothing. A script cached by an
/// earlier run looks the same from here, so this is not a failure.
fn attributed(configuration: ProxyConfig, server: &FaultServer) -> Result<(), Stop> {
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
    use euripos::ProxyConfig::{Automatic, Direct, Manual, Unknown};

    use super::{agrees, attributed};
    use crate::check::{Stop, get, loopback_client};
    use crate::server::FaultServer;

    #[tokio::test]
    async fn a_route_is_the_pac_scripts_only_once_the_script_was_fetched() {
        let server = FaultServer::start().await.expect("a server");
        let client = loopback_client();
        get(&client, &server.url("/ok")).await.expect("an answer");
        assert!(matches!(
            attributed(Automatic, &server),
            Err(Stop::Skipped(why)) if why.contains("PAC script")
        ));
        assert!(attributed(Manual, &server).is_ok());
        get(&client, &server.url("/proxy.pac"))
            .await
            .expect("the script");
        assert!(attributed(Automatic, &server).is_ok());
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
