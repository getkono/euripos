//! Proxies: one that wants credentials, and the one the device is configured
//! with, by address or by a PAC script. Each is the local fault server.

use std::time::Duration;

use euripos::{Client, ErrorKind, Proxy, ProxyConfig};

use crate::check::{BOUND, Context, Verdict, describe, facts, failed, get, passed, skipped};
use crate::server::{FaultServer, VIA_PROXY};

/// A name no resolver knows (RFC 6761 §6.4): only the proxy answers for it.
const UNRESOLVABLE: &str = "http://euripos-verify.invalid/";

/// `verify:verify`, as RFC 7617 encodes it.
const CREDENTIALS: &str = "Basic dmVyaWZ5OnZlcmlmeQ==";

/// Bounds one try while waiting for the device to be configured.
const TRY: Duration = Duration::from_secs(5);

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
    if let (false, Some(announce)) = (ready, announce) {
        announce(&instruction(&server));
        // The request going through is what is waited for, not the fact,
        // which another proxy may have set already.
        context
            .wait_until("a request through the proxy", async || {
                matches!(get(&client, UNRESOLVABLE).await, Ok((_, body)) if body == VIA_PROXY)
            })
            .await?;
    } else {
        let (_, body) = get(&client, UNRESOLVABLE).await?;
        if body != VIA_PROXY {
            return failed("the answer is not the proxy's");
        }
    }
    let reported = facts().proxy();
    if reported == configuration {
        Ok(passed(format!(
            "a request went through the {configuration:?} proxy"
        )))
    } else {
        failed(format!(
            "a request went through the proxy, which is reported {reported:?}, not \
             {configuration:?}"
        ))
    }
}
