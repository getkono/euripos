//! Web Proxy Auto-Discovery: the network names a PAC script, and the device
//! uses it there and nowhere else.
//!
//! The script and the proxy it names are the local fault server, so the
//! network has to serve nothing but the script's URL.

use euripos::{Client, ProxyConfig};

use crate::check::{BOUND, Context, Stop, Verdict, facts, get, passed, skipped};
use crate::server::{FaultServer, VIA_PROXY};

/// A name no resolver knows (RFC 6761 §6.4): only the proxy answers for it.
const UNRESOLVABLE: &str = "http://euripos-verify.invalid/";

/// Where a request went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// Through the suite's proxy.
    Discovered,
    /// To the server itself.
    Direct,
    /// Neither: it failed, or another proxy answered.
    Other,
}

/// The device at one moment.
struct Seen<N> {
    network: Option<N>,
    proxy: ProxyConfig,
    route: Route,
}

/// Requests go through the script's proxy on a network that names the script,
/// and directly after the device moved to one that names none.
pub(crate) async fn discovered(context: &Context<'_>) -> Verdict {
    if std::env::consts::OS != "windows" {
        return skipped("Windows only: no other platform reports that it discovers its proxy");
    }
    context.someone()?;
    let Some(port) = context.settings.proxy_port else {
        return skipped(
            "needs the `proxy_port` setting, the port in the script's URL that the network serves",
        );
    };
    let server = FaultServer::start_on(port, None).await?;
    let client = Client::builder().total_timeout(BOUND).build();
    follow(context, &server.url("/proxy.pac"), async || {
        // Before the request, which may outlast a change of network: a new
        // network is then never paired with a request made on the old one.
        let facts = facts();
        Seen {
            network: facts.network(),
            proxy: facts.proxy(),
            route: route(&client, &server).await,
        }
    })
    .await
}

/// Which way `client` reaches `server`, whose script sends every URL through
/// it. The server tells a proxied request by its form.
async fn route(client: &Client, server: &FaultServer) -> Route {
    match get(client, &server.url("/ok")).await {
        Ok((_, body)) if body == VIA_PROXY => return Route::Discovered,
        Ok((_, body)) if body == "ok" => {}
        _ => return Route::Other,
    }
    // Direct, unless it is only loopback that the system exempts.
    match get(client, UNRESOLVABLE).await {
        Ok((_, body)) if body == VIA_PROXY => Route::Discovered,
        _ => Route::Direct,
    }
}

/// Has the device join a network that names `script`, then leave it.
///
/// Automatic configuration stays on throughout, so it is the network that
/// made the difference: a script or a proxy from the device's own settings
/// would still be used on the second network.
async fn follow<N: PartialEq>(
    context: &Context<'_>,
    script: &str,
    see: impl AsyncFn() -> Seen<N>,
) -> Verdict {
    let announce = context.someone()?;
    announce(&format!(
        "Turn on \"Automatically detect settings\" in the proxy settings, with no setup script \
         and no manual proxy, and join the network whose DHCP option 252 is {script}"
    ));
    let mut first = None;
    until(
        context,
        "a request through the discovered proxy",
        &see,
        |seen| {
            let holds = seen.network.is_some()
                && seen.proxy == ProxyConfig::Automatic
                && seen.route == Route::Discovered;
            if holds {
                first = seen.network;
            }
            holds
        },
    )
    .await?;
    announce(
        "Leave the proxy settings as they are, and move the device to a network that serves no \
         proxy script",
    );
    until(
        context,
        "a direct request on another network",
        &see,
        |seen| {
            seen.network.is_some()
                && seen.network != first
                && seen.proxy == ProxyConfig::Automatic
                && seen.route == Route::Direct
        },
    )
    .await?;
    Ok(passed(
        "a request went through the proxy of the script the network named, and directly on a \
         network that named none",
    ))
}

/// Waits until `holds`; a failure says what was seen last.
async fn until<N>(
    context: &Context<'_>,
    what: &str,
    see: &impl AsyncFn() -> Seen<N>,
    mut holds: impl FnMut(Seen<N>) -> bool,
) -> Result<(), Stop> {
    let mut last = String::new();
    let waited = context
        .wait_until(what, async || {
            let seen = see().await;
            last = format!(
                "network named: {}, proxy={:?}, route={:?}",
                seen.network.is_some(),
                seen.proxy,
                seen.route
            );
            holds(seen)
        })
        .await;
    waited.map_err(|stop| match stop {
        Stop::Failed(why) => Stop::Failed(format!("{why}; last seen: {last}")),
        skipped @ Stop::Skipped(_) => skipped,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use euripos::ProxyConfig::{self, Automatic, Direct};
    use euripos::{Client, Proxy};

    use super::{Route, Seen, follow, route};
    use crate::Settings;
    use crate::check::{BOUND, Context, Stop, Verdict, loopback_client};
    use crate::server::FaultServer;

    type State = (Option<u8>, ProxyConfig, Route);

    /// Follows the check on a device that each instruction puts in the next
    /// of `states`.
    async fn run(states: [State; 2]) -> Verdict {
        let told = Cell::new(0);
        let announce = |_: &str| told.set(told.get() + 1);
        let settings = Settings {
            step_timeout_secs: 0,
            ..Settings::default()
        };
        let context = Context {
            settings: &settings,
            announce: Some(&announce),
        };
        follow(&context, "http://127.0.0.1:1/proxy.pac", async || {
            let (network, proxy, route) = states[told.get() - 1];
            Seen {
                network,
                proxy,
                route,
            }
        })
        .await
    }

    const JOINED: State = (Some(1), Automatic, Route::Discovered);

    #[tokio::test]
    async fn a_proxy_used_only_on_the_network_that_names_it_passes() {
        let verdict = run([JOINED, (Some(2), Automatic, Route::Direct)]).await;
        assert!(verdict.is_ok(), "{verdict:?}");
    }

    #[tokio::test]
    async fn a_network_that_names_no_script_fails() {
        for joined in [
            (Some(1), Automatic, Route::Direct),
            (Some(1), ProxyConfig::Manual, Route::Discovered),
        ] {
            let verdict = run([joined, (Some(2), Automatic, Route::Direct)]).await;
            assert!(
                matches!(&verdict, Err(Stop::Failed(why)) if why.contains("discovered proxy")),
                "{verdict:?}"
            );
        }
    }

    #[tokio::test]
    async fn leaving_the_network_must_be_what_ended_the_proxy() {
        for moved in [
            // The old network's script is still used.
            (Some(2), Automatic, Route::Discovered),
            // Not moved, or between networks.
            (Some(1), Automatic, Route::Direct),
            (None, Automatic, Route::Direct),
            // Detection was turned off.
            (Some(2), Direct, Route::Direct),
            // Another proxy, or no answer.
            (Some(2), Automatic, Route::Other),
        ] {
            let verdict = run([JOINED, moved]).await;
            assert!(
                matches!(&verdict, Err(Stop::Failed(why)) if why.contains("last seen")),
                "{moved:?}: {verdict:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_route_is_told_by_what_the_server_saw() {
        let server = FaultServer::start().await.expect("a server");
        let through = |address| {
            let proxy = Proxy::new(&format!("http://{address}")).expect("a proxy");
            Client::builder().total_timeout(BOUND).proxy(proxy).build()
        };
        let discovered = route(&through(server.address), &server).await;
        assert_eq!(discovered, Route::Discovered);
        assert_eq!(route(&loopback_client(), &server).await, Route::Direct);
        // A proxy that wants credentials is not the suite's.
        let other = FaultServer::start_on(0, Some("Basic other"))
            .await
            .expect("a server");
        assert_eq!(route(&through(other.address), &server).await, Route::Other);
    }
}
