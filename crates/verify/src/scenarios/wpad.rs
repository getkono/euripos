//! Web Proxy Auto-Discovery: the network names a PAC script, and the device
//! uses it there and nowhere else.
//!
//! The script and the proxy it names are the local fault server, so the
//! network has to serve nothing but the script's URL.

use euripos::http::StatusCode;
use euripos::{Client, Error, ErrorKind, ProxyConfig};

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
            route: route(&server, async |url| get(&client, url).await).await,
        }
    })
    .await
}

/// Which way the requests `get` makes reach `server`, whose script sends both
/// URLs asked for through it. The server tells a proxied request by its form.
async fn route(
    server: &FaultServer,
    get: impl AsyncFn(&str) -> Result<(StatusCode, String), Error>,
) -> Route {
    match get(&server.url("/ok")).await {
        Ok((_, body)) if body == VIA_PROXY => return Route::Discovered,
        Ok((_, body)) if body == "ok" => {}
        _ => return Route::Other,
    }
    // Direct, unless it is only loopback that the system exempts: then a proxy
    // answers for the name. Nobody else does, so without one no connection is
    // made. A proxy that cannot be reached fails in the same way.
    match get(UNRESOLVABLE).await {
        Ok((_, body)) if body == VIA_PROXY => Route::Discovered,
        Err(error) if error.kind() == ErrorKind::Connect => Route::Direct,
        _ => Route::Other,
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
    use std::net::SocketAddr;

    use euripos::ProxyConfig::{self, Automatic, Direct};
    use euripos::{Client, Proxy};

    use super::{Route, Seen, UNRESOLVABLE, follow, route};
    use crate::Settings;
    use crate::check::{BOUND, Context, Stop, Verdict, get, loopback_client};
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
            hand_over: None,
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

    /// A client whose every request goes to the proxy at `address`.
    fn through(address: SocketAddr) -> Client {
        let proxy = Proxy::new(&format!("http://{address}")).expect("a proxy");
        Client::builder().total_timeout(BOUND).proxy(proxy).build()
    }

    /// A proxy that is not the suite's: it wants credentials.
    async fn other_proxy() -> FaultServer {
        FaultServer::start_on(0, Some("Basic other"))
            .await
            .expect("a server")
    }

    #[tokio::test]
    async fn the_route_is_told_by_what_the_server_saw() {
        let server = FaultServer::start().await.expect("a server");
        let other = other_proxy().await;
        for (client, expected) in [
            (through(server.address), Route::Discovered),
            (loopback_client(), Route::Direct),
            (through(other.address), Route::Other),
        ] {
            let seen = route(&server, async |url| get(&client, url).await).await;
            assert_eq!(seen, expected);
        }
    }

    #[tokio::test]
    async fn a_proxy_that_loopback_bypasses_is_not_a_direct_route() {
        let server = FaultServer::start().await.expect("a server");
        let other = other_proxy().await;
        let direct = loopback_client();
        for (proxy, expected) in [
            (server.address, Route::Discovered),
            (other.address, Route::Other),
        ] {
            let proxied = through(proxy);
            let seen = route(&server, async |url| {
                let client = if url == UNRESOLVABLE {
                    &proxied
                } else {
                    &direct
                };
                get(client, url).await
            })
            .await;
            assert_eq!(seen, expected);
        }
    }

    #[tokio::test]
    async fn an_answer_for_a_name_nobody_resolves_is_another_proxys() {
        let server = FaultServer::start().await.expect("a server");
        let client = loopback_client();
        let error_page = server.url("/nonesuch");
        let seen = route(&server, async |url| {
            let url = if url == UNRESOLVABLE {
                &error_page
            } else {
                url
            };
            get(&client, url).await
        })
        .await;
        assert_eq!(seen, Route::Other);
    }
}
