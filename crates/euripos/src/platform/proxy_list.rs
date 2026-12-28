//! The proxy and bypass lists of `WinHTTP`, which a PAC script or the
//! settings write as text. Only Windows has them; parsing them needs nothing
//! of Windows, so it is tested on every platform.

use std::net::IpAddr;

/// Where a request should go, one choice of a PAC script's ordered list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hop {
    /// Straight to the origin.
    Direct,
    /// Through the proxy at this `host:port`.
    Proxy(String),
}

/// The entry of a `WinHTTP` proxy list, entries separated by `;` or
/// whitespace, that carries `http` requests, or `https` ones when `tls`:
/// the first `scheme=` entry for that scheme, or else the first entry with
/// no scheme, or else the `socks=` entry, which carries every scheme that
/// has no proxy of its own. A list that names other schemes only (`ftp=`)
/// has none.
pub(super) fn for_scheme(list: &str, tls: bool) -> Option<String> {
    let scheme = if tls { "https" } else { "http" };
    let entries = || {
        list.split(|c: char| c == ';' || c.is_whitespace())
            .filter(|entry| !entry.is_empty())
    };
    let named = |scheme: &str| {
        entries().find(|entry| {
            entry
                .split_once('=')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case(scheme))
        })
    };
    named(scheme)
        .or_else(|| entries().find(|entry| !entry.contains('=')))
        .or_else(|| named("socks"))
        .map(address)
}

/// The proxy that `entry` of a `WinHTTP` proxy list names, `host:port` or
/// `scheme=host:port`. One named by `socks=` is given the `socks` scheme, so
/// the proxy path can tell it from an `http` proxy.
fn address(entry: &str) -> String {
    match entry.split_once('=') {
        Some((name, address)) if name.eq_ignore_ascii_case("socks") => {
            let address = address.split_once("://").map_or(address, |(_, rest)| rest);
            format!("socks://{address}")
        }
        Some((_, address)) => address.to_owned(),
        None => entry.to_owned(),
    }
}

/// Whether a `WinHTTP` bypass list, entries separated by `;` or whitespace,
/// names `host` on `port`: an entry is a host pattern in which `*` matches
/// any run of characters, optionally with a scheme before it and a port
/// after it; `<local>` names every host without a dot. Loopback is bypassed
/// unless the list holds `<-loopback>`, as in Windows' own stack.
pub(super) fn bypassed(list: &str, host: &str, port: u16) -> bool {
    let entries = || {
        list.split(|c: char| c == ';' || c.is_whitespace())
            .filter(|entry| !entry.is_empty())
    };
    let address = host.parse::<IpAddr>().ok();
    let loopback = host.eq_ignore_ascii_case("localhost")
        || address.is_some_and(|address| address.is_loopback());
    if loopback && !entries().any(|entry| entry.eq_ignore_ascii_case("<-loopback>")) {
        return true;
    }
    let authority = crate::proxy::Hop::authority(host, port);
    entries().any(|entry| {
        if entry.eq_ignore_ascii_case("<local>") {
            return address.is_none() && !host.contains('.');
        }
        let pattern = entry.split_once("://").map_or(entry, |(_, rest)| rest);
        let pattern = pattern.strip_suffix('/').unwrap_or(pattern);
        crate::proxy::wildcard(pattern, host)
            || crate::proxy::wildcard(pattern, &format!("[{host}]"))
            || crate::proxy::wildcard(pattern, &authority)
    })
}

/// The hops in a `WinHTTP` proxy list: entries separated by `;` or
/// whitespace, each a proxy ([`address`]) or `DIRECT`.
pub(super) fn hops(list: &str) -> Vec<Hop> {
    list.split(|c: char| c == ';' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            if entry.eq_ignore_ascii_case("DIRECT") {
                Hop::Direct
            } else {
                Hop::Proxy(address(entry))
            }
        })
        .collect()
}

/// Checks what must hold for any lists, `input` being a proxy list, a line
/// feed and the host of a request, for which the proxy list serves as bypass
/// list too: they are parsed without a panic, and a list that names proxies
/// never sends a request around them.
#[cfg(any(test, fuzzing))]
pub(crate) fn check(input: &[u8]) {
    let input = String::from_utf8_lossy(input);
    let (list, host) = input.rsplit_once('\n').unwrap_or((&input, "example.com"));
    let hops = hops(list);
    let direct = hops.is_empty() || hops.contains(&Hop::Direct);
    let routes = crate::proxy::platform_routes(hops.iter().map(|hop| match hop {
        Hop::Direct => None,
        Hop::Proxy(address) => Some(address.as_str()),
    }));
    match routes {
        Ok(routes) => {
            assert!(!routes.is_empty() && routes.len() <= hops.len().max(1));
            assert_eq!(routes.contains(&None), direct, "{list:?}");
        }
        Err(_) => assert!(!direct, "{list:?}"),
    }
    for tls in [false, true] {
        if let Some(proxy) = for_scheme(list, tls) {
            assert!(
                hops.contains(&Hop::Proxy(proxy.clone())) || proxy.eq_ignore_ascii_case("DIRECT")
            );
        }
    }
    bypassed(list, host, 443);
}

#[cfg(test)]
mod tests {
    use super::{Hop, bypassed, check, for_scheme, hops};
    use crate::property::{bytes, config};
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn any_list_never_sends_a_request_around_its_proxies(
            input in bytes(b"http=a:80;https=http://b:443 socks=c:1080;DIRECT;<local>\nexample.com"),
        ) {
            check(&input);
        }

        #[test]
        fn a_list_reads_back_as_it_was_written(
            entries in vec(proptest::option::of("[a-z0-9.]{1,12}:[0-9]{1,5}"), 0..6),
            separator in "[; \t]{1,3}",
        ) {
            let list: Vec<&str> = entries.iter().map(|entry| entry.as_deref().unwrap_or("DIRECT")).collect();
            let expected: Vec<Hop> = entries
                .iter()
                .map(|entry| entry.clone().map_or(Hop::Direct, Hop::Proxy))
                .collect();
            prop_assert_eq!(hops(&list.join(&separator)), expected);
        }

        #[test]
        fn a_host_the_list_names_is_bypassed(
            before in "[a-z*;. ]{0,20}",
            host in "[a-z]{1,8}(\\.[a-z]{1,8}){0,3}",
            port in any::<u16>(),
        ) {
            for entry in [host.clone(), format!("http://{host}/"), format!("{host}:{port}")] {
                prop_assert!(bypassed(&format!("{before};{entry}"), &host, port), "{entry}");
            }
        }
    }

    #[test]
    fn the_fixed_proxy_is_the_entry_for_the_scheme_or_for_every_scheme() {
        let for_scheme = |list, tls| for_scheme(list, tls).unwrap_or_default();
        assert_eq!(for_scheme("proxy:3128", false), "proxy:3128");
        assert_eq!(for_scheme("proxy:3128", true), "proxy:3128");
        let list = "ftp=f:21; http=http://plain:80 https=secure:443;every:8080";
        assert_eq!(for_scheme(list, false), "http://plain:80");
        assert_eq!(for_scheme(list, true), "secure:443");
        assert_eq!(for_scheme("HTTP=plain:80;every:8080", true), "every:8080");
        // A SOCKS proxy carries only what no other entry does.
        let list = "socks=s:1080;http=plain:80";
        assert_eq!(for_scheme(list, false), "plain:80");
        assert_eq!(for_scheme(list, true), "socks://s:1080");
        assert_eq!(for_scheme("socks=s:1080;every:8080", true), "every:8080");
        assert_eq!(for_scheme("SOCKS=http://s:1080", true), "socks://s:1080");
        assert_eq!(for_scheme("ftp=f:21", true), "");
        assert_eq!(for_scheme(" ; ", false), "");
    }

    #[test]
    fn the_bypass_list_names_patterns_local_names_and_loopback() {
        let list = "*.internal.example; 10.*  <local>;http://exact.example;*:8443";
        assert!(bypassed(list, "api.internal.example", 443));
        assert!(bypassed(list, "API.Internal.Example", 443));
        assert!(!bypassed(list, "internal.example", 443));
        assert!(bypassed(list, "10.1.2.3", 80));
        assert!(bypassed(list, "intranet", 80));
        assert!(!bypassed(list, "example.com", 80));
        assert!(bypassed(list, "exact.example", 80));
        assert!(bypassed(list, "example.com", 8443));
        // Loopback, unless the list takes it back.
        assert!(bypassed("", "localhost", 80));
        assert!(bypassed("", "127.0.0.1", 80));
        assert!(bypassed("", "::1", 80));
        assert!(!bypassed("<-loopback>", "127.0.0.1", 80));
        assert!(!bypassed("<local>;<-loopback>", "::1", 80));
        assert!(bypassed("[2001:db8::1]", "2001:db8::1", 80));
    }

    #[test]
    fn proxy_lists_parse_in_order() {
        assert_eq!(hops("proxy:3128"), [Hop::Proxy("proxy:3128".into())]);
        assert_eq!(
            hops("a:1; b:2 DIRECT"),
            [
                Hop::Proxy("a:1".into()),
                Hop::Proxy("b:2".into()),
                Hop::Direct
            ]
        );
        assert_eq!(
            hops("http=a:80;https=b:443"),
            [Hop::Proxy("a:80".into()), Hop::Proxy("b:443".into())]
        );
        assert_eq!(
            hops("socks=s:1080 DIRECT"),
            [Hop::Proxy("socks://s:1080".into()), Hop::Direct]
        );
        assert_eq!(hops(" ; "), []);
    }
}
