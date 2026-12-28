//! The monitor against a real kernel, in a network namespace whose links,
//! addresses, routes and rules the test sets.
//!
//! Each test changes one thing. Where the kernel says so in only one kind of
//! notification, the test fails if the monitor does not follow that kind.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::network_source;
use crate::monitor::{Changes, NetworkEvent, NetworkMonitor, Source as _};
use crate::{IpAvailability, NetworkFacts};

/// Set in the process [`in_namespace`] starts.
const NAMESPACE: &str = "EURIPOS_TEST_NAMESPACE";

/// Run `test`, the body of the test function `name`, in a network namespace
/// of its own: the test binary runs `name` again in a process that has one,
/// as root there, and that must pass.
///
/// Skips where unprivileged namespaces are not permitted, except in CI,
/// whose Linux jobs permit them.
fn in_namespace(name: &str, test: impl AsyncFnOnce()) {
    if std::env::var_os(NAMESPACE).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test());
        return;
    }
    let unshare = || {
        let mut command = Command::new("unshare");
        command.args(["--user", "--map-root-user", "--net", "--"]);
        command
    };
    let probe = unshare().args(["ip", "link", "set", "lo", "up"]).output();
    if !probe.as_ref().is_ok_and(|output| output.status.success()) {
        assert!(
            std::env::var_os("CI").is_none(),
            "no network namespace in CI: {probe:?}"
        );
        // Not `eprintln!`, whose output the harness hides when a test passes.
        let skipped = format!("{name}: skipped: no network namespace: {probe:?}\n");
        std::io::stderr().write_all(skipped.as_bytes()).unwrap();
        return;
    }
    let output = unshare()
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg(format!("platform::linux::namespace_tests::{name}"))
        .env(NAMESPACE, "1")
        // The host's NetworkManager knows nothing of the namespace.
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Run `ip` with the words of `arguments`, and return what it prints.
fn ip(arguments: &str) -> String {
    let output = Command::new("ip")
        .args(arguments.split_whitespace())
        .output()
        .unwrap();
    assert!(output.status.success(), "ip {arguments}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// Run every line of `commands` in one `ip` process.
fn ip_batch(commands: &str) {
    let mut child = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(commands.as_bytes()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

/// Create a link to a router with no addresses, and wait until the kernel
/// has said that it is up: that notification comes late, and a test must not
/// take it for the one it is about.
fn uplink() {
    ip("link add uplink type veth peer name router");
    let start = Instant::now();
    for link in ["router", "uplink"] {
        // No link-local address, whose own notifications would follow.
        ip(&format!("link set {link} addrgenmode none"));
        ip(&format!("link set {link} up"));
    }
    for link in ["router", "uplink"] {
        while !ip(&format!("-oneline link show {link}")).contains("state UP") {
            assert!(start.elapsed() < Duration::from_secs(20), "{link} is down");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The monitor, its changes, and the facts it starts with.
fn monitor() -> (&'static NetworkMonitor, Changes, NetworkFacts) {
    let monitor = NetworkMonitor::global().unwrap();
    let changes = monitor.changes();
    let home = monitor.facts();
    assert!(home.network.is_some());
    (monitor, changes, home)
}

/// The next change the monitor publishes.
async fn next(changes: &mut Changes) -> NetworkEvent {
    tokio::time::timeout(Duration::from_secs(20), changes.next())
        .await
        .expect("the monitor publishes the change")
        .expect("the monitor runs")
}

/// Assert that the next change is to a network other than `home`.
async fn moves(monitor: &NetworkMonitor, changes: &mut Changes, home: &NetworkFacts) {
    let event = next(changes).await;
    assert!(matches!(event, NetworkEvent::Changed(_)), "{event:?}");
    assert_ne!(monitor.facts().network, home.network);
}

/// Assert that the next change is back to `home`.
async fn returns(monitor: &NetworkMonitor, changes: &mut Changes, home: &NetworkFacts) {
    let event = next(changes).await;
    assert!(matches!(event, NetworkEvent::Changed(_)), "{event:?}");
    assert_eq!(monitor.facts(), *home);
}

/// How many notifications the kernel has dropped in this namespace because a
/// socket's receive buffer was full.
fn dropped() -> u64 {
    std::fs::read_to_string("/proc/net/netlink")
        .unwrap()
        .lines()
        .skip(1)
        .map(|socket| {
            let drops = socket.split_whitespace().nth(8).unwrap();
            drops.parse::<u64>().unwrap()
        })
        .sum()
}

#[test]
fn ipv6_coming_and_going_beside_ipv4_is_not_a_new_network() {
    in_namespace(
        "ipv6_coming_and_going_beside_ipv4_is_not_a_new_network",
        async || {
            uplink();
            ip("address add 192.0.2.7/24 dev uplink");
            ip("route add default via 192.0.2.1");
            let (monitor, mut changes, home) = monitor();
            assert_eq!(home.ipv4, IpAvailability::Available);
            assert_eq!(home.ipv6, IpAvailability::Unavailable);

            // The router advertisement lands after DHCPv4.
            ip("address add 2001:db8:1::7/64 dev uplink nodad");
            ip("route add default via 2001:db8:1::1");
            assert_eq!(next(&mut changes).await, NetworkEvent::FactsChanged);
            assert_eq!(monitor.facts().network, home.network);
            assert_eq!(monitor.facts().ipv6, IpAvailability::Available);

            ip("address delete 2001:db8:1::7/64 dev uplink");
            ip("-6 route flush default");
            assert_eq!(next(&mut changes).await, NetworkEvent::FactsChanged);
            assert_eq!(monitor.facts(), home);
        },
    );
}

#[test]
fn a_route_change_is_followed() {
    in_namespace("a_route_change_is_followed", async || {
        uplink();
        ip("address add 192.0.2.7/24 dev uplink");
        ip("route add default via 192.0.2.1");
        let (monitor, mut changes, home) = monitor();

        ip("route replace default via 192.0.2.254");
        moves(monitor, &mut changes, &home).await;

        ip("route delete default");
        assert_eq!(next(&mut changes).await, NetworkEvent::Lost);
        assert_eq!(monitor.facts().ipv4, IpAvailability::Unavailable);
    });
}

// RFC 5549 and RFC 8950: an IPv4 route through an IPv6 router, as FRR and
// systemd-networkd install.
#[test]
fn an_ipv6_next_hop_of_the_ipv4_route_is_followed() {
    in_namespace(
        "an_ipv6_next_hop_of_the_ipv4_route_is_followed",
        async || {
            uplink();
            ip("address add 192.0.2.7/24 dev uplink");
            ip("-4 route add default via inet6 fe80::1 dev uplink");
            let (monitor, mut changes, home) = monitor();
            assert_eq!(home.ipv4, IpAvailability::Available);

            ip("-4 route replace default via inet6 fe80::2 dev uplink");
            moves(monitor, &mut changes, &home).await;
        },
    );
}

// Each is the kernel's answer that nothing routes there, with an `errno` of
// its own; none is a failure to answer.
#[test]
fn a_route_that_refuses_traffic_is_no_route() {
    in_namespace("a_route_that_refuses_traffic_is_no_route", async || {
        uplink();
        ip("address add 192.0.2.7/24 dev uplink");
        ip("address add 2001:db8:1::7/64 dev uplink nodad");
        let mut source = network_source().await.unwrap();
        for kind in ["", "unreachable", "prohibit", "blackhole", "throw"] {
            if !kind.is_empty() {
                ip(&format!("-4 route add {kind} default"));
                ip(&format!("-6 route add {kind} default"));
            }
            let facts = source.observe();
            assert_eq!(facts.ipv4, IpAvailability::Unavailable, "{kind}");
            assert_eq!(facts.ipv6, IpAvailability::Unavailable, "{kind}");
            ip("-4 route flush root default");
            ip("-6 route flush root default");
        }
    });
}

// The route names no source address, so the kernel takes the link's first,
// and removing that one changes no route outside the local table.
#[test]
fn an_address_change_alone_is_followed() {
    in_namespace("an_address_change_alone_is_followed", async || {
        uplink();
        ip("address add 192.0.2.7/32 dev uplink");
        ip("address add 192.0.2.8/32 dev uplink");
        ip("route add default dev uplink");
        let (monitor, mut changes, home) = monitor();

        ip("address delete 192.0.2.7/32 dev uplink");
        moves(monitor, &mut changes, &home).await;
    });
}

// The kernel drops a downed link's IPv4 routes without a route notification.
#[test]
fn a_link_change_alone_is_followed() {
    in_namespace("a_link_change_alone_is_followed", async || {
        uplink();
        ip("address add 192.0.2.7/24 dev uplink");
        ip("route add default via 192.0.2.1");
        let (_, mut changes, _) = monitor();

        ip("link set uplink down");
        assert_eq!(next(&mut changes).await, NetworkEvent::Lost);
    });
}

// OpenVPN's `redirect-gateway def1`: the default route stays, and two halves
// more specific than it carry the traffic.
#[test]
fn split_default_routes_are_followed() {
    in_namespace("split_default_routes_are_followed", async || {
        uplink();
        ip("address add 192.0.2.7/24 dev uplink");
        ip("route add default via 192.0.2.1");
        let (monitor, mut changes, home) = monitor();

        ip("route add 0.0.0.0/1 via 192.0.2.254");
        ip("route add 128.0.0.0/1 via 192.0.2.254");
        moves(monitor, &mut changes, &home).await;

        ip("route delete 0.0.0.0/1");
        ip("route delete 128.0.0.0/1");
        returns(monitor, &mut changes, &home).await;
    });
}

#[test]
fn a_lost_notification_is_a_signal() {
    in_namespace("a_lost_notification_is_a_signal", async || {
        // Routes in the local table, which are not signals.
        let local_routes = |range: std::ops::Range<u32>| {
            let mut commands = String::new();
            for n in range {
                let address = std::net::Ipv4Addr::from(0x0a00_0000 + n);
                writeln!(commands, "route add local {address} dev lo").unwrap();
            }
            ip_batch(&commands);
        };
        uplink();
        ip("address add 192.0.2.7/24 dev uplink");
        ip("route add default via 192.0.2.1");
        let mut source = network_source().await.unwrap();
        let home = source.observe();
        assert!(home.network.is_some());

        local_routes(0..10);
        let quiet = tokio::time::timeout(Duration::from_millis(200), source.changed()).await;
        assert!(quiet.is_err(), "a local route is a signal");

        // Fill the socket's buffer with them. From the first one dropped, the
        // kernel drops every notification until the buffer has been read.
        let mut batches = (1..64).map(|batch| batch * 1_000);
        while dropped() == 0 {
            let first = batches.next().expect("the buffer fills");
            local_routes(first..first + 1_000);
        }
        let before = dropped();
        ip("route replace default via 192.0.2.254");
        assert!(dropped() > before, "the route change was not lost");

        tokio::time::timeout(Duration::from_secs(20), source.changed())
            .await
            .expect("a lost notification is a signal");
        assert_ne!(source.observe().network, home.network);
    });
}

// How WireGuard and Tailscale take traffic over: the routes are already in a
// table of their own, and only the rule that selects it changes.
#[test]
fn an_ipv4_rule_change_alone_is_followed() {
    in_namespace("an_ipv4_rule_change_alone_is_followed", async || {
        uplink();
        ip("address add 192.0.2.7/24 dev uplink");
        ip("route add default via 192.0.2.1");
        ip("route add default via 192.0.2.254 table 100");
        let (monitor, mut changes, home) = monitor();

        ip("rule add priority 100 lookup 100");
        moves(monitor, &mut changes, &home).await;

        ip("rule delete priority 100");
        returns(monitor, &mut changes, &home).await;
    });
}

#[test]
fn an_ipv6_rule_change_alone_is_followed() {
    in_namespace("an_ipv6_rule_change_alone_is_followed", async || {
        uplink();
        ip("address add 2001:db8:1::7/64 dev uplink nodad");
        ip("route add default via 2001:db8:1::1");
        ip("-6 route add default via 2001:db8:1::2 table 100");
        let (monitor, mut changes, home) = monitor();

        ip("-6 rule add priority 100 lookup 100");
        moves(monitor, &mut changes, &home).await;

        ip("-6 rule delete priority 100");
        returns(monitor, &mut changes, &home).await;
    });
}
