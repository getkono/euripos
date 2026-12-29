//! Linux: the network from rtnetlink, metering from `NetworkManager`, the
//! proxy from the environment, HTTPS records through hickory.

mod dns;
#[cfg(test)]
mod namespace_tests;
mod netlink;
mod networkmanager;
mod proxy;

pub(crate) use dns::query_https;
#[cfg(any(test, fuzzing))]
pub(super) use netlink::check as check_netlink;

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;
use std::{env, fs, io};

use tokio::sync::watch;

use crate::monitor::Source;
use crate::{
    Constraint, InterfaceKind, IpAvailability, Metering, NetworkFacts, NetworkId, ProxyConfig,
};
use netlink::{Kernel, Link, Route, Signals};

/// The destinations whose routes stand for "the internet": public resolver
/// addresses, so a default route, a split default (`0.0.0.0/1` and
/// `128.0.0.0/1`) and a policy-routed VPN all resolve as they would for a
/// real connection. No packet is sent to them.
const PROBE_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const PROBE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

/// `ARPHRD_ETHER`.
const ARPHRD_ETHER: u16 = 1;

/// How long opening the source waits for `NetworkManager`'s first answer,
/// so the first reading carries metering. Within the monitor's 500 ms
/// startup wait, leaving room for the reading itself.
const METERING_STARTUP: Duration = Duration::from_millis(250);

/// How long after something the facts are read from failed it is first tried
/// again, and the longest the wait grows to, doubling each time.
const RETRY: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_mins(1);

/// Open the Linux network source. Must be called on the monitor's runtime.
///
/// Waits up to [`METERING_STARTUP`] for the first metering answer; a slower
/// one arrives as a change.
pub(crate) async fn network_source() -> Option<LinuxSource> {
    let signals = Signals::open().ok()?;
    let kernel = Kernel::open().ok()?;
    let mut metering = networkmanager::watch_metering();
    let _ = tokio::time::timeout(METERING_STARTUP, metering.changed()).await;
    Some(LinuxSource {
        signals: Some(signals),
        kernel,
        metering,
        last: NetworkFacts::UNKNOWN,
        failures: 0,
        unread: false,
    })
}

/// The route the environment gives a request to `host`, over TLS when
/// `tls`: `https_proxy` or `http_proxy`, then `all_proxy`, unless `no_proxy`
/// names the host ([`proxy::from_environment`]). Read for each request, so
/// a change applies from the next one.
#[allow(
    clippy::unused_async,
    reason = "the signature is every platform's; Windows and Apple resolve off the runtime"
)]
pub(crate) async fn proxy_routes(
    tls: bool,
    host: &str,
    _port: u16,
) -> Result<Vec<Option<crate::proxy::Hop>>, crate::Error> {
    proxy::from_environment(tls, host, |name| env::var_os(name)).map(|route| vec![route])
}

/// The Linux network source.
pub(crate) struct LinuxSource {
    /// `None` once the socket has broken, until another is open.
    signals: Option<Signals>,
    kernel: Kernel,
    metering: watch::Receiver<Metering>,
    last: NetworkFacts,
    /// How many times in a row the kernel could not be asked or listened to;
    /// while it is not 0, [`changed`](Source::changed) resolves by a timer.
    failures: u32,
    /// Whether the last reading failed. Apart from `failures`, which also
    /// counts a subscription that failed: that says nothing against `last`.
    unread: bool,
}

impl LinuxSource {
    /// The facts now, over a new socket where the one held fails.
    fn read(&mut self, metering: Metering) -> io::Result<NetworkFacts> {
        read(&mut self.kernel, metering).or_else(|_| {
            self.kernel = Kernel::open()?;
            read(&mut self.kernel, metering)
        })
    }

    /// Takes `read`, what reading the facts gave, and returns the facts now.
    fn record(&mut self, read: io::Result<NetworkFacts>, metering: Metering) -> NetworkFacts {
        let unread = read.is_err();
        self.failures = if unread || self.signals.is_none() {
            self.failures.saturating_add(1)
        } else {
            0
        };
        self.last = after(read, self.unread, &self.last, metering);
        self.unread = unread;
        self.last.clone()
    }
}

impl Source for LinuxSource {
    fn observe(&mut self) -> NetworkFacts {
        let metering = *self.metering.borrow_and_update();
        // Listen before reading, so that no change falls between.
        if self.signals.is_none() {
            self.signals = Signals::open().ok();
        }
        let read = self.read(metering);
        self.record(read, metering)
    }

    async fn changed(&mut self) {
        loop {
            let retry = self.failures > 0;
            tokio::select! {
                heard = next(self.signals.as_mut()) => {
                    if heard.is_ok() {
                        return;
                    }
                    self.signals = None;
                    self.failures = self.failures.max(1);
                }
                Ok(()) = self.metering.changed() => return,
                () = tokio::time::sleep(retry_after(self.failures)), if retry => return,
            }
        }
    }
}

/// The facts once `read` is what reading them gave, `last` being the ones
/// before it, and `failed_before` whether the reading before this one failed.
fn after(
    read: io::Result<NetworkFacts>,
    failed_before: bool,
    last: &NetworkFacts,
    metering: Metering,
) -> NetworkFacts {
    match read {
        Ok(facts) => facts,
        // One failed read says nothing about the network, and the next is due
        // shortly: keep the last facts until then.
        Err(_) if !failed_before => NetworkFacts {
            metering,
            ..last.clone()
        },
        Err(_) => NetworkFacts {
            metering,
            proxy: proxy_config(|name| env::var_os(name)),
            ..NetworkFacts::UNKNOWN
        },
    }
}

/// The next signal; never where there is no socket to hear it on.
async fn next(signals: Option<&mut Signals>) -> io::Result<()> {
    match signals {
        Some(signals) => signals.next().await,
        None => std::future::pending().await,
    }
}

/// How long to wait before trying again what has failed `failures` times in
/// a row.
fn retry_after(failures: u32) -> Duration {
    RETRY
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(RETRY_MAX)
}

/// The facts as the kernel and the environment report them now.
fn read(kernel: &mut Kernel, metering: Metering) -> io::Result<NetworkFacts> {
    let v4 = kernel.route_to(PROBE_V4)?;
    let v6 = kernel.route_to(PROBE_V6)?;
    let interface = match v4.as_ref().or(v6.as_ref()) {
        Some(route) => kernel
            .link(route.interface)?
            .map_or(InterfaceKind::Unknown, |link| {
                interface_kind(Path::new(SYSFS), &link)
            }),
        None => InterfaceKind::Unknown,
    };
    Ok(NetworkFacts {
        network: identify(v4.as_ref(), v6.as_ref()),
        interface,
        metering,
        // Linux has no low-data or constrained mode to read.
        constraint: Constraint::Unknown,
        ipv4: availability(v4.as_ref()),
        ipv6: availability(v6.as_ref()),
        proxy: proxy_config(|name| env::var_os(name)),
    })
}

/// The identity of the network the routes to the internet leave through:
/// that of the IPv4 route, or of the IPv6 route where IPv4 has none.
///
/// IPv6 that arrives, goes or is renumbered beside an unchanged IPv4 route
/// is therefore the same network (docs/design/network-context.md, "Network
/// identity").
fn identify(v4: Option<&Route>, v6: Option<&Route>) -> Option<NetworkId> {
    v4.or(v6).map(|route| NetworkId::from_key(&key(route)))
}

/// What identifies the network a route leaves through: the interface, the
/// next hop and the source address. An IPv6 source counts by its /64 prefix
/// only, so temporary addresses, which rotate within a prefix, do not read
/// as a new network.
fn key(route: &Route) -> (u32, Option<IpAddr>, Option<IpAddr>) {
    let source = route.source.map(|source| match source {
        IpAddr::V4(_) => source,
        IpAddr::V6(address) => {
            let prefix = u128::from(address) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
    });
    (route.interface, route.gateway, source)
}

fn availability(route: Option<&Route>) -> IpAvailability {
    if route.is_some() {
        IpAvailability::Available
    } else {
        IpAvailability::Unavailable
    }
}

/// Where sysfs describes each network interface, by name.
const SYSFS: &str = "/sys/class/net";

/// The kind of `link`, from its hardware type and what `sysfs` says of it.
/// `Unknown` where that cannot be read, or describes no such interface: a
/// Wi-Fi, cellular or wired one cannot be told from a virtual one without it.
fn interface_kind(sysfs: &Path, link: &Link) -> InterfaceKind {
    // Interface names hold no `/`; refuse one that would leave the directory.
    if link.name.is_empty() || link.name.contains('/') || link.name.starts_with('.') {
        return InterfaceKind::Unknown;
    }
    let sysfs = sysfs.join(&link.name);
    let (Ok(uevent), Ok(wireless), Ok(physical)) = (
        // Every interface has one, if only an empty one.
        fs::read_to_string(sysfs.join("uevent")),
        sysfs.join("wireless").try_exists(),
        sysfs.join("device").try_exists(),
    ) else {
        return InterfaceKind::Unknown;
    };
    let devtype = uevent
        .lines()
        .find_map(|line| line.strip_prefix("DEVTYPE="));
    classify(link.hardware, devtype, wireless, physical)
}

/// The kind of an interface with `ARPHRD_*` type `hardware`, sysfs
/// `DEVTYPE` `devtype`, a `wireless` directory or not, and backed by a
/// `physical` device or not.
fn classify(hardware: u16, devtype: Option<&str>, wireless: bool, physical: bool) -> InterfaceKind {
    match devtype {
        Some("wlan") => InterfaceKind::Wifi,
        Some("wwan") => InterfaceKind::Cellular,
        _ if wireless => InterfaceKind::Wifi,
        None if hardware == ARPHRD_ETHER && physical => InterfaceKind::Ethernet,
        // Loopback, tunnels, bridges, veth pairs, PPP.
        _ => InterfaceKind::Other,
    }
}

/// The proxy configuration the environment holds. On Linux the environment
/// is where euripos reads the proxy from (docs/scope.md, "Platform
/// integration"), so no variable set reads as `Direct`, not `Unknown`.
fn proxy_config(var: impl Fn(&str) -> Option<OsString>) -> ProxyConfig {
    const VARIABLES: [&str; 6] = [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ];
    if VARIABLES
        .iter()
        .any(|name| var(name).is_some_and(|value| !value.is_empty()))
    {
        ProxyConfig::Manual
    } else {
        ProxyConfig::Direct
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    use std::path::Path;

    use tokio::sync::watch;

    use super::netlink::{Link, Route, Signals};
    use super::{
        ARPHRD_ETHER, Kernel, LinuxSource, METERING_STARTUP, PROBE_V4, PROBE_V6, RETRY, RETRY_MAX,
        SYSFS, after, classify, identify, interface_kind, key, network_source, proxy_config, read,
        retry_after,
    };
    use crate::monitor::Source;
    use crate::{
        Constraint, InterfaceKind, IpAvailability, Metering, NetworkFacts, NetworkId, ProxyConfig,
    };

    #[test]
    fn interfaces_are_classified_by_devtype_then_hardware() {
        assert_eq!(
            classify(ARPHRD_ETHER, Some("wlan"), true, true),
            InterfaceKind::Wifi
        );
        assert_eq!(
            classify(ARPHRD_ETHER, None, true, true),
            InterfaceKind::Wifi
        );
        assert_eq!(
            classify(519, Some("wwan"), false, true),
            InterfaceKind::Cellular
        );
        assert_eq!(
            classify(ARPHRD_ETHER, None, false, true),
            InterfaceKind::Ethernet
        );
        // veth, bridge: Ethernet framing with no device behind it.
        assert_eq!(
            classify(ARPHRD_ETHER, None, false, false),
            InterfaceKind::Other
        );
        assert_eq!(
            classify(ARPHRD_ETHER, Some("bridge"), false, false),
            InterfaceKind::Other
        );
        // loopback, tun.
        assert_eq!(classify(772, None, false, false), InterfaceKind::Other);
        assert_eq!(classify(65534, None, false, false), InterfaceKind::Other);
    }

    #[test]
    fn an_interface_sysfs_does_not_describe_is_unknown() {
        let lo = Link {
            name: "lo".into(),
            hardware: 772,
        };
        assert_eq!(interface_kind(Path::new(SYSFS), &lo), InterfaceKind::Other);
        let ethernet = Link {
            name: "eth0".into(),
            hardware: ARPHRD_ETHER,
        };
        let absent = Path::new("/nonexistent");
        assert_eq!(interface_kind(absent, &lo), InterfaceKind::Unknown);
        assert_eq!(interface_kind(absent, &ethernet), InterfaceKind::Unknown);
        // Not a directory: every read fails.
        let unreadable = Path::new("/dev/null");
        assert_eq!(
            interface_kind(unreadable, &ethernet),
            InterfaceKind::Unknown
        );
    }

    #[test]
    fn retries_are_spaced_out_up_to_a_bound() {
        assert_eq!(retry_after(1), RETRY);
        assert_eq!(retry_after(2), 2 * RETRY);
        assert_eq!(retry_after(u32::MAX), RETRY_MAX);
    }

    #[test]
    fn facts_that_cannot_be_read_twice_in_a_row_are_unknown() {
        let read = NetworkFacts {
            network: Some(NetworkId::from_key(&1)),
            ipv4: IpAvailability::Available,
            ..NetworkFacts::UNKNOWN
        };
        let failed = || Err(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        let metered = Metering::Metered;
        assert_eq!(after(Ok(read.clone()), true, &read, metered), read);

        let kept = after(failed(), false, &read, metered);
        assert_eq!((kept.network, kept.ipv4), (read.network, read.ipv4));
        // Metering is not the kernel's to report, and is current throughout.
        assert_eq!(kept.metering, metered);

        let forgotten = after(failed(), true, &kept, metered);
        assert_eq!(forgotten.network, None);
        assert_eq!(forgotten.ipv4, IpAvailability::Unknown);
        assert_eq!(forgotten.metering, metered);
        assert_ne!(forgotten.proxy, ProxyConfig::Unknown);
    }

    /// A source on the host's kernel, whose metering only the test changes:
    /// the system bus's first answer would wake it at any time.
    fn source() -> (LinuxSource, watch::Sender<Metering>) {
        let (answer, metering) = watch::channel(Metering::Unknown);
        let source = LinuxSource {
            signals: Some(Signals::open().unwrap()),
            kernel: Kernel::open().unwrap(),
            metering,
            last: NetworkFacts::UNKNOWN,
            failures: 0,
            unread: false,
        };
        (source, answer)
    }

    // Only a failed reading counts against the last facts: a subscription
    // that fails, however often, leaves them their one failed reading.
    #[tokio::test]
    async fn a_broken_subscription_is_not_a_failed_reading() {
        let facts = NetworkFacts {
            network: Some(NetworkId::from_key(&1)),
            ..NetworkFacts::UNKNOWN
        };
        let failed = || Err(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        let (mut source, _answer) = source();
        source.signals = None;
        for failures in 1..=2 {
            let read = source.record(Ok(facts.clone()), Metering::Unknown);
            assert_eq!((read.network, source.failures), (facts.network, failures));
        }

        let kept = source.record(failed(), Metering::Unknown);
        assert_eq!((kept.network, source.failures), (facts.network, 3));
        let forgotten = source.record(failed(), Metering::Unknown);
        assert_eq!((forgotten.network, source.failures), (None, 4));

        // A reading that succeeds starts the count of failed ones again.
        source.record(Ok(facts.clone()), Metering::Unknown);
        let kept = source.record(failed(), Metering::Unknown);
        assert_eq!(kept.network, facts.network);

        // The timer runs for a failed reading alone too.
        source.signals = Some(Signals::open().unwrap());
        source.record(Ok(facts.clone()), Metering::Unknown);
        assert_eq!(source.failures, 0);
        source.record(failed(), Metering::Unknown);
        assert_eq!(source.failures, 1);
    }

    // A request on a socket that is no longer one: the next is made on
    // another, and the facts are read at once.
    #[tokio::test]
    async fn a_broken_request_socket_is_replaced() {
        let mut source = network_source().await.unwrap();
        let facts = source.observe();
        source.kernel = Kernel::broken();
        assert_eq!(source.observe().network, facts.network);
        assert_eq!(source.failures, 0);
    }

    // The facts of a socket that broke are not kept for good: the next
    // reading listens on another.
    #[tokio::test(start_paused = true)]
    async fn a_broken_signal_socket_is_replaced() {
        let (mut source, answer) = source();
        source.observe();
        source.signals = Some(Signals::broken());
        let start = tokio::time::Instant::now();
        source.changed().await;
        assert!(source.signals.is_none());
        assert!(start.elapsed() >= RETRY);

        // Metering that changes meanwhile does not wait for the timer.
        let start = tokio::time::Instant::now();
        answer.send_replace(Metering::Metered);
        source.changed().await;
        assert!(start.elapsed() < RETRY);

        assert_eq!(source.observe().metering, Metering::Metered);
        assert!(source.signals.is_some());
        assert_eq!(source.failures, 0);
    }

    #[test]
    fn a_rotated_ipv6_temporary_address_keeps_the_network() {
        let route = |source: &str| Route {
            interface: 2,
            gateway: Some("fe80::1".parse().unwrap()),
            source: Some(source.parse().unwrap()),
        };
        assert_eq!(
            key(&route("2001:db8:1:2:aaaa::1")),
            key(&route("2001:db8:1:2:bbbb::2"))
        );
        assert_ne!(
            key(&route("2001:db8:1:2::1")),
            key(&route("2001:db8:1:3::1"))
        );
    }

    #[test]
    fn a_new_ipv4_address_or_gateway_is_a_new_network() {
        let route = |gateway: [u8; 4], source: [u8; 4]| Route {
            interface: 2,
            gateway: Some(IpAddr::V4(Ipv4Addr::from(gateway))),
            source: Some(IpAddr::V4(Ipv4Addr::from(source))),
        };
        let home = key(&route([192, 0, 2, 1], [192, 0, 2, 7]));
        assert_ne!(home, key(&route([192, 0, 2, 1], [192, 0, 2, 8])));
        assert_ne!(home, key(&route([192, 0, 2, 254], [192, 0, 2, 7])));
    }

    #[test]
    fn ipv6_names_the_network_only_where_ipv4_has_no_route() {
        let v4 = |gateway: [u8; 4]| Route {
            interface: 2,
            gateway: Some(IpAddr::V4(Ipv4Addr::from(gateway))),
            source: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
        };
        let v6 = |source: &str| Route {
            interface: 2,
            gateway: Some("fe80::1".parse().unwrap()),
            source: Some(source.parse().unwrap()),
        };
        let (home, moved) = (v4([192, 0, 2, 1]), v4([192, 0, 2, 254]));
        let (first, renumbered) = (v6("2001:db8:1:2::1"), v6("2001:db8:1:3::1"));

        let network = identify(Some(&home), None);
        assert!(network.is_some());
        assert_eq!(identify(Some(&home), Some(&first)), network);
        assert_eq!(identify(Some(&home), Some(&renumbered)), network);
        assert_ne!(identify(Some(&moved), Some(&first)), network);

        assert_ne!(identify(None, Some(&first)), network);
        assert_ne!(
            identify(None, Some(&first)),
            identify(None, Some(&renumbered))
        );
        assert_eq!(identify(None, None), None);
    }

    #[test]
    fn any_proxy_variable_is_a_manual_proxy_and_none_is_direct() {
        let only = |set: &'static str| {
            move |name: &str| (name == set).then(|| OsString::from("http://proxy:3128"))
        };
        assert_eq!(proxy_config(|_| None), ProxyConfig::Direct);
        assert_eq!(proxy_config(|_| Some(OsString::new())), ProxyConfig::Direct);
        assert_eq!(proxy_config(only("https_proxy")), ProxyConfig::Manual);
        assert_eq!(proxy_config(only("ALL_PROXY")), ProxyConfig::Manual);
        assert_eq!(proxy_config(only("no_proxy")), ProxyConfig::Direct);
    }

    #[test]
    fn the_probes_are_public_addresses() {
        assert!(matches!(PROBE_V4, IpAddr::V4(address) if !address.is_private()));
        assert!(matches!(PROBE_V6, IpAddr::V6(address) if address.segments()[0] == 0x2001));
        assert_ne!(PROBE_V6, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    }

    // The host's own kernel: whatever the host's network, the facts agree
    // with themselves.
    #[test]
    fn the_host_network_is_named_exactly_when_a_route_exists() {
        let mut kernel = Kernel::open().unwrap();
        let facts = read(&mut kernel, Metering::Unknown).unwrap();
        let routed =
            facts.ipv4 == IpAvailability::Available || facts.ipv6 == IpAvailability::Available;
        assert_eq!(facts.network.is_some(), routed);
        assert_ne!(facts.ipv4, IpAvailability::Unknown);
        assert_ne!(facts.ipv6, IpAvailability::Unknown);
        assert_eq!(facts.constraint, Constraint::Unknown);
        assert_eq!(facts.interface == InterfaceKind::Unknown, !routed);
        // Two reads of an unchanged network name it the same.
        assert_eq!(
            read(&mut kernel, Metering::Unknown).unwrap().network,
            facts.network
        );
    }

    // Whether the host runs `NetworkManager`, has a system bus without it,
    // or has no system bus, the first metering answer comes before the
    // startup wait ends, so the first reading carries it.
    #[tokio::test]
    async fn the_source_opens_with_the_first_metering_answer_and_reads() {
        let opening = Instant::now();
        let mut source = network_source().await.unwrap();
        assert!(opening.elapsed() < METERING_STARTUP);
        let facts = source.observe();
        assert_ne!(facts.ipv4, IpAvailability::Unknown);
    }
}
