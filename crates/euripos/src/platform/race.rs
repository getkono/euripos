//! Happy Eyeballs (draft-ietf-happy-happyeyeballs-v3-06) over TCP: looks an
//! origin's HTTPS records and each family's addresses up at the same time, and
//! starts connection attempts a delay apart until one is made. See
//! docs/design/happy-eyeballs.md.
//!
//! Everything a race started is held by its future: dropping it closes the
//! sockets of every attempt. On macOS and iOS Network.framework does all this
//! itself, so nothing here is built for them.

use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

use super::{Race, Racing, Stream};
use crate::dns::HttpsRecords;
use crate::{Error, ErrorKind};

/// How long after an attempt the next one starts, unless that one failed
/// first (section 6).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How long the first address waits for the answers preferred to it: the
/// HTTPS records and the IPv6 addresses (section 4.2).
const RESOLUTION_DELAY: Duration = Duration::from_millis(25);

/// How many of the endpoints the HTTPS records name are tried before the
/// origin's own addresses. Each may need two more lookups, on two threads.
const MAX_ENDPOINTS: usize = 4;

/// An address family. IPv6 is the preferred one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    V6,
    V4,
}

/// Connects to the origin `host`:`port`, through what its HTTPS records say
/// where `race` asks for them.
pub(super) async fn connect(host: &str, port: u16, race: Race<'_>) -> Result<Stream, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return super::connect_to(SocketAddr::new(ip, port))
            .await
            .map_err(|error| Error::with_source(ErrorKind::Connect, error));
    }
    let records = race.records.then(|| https_records(race.racing, host, port));
    run(host, port, records, super::addresses, super::connect_to).await
}

/// What the origin's HTTPS records say, on the network the device is on.
#[cfg(feature = "https-records")]
fn https_records(racing: &Racing, host: &str, port: u16) -> impl Future<Output = HttpsRecords> {
    let network = crate::estimator::current_network();
    racing.resolver.lookup(network, host, port)
}

/// Nothing: without the feature the records are not asked for.
#[cfg(not(feature = "https-records"))]
fn https_records(
    _racing: &Racing,
    _host: &str,
    _port: u16,
) -> impl Future<Output = HttpsRecords> + use<> {
    std::future::ready(HttpsRecords::Unknown)
}

/// The race: `records` looks the HTTPS records up, `resolve` one family of a
/// name's addresses, whose port is not read, and `attempt` connects to one.
async fn run<T, H, R, A>(
    host: &str,
    port: u16,
    records: Option<H>,
    resolve: impl Fn(Arc<str>, Family) -> R,
    attempt: impl Fn(SocketAddr) -> A,
) -> Result<T, Error>
where
    H: Future<Output = HttpsRecords>,
    R: Future<Output = io::Result<Vec<SocketAddr>>>,
    A: Future<Output = io::Result<T>>,
{
    let mut found = Found {
        host: host.into(),
        port,
        records: records.is_none().then_some(HttpsRecords::Unknown),
        names: HashMap::new(),
    };
    let mut querying = InProgress::default();
    if let Some(records) = records {
        querying.push((), records);
    }
    let mut resolving = InProgress::default();
    let mut attempts = InProgress::default();
    let mut tried = HashSet::new();
    // When the first address stops waiting for a preferred answer.
    let mut resolved_by = None;
    // When the attempt after the latest may start.
    let mut next_at = None;
    let mut failure = None;
    let mut unresolved = None;
    loop {
        for name in found.unasked() {
            for family in [Family::V6, Family::V4] {
                resolving.push((name.clone(), family), resolve(name.clone(), family));
            }
            found.names.insert(name, Addresses::default());
        }
        let now = Instant::now();
        let candidate = found.addresses().find(|address| !tried.contains(address));
        let start_at = candidate.map(|address| {
            let at = match next_at {
                Some(at) => at,
                None if found.is_settled() => now,
                None => *resolved_by.get_or_insert(now + RESOLUTION_DELAY),
            };
            (address, at)
        });
        if let Some((address, at)) = start_at
            && at <= now
        {
            tried.insert(address);
            attempts.push(tried.len(), attempt(address));
            next_at = Some(now + ATTEMPT_DELAY);
            continue;
        }
        if candidate.is_none() && attempts.is_empty() && resolving.is_empty() && querying.is_empty()
        {
            return Err(match failure.or(unresolved) {
                Some(error) => Error::with_source(ErrorKind::Connect, error),
                None => Error::with_source(ErrorKind::Connect, "the host resolved to no address"),
            });
        }
        tokio::select! {
            biased;
            (number, result) = attempts.next() => match result {
                Ok(connection) => return Ok(connection),
                Err(error) => {
                    failure = Some(error);
                    // Another attempt that is still in progress keeps its
                    // delay.
                    if number == tried.len() || attempts.is_empty() {
                        next_at = Some(Instant::now());
                    }
                }
            },
            ((), records) = querying.next() => found.records = Some(records),
            ((name, family), result) = resolving.next() => {
                let addresses = result.unwrap_or_else(|error| {
                    unresolved = Some(error);
                    Vec::new()
                });
                let answers = found.names.entry(name).or_default();
                *answers.of(family) = Some(addresses);
            }
            () = sleep_until(start_at.map_or(now, |(_, at)| at)), if start_at.is_some() => {}
        }
    }
}

/// What the lookups of a race have answered so far.
struct Found {
    host: Arc<str>,
    port: u16,
    /// `None` until they are answered.
    records: Option<HttpsRecords>,
    /// The addresses of each name asked for.
    names: HashMap<Arc<str>, Addresses>,
}

/// The addresses of one name, each family `None` until it is answered.
#[derive(Default)]
struct Addresses {
    v6: Option<Vec<SocketAddr>>,
    v4: Option<Vec<SocketAddr>>,
}

impl Addresses {
    fn of(&mut self, family: Family) -> &mut Option<Vec<SocketAddr>> {
        match family {
            Family::V6 => &mut self.v6,
            Family::V4 => &mut self.v4,
        }
    }
}

/// One place the origin is served at.
struct Endpoint {
    name: Arc<str>,
    port: u16,
    hints: Addresses,
}

impl Found {
    /// The endpoints in the order to try them: those of the HTTPS records
    /// that take TCP, by priority, then the origin itself (section 5.2).
    fn endpoints(&self) -> Vec<Endpoint> {
        let at = |name: Arc<str>| Endpoint {
            name,
            port: self.port,
            hints: Addresses::default(),
        };
        let mut endpoints = match &self.records {
            Some(HttpsRecords::Services { owner, records }) => records
                .iter()
                .filter(|record| record.offers_tcp())
                .take(MAX_ENDPOINTS)
                .map(|record| Endpoint {
                    name: record
                        .target
                        .as_deref()
                        .map_or_else(|| owner.clone(), Into::into),
                    port: record.port.unwrap_or(self.port),
                    hints: Addresses {
                        v6: hints(&record.ipv6_hints),
                        v4: hints(&record.ipv4_hints),
                    },
                })
                .collect(),
            Some(HttpsRecords::Alias { target }) => vec![at(target.clone())],
            Some(HttpsRecords::Unknown) | None => Vec::new(),
        };
        endpoints.push(at(self.host.clone()));
        endpoints
    }

    /// The names of the endpoints that no lookup was started for.
    fn unasked(&self) -> HashSet<Arc<str>> {
        self.endpoints()
            .into_iter()
            .map(|endpoint| endpoint.name)
            .filter(|name| !self.names.contains_key(name))
            .collect()
    }

    /// The addresses known of `endpoint`, IPv6 and IPv4 in turn (section
    /// 5.3). The records' hints stand in for a family that has no answer, or
    /// an empty one.
    fn addresses_of(&self, endpoint: &Endpoint) -> Vec<SocketAddr> {
        let answers = self.names.get(&endpoint.name);
        let family = |answered: Option<&Vec<SocketAddr>>, hints: &Option<Vec<SocketAddr>>| {
            let mut addresses = answered
                .filter(|addresses| !addresses.is_empty())
                .or(hints.as_ref())
                .cloned()
                .unwrap_or_default();
            for address in &mut addresses {
                address.set_port(endpoint.port);
            }
            addresses.into_iter()
        };
        let mut v6 = family(answers.and_then(|of| of.v6.as_ref()), &endpoint.hints.v6);
        let mut v4 = family(answers.and_then(|of| of.v4.as_ref()), &endpoint.hints.v4);
        let mut addresses = Vec::with_capacity(v6.len() + v4.len());
        while v6.len() + v4.len() > 0 {
            addresses.extend(v6.next());
            addresses.extend(v4.next());
        }
        addresses
    }

    /// Every address known so far, in the order to try them. One may come
    /// twice.
    fn addresses(&self) -> impl Iterator<Item = SocketAddr> {
        self.endpoints()
            .into_iter()
            .flat_map(|endpoint| self.addresses_of(&endpoint))
    }

    /// Whether no answer still to come is preferred to the first address: the
    /// HTTPS records are in, and so are the IPv6 addresses of the first
    /// endpoint that has any address (section 4.2).
    fn is_settled(&self) -> bool {
        if self.records.is_none() {
            return false;
        }
        for endpoint in self.endpoints() {
            let answers = self.names.get(&endpoint.name);
            let v6 = answers.is_some_and(|of| of.v6.is_some()) || endpoint.hints.v6.is_some();
            let v4 = answers.is_some_and(|of| of.v4.is_some());
            if v6 && !self.addresses_of(&endpoint).is_empty() {
                return true;
            }
            if !v6 || !v4 {
                return false;
            }
        }
        false
    }
}

/// The addresses a record hints at, `None` where it has no hint.
fn hints<I: Copy + Into<IpAddr>>(hints: &[I]) -> Option<Vec<SocketAddr>> {
    let addresses: Vec<_> = hints
        .iter()
        .map(|&ip| SocketAddr::new(ip.into(), 0))
        .collect();
    (!addresses.is_empty()).then_some(addresses)
}

/// Futures in progress, each under a key, which are dropped with it.
struct InProgress<K, F>(Vec<(K, Pin<Box<F>>)>);

impl<K, F> Default for InProgress<K, F> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<K, F: Future> InProgress<K, F> {
    fn push(&mut self, key: K, future: F) {
        self.0.push((key, Box::pin(future)));
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The first to finish, with its key; never, where there is none.
    async fn next(&mut self) -> (K, F::Output) {
        poll_fn(|cx| {
            for index in 0..self.0.len() {
                if let Poll::Ready(output) = self.0[index].1.as_mut().poll(cx) {
                    let (key, _) = self.0.remove(index);
                    return Poll::Ready((key, output));
                }
            }
            Poll::Pending
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::time::{Instant, sleep};

    use super::{ATTEMPT_DELAY, Family, RESOLUTION_DELAY, run};
    use crate::dns::{HttpsRecords, ServiceRecord};
    use crate::{Error, ErrorKind};

    /// How long something takes, and what it ends with.
    type Step<T> = (u64, Result<T, io::ErrorKind>);

    const REFUSED: Result<(), io::ErrorKind> = Err(io::ErrorKind::ConnectionRefused);

    /// A step that never ends.
    const NEVER: u64 = u64::MAX;

    async fn step<T>((millis, result): Step<T>) -> io::Result<T> {
        if millis == NEVER {
            std::future::pending::<()>().await;
        }
        sleep(Duration::from_millis(millis)).await;
        result.map_err(Into::into)
    }

    /// What every lookup and attempt of a race does. A lookup or an attempt
    /// that is not listed never ends.
    #[derive(Default)]
    struct Network {
        records: Option<(u64, HttpsRecords)>,
        addresses: Vec<(&'static str, Family, Step<Vec<&'static str>>)>,
        attempts: Vec<(&'static str, Step<()>)>,
        /// The attempts made, with when, in milliseconds.
        made: RefCell<Vec<(u128, String)>>,
        /// How many attempts are in progress.
        open: Cell<usize>,
    }

    /// Counts an attempt out when it ends or is dropped.
    struct Open<'a>(&'a Cell<usize>);

    impl Drop for Open<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    impl Network {
        /// Races to `origin.test:443`: the address connected to.
        async fn race(&self) -> Result<SocketAddr, Error> {
            let start = Instant::now();
            let records = self.records.clone().map(|(millis, records)| async move {
                step((millis, Ok(()))).await.unwrap();
                records
            });
            let resolve = |name: Arc<str>, family| {
                let answer = self
                    .addresses
                    .iter()
                    .find(|(of, in_family, _)| **of == *name && *in_family == family)
                    .map_or((NEVER, Ok(Vec::new())), |(_, _, answer)| answer.clone());
                async move {
                    let ips = step(answer).await?;
                    Ok(ips
                        .iter()
                        .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0))
                        .collect())
                }
            };
            let attempt = |address: SocketAddr| {
                let made = (start.elapsed().as_millis(), address.to_string());
                let answer = self
                    .attempts
                    .iter()
                    .find(|(to, _)| *to == made.1)
                    .map_or((NEVER, Ok(())), |(_, answer)| *answer);
                self.made.borrow_mut().push(made);
                self.open.set(self.open.get() + 1);
                let open = Open(&self.open);
                async move {
                    let _open = open;
                    step(answer).await.map(|()| address)
                }
            };
            run("origin.test", 443, records, resolve, attempt).await
        }

        fn made(&self) -> Vec<(u128, String)> {
            self.made.borrow().clone()
        }
    }

    /// Whether the attempts made are `expected`, each up to 5 ms late: tokio's
    /// timer rounds up to its next millisecond.
    #[track_caller]
    fn assert_made(network: &Network, expected: &[(u128, &str)]) {
        let made = network.made();
        let same = made.len() == expected.len()
            && made
                .iter()
                .zip(expected)
                .all(|((at, to), (due, address))| to == address && (*due..*due + 5).contains(at));
        assert!(same, "made {made:?}, expected {expected:?}");
    }

    fn service(target: Option<&str>, port: Option<u16>, alpn: &[&str]) -> ServiceRecord {
        ServiceRecord {
            priority: 1,
            target: target.map(Into::into),
            alpn: alpn.iter().map(|id| id.as_bytes().to_vec()).collect(),
            no_default_alpn: !alpn.is_empty(),
            port,
            ipv4_hints: Vec::new(),
            ipv6_hints: Vec::new(),
            ech: None,
        }
    }

    fn services(records: Vec<ServiceRecord>) -> HttpsRecords {
        HttpsRecords::Services {
            owner: "origin.test".into(),
            records: records.into(),
        }
    }

    #[test]
    fn the_delays_are_the_drafts() {
        assert_eq!(ATTEMPT_DELAY, Duration::from_millis(250));
        assert_eq!(RESOLUTION_DELAY, Duration::from_millis(25));
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_says_nothing_gives_way_after_the_delay() {
        let network = Network {
            addresses: vec![
                (
                    "origin.test",
                    Family::V6,
                    (0, Ok(vec!["2001:db8::1", "2001:db8::2"])),
                ),
                (
                    "origin.test",
                    Family::V4,
                    (0, Ok(vec!["192.0.2.1", "192.0.2.2"])),
                ),
            ],
            attempts: vec![("192.0.2.2:443", (10, Ok(())))],
            ..Network::default()
        };
        let connected = network.race().await.unwrap();
        assert_eq!(connected.to_string(), "192.0.2.2:443");
        assert_made(
            &network,
            &[
                (0, "[2001:db8::1]:443"),
                (250, "192.0.2.1:443"),
                (500, "[2001:db8::2]:443"),
                (750, "192.0.2.2:443"),
            ],
        );
        assert_eq!(network.open.get(), 0, "the attempts that lost are dropped");
    }

    #[tokio::test(start_paused = true)]
    async fn an_earlier_attempt_may_still_win() {
        let network = Network {
            addresses: vec![
                ("origin.test", Family::V6, (0, Ok(vec!["2001:db8::1"]))),
                ("origin.test", Family::V4, (0, Ok(vec!["192.0.2.1"]))),
            ],
            attempts: vec![
                ("[2001:db8::1]:443", (300, Ok(()))),
                ("192.0.2.1:443", (100, Ok(()))),
            ],
            ..Network::default()
        };
        let connected = network.race().await.unwrap();
        assert_eq!(connected.to_string(), "[2001:db8::1]:443");
        assert_eq!(network.made().len(), 2);
        assert_eq!(network.open.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_next_attempt_follows_a_failed_one_at_once() {
        let network = Network {
            addresses: vec![
                (
                    "origin.test",
                    Family::V6,
                    (0, Ok(vec!["2001:db8::1", "2001:db8::2"])),
                ),
                ("origin.test", Family::V4, (0, Ok(vec!["192.0.2.1"]))),
            ],
            attempts: vec![
                // Fails 5 ms after the second one started, which is given its
                // whole delay all the same.
                ("[2001:db8::1]:443", (255, REFUSED)),
                ("[2001:db8::2]:443", (20, REFUSED)),
            ],
            ..Network::default()
        };
        let waiting = tokio::time::timeout(Duration::from_secs(5), network.race());
        assert!(waiting.await.is_err(), "the second attempt never ends");
        assert_made(
            &network,
            &[
                (0, "[2001:db8::1]:443"),
                (250, "192.0.2.1:443"),
                (500, "[2001:db8::2]:443"),
            ],
        );
        assert_eq!(network.open.get(), 0, "a dropped race leaves no attempt");

        let network = Network {
            addresses: network.addresses,
            attempts: vec![
                ("[2001:db8::1]:443", (20, REFUSED)),
                ("192.0.2.1:443", (20, REFUSED)),
                ("[2001:db8::2]:443", (20, REFUSED)),
            ],
            ..Network::default()
        };
        let error = network.race().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert_made(
            &network,
            &[
                (0, "[2001:db8::1]:443"),
                (20, "192.0.2.1:443"),
                (40, "[2001:db8::2]:443"),
            ],
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_ipv4_address_waits_a_moment_for_the_ipv6_ones() {
        let race = async |v6: Step<Vec<&'static str>>| {
            let network = Network {
                addresses: vec![
                    ("origin.test", Family::V6, v6),
                    ("origin.test", Family::V4, (10, Ok(vec!["192.0.2.1"]))),
                ],
                attempts: vec![("192.0.2.1:443", (400, Ok(())))],
                ..Network::default()
            };
            network.race().await.unwrap();
            network
        };
        let v6 = || Ok(vec!["2001:db8::1"]);
        let late = race((30, v6())).await;
        assert_made(&late, &[(30, "[2001:db8::1]:443"), (280, "192.0.2.1:443")]);
        // Too late to be first, it is the next one.
        let later = race((100, v6())).await;
        assert_made(&later, &[(35, "192.0.2.1:443"), (285, "[2001:db8::1]:443")]);
        // A name without IPv6 addresses is not waited for.
        for none in [Ok(Vec::new()), Err(io::ErrorKind::NotFound)] {
            assert_made(&race((12, none)).await, &[(12, "192.0.2.1:443")]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_ipv6_address_waits_for_no_ipv4_one() {
        let network = Network {
            addresses: vec![("origin.test", Family::V6, (10, Ok(vec!["2001:db8::1"])))],
            attempts: vec![("[2001:db8::1]:443", (10, Ok(())))],
            ..Network::default()
        };
        network.race().await.unwrap();
        assert_made(&network, &[(10, "[2001:db8::1]:443")]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_without_addresses_fails_with_its_lookup() {
        let network = |answer: Result<Vec<&'static str>, io::ErrorKind>| Network {
            addresses: vec![
                ("origin.test", Family::V6, (10, answer.clone())),
                ("origin.test", Family::V4, (20, answer)),
            ],
            ..Network::default()
        };
        for answer in [Ok(Vec::new()), Err(io::ErrorKind::NotFound)] {
            let error = network(answer).race().await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Connect);
            assert!(std::error::Error::source(&error).is_some());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_endpoints_of_the_records_come_before_the_origin() {
        let network = Network {
            records: Some((
                10,
                services(vec![
                    // No protocol the client speaks over TCP.
                    service(Some("quic.test"), None, &["h3"]),
                    service(Some("cdn.test"), Some(8443), &["h2"]),
                ]),
            )),
            addresses: vec![
                ("quic.test", Family::V6, (0, Ok(vec!["2001:db8::3"]))),
                ("cdn.test", Family::V6, (5, Ok(Vec::new()))),
                ("cdn.test", Family::V4, (5, Ok(vec!["198.51.100.1"]))),
                ("origin.test", Family::V6, (0, Ok(vec!["2001:db8::1"]))),
                ("origin.test", Family::V4, (0, Ok(vec!["192.0.2.1"]))),
            ],
            attempts: vec![("192.0.2.1:443", (0, Ok(())))],
            ..Network::default()
        };
        network.race().await.unwrap();
        assert_made(
            &network,
            &[
                (15, "198.51.100.1:8443"),
                (265, "[2001:db8::1]:443"),
                (515, "192.0.2.1:443"),
            ],
        );
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_than_four_endpoints_are_tried_before_the_origin() {
        let network = Network {
            records: Some((
                0,
                services(vec![
                    // Not one of the four: it does not take TCP.
                    service(Some("quic.test"), None, &["h3"]),
                    service(Some("a.test"), None, &["h2"]),
                    service(Some("b.test"), None, &["h2"]),
                    service(Some("c.test"), None, &["h2"]),
                    service(Some("d.test"), None, &["h2"]),
                    service(Some("e.test"), None, &["h2"]),
                ]),
            )),
            addresses: vec![
                ("a.test", Family::V6, (0, Ok(vec!["2001:db8::a"]))),
                ("b.test", Family::V6, (0, Ok(vec!["2001:db8::b"]))),
                ("c.test", Family::V6, (0, Ok(vec!["2001:db8::c"]))),
                ("d.test", Family::V6, (0, Ok(vec!["2001:db8::d"]))),
                ("e.test", Family::V6, (0, Ok(vec!["2001:db8::e"]))),
                ("origin.test", Family::V6, (0, Ok(vec!["2001:db8::1"]))),
            ],
            attempts: vec![("[2001:db8::1]:443", (0, Ok(())))],
            ..Network::default()
        };
        network.race().await.unwrap();
        assert_made(
            &network,
            &[
                (0, "[2001:db8::a]:443"),
                (250, "[2001:db8::b]:443"),
                (500, "[2001:db8::c]:443"),
                (750, "[2001:db8::d]:443"),
                (1000, "[2001:db8::1]:443"),
            ],
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_alias_is_tried_before_the_origin() {
        let network = Network {
            records: Some((
                0,
                HttpsRecords::Alias {
                    target: "cdn.test".into(),
                },
            )),
            addresses: vec![
                ("cdn.test", Family::V6, (0, Ok(vec!["2001:db8::9"]))),
                ("origin.test", Family::V6, (0, Ok(vec!["2001:db8::1"]))),
            ],
            attempts: vec![("[2001:db8::1]:443", (0, Ok(())))],
            ..Network::default()
        };
        network.race().await.unwrap();
        assert_made(
            &network,
            &[(0, "[2001:db8::9]:443"), (250, "[2001:db8::1]:443")],
        );
    }

    #[tokio::test(start_paused = true)]
    async fn records_that_do_not_come_hold_the_race_a_moment() {
        for records in [Some((NEVER, HttpsRecords::Unknown)), None] {
            let due = if records.is_some() { 25 } else { 0 };
            let network = Network {
                records,
                addresses: vec![("origin.test", Family::V6, (0, Ok(vec!["2001:db8::1"])))],
                attempts: vec![("[2001:db8::1]:443", (0, Ok(())))],
                ..Network::default()
            };
            network.race().await.unwrap();
            assert_made(&network, &[(due, "[2001:db8::1]:443")]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_origin_whose_records_offer_only_http3_is_still_reached() {
        let network = Network {
            records: Some((0, services(vec![service(None, Some(8443), &["h3"])]))),
            addresses: vec![("origin.test", Family::V6, (0, Ok(vec!["2001:db8::1"])))],
            attempts: vec![("[2001:db8::1]:443", (0, Ok(())))],
            ..Network::default()
        };
        network.race().await.unwrap();
        assert_made(&network, &[(0, "[2001:db8::1]:443")]);
    }

    #[tokio::test(start_paused = true)]
    async fn hints_stand_in_until_the_addresses_come() {
        let mut hinted = service(None, None, &["h2"]);
        hinted.ipv6_hints = vec!["2001:db8::5".parse().unwrap()];
        hinted.ipv4_hints = vec!["192.0.2.5".parse().unwrap()];
        let network = Network {
            records: Some((0, services(vec![hinted]))),
            addresses: vec![
                ("origin.test", Family::V6, (100, Ok(vec!["2001:db8::1"]))),
                // None: the hint stays.
                ("origin.test", Family::V4, (100, Ok(Vec::new()))),
            ],
            attempts: vec![("192.0.2.5:443", (0, Ok(())))],
            ..Network::default()
        };
        network.race().await.unwrap();
        assert_made(
            &network,
            &[
                (0, "[2001:db8::5]:443"),
                (250, "[2001:db8::1]:443"),
                (500, "192.0.2.5:443"),
            ],
        );
    }

    #[tokio::test]
    async fn the_system_resolves_each_family_apart() {
        let loopback = |family, ip: &'static str| async move {
            let found = super::super::addresses(ip.into(), family).await.unwrap();
            assert_eq!(found, [SocketAddr::new(ip.parse().unwrap(), 0)]);
        };
        loopback(Family::V6, "::1").await;
        loopback(Family::V4, "127.0.0.1").await;
        let v4 = super::super::addresses("localhost".into(), Family::V4).await;
        assert!(
            v4.unwrap()
                .iter()
                .all(|at| at.is_ipv4() && at.ip().is_loopback())
        );
        let error = super::super::addresses("::1".into(), Family::V4).await;
        assert!(error.is_err(), "{error:?}");
        assert!(
            super::super::addresses("a\0b".into(), Family::V4)
                .await
                .is_err()
        );
    }
}
