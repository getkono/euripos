//! HTTPS records (RFC 9460) through each platform's own resolver: the
//! protocols an origin offers, its alternative endpoints and address hints,
//! and its Encrypted Client Hello configuration. See
//! docs/design/https-svcb.md.
//!
//! The platform module answers one query with the records' wire-format
//! RDATA ([`Answer`]); this module parses them, follows aliases, and caches
//! the result per network for its TTL.

// TODO(#15): Happy Eyeballs v3 reads the records when it races connection
// attempts, and HTTP/3 (#18) skips origins whose records exclude it. Until
// then only the tests and the device verification suite call the resolver.
#![allow(
    dead_code,
    reason = "the consumers are Happy Eyeballs v3 (#15) and HTTP/3 (#18)"
)]

mod cache;
mod https_rr;
pub(crate) mod message;

use std::cell::Cell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

pub(crate) use https_rr::ServiceRecord;
use tokio::sync::OnceCell;

use crate::NetworkId;

/// How long one query may take before the lookup gives up and the origin's
/// records are [`HttpsRecords::Unknown`]. A connection does not wait on it:
/// Happy Eyeballs v3 starts on addresses while the query runs.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// How many `AliasMode` records a lookup follows before it gives up (RFC 9460,
/// section 2.4.2: clients limit the chain).
const MAX_ALIASES: usize = 4;

/// How long, in seconds, the absence of records is kept where the platform
/// reports no negative-caching TTL for it.
pub(crate) const DEFAULT_NEGATIVE_TTL: u32 = 60;

/// The longest the absence of records is kept (RFC 2308, section 5).
const MAX_NEGATIVE_TTL: Duration = Duration::from_hours(3);

/// A platform resolver's answer to a query for a name's HTTPS records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The records, at least one.
    Records(Vec<Record>),
    /// The name has no HTTPS records, or does not exist. `negative_ttl` is
    /// how long that may be cached, where the platform reports it.
    NoRecords { negative_ttl: Option<u32> },
}

impl Answer {
    /// This answer as reached through CNAME records, the least of whose TTLs
    /// is `cname_ttl`; `None` where there were none. The answer holds only
    /// while every CNAME on the way to it does.
    pub(crate) fn through_cnames(mut self, cname_ttl: Option<u32>) -> Self {
        if let Some(bound) = cname_ttl {
            match &mut self {
                Self::Records(records) => {
                    for record in records {
                        record.ttl = record.ttl.min(bound);
                    }
                }
                Self::NoRecords { negative_ttl } => {
                    let ttl = negative_ttl.unwrap_or(DEFAULT_NEGATIVE_TTL);
                    *negative_ttl = Some(ttl.min(bound));
                }
            }
        }
        self
    }
}

/// One HTTPS record as the platform returned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The wire-format RDATA (RFC 9460, section 2.2).
    pub(crate) rdata: Vec<u8>,
    /// Its TTL, in seconds, or that of a CNAME on the way to it where that
    /// is less.
    pub(crate) ttl: u32,
}

/// What an origin's HTTPS records say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpsRecords {
    /// The `ServiceMode` records of `owner`, the name the lookup reached after
    /// any aliases, lowest priority first. A record whose target is `None`
    /// is served at `owner`.
    Services {
        owner: Arc<str>,
        records: Arc<[ServiceRecord]>,
    },
    /// The origin's records alias it to `target`, and no `ServiceMode`
    /// record was found there: the endpoint is `target` itself, on the
    /// origin's port and with no parameters, tried before the origin's own
    /// addresses (RFC 9460, section 3).
    Alias { target: Arc<str> },
    /// Nothing usable is known: the origin publishes no records, the
    /// platform cannot query them, or the query failed. A connection falls
    /// back to the origin's addresses, as without HTTPS records.
    Unknown,
}

/// Whether an origin's HTTPS records allow an HTTP/3 attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Http3 {
    /// A record lists `h3`.
    Offered,
    /// Records exist and none lists `h3`, so HTTP/3 is not attempted
    /// (Happy Eyeballs v3).
    NotOffered,
    /// No `ServiceMode` records are known; `Alt-Svc` decides.
    Unknown,
}

impl HttpsRecords {
    /// Whether these records allow an HTTP/3 attempt.
    pub(crate) fn http3(&self) -> Http3 {
        match self {
            Self::Services { records, .. } if records.iter().any(ServiceRecord::offers_h3) => {
                Http3::Offered
            }
            Self::Services { .. } => Http3::NotOffered,
            Self::Alias { .. } | Self::Unknown => Http3::Unknown,
        }
    }
}

/// What the platform's resolver answered for a host's HTTPS records, told
/// apart further than `HttpsRecords`, which is `Unknown` both where there
/// are none and where nothing answered. For the device verification suite
/// only (docs/design/https-svcb.md, "Device check").
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpsAnswer {
    /// Records, one of which offers `h3`.
    Http3,
    /// Records, none of which offers `h3`: `ServiceMode` records without it,
    /// aliases that lead to none, or records the client cannot use.
    WithoutHttp3,
    /// The resolver answered that there are no records.
    NoRecords,
    /// The resolver gave no answer: the query failed or timed out, or the
    /// host cannot be queried.
    NoAnswer,
}

/// What the platform's resolver answers for the HTTPS records of `host` on
/// port 443, on `network`, which is the one the network facts name. Nothing
/// is read from or kept in a client's cache.
#[doc(hidden)]
pub async fn https_answer(network: Option<NetworkId>, host: &str) -> HttpsAnswer {
    https_answer_with(network, host, &async move |name: &str| {
        crate::platform::query_https(network, name).await
    })
    .await
}

/// [`https_answer`], with `query` as the platform resolver.
async fn https_answer_with(
    network: Option<NetworkId>,
    host: &str,
    query: &impl AsyncFn(&str) -> Option<Answer>,
) -> HttpsAnswer {
    // The most any query of the lookup was answered with.
    let answered = Cell::new(HttpsAnswer::NoAnswer);
    let records = Resolver::default()
        .lookup_with(network, host, 443, &async |name: &str| {
            let answer = query(name).await;
            match answer {
                Some(Answer::Records(_)) => answered.set(HttpsAnswer::WithoutHttp3),
                Some(Answer::NoRecords { .. }) if answered.get() == HttpsAnswer::NoAnswer => {
                    answered.set(HttpsAnswer::NoRecords);
                }
                _ => {}
            }
            answer
        })
        .await;
    match records.http3() {
        Http3::Offered => HttpsAnswer::Http3,
        Http3::NotOffered | Http3::Unknown => answered.get(),
    }
}

/// The lookups in progress, by network and query name. The lookups hold the
/// cell, so one that is dropped leaves an entry that no longer upgrades.
type InFlight = HashMap<(Option<NetworkId>, String), Weak<OnceCell<HttpsRecords>>>;

/// HTTPS record lookups through the platform's resolver, cached per
/// network. Concurrent lookups of one name on one network share a query.
#[derive(Debug, Default)]
pub(crate) struct Resolver {
    cache: cache::Cache,
    in_flight: Mutex<InFlight>,
}

impl Resolver {
    /// The HTTPS records of the origin `host`:`port`, looked up on
    /// `network`, the network the platform reports traffic leaves through.
    pub(crate) async fn lookup(
        &self,
        network: Option<NetworkId>,
        host: &str,
        port: u16,
    ) -> HttpsRecords {
        self.lookup_with(network, host, port, &async move |name: &str| {
            crate::platform::query_https(network, name).await
        })
        .await
    }

    /// [`lookup`](Self::lookup), with `query` as the platform resolver.
    async fn lookup_with(
        &self,
        network: Option<NetworkId>,
        host: &str,
        port: u16,
        query: &impl AsyncFn(&str) -> Option<Answer>,
    ) -> HttpsRecords {
        let Some(name) = query_name(host, port) else {
            return HttpsRecords::Unknown;
        };
        // One lookup runs the closure and the others wait for its result.
        // Where it is dropped first, one of those runs its own.
        self.join(network, &name)
            .get_or_init(|| async {
                let records = if let Some(records) = self.cache.get(network, &name) {
                    records
                } else {
                    let (records, ttl) = resolve(name.clone(), query).await;
                    if let Some(ttl) = ttl {
                        self.cache.insert(network, &name, records.clone(), ttl);
                    }
                    records
                };
                self.leave(network, &name);
                records
            })
            .await
            .clone()
    }

    /// The lookup of `name` on `network` in progress, or a new one.
    fn join(&self, network: Option<NetworkId>, name: &str) -> Arc<OnceCell<HttpsRecords>> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        in_flight.retain(|_, lookup| lookup.strong_count() > 0);
        let entry = in_flight.entry((network, name.to_owned())).or_default();
        entry.upgrade().unwrap_or_else(|| {
            let lookup = Arc::default();
            *entry = Arc::downgrade(&lookup);
            lookup
        })
    }

    /// Let no later lookup join the one of `name` on `network`, which has its
    /// result: from here the cache answers, for the result's TTL.
    fn leave(&self, network: Option<NetworkId>, name: &str) {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(network, name.to_owned()));
    }
}

/// The name an origin's HTTPS records are published at (RFC 9460, section
/// 9.1): the host itself on port 443, and `_PORT._https.HOST` on any other.
/// `None` for an IP address, which has no records.
fn query_name(host: &str, port: u16) -> Option<String> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok() {
        return None;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(if port == 443 {
        host
    } else {
        format!("_{port}._https.{host}")
    })
}

/// Query `name`, following `AliasMode` records, and return what the records
/// say with how long that may be cached; `None` where it may not be, because
/// a query failed.
async fn resolve(
    mut name: String,
    query: &impl AsyncFn(&str) -> Option<Answer>,
) -> (HttpsRecords, Option<Duration>) {
    // What the lookup says where it ends without a service: the name the
    // aliases reached, whether or not the last query succeeded (RFC 9460,
    // section 3).
    let mut end = HttpsRecords::Unknown;
    let mut ttl = Duration::MAX;
    for _ in 0..=MAX_ALIASES {
        let answer = tokio::time::timeout(QUERY_TIMEOUT, query(&name))
            .await
            .ok()
            .flatten();
        let records = match answer {
            None => return (end, None),
            Some(Answer::NoRecords { negative_ttl }) => {
                let negative = negative_ttl.unwrap_or(DEFAULT_NEGATIVE_TTL);
                let negative = Duration::from_secs(u64::from(negative)).min(MAX_NEGATIVE_TTL);
                return (end, Some(ttl.min(negative)));
            }
            Some(Answer::Records(records)) => records,
        };
        if let Some(least) = records.iter().map(|record| record.ttl).min() {
            ttl = ttl.min(Duration::from_secs(u64::from(least)));
        }
        // A record that is malformed or makes an unknown key mandatory is
        // ignored; with none left, the name is as if it published none (RFC 9460, section 8).
        let (aliases, mut services): (Vec<ServiceRecord>, Vec<ServiceRecord>) = records
            .iter()
            .filter_map(|record| https_rr::parse(&record.rdata).ok())
            .partition(ServiceRecord::is_alias);
        // An AliasMode record makes the recipient ignore every ServiceMode
        // record in the same set (section 2.4.1).
        if aliases.is_empty() && !services.is_empty() {
            services.sort_by_key(|record| record.priority);
            let records = HttpsRecords::Services {
                owner: name.into(),
                records: services.into(),
            };
            return (records, Some(ttl));
        }
        // An alias to `.`: no service is published (section 2.5.1).
        if !aliases.is_empty() && aliases.iter().all(|alias| alias.target.is_none()) {
            return (HttpsRecords::Unknown, Some(ttl));
        }
        match aliases.into_iter().find_map(|alias| alias.target) {
            Some(target) if target != name => name = target,
            // An alias to itself, or nothing usable.
            _ => return (end, Some(ttl)),
        }
        end = HttpsRecords::Alias {
            target: name.as_str().into(),
        };
    }
    (end, Some(ttl))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::time::Duration;

    use super::{
        Answer, DEFAULT_NEGATIVE_TTL, Http3, HttpsAnswer, HttpsRecords, MAX_ALIASES, QUERY_TIMEOUT,
        Record, Resolver, https_answer_with, query_name,
    };
    use crate::NetworkId;

    /// RDATA for a `ServiceMode` record at `priority` on the owner name,
    /// offering `alpn`.
    fn service(priority: u16, alpn: &[&str]) -> Vec<u8> {
        let mut out = priority.to_be_bytes().to_vec();
        out.push(0);
        if !alpn.is_empty() {
            let mut value = Vec::new();
            for id in alpn {
                value.push(u8::try_from(id.len()).unwrap());
                value.extend_from_slice(id.as_bytes());
            }
            out.extend_from_slice(&1_u16.to_be_bytes());
            out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&value);
        }
        out
    }

    /// RDATA for an `AliasMode` record to `target`.
    fn alias(target: &str) -> Vec<u8> {
        let mut out = vec![0, 0];
        for label in target.split('.') {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// What a lookup says of an origin whose aliases end at `target`.
    fn alias_to(target: &str) -> HttpsRecords {
        HttpsRecords::Alias {
            target: target.into(),
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "a zone maps a name to an optional answer"
    )]
    fn records(rdata: &[Vec<u8>], ttl: u32) -> Option<Answer> {
        Some(Answer::Records(
            rdata
                .iter()
                .map(|rdata| Record {
                    rdata: rdata.clone(),
                    ttl,
                })
                .collect(),
        ))
    }

    /// A platform resolver that answers from `zone` and counts its queries.
    struct Zone {
        answers: HashMap<&'static str, Option<Answer>>,
        queries: RefCell<Vec<String>>,
    }

    impl Zone {
        fn new(answers: impl IntoIterator<Item = (&'static str, Option<Answer>)>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                queries: RefCell::new(Vec::new()),
            }
        }

        async fn lookup(
            &self,
            resolver: &Resolver,
            network: u32,
            host: &str,
            port: u16,
        ) -> HttpsRecords {
            let network = Some(NetworkId::from_key(&network));
            resolver
                .lookup_with(network, host, port, &async |name: &str| {
                    self.queries.borrow_mut().push(name.to_owned());
                    self.answers.get(name).cloned().flatten()
                })
                .await
        }

        fn queries(&self) -> Vec<String> {
            self.queries.borrow().clone()
        }
    }

    /// What the device verification suite is told, which keeps apart the
    /// answers a lookup reports alike as `Unknown`.
    #[tokio::test(start_paused = true)]
    async fn an_answer_without_records_is_told_from_no_answer() {
        let none = || Some(Answer::NoRecords { negative_ttl: None });
        let zone = Zone::new([
            ("h3.example", records(&[service(1, &["h2", "h3"])], 60)),
            ("h2.example", records(&[service(1, &["h2"])], 60)),
            ("to-h3.example", records(&[alias("h3.example")], 60)),
            ("to-none.example", records(&[alias("none.example")], 60)),
            ("to-failed.example", records(&[alias("failed.example")], 60)),
            ("malformed.example", records(&[vec![0]], 60)),
            ("none.example", none()),
            ("failed.example", None),
        ]);
        for (host, expected) in [
            ("h3.example", HttpsAnswer::Http3),
            ("to-h3.example", HttpsAnswer::Http3),
            ("h2.example", HttpsAnswer::WithoutHttp3),
            ("to-none.example", HttpsAnswer::WithoutHttp3),
            ("to-failed.example", HttpsAnswer::WithoutHttp3),
            ("malformed.example", HttpsAnswer::WithoutHttp3),
            ("none.example", HttpsAnswer::NoRecords),
            ("failed.example", HttpsAnswer::NoAnswer),
            ("192.0.2.1", HttpsAnswer::NoAnswer),
        ] {
            let answer = https_answer_with(None, host, &async |name: &str| {
                zone.answers.get(name).cloned().flatten()
            })
            .await;
            assert_eq!(answer, expected, "{host}");
        }
        let silent = https_answer_with(None, "h3.example", &async |_: &str| {
            std::future::pending().await
        });
        assert_eq!(silent.await, HttpsAnswer::NoAnswer);
    }

    #[test]
    fn records_are_published_at_the_port_prefixed_name() {
        assert_eq!(
            query_name("Example.COM.", 443).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            query_name("example.com", 8443).as_deref(),
            Some("_8443._https.example.com")
        );
        assert_eq!(query_name("192.0.2.1", 443), None);
        assert_eq!(query_name("[2001:db8::1]", 443), None);
        assert_eq!(query_name("::1", 443), None);
        assert_eq!(query_name(".", 443), None);
    }

    #[test]
    fn cnames_bound_an_answer_from_above() {
        let none = |negative_ttl| Answer::NoRecords { negative_ttl };
        for (negative_ttl, cname_ttl, bounded) in [
            (Some(120), None, Some(120)),
            (None, None, None),
            (Some(120), Some(5), Some(5)),
            (Some(120), Some(300), Some(120)),
            (None, Some(5), Some(5)),
            (None, Some(300), Some(DEFAULT_NEGATIVE_TTL)),
        ] {
            assert_eq!(
                none(negative_ttl).through_cnames(cname_ttl),
                none(bounded),
                "{negative_ttl:?} through {cname_ttl:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_record_without_h3_means_http3_is_not_attempted() {
        let zone = Zone::new([("example.com", records(&[service(1, &["h2"])], 300))]);
        let found = zone
            .lookup(&Resolver::default(), 1, "example.com", 443)
            .await;
        assert_eq!(found.http3(), Http3::NotOffered);

        let zone = Zone::new([("example.com", records(&[service(1, &[])], 300))]);
        let found = zone
            .lookup(&Resolver::default(), 1, "example.com", 443)
            .await;
        assert_eq!(
            found.http3(),
            Http3::NotOffered,
            "no alpn is http/1.1 alone"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_record_with_h3_offers_http3() {
        let rdata = [service(2, &["h2"]), service(1, &["h3", "h2"])];
        let zone = Zone::new([("example.com", records(&rdata, 300))]);
        let found = zone
            .lookup(&Resolver::default(), 1, "example.com", 443)
            .await;
        assert_eq!(found.http3(), Http3::Offered);
        let HttpsRecords::Services { owner, records } = found else {
            panic!("{found:?}");
        };
        assert_eq!(&*owner, "example.com");
        let priorities: Vec<u16> = records.iter().map(|record| record.priority).collect();
        assert_eq!(priorities, [1, 2], "lowest priority first");
    }

    #[tokio::test(start_paused = true)]
    async fn no_records_and_failures_are_unknown() {
        let zone = Zone::new([
            (
                "none.example",
                Some(Answer::NoRecords {
                    negative_ttl: Some(30),
                }),
            ),
            ("broken.example", records(&[b"\x00".to_vec()], 300)),
        ]);
        let resolver = Resolver::default();
        for host in ["none.example", "broken.example", "failing.example"] {
            let found = zone.lookup(&resolver, 1, host, 443).await;
            assert_eq!(found, HttpsRecords::Unknown, "{host}");
            assert_eq!(found.http3(), Http3::Unknown);
        }
        assert_eq!(
            zone.lookup(&resolver, 1, "192.0.2.1", 443).await,
            HttpsRecords::Unknown
        );
        assert_eq!(
            zone.queries(),
            ["none.example", "broken.example", "failing.example"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn answers_are_cached_per_network_for_their_ttl() {
        let zone = Zone::new([("example.com", records(&[service(1, &["h3"])], 300))]);
        let resolver = Resolver::default();
        zone.lookup(&resolver, 1, "example.com", 443).await;
        zone.lookup(&resolver, 1, "example.com", 443).await;
        assert_eq!(zone.queries().len(), 1, "the second lookup is cached");
        zone.lookup(&resolver, 2, "example.com", 443).await;
        assert_eq!(zone.queries().len(), 2, "another network queries again");
        tokio::time::advance(Duration::from_secs(300)).await;
        zone.lookup(&resolver, 1, "example.com", 443).await;
        assert_eq!(zone.queries().len(), 3, "the TTL has run out");
    }

    #[tokio::test(start_paused = true)]
    async fn no_records_are_cached_for_the_negative_ttl_and_failures_not_at_all() {
        let zone = Zone::new([(
            "none.example",
            Some(Answer::NoRecords { negative_ttl: None }),
        )]);
        let resolver = Resolver::default();
        zone.lookup(&resolver, 1, "none.example", 443).await;
        zone.lookup(&resolver, 1, "failing.example", 443).await;
        zone.lookup(&resolver, 1, "none.example", 443).await;
        zone.lookup(&resolver, 1, "failing.example", 443).await;
        assert_eq!(
            zone.queries(),
            ["none.example", "failing.example", "failing.example"]
        );
        tokio::time::advance(Duration::from_secs(u64::from(DEFAULT_NEGATIVE_TTL))).await;
        zone.lookup(&resolver, 1, "none.example", 443).await;
        assert_eq!(zone.queries().len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn aliases_are_followed_with_the_least_ttl() {
        let zone = Zone::new([
            (
                "_8443._https.example.com",
                records(&[alias("svc.example.net")], 60),
            ),
            ("svc.example.net", records(&[service(1, &["h3"])], 600)),
        ]);
        let resolver = Resolver::default();
        let found = zone.lookup(&resolver, 1, "example.com", 8443).await;
        let HttpsRecords::Services { owner, .. } = &found else {
            panic!("{found:?}");
        };
        assert_eq!(&**owner, "svc.example.net");
        tokio::time::advance(Duration::from_secs(60)).await;
        zone.lookup(&resolver, 1, "example.com", 8443).await;
        assert_eq!(zone.queries().len(), 4, "the alias's TTL bounds the entry");
    }

    #[tokio::test(start_paused = true)]
    async fn an_alias_overrides_service_records_in_its_set() {
        let rdata = [service(1, &["h2"]), alias("elsewhere.example")];
        let zone = Zone::new([
            ("example.com", records(&rdata, 60)),
            ("elsewhere.example", records(&[service(1, &["h3"])], 60)),
        ]);
        let found = zone
            .lookup(&Resolver::default(), 1, "example.com", 443)
            .await;
        let HttpsRecords::Services { owner, .. } = &found else {
            panic!("{found:?}");
        };
        assert_eq!(&**owner, "elsewhere.example");
        assert_eq!(found.http3(), Http3::Offered);
        assert_eq!(zone.queries(), ["example.com", "elsewhere.example"]);

        // AliasMode to `.`.
        let rdata = [service(1, &["h2"]), vec![0, 0, 0]];
        let zone = Zone::new([("example.com", records(&rdata, 60))]);
        let found = zone
            .lookup(&Resolver::default(), 1, "example.com", 443)
            .await;
        assert_eq!(
            found,
            HttpsRecords::Unknown,
            "an alias to `.` publishes none"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn alias_chains_are_bounded() {
        let zone = Zone::new([
            ("a.example", records(&[alias("b.example")], 60)),
            ("b.example", records(&[alias("a.example")], 60)),
            ("self.example", records(&[alias("self.example")], 60)),
            ("root.example", records(&[vec![0, 0, 0]], 60)),
        ]);
        let resolver = Resolver::default();
        assert_eq!(
            zone.lookup(&resolver, 1, "a.example", 443).await,
            alias_to("b.example"),
            "the last target of a chain that is too long"
        );
        assert_eq!(zone.queries().len(), MAX_ALIASES + 1);
        assert_eq!(
            zone.lookup(&resolver, 1, "self.example", 443).await,
            HttpsRecords::Unknown
        );
        assert_eq!(
            zone.lookup(&resolver, 1, "root.example", 443).await,
            HttpsRecords::Unknown
        );
        assert_eq!(zone.queries().len(), MAX_ALIASES + 3);
    }

    #[tokio::test(start_paused = true)]
    async fn an_alias_to_a_name_without_records_keeps_its_target() {
        let none = |negative_ttl| Some(Answer::NoRecords { negative_ttl });
        let zone = Zone::new([
            ("example.com", records(&[alias("cdn.example")], 300)),
            ("cdn.example", none(Some(30))),
            ("long.example", records(&[alias("mid.example")], 300)),
            ("mid.example", records(&[alias("broken.example")], 300)),
            ("broken.example", records(&[b"\x00".to_vec()], 300)),
            ("loop.example", records(&[alias("self.example")], 300)),
            ("self.example", records(&[alias("self.example")], 300)),
            ("closed.example", records(&[alias("root.example")], 300)),
            ("root.example", records(&[vec![0, 0, 0]], 300)),
        ]);
        let resolver = Resolver::default();
        for (host, expected) in [
            ("example.com", alias_to("cdn.example")),
            ("long.example", alias_to("broken.example")),
            ("loop.example", alias_to("self.example")),
            // An alias to `.` says there is no service.
            ("closed.example", HttpsRecords::Unknown),
        ] {
            let found = zone.lookup(&resolver, 1, host, 443).await;
            assert_eq!(found, expected, "{host}");
            assert_eq!(found.http3(), Http3::Unknown, "{host}");
        }

        let queries = zone.queries().len();
        zone.lookup(&resolver, 1, "example.com", 443).await;
        assert_eq!(zone.queries().len(), queries, "the target is cached");
        tokio::time::advance(Duration::from_secs(30)).await;
        zone.lookup(&resolver, 1, "example.com", 443).await;
        assert_eq!(
            zone.queries().len(),
            queries + 2,
            "for no longer than the absence of its records"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_alias_whose_target_cannot_be_queried_is_kept_but_not_cached() {
        let zone = Zone::new([("example.com", records(&[alias("cdn.example")], 300))]);
        let resolver = Resolver::default();
        for _ in 0..2 {
            assert_eq!(
                zone.lookup(&resolver, 1, "example.com", 443).await,
                alias_to("cdn.example")
            );
        }
        assert_eq!(zone.queries().len(), 4);
    }

    /// A lookup of `example.com` whose query, counted in `queries`, takes a
    /// second and then gives `answer`.
    async fn slow(
        resolver: &Resolver,
        network: u32,
        queries: &Cell<usize>,
        answer: Option<Answer>,
    ) -> HttpsRecords {
        let network = Some(NetworkId::from_key(&network));
        resolver
            .lookup_with(network, "example.com", 443, &async |_: &str| {
                queries.set(queries.get() + 1);
                tokio::time::sleep(Duration::from_secs(1)).await;
                answer.clone()
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_lookups_of_a_name_share_one_query() {
        // A zero TTL, so that no lookup is answered by the cache.
        let answer = records(&[service(1, &["h3"])], 0);
        let resolver = Resolver::default();
        let queries = Cell::new(0);
        let (first, second, elsewhere) = tokio::join!(
            slow(&resolver, 1, &queries, answer.clone()),
            slow(&resolver, 1, &queries, answer.clone()),
            slow(&resolver, 2, &queries, answer.clone()),
        );
        assert_eq!(first.http3(), Http3::Offered);
        assert_eq!(first, second);
        assert_eq!(first, elsewhere);
        assert_eq!(queries.get(), 2, "one for each network");
        slow(&resolver, 1, &queries, answer).await;
        assert_eq!(queries.get(), 3, "a finished lookup is not joined");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_is_shared_with_the_lookups_that_waited_for_it_only() {
        let resolver = Resolver::default();
        let queries = Cell::new(0);
        let (first, second) = tokio::join!(
            slow(&resolver, 1, &queries, None),
            slow(&resolver, 1, &queries, None),
        );
        assert_eq!(
            (first, second),
            (HttpsRecords::Unknown, HttpsRecords::Unknown)
        );
        assert_eq!(queries.get(), 1);
        slow(&resolver, 1, &queries, None).await;
        assert_eq!(queries.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_outlives_the_one_it_waited_for() {
        let answer = records(&[service(1, &["h3"])], 300);
        let resolver = Resolver::default();
        let queries = Cell::new(0);
        let half = Duration::from_millis(500);
        let (dropped, found) = tokio::join!(
            tokio::time::timeout(half, slow(&resolver, 1, &queries, answer.clone())),
            slow(&resolver, 1, &queries, answer.clone()),
        );
        assert!(dropped.is_err());
        assert_eq!(found.http3(), Http3::Offered);
        assert_eq!(queries.get(), 2, "the second lookup asks for itself");
    }

    // A lookup through the platform's resolver can run on a spawned task.
    #[test]
    fn a_platform_lookup_is_send() {
        fn send<T: Send>(_: &T) {}
        let resolver = Resolver::default();
        send(&resolver.lookup(None, "example.com", 443));
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_that_hangs_times_out_as_unknown() {
        let resolver = Resolver::default();
        let started = tokio::time::Instant::now();
        let found = resolver
            .lookup_with(None, "example.com", 443, &async |_: &str| {
                std::future::pending::<Option<Answer>>().await
            })
            .await;
        assert_eq!(found, HttpsRecords::Unknown);
        assert_eq!(started.elapsed(), QUERY_TIMEOUT);
    }
}
