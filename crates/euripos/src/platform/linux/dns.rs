//! HTTPS records through hickory over the system's resolver configuration
//! (`/etc/resolv.conf`), read afresh for every query so a network change
//! that rewrites it is followed. See docs/design/https-svcb.md, "Linux".

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::proto::serialize::binary::BinEncodable;
use hickory_resolver::system_conf::read_system_conf;

use crate::NetworkId;
use crate::dns::{Answer, DEFAULT_NEGATIVE_TTL, Record};

/// Query `name`'s HTTPS records through the configuration the system holds
/// now. `None` where the system configuration cannot be read or the query
/// fails.
///
/// `network` is not read: Linux has one resolver configuration, for the
/// network it is on, so a query cannot be put to another network. During a
/// network change the answer may come from the new network; the cache's
/// bound on that is in docs/design/https-svcb.md, "Cache".
pub(crate) async fn query_https(_network: Option<NetworkId>, name: &str) -> Option<Answer> {
    let (config, options) = read_system_conf().ok()?;
    query_with(config, options, name).await
}

/// Query `name`'s HTTPS records through the name servers `config` lists.
async fn query_with(
    config: ResolverConfig,
    mut options: ResolverOpts,
    name: &str,
) -> Option<Answer> {
    // The caller caches per network; a second cache here would outlive a
    // network change. `/etc/hosts` holds no HTTPS records.
    options.cache_size = 0;
    // The CNAMEs on the way to the records, whose TTLs bound theirs.
    options.preserve_intermediates = true;
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    *builder.options_mut() = options;
    let resolver = builder.build().ok()?;
    // A fully qualified name: the search list does not apply.
    let name = Name::from_ascii(format!("{name}.")).ok()?;
    let lookup = match resolver.lookup(name.clone(), RecordType::HTTPS).await {
        Ok(lookup) => lookup,
        Err(NetError::Dns(DnsError::NoRecordsFound(no_records))) => {
            // The query that found nothing asks for another name where a
            // CNAME led to it. hickory does not report that CNAME's TTL, so
            // the default stands in for it.
            let followed = *no_records.query.name() != name;
            let answer = Answer::NoRecords {
                negative_ttl: no_records.negative_ttl,
            };
            return Some(answer.through_cnames(followed.then_some(DEFAULT_NEGATIVE_TTL)));
        }
        Err(_) => return None,
    };
    let cname_ttl = lookup
        .answers()
        .iter()
        .filter(|record| record.record_type() == RecordType::CNAME)
        .map(|record| record.ttl)
        .min();
    let records: Vec<Record> = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::HTTPS(https) => Some(Record {
                rdata: https.0.to_bytes().ok()?,
                ttl: record.ttl,
            }),
            _ => None,
        })
        .collect();
    let answer = if records.is_empty() {
        Answer::NoRecords { negative_ttl: None }
    } else {
        Answer::Records(records)
    };
    Some(answer.through_cnames(cname_ttl))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::{IpAddr, Ipv4Addr};
    use std::process::Command;
    use std::time::Duration;

    use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
    use tokio::net::UdpSocket;

    use super::query_with;
    use crate::dns::message::{CLASS_IN, TYPE_CNAME, TYPE_HTTPS};
    use crate::dns::{Answer, Record};

    /// RDATA of `svc.example.com` at priority 1, offering `h3` and `h2` on
    /// port 8443 with an IPv4 hint and an ECH configuration.
    const RDATA: &[u8] = b"\x00\x01\x03svc\x07example\x03com\x00\
        \x00\x01\x00\x06\x02h3\x02h2\
        \x00\x03\x00\x02\x20\xfb\
        \x00\x04\x00\x04\xc0\x00\x02\x01\
        \x00\x05\x00\x04\x00\x02\xfe\x0d";

    /// The SOA record type.
    const TYPE_SOA: u16 = 6;

    /// One reply of the test's name server.
    #[derive(Default)]
    struct Reply {
        rcode: u8,
        answers: Vec<Vec<u8>>,
        authorities: Vec<Vec<u8>>,
    }

    /// `name` in wire format.
    fn wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A resource record in wire format.
    fn resource(owner: &str, kind: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = wire(owner);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    /// An SOA record of `example.com` with the given TTL and `MINIMUM`.
    fn soa(ttl: u32) -> Vec<u8> {
        let mut rdata = [wire("ns.example.com"), wire("root.example.com")].concat();
        for field in [1_u32, 7200, 900, 1_209_600, ttl] {
            rdata.extend_from_slice(&field.to_be_bytes());
        }
        resource("example.com", TYPE_SOA, ttl, &rdata)
    }

    /// A name server on loopback, on `port` or any where that is 0, that
    /// answers one query with each of `replies`, in order.
    async fn server(port: u16, replies: Vec<Reply>) -> (IpAddr, u16, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for reply in replies {
                let mut query = [0; 512];
                let (length, peer) = socket.recv_from(&mut query).await.unwrap();
                let query = &query[..length];
                // The question ends after its name and four bytes of type and
                // class.
                let mut end = 12;
                while query[end] != 0 {
                    end += 1 + usize::from(query[end]);
                }
                end += 5;
                let count = |records: &[Vec<u8>]| u8::try_from(records.len()).unwrap();
                let mut response = query[..2].to_vec();
                response.extend_from_slice(&[0x81, 0x80 | reply.rcode, 0, 1]);
                response.extend_from_slice(&[0, count(&reply.answers)]);
                response.extend_from_slice(&[0, count(&reply.authorities), 0, 0]);
                response.extend_from_slice(&query[12..end]);
                response.extend(reply.answers.concat());
                response.extend(reply.authorities.concat());
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        (address.ip(), address.port(), task)
    }

    /// The answer to a query for `example.com` that the name server answers
    /// with `replies`, all of which it sends.
    async fn answered(replies: Vec<Reply>) -> Option<Answer> {
        let (ip, port, server) = server(0, replies).await;
        let mut options = ResolverOpts::default();
        options.attempts = 1;
        let answer = query_with(config(ip, port), options, "example.com").await;
        server.await.unwrap();
        answer
    }

    fn config(ip: IpAddr, port: u16) -> ResolverConfig {
        let mut server = NameServerConfig::udp(ip);
        server.connections[0].port = port;
        ResolverConfig::from_name_servers(vec![server])
    }

    #[tokio::test]
    async fn records_come_back_as_their_wire_rdata() {
        let answer = answered(vec![Reply {
            answers: vec![resource("example.com", TYPE_HTTPS, 300, RDATA)],
            ..Reply::default()
        }])
        .await;
        assert_eq!(
            answer,
            Some(Answer::Records(vec![Record {
                rdata: RDATA.to_vec(),
                ttl: 300
            }]))
        );
    }

    #[tokio::test]
    async fn no_records_and_nxdomain_are_no_records() {
        for rcode in [0, 3] {
            let answer = answered(vec![Reply {
                rcode,
                authorities: vec![soa(900)],
                ..Reply::default()
            }])
            .await;
            assert_eq!(
                answer,
                Some(Answer::NoRecords {
                    negative_ttl: Some(900)
                }),
                "{rcode}"
            );
        }
    }

    // The records may come in the CNAME's own reply, or need another query.
    #[tokio::test]
    async fn a_cname_bounds_the_ttl_of_the_records_it_leads_to() {
        let cname = resource("example.com", TYPE_CNAME, 5, &wire("cdn.example.com"));
        let https = resource("cdn.example.com", TYPE_HTTPS, 300, RDATA);
        let together = vec![Reply {
            answers: vec![cname.clone(), https.clone()],
            ..Reply::default()
        }];
        let apart = vec![
            Reply {
                answers: vec![cname],
                ..Reply::default()
            },
            Reply {
                answers: vec![https],
                ..Reply::default()
            },
        ];
        for replies in [together, apart] {
            assert_eq!(
                answered(replies).await,
                Some(Answer::Records(vec![Record {
                    rdata: RDATA.to_vec(),
                    ttl: 5
                }]))
            );
        }
    }

    // hickory does not report the CNAME's TTL here.
    #[tokio::test]
    async fn a_cname_to_no_records_is_kept_no_longer_than_the_default() {
        for (minimum, kept) in [(900, 60), (30, 30)] {
            let answer = answered(vec![
                Reply {
                    answers: vec![resource(
                        "example.com",
                        TYPE_CNAME,
                        5,
                        &wire("cdn.example.com"),
                    )],
                    ..Reply::default()
                },
                Reply {
                    authorities: vec![soa(minimum)],
                    ..Reply::default()
                },
            ])
            .await;
            assert_eq!(
                answer,
                Some(Answer::NoRecords {
                    negative_ttl: Some(kept)
                })
            );
        }
    }

    #[tokio::test]
    async fn a_server_failure_is_no_answer() {
        let answer = answered(vec![Reply {
            rcode: 2,
            ..Reply::default()
        }])
        .await;
        assert_eq!(answer, None);
    }

    /// Set in the process that has a system configuration of the test's own.
    const CONFIGURED: &str = "EURIPOS_TEST_RESOLV_CONF";

    /// The system's configuration names a server by its address alone, on port
    /// 53, so the test runs again in a process with a network and a
    /// `/etc/resolv.conf` of its own, as root there, and asks a name server on
    /// that network's loopback.
    ///
    /// Skips where unprivileged namespaces are not permitted, except in CI,
    /// as the tests in `namespace_tests` do.
    #[test]
    fn the_system_configuration_is_queried_without_panicking() {
        const NAME: &str =
            "platform::linux::dns::tests::the_system_configuration_is_queried_without_panicking";
        /// Gives the process its configuration, in a file system of its own.
        const CONFIGURE: &str = "ip link set lo up && mount -t tmpfs tmpfs /mnt \
            && echo nameserver 127.0.0.1 > /mnt/resolv.conf \
            && mount --bind /mnt/resolv.conf /etc/resolv.conf";
        if std::env::var_os(CONFIGURED).is_some() {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(asks_the_configured_server());
            return;
        }
        let configured = |then: &str| {
            let mut command = Command::new("unshare");
            command
                .args(["--user", "--map-root-user", "--net", "--mount", "--"])
                .args(["sh", "-c", &format!("{CONFIGURE} && {then}"), "sh"]);
            command
        };
        let probe = configured("true").output();
        if !probe.as_ref().is_ok_and(|output| output.status.success()) {
            assert!(
                std::env::var_os("CI").is_none(),
                "no namespaces in CI: {probe:?}"
            );
            // Not `eprintln!`, whose output the harness hides when a test
            // passes.
            let skipped = format!("{NAME}: skipped: no namespaces: {probe:?}\n");
            std::io::stderr().write_all(skipped.as_bytes()).unwrap();
            return;
        }
        let output = configured("exec \"$@\"")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME])
            .env(CONFIGURED, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{output:?}"
        );
    }

    async fn asks_the_configured_server() {
        let https = resource("example.com", TYPE_HTTPS, 300, RDATA);
        let reply = Reply {
            answers: vec![https],
            ..Reply::default()
        };
        let (_, _, server) = server(53, vec![reply]).await;
        let answer = tokio::time::timeout(
            Duration::from_secs(30),
            super::query_https(None, "example.com"),
        )
        .await
        .expect("the query is bounded by the resolver's own timeouts");
        assert_eq!(
            answer,
            Some(Answer::Records(vec![Record {
                rdata: RDATA.to_vec(),
                ttl: 300
            }]))
        );
        server.await.unwrap();
    }
}
