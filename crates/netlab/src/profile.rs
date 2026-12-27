//! The fixed netem profiles, and the protocols and workloads run on each
//! (docs/design/netlab.md, "Fixed profiles and workloads").

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// A path, the same in both directions except for its rate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Profile {
    pub(crate) name: String,
    pub(crate) rtt_ms: u32,
    /// The longest a packet is held for its delivery slot, per direction.
    pub(crate) jitter_ms: u32,
    /// Random loss in each direction, in hundredths of a percent.
    pub(crate) loss_bp: u32,
    pub(crate) down_kbit: u32,
    pub(crate) up_kbit: u32,
    /// Requests per run of the bulk workloads, so a run on a fast path is
    /// long enough to time and one on a slow path ends.
    pub(crate) bulk_requests: u32,
}

/// Every profile, fastest first.
pub(crate) fn profiles() -> Vec<Profile> {
    [
        // name, rtt, jitter, loss, down, up, bulk requests
        ("lan", 1, 0, 0, 1_000_000, 1_000_000, 50),
        ("broadband", 20, 0, 0, 100_000, 20_000, 10),
        ("wifi", 30, 4, 50, 50_000, 20_000, 5),
        ("lte", 60, 10, 10, 20_000, 8_000, 5),
        ("weak-cellular", 200, 30, 200, 1_500, 750, 2),
    ]
    .map(
        |(name, rtt_ms, jitter_ms, loss_bp, down_kbit, up_kbit, bulk_requests)| Profile {
            name: name.into(),
            rtt_ms,
            jitter_ms,
            loss_bp,
            down_kbit,
            up_kbit,
            bulk_requests,
        },
    )
    .into()
}

impl Profile {
    /// The `tc` arguments of the qdisc that delays, jitters and loses packets
    /// in one direction. Loss draws from `seed`.
    ///
    /// Jitter is netem's delivery slots, which release packets in order;
    /// `delay TIME JITTER` reorders them.
    pub(crate) fn netem(&self, seed: u64) -> String {
        let mut args = format!("limit 100000 delay {}us", self.rtt_ms * 500);
        if self.jitter_ms > 0 {
            args += &format!(" slot 1us {}ms", self.jitter_ms);
        }
        if self.loss_bp > 0 {
            args += &format!(" loss {}.{:02}%", self.loss_bp / 100, self.loss_bp % 100);
        }
        args + &format!(" seed {seed}")
    }

    /// The `tc` arguments of the qdisc that limits the rate in one direction,
    /// with a buffer of 100 ms at that rate.
    pub(crate) fn tbf(kbit: u32) -> String {
        format!(
            "rate {kbit}kbit burst {} limit {}",
            (kbit / 8).max(5_000),
            kbit * 100 / 8
        )
    }
}

/// The HTTP version of a cell. The origin decides it: there is one origin per
/// protocol, and a client that offers both versions picks this one there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Protocol {
    #[serde(rename = "h2")]
    Http2,
    #[serde(rename = "http/1.1")]
    Http1,
}

impl Protocol {
    pub(crate) const ALL: [Self; 2] = [Self::Http2, Self::Http1];

    /// Its ALPN name, which the option, the results file and the report use.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Http2 => "h2",
            Self::Http1 => "http/1.1",
        }
    }

    /// What this protocol's origin offers by ALPN, preferred first.
    pub(crate) fn offered(self) -> &'static [Self] {
        match self {
            Self::Http2 => &[Self::Http2, Self::Http1],
            Self::Http1 => &[Self::Http1],
        }
    }

    /// The port of this protocol's origin.
    pub(crate) fn port(self) -> u16 {
        match self {
            Self::Http2 => 8443,
            Self::Http1 => 8444,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Workload {
    Download,
    Small,
    Upload,
    LongPoll,
}

const DOWNLOAD_BYTES: u32 = 1 << 20;
const UPLOAD_BYTES: u32 = 1 << 18;
const SMALL_BYTES: u32 = 4096;
const SMALL_REQUESTS: u32 = 100;
const SMALL_CONCURRENCY: u32 = 8;
const LONG_POLLS: u32 = 2;
const LONG_POLL_MS: u32 = 1000;

impl Workload {
    pub(crate) const ALL: [Self; 4] = [Self::Download, Self::Small, Self::Upload, Self::LongPoll];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Small => "small",
            Self::Upload => "upload",
            Self::LongPoll => "long-poll",
        }
    }

    /// The arguments of `examples/baseline.rs` for this workload.
    pub(crate) fn args(self, profile: &Profile, origin: &str) -> Vec<String> {
        let bulk = profile.bulk_requests;
        let line = match self {
            Self::Download => format!("download {origin}/bytes/{DOWNLOAD_BYTES} --requests {bulk}"),
            Self::Small => format!(
                "small {origin}/bytes/{SMALL_BYTES} --requests {SMALL_REQUESTS} \
                 --concurrency {SMALL_CONCURRENCY}"
            ),
            Self::Upload => {
                format!("upload {origin}/sink --requests {bulk} --upload-bytes {UPLOAD_BYTES}")
            }
            Self::LongPoll => {
                format!("download {origin}/late/{LONG_POLL_MS} --requests {LONG_POLLS}")
            }
        };
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// Roughly how long one run takes: the bytes at the path's rate, and its
    /// round trips. It sizes the stated duration and each run's time limit.
    pub(crate) fn expected(self, profile: &Profile) -> Duration {
        let rtt = f64::from(profile.rtt_ms + profile.jitter_ms) / 1000.0;
        let transfer = |requests: u32, bytes: u32, kbit: u32| {
            f64::from(requests) * f64::from(bytes) / f64::from(kbit) / 125.0
        };
        let bulk = profile.bulk_requests;
        let seconds = match self {
            Self::Download => {
                transfer(bulk, DOWNLOAD_BYTES, profile.down_kbit) + f64::from(bulk + 6) * rtt
            }
            Self::Small => {
                transfer(SMALL_REQUESTS, SMALL_BYTES, profile.down_kbit)
                    + f64::from(SMALL_REQUESTS / SMALL_CONCURRENCY + 3) * rtt
            }
            Self::Upload => {
                transfer(bulk, UPLOAD_BYTES, profile.up_kbit) + f64::from(bulk + 6) * rtt
            }
            Self::LongPoll => {
                f64::from(LONG_POLLS) * (f64::from(LONG_POLL_MS) / 1000.0 + rtt) + 3.0 * rtt
            }
        };
        Duration::from_secs_f64(seconds)
    }
}

#[cfg(test)]
mod tests {
    use super::{Profile, Protocol, Workload, profiles};

    #[test]
    fn delay_and_jitter_never_share_a_qdisc_with_the_rate() {
        for profile in profiles() {
            assert!(!profile.netem(1).contains("rate"));
            assert!(!Profile::tbf(profile.down_kbit).contains("delay"));
        }
    }

    #[test]
    fn a_profile_becomes_tc_arguments() {
        let lossy = &profiles()[2];
        assert_eq!(
            lossy.netem(3),
            "limit 100000 delay 15000us slot 1us 4ms loss 0.50% seed 3"
        );
        assert_eq!(profiles()[0].netem(3), "limit 100000 delay 500us seed 3");
        assert_eq!(
            Profile::tbf(20_000),
            "rate 20000kbit burst 5000 limit 250000"
        );
        assert_eq!(Profile::tbf(750), "rate 750kbit burst 5000 limit 9375");
    }

    #[test]
    fn a_protocol_is_recorded_by_its_name_and_has_its_own_origin() {
        for protocol in Protocol::ALL {
            let recorded = serde_json::to_value(protocol).expect("serialize");
            assert_eq!(recorded, protocol.name());
        }
        assert_ne!(Protocol::Http2.port(), Protocol::Http1.port());
    }

    #[test]
    fn workloads_are_the_baseline_programs() {
        let lte = &profiles()[3];
        assert_eq!(
            Workload::LongPoll.args(lte, "https://h").join(" "),
            "download https://h/late/1000 --requests 2"
        );
        assert_eq!(
            Workload::Upload.args(lte, "https://h").join(" "),
            "upload https://h/sink --requests 5 --upload-bytes 262144"
        );
        // 5 MiB at 20 Mbit/s is 2.1 s, before its round trips.
        let expected = Workload::Download.expected(lte).as_secs_f64();
        assert!((2.1..3.5).contains(&expected), "{expected}");
    }
}
