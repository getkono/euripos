//! The object a program prints: the fields of docs/baseline.md, "Baseline
//! program".

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};

use crate::args::{Args, Workload};

/// The lockfile this program is built from, which holds the versions of the
/// clients: neither exports its own.
const LOCKFILE: &str = include_str!("../../../Cargo.lock");

/// What one request did.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// Milliseconds from sending to the response head, if it arrived.
    pub(crate) head_ms: Option<f64>,
    /// Milliseconds from sending to the end of the body, if it ended.
    pub(crate) complete_ms: Option<f64>,
    pub(crate) status: Option<u16>,
    pub(crate) received: u64,
    /// The error's kind, if the request failed.
    pub(crate) error: Option<&'static str>,
}

pub(crate) fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// The version `lockfile` holds of `package`, or `None` when it holds none or
/// more than one.
fn locked_version<'a>(lockfile: &'a str, package: &str) -> Option<&'a str> {
    let name = format!("name = \"{package}\"");
    let mut lines = lockfile.lines();
    let mut version = None;
    while lines.any(|line| line == name) {
        let found = lines
            .next()?
            .strip_prefix("version = \"")?
            .strip_suffix('"')?;
        if version.replace(found).is_some() {
            return None;
        }
    }
    version
}

/// The nearest-rank percentiles of `samples`, or `null` when there are none.
fn percentiles(mut samples: Vec<f64>) -> Value {
    if samples.is_empty() {
        return Value::Null;
    }
    samples.sort_by(f64::total_cmp);
    let rank = |p: f64| {
        // Nearest rank: the smallest sample at or above `p` of them.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "a rank within a sample count far below 2^52"
        )]
        let index = ((p * samples.len() as f64).ceil() as usize).clamp(1, samples.len()) - 1;
        samples[index]
    };
    json!({
        "p50": rank(0.50),
        "p90": rank(0.90),
        "p99": rank(0.99),
        "max": samples[samples.len() - 1],
    })
}

pub(crate) fn report(package: &str, args: &Args, outcomes: &[Outcome], elapsed: Duration) -> Value {
    let mut errors = BTreeMap::<&str, usize>::new();
    let mut statuses = BTreeMap::<String, usize>::new();
    for outcome in outcomes {
        if let Some(error) = outcome.error {
            *errors.entry(error).or_default() += 1;
        }
        if let Some(status) = outcome.status {
            *statuses.entry(status.to_string()).or_default() += 1;
        }
    }
    let sent = if args.workload == Workload::Upload {
        args.upload_bytes * outcomes.len()
    } else {
        0
    };
    json!({
        "client": package,
        "version": locked_version(LOCKFILE, package),
        "workload": args.workload.name(),
        "url": args.url.to_string(),
        "requests": args.requests,
        "concurrency": args.concurrency,
        "completed": outcomes.iter().filter(|outcome| outcome.complete_ms.is_some()).count(),
        "failed": outcomes.iter().filter(|outcome| outcome.error.is_some()).count(),
        "errors": errors,
        "statuses": statuses,
        "bytes_sent": sent,
        "bytes_received": outcomes.iter().map(|outcome| outcome.received).sum::<u64>(),
        "elapsed_ms": millis(elapsed),
        "head_ms": percentiles(outcomes.iter().filter_map(|outcome| outcome.head_ms).collect()),
        "complete_ms": percentiles(outcomes.iter().filter_map(|outcome| outcome.complete_ms).collect()),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{locked_version, percentiles};

    #[test]
    fn percentiles_are_nearest_rank() {
        let samples = (1..=100).rev().map(f64::from).collect();
        assert_eq!(
            percentiles(samples),
            json!({"p50": 50.0, "p90": 90.0, "p99": 99.0, "max": 100.0})
        );
        assert_eq!(
            percentiles(vec![2.0, 1.0, 3.0]),
            json!({"p50": 2.0, "p90": 3.0, "p99": 3.0, "max": 3.0})
        );
        assert_eq!(percentiles(Vec::new()), Value::Null);
    }

    #[test]
    fn a_version_is_the_only_one_locked() {
        let lockfile = "[[package]]\nname = \"a\"\nversion = \"1.2.3\"\n\n\
            [[package]]\nname = \"b\"\nversion = \"1.0.0\"\n\n\
            [[package]]\nname = \"b\"\nversion = \"2.0.0\"\n";
        assert_eq!(locked_version(lockfile, "a"), Some("1.2.3"));
        assert_eq!(locked_version(lockfile, "b"), None, "two versions");
        assert_eq!(locked_version(lockfile, "c"), None);
    }
}
