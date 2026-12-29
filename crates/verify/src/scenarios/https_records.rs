//! What the system's resolver answers for HTTPS records
//! (docs/design/https-svcb.md, "Device check").

use std::time::{Duration, Instant};

use euripos::__verify::{HttpsAnswer, https_answer};
use euripos::Client;

use crate::check::{BOUND, Context, Stop, Verdict, describe, facts, failed, get, passed, skipped};
use crate::report::millis;

/// The longest an answer that there are no records may take. A resolver that
/// waits for one to appear instead ends with its own timeout, seconds later.
const PROMPT: Duration = Duration::from_secs(1);

/// The system gives an app the HTTPS records of a host that has them.
pub(crate) async fn returned(context: &Context<'_>) -> Verdict {
    let Some(host) = context.settings.records_host.as_deref() else {
        return skipped("needs the `records_host` setting");
    };
    let (answer, taken) = ask(host).await;
    judge_returned(host, answer, taken, Box::pin(reach(host))).await
}

/// The system says at once that a host has no HTTPS records.
pub(crate) async fn absent(context: &Context<'_>) -> Verdict {
    let Some(host) = context.settings.recordless_host.as_deref() else {
        return skipped("needs the `recordless_host` setting");
    };
    let (answer, taken) = ask(host).await;
    judge_absent(host, answer, taken, Box::pin(reach(host))).await
}

/// What the system answers for `host`, and how long it took.
async fn ask(host: &str) -> (HttpsAnswer, Duration) {
    let network = facts().network();
    let start = Instant::now();
    let answer = https_answer(network, host).await;
    (answer, start.elapsed())
}

/// Whether the device's network reaches `host` itself. Any status will do,
/// and only the host has its certificate, so a captive portal does not pass
/// for it. A proxy is left out: it resolves names for itself.
async fn reach(host: &str) -> Result<(), String> {
    let client = Client::builder().no_proxy().total_timeout(BOUND).build();
    match get(&client, &format!("https://{host}/")).await {
        Ok(_) => Ok(()),
        Err(error) => Err(describe(&error)),
    }
}

/// The verdict on `answer` for a host that has records. `reach` runs only
/// where the network may be to blame for it.
async fn judge_returned(
    host: &str,
    answer: HttpsAnswer,
    taken: Duration,
    reach: impl Future<Output = Result<(), String>>,
) -> Verdict {
    let ms = millis(taken);
    match answer {
        HttpsAnswer::Http3 => {
            Ok(passed(format!("records with h3 for {host}")).timing("answer", taken))
        }
        HttpsAnswer::WithoutHttp3 => failed(format!(
            "records without h3 for {host}, after {ms} ms: the system returns records, but not \
             the ones the host is said to have"
        )),
        HttpsAnswer::NoRecords => {
            online(host, "no records", taken, reach).await?;
            failed(format!(
                "withheld: the system answered that {host} has no records, after {ms} ms, on a \
                 network that reaches it"
            ))
        }
        _ => no_answer(host, taken, reach).await,
    }
}

/// The verdict on `answer` for a host that has no records.
async fn judge_absent(
    host: &str,
    answer: HttpsAnswer,
    taken: Duration,
    reach: impl Future<Output = Result<(), String>>,
) -> Verdict {
    let ms = millis(taken);
    match answer {
        HttpsAnswer::NoRecords => {
            // Without a network the system may say so at once, of any name.
            online(host, "no records", taken, reach).await?;
            if taken > PROMPT {
                return failed(format!(
                    "no records for {host}, but only after {ms} ms, over {} ms",
                    millis(PROMPT)
                ));
            }
            Ok(passed(format!("no records for {host}")).timing("answer", taken))
        }
        HttpsAnswer::Http3 | HttpsAnswer::WithoutHttp3 => skipped(format!(
            "{host} has records, so it does not show how their absence is answered"
        )),
        _ => no_answer(host, taken, reach).await,
    }
}

/// The verdict where the system gave no answer.
async fn no_answer(
    host: &str,
    taken: Duration,
    reach: impl Future<Output = Result<(), String>>,
) -> Verdict {
    online(host, "no answer", taken, reach).await?;
    failed(format!(
        "no answer for {host} after {} ms, on a network that reaches it",
        millis(taken)
    ))
}

/// Skips the check where the network does not reach `host`, which says
/// nothing of the system.
async fn online(
    host: &str,
    answer: &str,
    taken: Duration,
    reach: impl Future<Output = Result<(), String>>,
) -> Result<(), Stop> {
    match reach.await {
        Ok(()) => Ok(()),
        Err(error) => skipped(format!(
            "no internet: the device's network does not reach {host} ({error}), so its answer, \
             {answer} after {} ms, says nothing of the system",
            millis(taken)
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::future::{Ready, ready};
    use std::time::Duration;

    use euripos::__verify::HttpsAnswer;

    use super::{PROMPT, judge_absent, judge_returned};
    use crate::check::{Stop, Verdict};

    const FAST: Duration = Duration::from_millis(20);

    /// `passed`, `failed` or `skipped`, and why.
    fn told(verdict: Verdict) -> (&'static str, String) {
        match verdict {
            Ok(passed) => ("passed", format!("{passed:?}")),
            Err(Stop::Failed(why)) => ("failed", why),
            Err(Stop::Skipped(why)) => ("skipped", why),
        }
    }

    fn online() -> Ready<Result<(), String>> {
        ready(Ok(()))
    }

    fn offline() -> Ready<Result<(), String>> {
        ready(Err("unreachable".into()))
    }

    #[tokio::test]
    async fn each_answer_for_a_host_with_records_is_told_apart() {
        for (answer, outcome, says) in [
            (HttpsAnswer::Http3, "passed", "records with h3"),
            (HttpsAnswer::WithoutHttp3, "failed", "records without h3"),
            (HttpsAnswer::NoRecords, "failed", "withheld"),
            (HttpsAnswer::NoAnswer, "failed", "no answer"),
        ] {
            let (got, why) = told(judge_returned("a.example", answer, FAST, online()).await);
            assert_eq!(got, outcome, "{answer:?}: {why}");
            assert!(why.contains(says), "{answer:?}: {why}");
        }
    }

    #[tokio::test]
    async fn no_records_must_be_answered_promptly() {
        let slow = PROMPT + Duration::from_millis(1);
        for (answer, taken, outcome, says) in [
            (HttpsAnswer::NoRecords, PROMPT, "passed", "\"answer\": 1000"),
            (HttpsAnswer::NoRecords, slow, "failed", "1001 ms"),
            (HttpsAnswer::NoAnswer, slow, "failed", "no answer"),
            (HttpsAnswer::Http3, FAST, "skipped", "has records"),
            (HttpsAnswer::WithoutHttp3, FAST, "skipped", "has records"),
        ] {
            let (got, why) = told(judge_absent("a.example", answer, taken, online()).await);
            assert_eq!(got, outcome, "{answer:?}: {why}");
            assert!(why.contains(says), "{answer:?}: {why}");
        }
    }

    #[tokio::test]
    async fn a_network_without_internet_is_not_the_systems_failure() {
        for answer in [HttpsAnswer::NoRecords, HttpsAnswer::NoAnswer] {
            for verdict in [
                judge_returned("a.example", answer, FAST, offline()).await,
                judge_absent("a.example", answer, FAST, offline()).await,
            ] {
                let (got, why) = told(verdict);
                assert_eq!(got, "skipped", "{answer:?}: {why}");
                assert!(why.contains("no internet"), "{answer:?}: {why}");
            }
        }
    }
}
