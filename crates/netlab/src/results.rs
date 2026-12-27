//! The results file and the comparison of two of its sides
//! (docs/design/netlab.md, "Results file").

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Result;
use crate::profile::{Profile, Protocol};
use crate::revision::Source;
use crate::stats::{Difference, Kind, Verdict, compare};

/// The version of the file's format; a file of another version is refused.
const FORMAT: u32 = 3;

/// The side the control and the candidate are compared with.
pub(crate) const BASELINE: &str = "a";
/// The baseline's revision measured a second time: the A/A check.
pub(crate) const CONTROL: &str = "control";
/// The revision under test. Each reference client has a side of its own name,
/// which this one is compared with.
pub(crate) const CANDIDATE: &str = "b";

/// The client one side runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Side {
    /// The client as its program names it, for example `reqwest`.
    pub(crate) client: String,
    pub(crate) version: String,
    #[serde(flatten)]
    pub(crate) source: Source,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Results {
    pub(crate) format: u32,
    /// Seconds since the Unix epoch.
    pub(crate) started_at: u64,
    /// Whether the batch may be cited as evidence, and if not, why.
    pub(crate) citable: bool,
    pub(crate) not_citable_because: Vec<String>,
    /// Facts a reader should know that do not disqualify the batch.
    pub(crate) notes: Vec<String>,
    /// The controlled variables, the same for every side.
    pub(crate) environment: BTreeMap<String, Value>,
    pub(crate) sides: BTreeMap<String, Side>,
    pub(crate) cells: Vec<Cell>,
    /// [`CONTROL`] and [`CANDIDATE`] against [`BASELINE`], and [`CANDIDATE`]
    /// against each reference client.
    pub(crate) comparisons: Vec<Comparison>,
}

/// One path, protocol and workload, and its runs on every side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Cell {
    pub(crate) profile: Profile,
    pub(crate) protocol: Protocol,
    pub(crate) workload: String,
    /// The client's arguments.
    pub(crate) args: Vec<String>,
    pub(crate) runs: BTreeMap<String, Vec<Run>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Run {
    /// The object the client printed (docs/baseline.md, "Baseline program").
    pub(crate) client: Value,
    pub(crate) wire_bytes_sent: u64,
    pub(crate) wire_bytes_received: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Comparison {
    /// The side compared with.
    pub(crate) baseline: String,
    pub(crate) candidate: String,
    pub(crate) metrics: Vec<MetricDifference>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MetricDifference {
    pub(crate) profile: String,
    pub(crate) protocol: Protocol,
    pub(crate) workload: String,
    pub(crate) metric: String,
    /// Absent when a run of either side did not measure the metric, as when
    /// no request of it completed.
    pub(crate) result: Option<Difference>,
}

impl Results {
    pub(crate) fn new(
        started_at: u64,
        environment: BTreeMap<String, Value>,
        sides: BTreeMap<String, Side>,
    ) -> Self {
        Self {
            format: FORMAT,
            started_at,
            citable: false,
            not_citable_because: Vec::new(),
            notes: Vec::new(),
            environment,
            sides,
            cells: Vec::new(),
            comparisons: Vec::new(),
        }
    }

    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let value: Value = serde_json::from_str(&text)?;
        if value["format"] != FORMAT {
            return Err(format!(
                "{}: format {} is not {FORMAT}",
                path.display(),
                value["format"]
            )
            .into());
        }
        Ok(serde_json::from_value(value)?)
    }

    /// Makes the batch not citable where a controlled variable is no longer
    /// what it was when the batch started.
    pub(crate) fn discard_if_changed(&mut self, after: &BTreeMap<String, Value>) {
        for (name, before) in &self.environment {
            if after.get(name) != Some(before) {
                self.not_citable_because
                    .push(format!("{name} changed during the batch"));
            }
        }
    }

    /// Compares the control and the candidate with the baseline, and the
    /// candidate with every reference, and settles whether the batch is citable. A control that differs from the baseline is the
    /// same client measured twice, so the batch cannot tell a change from
    /// noise.
    pub(crate) fn finish(&mut self) -> Result<()> {
        for side in self.sides.keys().filter(|side| *side != BASELINE) {
            let (baseline, candidate) = if [CONTROL, CANDIDATE].contains(&side.as_str()) {
                (BASELINE, side.as_str())
            } else {
                (side.as_str(), CANDIDATE)
            };
            let comparison = compare_sides((self, baseline), (self, candidate))?;
            if side == CONTROL {
                for metric in comparison.metrics.iter().filter(|metric| metric.differs()) {
                    self.not_citable_because.push(format!(
                        "A/A: {} differs on {} {} {}",
                        metric.metric,
                        metric.profile,
                        metric.protocol.name(),
                        metric.workload
                    ));
                }
            }
            self.comparisons.push(comparison);
        }
        self.citable = self.not_citable_because.is_empty();
        Ok(())
    }

    /// The Markdown an issue cites.
    pub(crate) fn report(&self) -> String {
        let mut text = verdict_line(self.citable, &self.not_citable_because);
        for note in &self.notes {
            let _ = writeln!(text, "Note: {note}.");
        }
        for comparison in &self.comparisons {
            let _ = write!(
                text,
                "\n{}",
                comparison.report(
                    &self.sides[&comparison.baseline],
                    &self.sides[&comparison.candidate]
                )
            );
        }
        text
    }
}

/// States first whether what follows may be cited.
pub(crate) fn verdict_line(citable: bool, reasons: &[String]) -> String {
    if citable {
        return "Citable.\n".into();
    }
    let mut text = "NOT CITABLE:\n".to_owned();
    for reason in reasons {
        let _ = writeln!(text, "- {reason}");
    }
    text
}

impl MetricDifference {
    fn differs(&self) -> bool {
        self.result
            .as_ref()
            .is_some_and(|result| result.verdict != Verdict::NoDifference)
    }
}

impl Comparison {
    pub(crate) fn report(&self, baseline: &Side, candidate: &Side) -> String {
        let count = |verdict| {
            self.metrics
                .iter()
                .filter(|metric| {
                    metric
                        .result
                        .as_ref()
                        .is_some_and(|result| result.verdict == verdict)
                })
                .count()
        };
        let mut text = format!(
            "## {} {} at {} ({}) against {} {} at {} ({})\n\n{} wins, {} regressions, {} without a difference.\n",
            candidate.client,
            candidate.version,
            candidate.source.revision,
            self.candidate,
            baseline.client,
            baseline.version,
            baseline.source.revision,
            self.baseline,
            count(Verdict::Win),
            count(Verdict::Regression),
            count(Verdict::NoDifference),
        );
        let _ = writeln!(
            text,
            "Commits: {} against {}.",
            candidate.source.commit, baseline.source.commit
        );
        if baseline.source.cargo_lock_sha256 != candidate.source.cargo_lock_sha256 {
            text += "The two were built from different Cargo.lock files.\n";
        }
        text += "\n| Path | Protocol | Workload | Metric | Baseline | Candidate | Difference | 95% interval | Verdict |\n\
            |---|---|---|---|---|---|---|---|---|\n";
        for metric in &self.metrics {
            let _ = write!(
                text,
                "| {} | {} | {} | {} ",
                metric.profile,
                metric.protocol.name(),
                metric.workload,
                metric.metric
            );
            let _ = match &metric.result {
                Some(result) => writeln!(
                    text,
                    "| {:.3} | {:.3} | {:+.3} | [{:+.3}, {:+.3}] | {} |",
                    result.baseline_median,
                    result.candidate_median,
                    result.change,
                    result.interval[0],
                    result.interval[1],
                    match result.verdict {
                        Verdict::Win => "**win**",
                        Verdict::Regression => "**regression**",
                        Verdict::NoDifference => "no difference",
                    }
                ),
                None => writeln!(text, "| | | | | not measured |"),
            };
        }
        text
    }
}

/// The measured variables that are compared, and where a run holds each.
const METRICS: [(&str, Kind); 12] = [
    ("completion_rate", Kind::Rate),
    ("elapsed_ms", Kind::Cost),
    ("head_ms.p50", Kind::Cost),
    ("head_ms.p90", Kind::Cost),
    ("head_ms.p99", Kind::Cost),
    ("head_ms.max", Kind::Cost),
    ("complete_ms.p50", Kind::Cost),
    ("complete_ms.p90", Kind::Cost),
    ("complete_ms.p99", Kind::Cost),
    ("complete_ms.max", Kind::Cost),
    ("wire_bytes_sent", Kind::Cost),
    ("wire_bytes_received", Kind::Cost),
];

impl Run {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a run moves far fewer than 2^52 bytes"
    )]
    fn metric(&self, name: &str) -> Option<f64> {
        match name {
            "wire_bytes_sent" => Some(self.wire_bytes_sent as f64),
            "wire_bytes_received" => Some(self.wire_bytes_received as f64),
            "completion_rate" => {
                Some(self.client["completed"].as_f64()? / self.client["requests"].as_f64()?)
            }
            _ => {
                let pointer = format!("/{}", name.replace('.', "/"));
                self.client.pointer(&pointer)?.as_f64()
            }
        }
    }
}

/// Compares `candidate` with `baseline`, each a side of a results file. The
/// two may be of different files, whose environments must then be the same.
pub(crate) fn compare_sides(
    baseline: (&Results, &str),
    candidate: (&Results, &str),
) -> Result<Comparison> {
    let (environment, other) = (&baseline.0.environment, &candidate.0.environment);
    let differing: Vec<String> = environment
        .keys()
        .chain(other.keys().filter(|name| !environment.contains_key(*name)))
        .filter(|name| environment.get(*name) != other.get(*name))
        .map(|name| {
            let value = |side: &BTreeMap<String, Value>| {
                side.get(name).map_or("absent".into(), Value::to_string)
            };
            format!("{name}: {} against {}", value(environment), value(other))
        })
        .collect();
    if !differing.is_empty() {
        return Err(format!(
            "refused: the two sides differ in a controlled variable\n{}",
            differing.join("\n")
        )
        .into());
    }
    for (results, side) in [baseline, candidate] {
        if !results.sides.contains_key(side) {
            return Err(format!("the results have no side `{side}`").into());
        }
    }
    if baseline.0.cells.len() != candidate.0.cells.len() {
        return Err("refused: the two files cover different paths, protocols and workloads".into());
    }
    let mut metrics = Vec::new();
    for (cell, other) in baseline.0.cells.iter().zip(&candidate.0.cells) {
        if (&cell.profile, cell.protocol, &cell.workload, &cell.args)
            != (&other.profile, other.protocol, &other.workload, &other.args)
        {
            return Err(format!(
                "refused: the two sides ran different cells\n{} {} {}: {:?}\n{} {} {}: {:?}",
                cell.profile.name,
                cell.protocol.name(),
                cell.workload,
                cell.args,
                other.profile.name,
                other.protocol.name(),
                other.workload,
                other.args
            )
            .into());
        }
        for (metric, kind) in METRICS {
            let values = |cell: &Cell, side: &str| -> Option<Vec<f64>> {
                let runs = cell.runs.get(side).filter(|runs| !runs.is_empty())?;
                runs.iter().map(|run| run.metric(metric)).collect()
            };
            let result = values(cell, baseline.1)
                .zip(values(other, candidate.1))
                .map(|(baseline, candidate)| compare(kind, &baseline, &candidate));
            metrics.push(MetricDifference {
                profile: cell.profile.name.clone(),
                protocol: cell.protocol,
                workload: cell.workload.clone(),
                metric: metric.into(),
                result,
            });
        }
    }
    Ok(Comparison {
        baseline: baseline.1.into(),
        candidate: candidate.1.into(),
        metrics,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    use super::{BASELINE, CANDIDATE, CONTROL, Cell, Results, Run, Side, compare_sides};
    use crate::profile::{Protocol, profiles};
    use crate::revision::Source;
    use crate::stats::Verdict;

    fn run(elapsed: f64) -> Run {
        let quantiles = json!({"p50": elapsed, "p90": elapsed, "p99": elapsed, "max": elapsed});
        Run {
            client: json!({
                "requests": 4, "completed": 4, "elapsed_ms": elapsed,
                "head_ms": quantiles, "complete_ms": quantiles,
            }),
            wire_bytes_sent: 1000,
            wire_bytes_received: 2000,
        }
    }

    /// One cell whose sides take these times, in every run.
    fn results(times: &[(&str, f64)]) -> Results {
        let side = |name: &str| Side {
            client: "client-of".into(),
            version: name.into(),
            source: Source {
                revision: "HEAD".into(),
                commit: "c".into(),
                cargo_lock_sha256: "l".into(),
            },
        };
        let environment = BTreeMap::from([("kernel".to_owned(), json!("7.3"))]);
        let sides = times
            .iter()
            .map(|(name, _)| ((*name).to_owned(), side(name)))
            .collect();
        let mut results = Results::new(0, environment, sides);
        results.cells.push(Cell {
            profile: profiles().remove(0),
            protocol: Protocol::Http2,
            workload: "small".into(),
            args: vec!["small".into()],
            runs: times
                .iter()
                .map(|(name, time)| ((*name).to_owned(), vec![run(*time); 10]))
                .collect(),
        });
        results
    }

    #[test]
    fn a_batch_whose_control_agrees_is_citable() {
        let mut results = results(&[(BASELINE, 100.0), (CONTROL, 100.0), (CANDIDATE, 80.0)]);
        results.finish().expect("comparable");
        assert!(results.citable, "{:?}", results.not_citable_because);
        let report = results.report();
        assert!(report.starts_with("Citable."), "{report}");
        assert!(
            report.contains("| lan | h2 | small | elapsed_ms | 100.000 | 80.000 | -20.000 | [-20.000, -20.000] | **win** |"),
            "{report}"
        );
        assert!(
            report.contains("9 wins, 0 regressions, 3 without a difference."),
            "{report}"
        );
    }

    #[test]
    fn the_candidate_is_compared_with_each_reference() {
        let mut results = results(&[
            (BASELINE, 100.0),
            (CONTROL, 100.0),
            (CANDIDATE, 80.0),
            ("hyper-util", 50.0),
            ("reqwest", 90.0),
        ]);
        results.finish().expect("comparable");
        let compared: Vec<_> = results
            .comparisons
            .iter()
            .map(|comparison| {
                let elapsed = comparison
                    .metrics
                    .iter()
                    .find(|metric| metric.metric == "elapsed_ms")
                    .and_then(|metric| metric.result.as_ref())
                    .expect("measured");
                (
                    comparison.candidate.as_str(),
                    comparison.baseline.as_str(),
                    elapsed.verdict,
                )
            })
            .collect();
        assert_eq!(
            compared,
            [
                (CANDIDATE, BASELINE, Verdict::Win),
                (CONTROL, BASELINE, Verdict::NoDifference),
                (CANDIDATE, "hyper-util", Verdict::Regression),
                (CANDIDATE, "reqwest", Verdict::Win),
            ]
        );
        // Losing to a reference is a result, not a reason to discard the batch.
        assert!(results.citable, "{:?}", results.not_citable_because);
        let report = results.report();
        assert!(
            report.contains(
                "## client-of b at HEAD (b) against client-of reqwest at HEAD (reqwest)\n"
            ),
            "{report}"
        );
    }

    #[test]
    fn a_batch_whose_control_differs_is_not_citable() {
        let mut results = results(&[(BASELINE, 100.0), (CONTROL, 110.0)]);
        results.finish().expect("comparable");
        assert!(!results.citable);
        assert!(
            results
                .report()
                .starts_with("NOT CITABLE:\n- A/A: elapsed_ms differs on lan h2 small\n")
        );
    }

    #[test]
    fn a_batch_whose_environment_changed_is_not_citable() {
        let mut results = results(&[(BASELINE, 100.0), (CONTROL, 100.0)]);
        results.discard_if_changed(&results.environment.clone());
        assert_eq!(results.not_citable_because, Vec::<String>::new());
        results.discard_if_changed(&BTreeMap::from([("kernel".to_owned(), json!("7.4"))]));
        results.finish().expect("comparable");
        assert!(!results.citable);
        assert_eq!(
            results.not_citable_because,
            ["kernel changed during the batch"]
        );
    }

    #[test]
    fn a_different_controlled_variable_is_refused_by_name() {
        let ours = results(&[(BASELINE, 100.0)]);
        let mut theirs = results(&[(CANDIDATE, 90.0)]);
        assert!(compare_sides((&ours, BASELINE), (&theirs, CANDIDATE)).is_ok());
        theirs.environment.insert("kernel".into(), json!("7.4"));
        let error = compare_sides((&ours, BASELINE), (&theirs, CANDIDATE))
            .expect_err("refused")
            .to_string();
        assert!(error.contains("kernel: \"7.3\" against \"7.4\""), "{error}");
        let mut theirs = results(&[(CANDIDATE, 90.0)]);
        theirs.environment.insert("turbo".into(), json!(false));
        let error = compare_sides((&ours, BASELINE), (&theirs, CANDIDATE))
            .expect_err("refused")
            .to_string();
        assert!(error.contains("turbo: absent against false"), "{error}");
    }

    #[test]
    fn different_cells_or_sides_are_refused() {
        let ours = results(&[(BASELINE, 100.0)]);
        let mut theirs = results(&[(CANDIDATE, 90.0)]);
        assert!(compare_sides((&ours, BASELINE), (&theirs, CONTROL)).is_err());
        theirs.cells[0].profile.rtt_ms += 1;
        assert!(compare_sides((&ours, BASELINE), (&theirs, CANDIDATE)).is_err());
        theirs.cells.clear();
        assert!(compare_sides((&ours, BASELINE), (&theirs, CANDIDATE)).is_err());
    }

    #[test]
    fn cells_of_different_protocols_are_refused_by_name() {
        let ours = results(&[(BASELINE, 100.0)]);
        let mut theirs = results(&[(CANDIDATE, 90.0)]);
        theirs.cells[0].protocol = Protocol::Http1;
        let error = compare_sides((&ours, BASELINE), (&theirs, CANDIDATE))
            .expect_err("refused")
            .to_string();
        assert!(error.contains("lan h2 small"), "{error}");
        assert!(error.contains("lan http/1.1 small"), "{error}");
    }

    #[test]
    fn a_side_that_completed_nothing_loses_on_completion_only() {
        let mut results = results(&[(BASELINE, 100.0), (CANDIDATE, 100.0)]);
        for run in results.cells[0].runs.get_mut(CANDIDATE).expect("runs") {
            run.client["completed"] = json!(0);
            run.client["complete_ms"] = Value::Null;
        }
        results.finish().expect("comparable");
        let metrics = &results.comparisons[0].metrics;
        let verdict = |name: &str| {
            let metric = metrics
                .iter()
                .find(|metric| metric.metric == name)
                .expect(name);
            metric.result.as_ref().map(|result| result.verdict)
        };
        assert_eq!(verdict("completion_rate"), Some(Verdict::Regression));
        assert_eq!(verdict("complete_ms.p50"), None);
        assert!(results.report().contains("not measured"));
    }

    #[test]
    fn a_file_reads_back_and_another_format_is_refused() {
        let mut results = results(&[(BASELINE, 100.0), (CONTROL, 100.0)]);
        results.finish().expect("comparable");
        let path = std::env::temp_dir().join(format!("netlab-results-{}.json", std::process::id()));
        let mut value = serde_json::to_value(&results).expect("serialize");
        std::fs::write(&path, value.to_string()).expect("write");
        let read = Results::load(&path).expect("load");
        assert_eq!(read.report(), results.report());
        value["format"] = json!(2);
        std::fs::write(&path, value.to_string()).expect("write");
        let refused = Results::load(&path);
        std::fs::remove_file(&path).expect("remove");
        assert!(refused.is_err());
    }
}
