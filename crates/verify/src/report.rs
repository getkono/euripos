//! The report of a run.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::{Settings, device};

/// How a check, or a whole run, ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Outcome {
    /// It ran and held. A run passed when a check did and none failed.
    Passed,
    /// It ran and did not hold, or the run could not start.
    Failed,
    /// It could not run here. A run is skipped when every check was.
    Skipped,
}

/// One check's result.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct CheckReport {
    /// The scenario the check belongs to.
    pub scenario: &'static str,
    /// The check's name, unique across scenarios.
    pub name: &'static str,
    /// How it ended.
    pub outcome: Outcome,
    /// What was observed, why it failed, or why it was skipped.
    pub detail: String,
    /// How long it took in milliseconds, waiting for a person included.
    pub duration_ms: u64,
    /// What it measured, in milliseconds.
    pub timings_ms: BTreeMap<&'static str, u64>,
}

/// The report of one run.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Report {
    /// The operating system, as Rust's `target_os` names it.
    pub platform: &'static str,
    /// The operating system's version, `unknown` where nothing tells it.
    pub os_version: String,
    /// The device's model, `unknown` where nothing tells it.
    pub device: String,
    /// The processor architecture the suite was built for.
    pub arch: &'static str,
    /// The git revision the suite was built from, `unknown` when the build
    /// did not say.
    pub revision: &'static str,
    /// When the run started, in milliseconds since the Unix epoch.
    pub started_unix_ms: u64,
    /// The scenario asked for.
    pub scenario: String,
    /// How the run ended.
    pub outcome: Outcome,
    /// Why the run could not start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Every check, in the order they ran.
    pub checks: Vec<CheckReport>,
}

impl Report {
    pub(crate) fn new(scenario: &str, settings: &Settings) -> Self {
        let known = |value: Option<String>| value.unwrap_or_else(|| "unknown".into());
        Self {
            platform: std::env::consts::OS,
            os_version: known(settings.os_version.clone().or_else(device::os_version)),
            device: known(settings.device.clone().or_else(device::model)),
            arch: std::env::consts::ARCH,
            revision: option_env!("EURIPOS_VERIFY_REVISION").unwrap_or("unknown"),
            started_unix_ms: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, millis),
            scenario: scenario.into(),
            outcome: Outcome::Skipped,
            error: None,
            checks: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, check: CheckReport) {
        self.outcome = match (self.outcome, check.outcome) {
            (Outcome::Failed, _) | (_, Outcome::Failed) => Outcome::Failed,
            (Outcome::Passed, _) | (_, Outcome::Passed) => Outcome::Passed,
            (Outcome::Skipped, Outcome::Skipped) => Outcome::Skipped,
        };
        self.checks.push(check);
    }

    pub(crate) fn reject(&mut self, error: String) {
        self.outcome = Outcome::Failed;
        self.error = Some(error);
    }

    /// The report as JSON.
    ///
    /// # Panics
    ///
    /// Never: every field serializes.
    #[must_use]
    pub fn to_json(&self) -> String {
        // Strings, numbers and a map with string keys always serialize.
        serde_json::to_string_pretty(self).expect("a report serializes")
    }
}

/// `duration` in whole milliseconds.
pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
