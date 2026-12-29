//! The device verification suite: what euripos does on a real device and
//! network, as scenarios written once and run by an Android app, an Apple app
//! and a command-line runner. It uses only euripos's public API, except for
//! what the system's resolver answered, which that API does not show.
//!
//! See docs/design/verify.md.

mod check;
mod device;
mod ffi;
#[cfg(target_os = "android")]
mod jni;
mod lifecycle;
mod origin;
mod report;
mod scenarios;
mod server;
mod settings;

pub use ffi::{euripos_verify_free, euripos_verify_lifecycle, euripos_verify_run};
pub use origin::serve_origin;
pub use report::{CheckReport, Outcome, Report};
pub use settings::Settings;

use check::Context;

/// The name that runs every scenario.
pub const ALL: &str = "all";

/// The scenarios' names, in the order [`ALL`] runs them.
#[must_use]
pub fn scenario_names() -> Vec<&'static str> {
    let mut names: Vec<_> = scenarios::CHECKS
        .iter()
        .map(|check| check.scenario)
        .collect();
    names.dedup();
    names
}

/// Runs `scenario`, or every scenario for [`ALL`], and reports each check.
///
/// `announce` is given each instruction for the person or driver at the
/// device, on the calling thread; the suite then waits for its effect. It
/// must return promptly, without waiting for the person to act or to dismiss
/// a dialog: a call that blocks for seconds can pass for a suspend. Without
/// it, each check that needs someone is skipped.
///
/// Blocks until the scenario ends. A run that cannot start (an unknown
/// scenario, invalid settings, a call from inside a tokio runtime) is a
/// failed report that says why.
#[must_use]
pub fn run(scenario: &str, settings: &Settings, announce: Option<&dyn Fn(&str)>) -> Report {
    run_with(scenario, settings, announce, None)
}

/// [`run`], for an Android app that has yet to give euripos its `Context`.
fn run_with(
    scenario: &str,
    settings: &Settings,
    announce: Option<&dyn Fn(&str)>,
    hand_over: Option<&dyn Fn() -> Result<(), String>>,
) -> Report {
    let mut report = Report::new(scenario, settings);
    let context = Context {
        settings,
        announce,
        hand_over,
    };
    if let Err(error) = run_checks(scenario, &context, &mut report) {
        report.reject(error);
    }
    report
}

/// [`run_with`], with the settings as a JSON object and the report as JSON.
fn run_json(
    scenario: &str,
    settings: &str,
    announce: Option<&dyn Fn(&str)>,
    hand_over: Option<&dyn Fn() -> Result<(), String>>,
) -> String {
    let report = match serde_json::from_str(settings) {
        Ok(settings) => run_with(scenario, &settings, announce, hand_over),
        Err(error) => {
            let mut report = Report::new(scenario, &Settings::default());
            report.reject(format!("invalid settings: {error}"));
            report
        }
    };
    report.to_json()
}

fn run_checks(scenario: &str, context: &Context<'_>, report: &mut Report) -> Result<(), String> {
    let settings = context.settings;
    let checks: Vec<_> = scenarios::CHECKS
        .iter()
        .filter(|check| scenario == ALL || check.scenario == scenario)
        .collect();
    if checks.is_empty() {
        return Err(format!("unknown scenario `{scenario}`"));
    }
    settings.validate()?;
    if let Some(broken) = &settings.break_check
        && !checks.iter().any(|check| check.name == broken)
    {
        return Err(format!("no check `{broken}` to break in `{scenario}`"));
    }
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err("called from inside a tokio runtime".into());
    }
    // One thread, the caller's: `announce` may belong to it.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("no runtime: {error}"))?;
    runtime.block_on(async {
        for check in checks {
            report.push(check.run(context).await);
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    use super::{ALL, Outcome, Settings, run, run_json, scenario_names, scenarios, server};

    #[test]
    fn check_names_are_unique_and_scenarios_contiguous() {
        let names: BTreeSet<_> = scenarios::CHECKS.iter().map(|check| check.name).collect();
        assert_eq!(names.len(), scenarios::CHECKS.len());
        let scenarios: BTreeSet<_> = scenario_names().into_iter().collect();
        assert_eq!(scenarios.len(), scenario_names().len());
        // It may leave the device on a proxy that is gone.
        assert_eq!(scenario_names().last(), Some(&"proxy"));
    }

    /// With nobody at the device and no origin, on the host's real network.
    #[test]
    fn every_scenario_completes_unattended() {
        let report = run(ALL, &Settings::default(), None);
        assert_eq!(report.outcome, Outcome::Passed, "{}", report.to_json());
        assert_eq!(report.checks.len(), scenarios::CHECKS.len());
        for check in &report.checks {
            assert!(!check.detail.is_empty(), "{check:?}");
        }
        // These need nothing of the device.
        for name in [
            "closed-while-idle",
            "reset-while-idle",
            "reset-mid-request",
            "stalled-response",
            "proxy-credentials",
        ] {
            let check = report.checks.iter().find(|check| check.name == name);
            assert_eq!(
                check.map(|check| check.outcome),
                Some(Outcome::Passed),
                "{check:?}"
            );
        }
    }

    #[test]
    fn a_broken_check_fails_the_report() {
        let settings = Settings {
            break_check: Some("closed-while-idle".into()),
            ..Settings::default()
        };
        let report = run("stale-connection", &settings, None);
        assert_eq!(report.outcome, Outcome::Failed);
        let failed: Vec<_> = report
            .checks
            .iter()
            .filter(|check| check.outcome == Outcome::Failed)
            .map(|check| check.name)
            .collect();
        assert_eq!(failed, ["closed-while-idle"]);
    }

    #[test]
    fn a_scenario_that_checks_nothing_is_skipped_not_passed() {
        let report = run("https-records", &Settings::default(), None);
        assert_eq!(report.outcome, Outcome::Skipped, "{}", report.to_json());
    }

    #[test]
    fn a_run_that_cannot_start_fails_and_says_why() {
        for (scenario, settings, reason) in [
            ("nonesuch", "{}", "unknown scenario"),
            ("facts", "{", "invalid settings"),
            ("facts", r#"{"orgin":"http://a/"}"#, "invalid settings"),
            ("facts", r#"{"origin":"ftp://a/"}"#, "origin"),
            ("facts", r#"{"expect":{"weather":"Fine"}}"#, "weather"),
            ("facts", r#"{"break":"closed-while-idle"}"#, "to break"),
            ("facts", r#"{"records_host":"https://a/"}"#, "records_host"),
            (
                "facts",
                r#"{"recordless_host":"192.0.2.1"}"#,
                "recordless_host",
            ),
        ] {
            let report = run_json(scenario, settings, None, None);
            let report: serde_json::Value = serde_json::from_str(&report).expect("a report");
            assert_eq!(report["outcome"], "failed", "{report}");
            let error = report["error"].as_str().expect("an error");
            assert!(error.contains(reason), "{error}");
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let report = runtime.block_on(async { run(ALL, &Settings::default(), None) });
        assert_eq!(report.outcome, Outcome::Failed);
    }

    #[test]
    fn a_fact_that_differs_from_the_expected_one_fails() {
        let mut settings = Settings::default();
        settings.expect.insert("metering".into(), "Free".into());
        let report = run("facts", &settings, None);
        assert_eq!(report.outcome, Outcome::Failed, "{}", report.to_json());
        let report = run("metering", &settings, None);
        assert_eq!(report.outcome, Outcome::Failed, "{}", report.to_json());
    }

    /// Someone is told what to do, does not do it, and the check fails.
    #[test]
    fn an_instruction_nobody_follows_fails_its_check() {
        let settings = Settings {
            origin: Some(server::serve_ok()),
            step_timeout_secs: 0,
            ..Settings::default()
        };
        let told = RefCell::new(Vec::new());
        let announce = |instruction: &str| told.borrow_mut().push(instruction.to_owned());
        let report = run("suspend-resume", &settings, Some(&announce));
        assert_eq!(report.outcome, Outcome::Failed, "{}", report.to_json());
        let told = told.into_inner();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("Suspend"), "{told:?}");
    }

    /// A process frozen before the call that gives the instruction returns.
    ///
    /// The sleep is an exception to CONTRIBUTING.md, "Tests": the absence is
    /// the input, so it must last as long as counts as a suspend.
    #[test]
    fn a_suspend_right_after_the_instruction_is_seen() {
        let settings = Settings {
            step_timeout_secs: 0,
            ..Settings::default()
        };
        let announce = |_: &str| std::thread::sleep(std::time::Duration::from_secs(5));
        let report = run("suspend-resume", &settings, Some(&announce));
        // iOS skips the check without an origin.
        if std::env::consts::OS != "ios" {
            assert_eq!(report.outcome, Outcome::Passed, "{}", report.to_json());
        }
    }
}
