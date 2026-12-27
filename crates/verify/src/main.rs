//! The command-line runner of the device verification suite
//! (docs/design/verify.md, "Runner").

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use euripos_verify::{ALL, Outcome, Settings, run, scenario_names};

const USAGE: &str = "\
usage: verify [SCENARIO] [OPTIONS]

Runs SCENARIO, or every scenario, prints the JSON report on stdout, and exits
with 1 when a check failed. A step that needs someone is printed on stderr, and
the runner waits for its effect.

  --unattended          skip every step that needs someone
  --origin URL          a server that every network the device joins reaches
  --proxy-port PORT     the loopback port the device's proxy is configured to
  --records-host HOST   a host with HTTPS records that offer h3
  --recordless-host HOST
                        a host with no HTTPS records
  --expect FACT=VALUE   a fact the device is known to have; may repeat
  --step-timeout SECS   how long to wait for a step (120)
  --break CHECK         fail CHECK although it passes, to test the report
  --out FILE            write the report to FILE as well
";

struct Arguments {
    scenario: String,
    settings: Settings,
    unattended: bool,
    out: Option<PathBuf>,
}

fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Arguments, String> {
    let mut parsed = Arguments {
        scenario: ALL.into(),
        settings: Settings::default(),
        unattended: false,
        out: None,
    };
    let mut scenario = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .ok_or_else(|| format!("{argument} needs a value"))
        };
        let settings = &mut parsed.settings;
        match argument.as_str() {
            "--unattended" => parsed.unattended = true,
            "--origin" => settings.origin = Some(value()?),
            "--proxy-port" => settings.proxy_port = Some(number(&argument, &value()?)?),
            "--records-host" => settings.records_host = Some(value()?),
            "--recordless-host" => settings.recordless_host = Some(value()?),
            "--expect" => {
                let expected = value()?;
                let (fact, value) = expected
                    .split_once('=')
                    .ok_or_else(|| format!("--expect {expected}: not FACT=VALUE"))?;
                settings.expect.insert(fact.into(), value.into());
            }
            "--step-timeout" => settings.step_timeout_secs = number(&argument, &value()?)?,
            "--break" => settings.break_check = Some(value()?),
            "--out" => parsed.out = Some(value()?.into()),
            name if !name.starts_with('-') && scenario.is_none() => scenario = Some(argument),
            _ => return Err(format!("unexpected argument `{argument}`")),
        }
    }
    if let Some(scenario) = scenario {
        parsed.scenario = scenario;
    }
    Ok(parsed)
}

fn number<T: std::str::FromStr>(option: &str, value: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{option} {value}: not a valid number"))
}

fn main() -> ExitCode {
    let arguments = match parse(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(error) => {
            let scenarios = scenario_names().join(", ");
            eprintln!("error: {error}\n\n{USAGE}\nscenarios: {scenarios}");
            return ExitCode::from(2);
        }
    };
    let announce = |instruction: &str| eprintln!("ACTION: {instruction}. Waiting...");
    let report = run(
        &arguments.scenario,
        &arguments.settings,
        (!arguments.unattended).then_some(&announce as &dyn Fn(&str)),
    );
    let json = format!("{}\n", report.to_json());
    if let Some(out) = &arguments.out
        && let Err(error) = std::fs::write(out, &json)
    {
        eprintln!("error: {}: {error}", out.display());
        return ExitCode::from(2);
    }
    if let Err(error) = std::io::stdout().write_all(json.as_bytes()) {
        eprintln!("error: stdout: {error}");
        return ExitCode::from(2);
    }
    if report.outcome == Outcome::Failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn every_option_reaches_the_settings() {
        let parsed = parse(words(
            "tls --unattended --origin https://a/ --proxy-port 81 --expect ipv4=Available \
             --records-host a.example --recordless-host b.example --step-timeout 3 --break trusted-certificate --out report.json",
        ))
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.scenario, "tls");
        assert!(parsed.unattended);
        assert_eq!(parsed.settings.origin.as_deref(), Some("https://a/"));
        assert_eq!(parsed.settings.proxy_port, Some(81));
        assert_eq!(parsed.settings.records_host.as_deref(), Some("a.example"));
        assert_eq!(
            parsed.settings.recordless_host.as_deref(),
            Some("b.example")
        );
        assert_eq!(parsed.settings.expect["ipv4"], "Available");
        assert_eq!(parsed.settings.step_timeout_secs, 3);
        assert_eq!(
            parsed.settings.break_check.as_deref(),
            Some("trusted-certificate")
        );
        assert_eq!(parsed.out.as_deref(), Some("report.json".as_ref()));
    }

    #[test]
    fn a_bad_command_line_is_refused() {
        for line in [
            "--origin",
            "--proxy-port x",
            "--proxy-port 65536",
            "--expect ipv4",
            "--unattend",
            "facts tls",
        ] {
            assert!(parse(words(line)).is_err(), "{line}");
        }
    }
}
