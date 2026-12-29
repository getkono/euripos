//! netlab: compares two revisions of the baseline client, and the candidate
//! with the reference clients, over fixed emulated paths, by the methodology
//! of docs/design/netlab.md.
//!
//! ```text
//! netlab run [--baseline REV] [--candidate REV | --aa] [--references NAME,...]
//!            [--repetitions N] [--profiles NAME,...] [--protocols NAME,...]
//!            [--workloads NAME,...] [--cores CLIENT,PATH,SERVER] [--out FILE]
//!            [--smoke]
//! netlab compare BASELINE.json[:SIDE] CANDIDATE.json[:SIDE]
//! ```
//!
//! It exits 0 when it produced what was asked, 1 when it refused, failed, or
//! measured a batch that may not be cited, and 2 on a usage error. A smoke run
//! is never citable, and exits 0 once it has run.

#![expect(
    clippy::format_push_string,
    reason = "building a script or a report is not a hot path, and `+=` cannot fail"
)]

mod batch;
mod command;
mod guard;
mod lab;
mod machine;
mod profile;
mod results;
mod revision;
mod server;
mod stats;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use batch::{Options, REPETITIONS};
use machine::Cores;
use profile::Protocol;
use results::{BASELINE, CANDIDATE, Results, compare_sides, verdict_line};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "usage: netlab run [--baseline REV] [--candidate REV | --aa] [--references NAME,...] [--repetitions N] \
    [--profiles NAME,...] [--protocols NAME,...] [--workloads NAME,...] [--cores CLIENT,PATH,SERVER] [--out FILE] [--smoke]\n\
    \x20      netlab compare BASELINE.json[:SIDE] CANDIDATE.json[:SIDE]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["run", ref options @ ..] => match parse(options) {
            Ok(options) => run(&options),
            Err(error) => return usage(&error.to_string()),
        },
        ["compare", baseline, candidate] => compare(baseline, candidate),
        // The two processes a batch starts for itself.
        ["guard"] => guard::serve().map(|()| true),
        ["server", address, ca] => match address.parse() {
            Ok(address) => server::run(address, Path::new(ca)).map(|()| true),
            Err(error) => return usage(&format!("{address}: {error}")),
        },
        _ => return usage("unknown command"),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("netlab: {error}");
            ExitCode::FAILURE
        }
    }
}

fn usage(error: &str) -> ExitCode {
    eprintln!("netlab: {error}\n{USAGE}");
    ExitCode::from(2)
}

fn parse(args: &[&str]) -> Result<Options> {
    let mut options = Options {
        baseline: "v0.1.0".into(),
        candidate: Some("HEAD".into()),
        references: Vec::new(),
        repetitions: REPETITIONS,
        profiles: Vec::new(),
        protocols: vec![Protocol::Http2.name().into()],
        workloads: Vec::new(),
        cores: None,
        smoke: false,
        out: None,
    };
    let list = |value: &str| value.split(',').map(str::to_owned).collect();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match *flag {
            "--smoke" => options.smoke = true,
            "--aa" => options.candidate = None,
            _ => {
                let value = *args.next().ok_or(format!("{flag} needs a value"))?;
                match *flag {
                    "--baseline" => options.baseline = value.into(),
                    "--candidate" => options.candidate = Some(value.into()),
                    "--references" => options.references = list(value),
                    "--repetitions" => options.repetitions = value.parse()?,
                    "--profiles" => options.profiles = list(value),
                    "--protocols" => options.protocols = list(value),
                    "--workloads" => options.workloads = list(value),
                    "--cores" => options.cores = Some(Cores::parse(value)?),
                    "--out" => options.out = Some(value.into()),
                    _ => return Err(format!("unknown option `{flag}`").into()),
                }
            }
        }
    }
    if options.repetitions == 0 {
        return Err("--repetitions must be at least 1".into());
    }
    if options.candidate.is_none() && !options.references.is_empty() {
        return Err(
            "--references needs a candidate to compare them with, and --aa has none".into(),
        );
    }
    Ok(options)
}

/// Whether the batch did what was asked: it is citable, or is a smoke run.
fn run(options: &Options) -> Result<bool> {
    let (results, path) = batch::run(options)?;
    println!("{}\nResults: {}", results.report(), path.display());
    Ok(results.citable || options.smoke)
}

fn compare(baseline: &str, candidate: &str) -> Result<bool> {
    let (baseline_path, baseline_side) = split_side(baseline, BASELINE);
    let (candidate_path, candidate_side) = split_side(candidate, CANDIDATE);
    let baseline = Results::load(&baseline_path)?;
    let candidate = Results::load(&candidate_path)?;
    let comparison = compare_sides((&baseline, baseline_side), (&candidate, candidate_side))?;
    let reasons = not_citable_because((&baseline_path, &baseline), (&candidate_path, &candidate));
    println!(
        "{}\n{}",
        verdict_line(reasons.is_empty(), &reasons),
        comparison.report(
            &baseline.sides[baseline_side],
            &candidate.sides[candidate_side]
        )
    );
    Ok(true)
}

/// Why a comparison of a side of each of two files, or of one file twice, may
/// not be cited; empty when it may.
fn not_citable_because(baseline: (&Path, &Results), candidate: (&Path, &Results)) -> Vec<String> {
    let mut reasons = Vec::new();
    for (path, results) in [baseline, candidate] {
        for reason in &results.not_citable_because {
            let reason = format!("{}: {reason}", path.display());
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
    }
    if baseline.1.started_at != candidate.1.started_at {
        reasons.push(
            "the two sides are from different batches, so their runs were not interleaved".into(),
        );
    }
    reasons
}

/// Splits `FILE:SIDE`; `side` where none is named.
fn split_side<'a>(argument: &'a str, side: &'a str) -> (PathBuf, &'a str) {
    match argument.rsplit_once(".json:") {
        Some((file, side)) => (format!("{file}.json").into(), side),
        None => (argument.into(), side),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::{Results, not_citable_because, parse, split_side};

    #[test]
    fn a_comparison_is_citable_only_within_one_citable_batch() {
        let batch = |started_at, reasons: &[&str]| {
            let mut results = Results::new(started_at, BTreeMap::new(), BTreeMap::new());
            results.not_citable_because = reasons.iter().map(|&reason| reason.into()).collect();
            results
        };
        let (x, y) = (Path::new("x.json"), Path::new("y.json"));
        let quiet = batch(1, &[]);
        assert_eq!(
            not_citable_because((x, &quiet), (x, &quiet)),
            Vec::<String>::new()
        );
        let smoke = batch(1, &["this is a smoke run"]);
        assert_eq!(
            not_citable_because((x, &smoke), (x, &smoke)),
            ["x.json: this is a smoke run"]
        );
        assert_eq!(
            not_citable_because((x, &quiet), (y, &batch(2, &["noise"]))),
            [
                "y.json: noise",
                "the two sides are from different batches, so their runs were not interleaved"
            ]
        );
    }

    #[test]
    fn defaults_compare_the_baseline_with_head() {
        let options = parse(&[]).expect("defaults");
        assert_eq!(
            (options.baseline.as_str(), options.candidate.as_deref()),
            ("v0.1.0", Some("HEAD"))
        );
        assert_eq!((options.repetitions, options.smoke), (10, false));
        assert_eq!(options.protocols, ["h2"]);
        assert_eq!(options.references, Vec::<String>::new());
    }

    #[test]
    fn references_need_a_candidate() {
        let options = parse(&["--references", "hyper-util,reqwest"]).expect("options");
        assert_eq!(options.references, ["hyper-util", "reqwest"]);
        for bad in [
            &["--aa", "--references", "reqwest"][..],
            &["--references", "reqwest", "--aa"],
        ] {
            let error = parse(bad).expect_err("refused").to_string();
            assert!(error.contains("needs a candidate"), "{error}");
        }
    }

    #[test]
    fn options_are_read_and_bad_ones_refused() {
        let line = "--aa --baseline x --repetitions 3 --profiles lan,lte --protocols h2,http/1.1 \
            --cores 1,2,3 --smoke";
        let options = parse(&line.split(' ').collect::<Vec<_>>()).expect("options");
        assert_eq!(
            (options.candidate, options.repetitions, options.smoke),
            (None, 3, true)
        );
        assert_eq!(options.profiles, ["lan", "lte"]);
        assert_eq!(options.protocols, ["h2", "http/1.1"]);
        for bad in [
            &["--repetitions", "0"][..],
            &["--cores", "1"],
            &["--profiles"],
            &["--fast", "1"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_side_may_follow_the_file() {
        assert_eq!(
            split_side("d/x.json:control", "a"),
            (Path::new("d/x.json").into(), "control")
        );
        assert_eq!(
            split_side("d/x.json", "a"),
            (Path::new("d/x.json").into(), "a")
        );
    }
}
