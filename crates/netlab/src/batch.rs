//! One batch: preflight, the interleaved runs, and the results file.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::Result;
use crate::command::{check_tools, output};
use crate::guard::Guard;
use crate::lab::{Lab, origin};
use crate::machine::{Cores, IDLE_SAMPLE, Machine};
use crate::profile::{Profile, Protocol, Workload, profiles};
use crate::results::{BASELINE, CANDIDATE, CONTROL, Cell, Results, Run, Side};
use crate::revision::{Program, Source, build};

/// Runs per cell and side, the fewest a citable batch may have
/// (docs/design/netlab.md, "Comparison and the regression rule").
pub(crate) const REPETITIONS: u32 = 10;

/// The time a run takes beyond its requests: replacing the path, starting the
/// client, and letting the last packets drain.
const RUN_OVERHEAD: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) baseline: String,
    /// The revision under test; none for an A/A check alone.
    pub(crate) candidate: Option<String>,
    /// The reference clients to measure beside the candidate, by name.
    pub(crate) references: Vec<String>,
    /// Runs per cell and side after the discarded warm-up.
    pub(crate) repetitions: u32,
    pub(crate) profiles: Vec<String>,
    pub(crate) protocols: Vec<String>,
    pub(crate) workloads: Vec<String>,
    pub(crate) cores: Option<Cores>,
    /// Run on a machine the preflight refuses, for a result nobody may cite.
    pub(crate) smoke: bool,
    pub(crate) out: Option<PathBuf>,
}

/// The entries of `all` whose names are in `names`, or all of them when there
/// are no names.
fn select<T>(
    what: &str,
    all: Vec<T>,
    name: impl Fn(&T) -> String,
    names: &[String],
) -> Result<Vec<T>> {
    let known: Vec<String> = all.iter().map(&name).collect();
    if let Some(unknown) = names.iter().find(|name| !known.contains(name)) {
        return Err(format!("no {what} `{unknown}`; there are {}", known.join(", ")).into());
    }
    Ok(all
        .into_iter()
        .filter(|entry| names.is_empty() || names.contains(&name(entry)))
        .collect())
}

/// What one cell varies.
type Case = (Profile, Protocol, Workload);

/// Every case the options select, in the order they are measured.
fn cases(options: &Options) -> Result<Vec<Case>> {
    let profiles = select(
        "profile",
        profiles(),
        |profile| profile.name.clone(),
        &options.profiles,
    )?;
    let protocols = select(
        "protocol",
        Protocol::ALL.to_vec(),
        |protocol| protocol.name().into(),
        &options.protocols,
    )?;
    let workloads = select(
        "workload",
        Workload::ALL.to_vec(),
        |workload| workload.name().into(),
        &options.workloads,
    )?;
    let mut cases = Vec::new();
    for profile in &profiles {
        for &protocol in &protocols {
            for &workload in &workloads {
                cases.push((profile.clone(), protocol, workload));
            }
        }
    }
    Ok(cases)
}

/// The reference clients the options name; none where they name none.
fn references(options: &Options) -> Result<Vec<Program>> {
    if options.references.is_empty() {
        return Ok(Vec::new());
    }
    select(
        "reference",
        Program::REFERENCES.to_vec(),
        |program| program.name().into(),
        &options.references,
    )
}

fn duration_of(cells: &[Case], runs: u32) -> Duration {
    let once: Duration = cells
        .iter()
        .map(|(profile, _, workload)| workload.expected(profile) + drain(profile) + RUN_OVERHEAD)
        .sum();
    once * runs
}

/// Long enough for the last packets of a run to cross, so they do not count
/// towards the next.
fn drain(profile: &Profile) -> Duration {
    Duration::from_millis(u64::from(2 * (profile.rtt_ms + profile.jitter_ms) + 20))
}

/// Runs a batch and returns its results and where they were written.
pub(crate) fn run(options: &Options) -> Result<(Results, PathBuf)> {
    let cells = cases(options)?;
    let references = references(options)?;
    check_tools(options.smoke)?;
    if let Some(out) = &options.out {
        check_writable(out)?;
    }
    let machine = Machine::host();
    let cores = match options.cores {
        Some(cores) => cores,
        None => machine.choose_cores()?,
    };
    let root = PathBuf::from(output("git", &["rev-parse", "--show-toplevel"])?);
    let dir = root.join("target/netlab");
    fs::create_dir_all(dir.join("results"))?;

    let clients = build_clients(options, &references, &root, &dir)?;

    let mut notes = Vec::new();
    // Declared before the lab, so the CPU settings outlast it.
    let mut guard = match Guard::start(!options.smoke) {
        Ok(guard) => Some(guard),
        Err(error) if options.smoke => {
            notes.push(format!(
                "the CPU settings and packet steering were left alone: {error}"
            ));
            None
        }
        Err(error) => return Err(error),
    };
    let sides_count = u32::try_from(clients.len())?;
    let expected = duration_of(&cells, (options.repetitions + 1) * sides_count) + IDLE_SAMPLE;
    eprintln!(
        "netlab: {} cells, {} runs each of {} clients: about {} minutes",
        cells.len(),
        options.repetitions,
        clients.len(),
        expected.as_secs().div_ceil(60),
    );

    eprintln!("netlab: checking that the machine is quiet");
    let mut refusals = machine.preflight(cores);
    if options.smoke {
        refusals.insert(0, "this is a smoke run".into());
    } else if !refusals.is_empty() {
        return Err(format!(
            "refused: the machine is not quiet\n- {}",
            refusals.join("\n- ")
        )
        .into());
    }
    let throttled = machine.throttle_count(cores);
    if throttled.is_none() {
        notes.push(
            "the kernel exposes no thermal-throttle counter, so throttling is unknown".into(),
        );
    }

    let lab = Lab::build(&dir, cores, guard.as_mut())?;
    let environment = || -> Result<_> {
        let mut environment = machine.environment(cores)?;
        environment.extend(lab.environment()?);
        Ok(environment)
    };
    let started_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let before = environment()?;
    let (cells, sides) = measure_all(&lab, &cells, &clients, options.repetitions)?;
    let mut results = Results::new(started_at, before, sides);
    results.cells = cells;
    results.notes = notes;
    results.not_citable_because = refusals;
    results
        .not_citable_because
        .extend(too_few_runs(options.repetitions));
    let after = environment()?;
    results.discard_if_changed(&after);
    results
        .not_citable_because
        .extend(throttling(throttled, machine.throttle_count(cores)));
    drop(lab);
    drop(guard);

    results.finish()?;
    let out = options
        .out
        .clone()
        .unwrap_or_else(|| dir.join("results").join(format!("{started_at}.json")));
    fs::write(&out, serde_json::to_string_pretty(&results)?)?;
    Ok((results, out))
}

fn too_few_runs(repetitions: u32) -> Option<String> {
    (repetitions < REPETITIONS)
        .then(|| format!("{repetitions} runs per cell are fewer than {REPETITIONS}"))
}

/// Why a batch whose throttle counters read `before` and `after` is not
/// citable, if it is not.
fn throttling(before: Option<u64>, after: Option<u64>) -> Option<String> {
    (before != after).then(|| "a lab core was throttled during the batch".into())
}

/// Fails where the results could not be written to `path`, so that a batch
/// does not find out at its end. A file already there keeps its content.
fn check_writable(path: &Path) -> Result<()> {
    let existed = path.exists();
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .map_err(|error| format!("--out {}: {error}", path.display()))?;
    if !existed {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// The client program one side runs.
struct Client {
    /// The side's name in the results.
    side: &'static str,
    source: Source,
    program: PathBuf,
}

/// Builds every side's client, in the order one repetition runs them.
/// References are built at the candidate's revision, so that they and the
/// candidate share the versions of their common dependencies.
fn build_clients(
    options: &Options,
    references: &[Program],
    root: &Path,
    dir: &Path,
) -> Result<Vec<Client>> {
    let client = |side, program, revision: &str| -> Result<Client> {
        let (source, program) = build(program, revision, root, dir)?;
        Ok(Client {
            side,
            source,
            program,
        })
    };
    let baseline = client(BASELINE, Program::Euripos, &options.baseline)?;
    let control = Client {
        side: CONTROL,
        source: baseline.source.clone(),
        program: baseline.program.clone(),
    };
    let mut clients = vec![baseline, control];
    if let Some(candidate) = &options.candidate {
        clients.push(client(CANDIDATE, Program::Euripos, candidate)?);
        for &reference in references {
            clients.push(client(reference.name(), reference, candidate)?);
        }
    }
    Ok(clients)
}

/// What each side is, by its name in the results.
type Sides = BTreeMap<String, Side>;

/// What the side of `client` is: its source, and the client and version its
/// program `printed`.
fn side(client: &Client, printed: &Value) -> Result<Side> {
    let field = |name: &str| Some(printed[name].as_str()?.to_owned());
    field("client")
        .zip(field("version"))
        .map(|(name, version)| Side {
            client: name,
            version,
            source: client.source.clone(),
        })
        .ok_or_else(|| {
            format!(
                "the program of side `{}` does not say which client and version it is",
                client.side
            )
            .into()
        })
}

fn measure_all(
    lab: &Lab,
    cells: &[Case],
    clients: &[Client],
    repetitions: u32,
) -> Result<(Vec<Cell>, Sides)> {
    let mut measured = Vec::new();
    let mut sides = Sides::new();
    for (index, cell) in cells.iter().enumerate() {
        let (profile, protocol, workload) = cell;
        eprintln!(
            "netlab: {}/{} {} {} {}",
            index + 1,
            cells.len(),
            profile.name,
            protocol.name(),
            workload.name()
        );
        measured.push(measure(lab, cell, clients, repetitions, &mut sides)?);
    }
    Ok((measured, sides))
}

/// Measures every side in one cell, and records in `sides` what each one is.
fn measure(
    lab: &Lab,
    (profile, protocol, workload): &Case,
    clients: &[Client],
    repetitions: u32,
    sides: &mut Sides,
) -> Result<Cell> {
    let args = workload.args(profile, &origin(*protocol));
    let limit = workload.expected(profile) * 10 + Duration::from_secs(60);
    let runs = interleave(clients, repetitions, sides, |client, repetition| {
        // The sides of one repetition draw the same losses.
        lab.shape(profile, repetition.into())?;
        let (printed, [sent, received]) = lab.run_client(&client.program, &args, limit)?;
        std::thread::sleep(drain(profile));
        Ok(Run {
            client: serde_json::from_str(&printed)?,
            wire_bytes_sent: sent,
            wire_bytes_received: received,
        })
    })?;
    Ok(Cell {
        profile: profile.clone(),
        protocol: *protocol,
        workload: workload.name().into(),
        args,
        runs,
    })
}

/// Calls `run` for every side in turn, `repetitions` times after a warm-up.
/// The warm-up's runs are discarded once they have said what each side is, so
/// a side that does not say stops the batch before anything is measured.
fn interleave(
    clients: &[Client],
    repetitions: u32,
    sides: &mut Sides,
    mut run: impl FnMut(&Client, u32) -> Result<Run>,
) -> Result<BTreeMap<String, Vec<Run>>> {
    let mut runs = BTreeMap::<String, Vec<Run>>::new();
    for repetition in 0..=repetitions {
        for client in clients {
            let run = run(client, repetition)?;
            if repetition == 0 {
                sides.insert(client.side.into(), side(client, &run.client)?);
            } else {
                runs.entry(client.side.into()).or_default().push(run);
            }
        }
    }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        Client, Options, Sides, cases, check_writable, duration_of, interleave, references, select,
        throttling, too_few_runs,
    };
    use crate::profile::{Protocol, Workload, profiles};
    use crate::results::{BASELINE, Run};
    use crate::revision::{Program, Source};

    #[test]
    fn names_select_and_unknown_ones_are_refused() {
        let pick = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            select(
                "profile",
                profiles(),
                |profile| profile.name.clone(),
                &names,
            )
            .map(|found| found.len())
        };
        assert_eq!(pick(&[]).expect("all"), profiles().len());
        assert_eq!(pick(&["lte", "lan"]).expect("two"), 2);
        let error = pick(&["lte", "moon"]).expect_err("refused").to_string();
        assert!(error.contains("no profile `moon`"), "{error}");
    }

    #[test]
    fn references_are_measured_only_where_named() {
        let pick = |names: &[&str]| {
            references(&Options {
                baseline: String::new(),
                candidate: Some(String::new()),
                references: names.iter().map(|&name| name.into()).collect(),
                repetitions: 1,
                profiles: Vec::new(),
                protocols: Vec::new(),
                workloads: Vec::new(),
                cores: None,
                smoke: false,
                out: None,
            })
        };
        assert_eq!(pick(&[]).expect("none"), []);
        assert_eq!(pick(&["reqwest"]).expect("one"), [Program::Reqwest]);
        assert_eq!(
            pick(&["reqwest", "hyper-util"]).expect("both"),
            Program::REFERENCES
        );
        let error = pick(&["curl"]).expect_err("refused").to_string();
        assert!(error.contains("there are hyper-util, reqwest"), "{error}");
    }

    #[test]
    fn a_side_is_the_client_and_version_its_warm_up_printed() {
        let client = |side| Client {
            side,
            source: Source {
                revision: "HEAD".into(),
                commit: "c".into(),
                cargo_lock_sha256: "l".into(),
            },
            program: "program".into(),
        };
        let clients = [client(BASELINE), client("reqwest")];
        // What the batch learns when the reference prints `reference`, and
        // the runs it took, by side and repetition.
        let batch = |reference: Value| {
            let mut sides = Sides::new();
            let mut started = Vec::new();
            let runs = interleave(&clients, 2, &mut sides, |client, repetition| {
                started.push((client.side, repetition));
                Ok(Run {
                    client: if client.side == BASELINE {
                        json!({"client": "euripos-baseline", "version": "0.1.0"})
                    } else {
                        reference.clone()
                    },
                    wire_bytes_sent: repetition.into(),
                    wire_bytes_received: 0,
                })
            });
            (runs, sides, started)
        };

        let (runs, sides, started) = batch(json!({"client": "reqwest", "version": "0.13.5"}));
        let is = |side: &str| (sides[side].client.as_str(), sides[side].version.as_str());
        assert_eq!(is(BASELINE), ("euripos-baseline", "0.1.0"));
        assert_eq!(is("reqwest"), ("reqwest", "0.13.5"));
        assert_eq!(sides["reqwest"].source, clients[1].source);
        let warm_up = [(BASELINE, 0), ("reqwest", 0)];
        assert_eq!(started[..2], warm_up);
        assert_eq!(started.len(), 6);
        let kept: Vec<_> = runs.expect("both say")["reqwest"]
            .iter()
            .map(|run| run.wire_bytes_sent)
            .collect();
        assert_eq!(kept, [1, 2], "the warm-up is discarded");

        for unnamed in [
            json!({"client": "reqwest"}),
            json!({"client": "reqwest", "version": null}),
        ] {
            let (runs, _, started) = batch(unnamed);
            let error = runs.expect_err("refused").to_string();
            assert!(error.contains("side `reqwest`"), "{error}");
            assert_eq!(started, warm_up, "nothing is measured first");
        }
    }

    #[test]
    fn a_batch_covers_every_selected_protocol() {
        let select = |protocols: &[&str]| {
            cases(&Options {
                baseline: String::new(),
                candidate: None,
                references: Vec::new(),
                repetitions: 1,
                profiles: vec!["lte".into()],
                protocols: protocols.iter().map(|&name| name.into()).collect(),
                workloads: vec!["small".into(), "upload".into()],
                cores: None,
                smoke: false,
                out: None,
            })
        };
        let both = select(&["http/1.1", "h2"]).expect("both");
        let covered: Vec<_> = both
            .iter()
            .map(|&(_, protocol, workload)| (protocol, workload))
            .collect();
        assert_eq!(
            covered,
            [
                (Protocol::Http2, Workload::Small),
                (Protocol::Http2, Workload::Upload),
                (Protocol::Http1, Workload::Small),
                (Protocol::Http1, Workload::Upload),
            ]
        );
        let one = select(&["h2"]).expect("one");
        assert_eq!(duration_of(&both, 1), duration_of(&one, 1) * 2);
        let error = select(&["h3"]).expect_err("refused").to_string();
        assert!(error.contains("there are h2, http/1.1"), "{error}");
    }

    #[test]
    fn a_batch_of_too_few_runs_is_not_citable() {
        assert_eq!(
            too_few_runs(9).as_deref(),
            Some("9 runs per cell are fewer than 10")
        );
        assert_eq!(too_few_runs(10), None);
    }

    #[test]
    fn a_batch_during_which_a_core_was_throttled_is_not_citable() {
        assert_eq!(
            throttling(Some(4), Some(5)).as_deref(),
            Some("a lab core was throttled during the batch")
        );
        assert_eq!(throttling(Some(4), Some(4)), None);
        assert_eq!(throttling(None, None), None);
    }

    #[test]
    fn an_unwritable_destination_is_refused_and_a_writable_one_left_alone() {
        let dir = std::env::temp_dir().join(format!("netlab-out-{}", std::process::id()));
        let out = dir.join("out.json");
        let error = check_writable(&out).expect_err("no directory").to_string();
        assert!(error.contains("out.json"), "{error}");
        std::fs::create_dir(&dir).expect("create");
        check_writable(&out).expect("writable");
        assert!(!out.exists());
        std::fs::write(&out, "earlier").expect("write");
        check_writable(&out).expect("writable");
        let kept = std::fs::read_to_string(&out).expect("read");
        std::fs::remove_dir_all(&dir).expect("remove");
        assert_eq!(kept, "earlier");
    }

    #[test]
    fn the_stated_duration_grows_with_the_runs() {
        let cells = [(profiles().remove(3), Protocol::Http2, Workload::LongPoll)];
        assert_eq!(duration_of(&cells, 22), duration_of(&cells, 1) * 22);
        assert!(duration_of(&cells, 1).as_secs() >= 2);
    }
}
