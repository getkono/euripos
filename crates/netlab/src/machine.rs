//! The lab machine: which cores a batch uses, whether the machine is quiet
//! (docs/design/netlab.md, "Quiet machine"), and the environment record
//! ("Variables").

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Result;
use crate::command::output;

/// How long the idle share is sampled.
pub(crate) const IDLE_SAMPLE: Duration = Duration::from_secs(10);
/// The least idle share of every core.
const MIN_IDLE: f64 = 0.95;
/// The most work the whole machine may do, in cores.
const MAX_BUSY_CORES: f64 = 0.5;

/// The cores each role is pinned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Cores {
    pub(crate) client: usize,
    pub(crate) path: usize,
    pub(crate) server: usize,
}

impl Cores {
    fn all(self) -> [usize; 3] {
        [self.client, self.path, self.server]
    }

    /// Parses `CLIENT,PATH,SERVER`.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let cores: Vec<usize> = text
            .split(',')
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()?;
        match cores[..] {
            [client, path, server] if client != path && path != server && client != server => {
                Ok(Self {
                    client,
                    path,
                    server,
                })
            }
            _ => Err("--cores takes three different cores: CLIENT,PATH,SERVER".into()),
        }
    }
}

/// The machine as sysfs and procfs under `root` show it.
pub(crate) struct Machine {
    root: PathBuf,
}

impl Machine {
    /// The machine this process runs on.
    pub(crate) fn host() -> Self {
        Self::at(Path::new("/"))
    }

    /// The machine a copy of `/sys` and `/proc` under `root` describes.
    pub(crate) fn at(root: &Path) -> Self {
        Self { root: root.into() }
    }

    fn read(&self, path: &str) -> Option<String> {
        let text = fs::read_to_string(self.root.join(path)).ok()?;
        Some(text.trim().to_owned())
    }

    fn cpu(&self, cpu: usize, file: &str) -> Option<String> {
        self.read(&format!("sys/devices/system/cpu/cpu{cpu}/{file}"))
    }

    fn online(&self) -> Vec<usize> {
        parse_cpus(
            &self
                .read("sys/devices/system/cpu/online")
                .unwrap_or_default(),
        )
    }

    /// Three physical cores of the fastest kind, one per role. The core
    /// holding CPU 0, which takes most interrupts, is left out when three
    /// others exist.
    pub(crate) fn choose_cores(&self) -> Result<Cores> {
        let mut cores = BTreeMap::new();
        for cpu in self.online() {
            let siblings = self
                .cpu(cpu, "topology/thread_siblings_list")
                .unwrap_or_else(|| cpu.to_string());
            cores.entry(parse_cpus(&siblings)).or_insert(cpu);
        }
        let mut cores: Vec<usize> = cores.into_values().collect();
        if cores.len() > 3 {
            cores.retain(|cpu| *cpu != 0);
        }
        let speed = |cpu: usize| {
            self.cpu(cpu, "cpufreq/cpuinfo_max_freq")
                .and_then(|text| text.parse::<u64>().ok())
        };
        cores.sort_by_key(|cpu| (std::cmp::Reverse(speed(*cpu)), *cpu));
        match cores[..] {
            [client, path, server, ..] => Ok(Cores {
                client,
                path,
                server,
            }),
            _ => Err("the lab needs three physical cores".into()),
        }
    }

    fn governors(&self, cores: Cores) -> Vec<Option<String>> {
        cores
            .all()
            .map(|cpu| self.cpu(cpu, "cpufreq/scaling_governor"))
            .into()
    }

    /// Whether turbo is on; `None` where the kernel does not say.
    fn turbo(&self) -> Option<bool> {
        if let Some(off) = self.read("sys/devices/system/cpu/intel_pstate/no_turbo") {
            return Some(off == "0");
        }
        Some(self.read("sys/devices/system/cpu/cpufreq/boost")? != "0")
    }

    fn virtual_machine(&self) -> bool {
        self.read("proc/cpuinfo").is_some_and(|text| {
            text.lines()
                .filter(|line| line.starts_with("flags"))
                .any(|line| line.split_whitespace().any(|flag| flag == "hypervisor"))
        })
    }

    /// The sum of the lab cores' thermal-throttle counters; `None` where the
    /// kernel exposes none, as on AMD.
    pub(crate) fn throttle_count(&self, cores: Cores) -> Option<u64> {
        let counts: Vec<u64> = cores
            .all()
            .iter()
            .flat_map(|cpu| {
                ["core", "package"]
                    .map(|kind| self.cpu(*cpu, &format!("thermal_throttle/{kind}_throttle_count")))
            })
            .filter_map(|count| count?.parse().ok())
            .collect();
        (!counts.is_empty()).then(|| counts.iter().sum())
    }

    /// Why this machine is not fit for a citable batch; empty when it is.
    /// Takes [`IDLE_SAMPLE`].
    pub(crate) fn preflight(&self, cores: Cores) -> Vec<String> {
        let before = self.cpu_times();
        std::thread::sleep(IDLE_SAMPLE);
        let mut refusals = self.settings_refusals(cores);
        refusals.extend(busy_refusals(&before, &self.cpu_times()));
        refusals
    }

    fn settings_refusals(&self, cores: Cores) -> Vec<String> {
        let mut refusals = Vec::new();
        if self.virtual_machine() {
            refusals
                .push("this is a virtual machine: the host's load and clock cannot be seen".into());
        }
        for (cpu, governor) in cores.all().iter().zip(self.governors(cores)) {
            if governor.as_deref() != Some("performance") {
                let governor = governor.unwrap_or_else(|| "unknown".into());
                refusals.push(format!(
                    "core {cpu}: the governor is {governor}, not performance"
                ));
            }
        }
        match self.turbo() {
            Some(false) => {}
            Some(true) => refusals.push("turbo is on".into()),
            None => refusals.push("the turbo state is unknown".into()),
        }
        refusals
    }

    fn cpu_times(&self) -> BTreeMap<String, CpuTime> {
        parse_stat(&self.read("proc/stat").unwrap_or_default())
    }

    /// The controlled variables a result was measured under.
    pub(crate) fn environment(&self, cores: Cores) -> Result<BTreeMap<String, Value>> {
        let cpu_model = self.read("proc/cpuinfo").and_then(|text| {
            let line = text.lines().find(|line| line.starts_with("model name"))?;
            Some(line.split_once(':')?.1.trim().to_owned())
        });
        let harness = std::env::current_exe()?;
        let harness = output("sha256sum", &[&harness.display().to_string()])?;
        Ok(BTreeMap::from(
            [
                ("cpu_model", json!(cpu_model)),
                (
                    "cpus_online",
                    json!(self.read("sys/devices/system/cpu/online")),
                ),
                (
                    "smt_active",
                    json!(self.read("sys/devices/system/cpu/smt/active")),
                ),
                ("virtual_machine", json!(self.virtual_machine())),
                ("governor", json!(self.governors(cores))),
                ("turbo", json!(self.turbo())),
                ("cores", json!(cores)),
                (
                    "irq_default_affinity",
                    json!(self.read("proc/irq/default_smp_affinity")),
                ),
                ("kernel", json!(self.read("proc/sys/kernel/osrelease"))),
                (
                    "tcp_congestion_control",
                    json!(self.read("proc/sys/net/ipv4/tcp_congestion_control")),
                ),
                ("rustc", json!(output("rustc", &["-vV"])?)),
                ("build_profile", json!("release")),
                ("server", json!(crate::server::SETTINGS)),
                ("harness_sha256", json!(harness.split_whitespace().next())),
            ]
            .map(|(name, value)| (name.to_owned(), value)),
        ))
    }
}

/// Parses a kernel CPU list, `0-2,5`.
fn parse_cpus(text: &str) -> Vec<usize> {
    text.split(',')
        .filter_map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            Some(first.parse().ok()?..=last.parse().ok()?)
        })
        .flatten()
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct CpuTime {
    busy: u64,
    total: u64,
}

/// The per-CPU lines of `/proc/stat`.
fn parse_stat(text: &str) -> BTreeMap<String, CpuTime> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields
                .next()?
                .strip_prefix("cpu")
                .filter(|name| !name.is_empty())?;
            // user nice system idle iowait irq softirq steal; the guest times
            // that follow are already counted in user and nice.
            let times: Vec<u64> = fields
                .take(8)
                .filter_map(|field| field.parse().ok())
                .collect();
            let total = times.iter().sum();
            let idle = times.get(3)? + times.get(4)?;
            Some((
                name.to_owned(),
                CpuTime {
                    busy: total - idle,
                    total,
                },
            ))
        })
        .collect()
}

fn busy_refusals(
    before: &BTreeMap<String, CpuTime>,
    after: &BTreeMap<String, CpuTime>,
) -> Vec<String> {
    let mut refusals = Vec::new();
    let mut busy_cores = 0.0;
    for (cpu, after) in after {
        let Some(before) = before.get(cpu) else {
            continue;
        };
        // Ticks in a ten-second sample, far below 2^52. The kernel may step an
        // idle counter back.
        #[expect(clippy::cast_precision_loss, reason = "a small tick count")]
        let share = after.busy.saturating_sub(before.busy) as f64
            / after.total.saturating_sub(before.total).max(1) as f64;
        busy_cores += share;
        if 1.0 - share < MIN_IDLE {
            refusals.push(format!(
                "core {cpu} is only {:.0}% idle",
                (1.0 - share) * 100.0
            ));
        }
    }
    if after.is_empty() {
        refusals.push("the CPU idle time is unknown".into());
    }
    if busy_cores > MAX_BUSY_CORES {
        refusals.push(format!("other processes use {busy_cores:.1} cores"));
    }
    refusals
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::{fs, process};

    use super::{Cores, Machine, busy_refusals, parse_cpus, parse_stat};

    const CORES: Cores = Cores {
        client: 1,
        path: 2,
        server: 3,
    };

    /// A directory of made-up `/sys` and `/proc` files, removed on drop.
    pub(crate) struct Tree(pub(crate) PathBuf);

    impl Tree {
        pub(crate) fn new(name: &str, files: &[(&str, &str)]) -> Self {
            let root = std::env::temp_dir().join(format!("netlab-{name}-{}", process::id()));
            for (path, text) in files {
                let path = root.join(path);
                fs::create_dir_all(path.parent().expect("a parent")).expect("create");
                fs::write(path, text).expect("write");
            }
            Self(root)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const QUIET: [(&str, &str); 5] = [
        (
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_governor",
            "performance\n",
        ),
        (
            "sys/devices/system/cpu/cpu2/cpufreq/scaling_governor",
            "performance\n",
        ),
        (
            "sys/devices/system/cpu/cpu3/cpufreq/scaling_governor",
            "performance\n",
        ),
        ("sys/devices/system/cpu/intel_pstate/no_turbo", "1\n"),
        ("proc/cpuinfo", "flags\t\t: fpu sse2\n"),
    ];

    #[test]
    fn a_quiet_machine_is_accepted() {
        let tree = Tree::new("quiet", &QUIET);
        assert_eq!(
            Machine::at(&tree.0).settings_refusals(CORES),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_wrong_setting_is_refused() {
        let governor = (
            "sys/devices/system/cpu/cpu2/cpufreq/scaling_governor",
            "powersave\n",
        );
        let turbo = ("sys/devices/system/cpu/intel_pstate/no_turbo", "0\n");
        let guest = ("proc/cpuinfo", "flags\t\t: fpu hypervisor sse2\n");
        for (name, change, expected) in [
            ("governor", governor, "core 2: the governor is powersave"),
            ("turbo", turbo, "turbo is on"),
            ("guest", guest, "virtual machine"),
        ] {
            let mut files = QUIET.to_vec();
            files.push(change);
            let tree = Tree::new(name, &files);
            let refusals = Machine::at(&tree.0).settings_refusals(CORES);
            assert!(
                refusals.len() == 1 && refusals[0].contains(expected),
                "{refusals:?}"
            );
        }
    }

    #[test]
    fn unknown_settings_are_refused() {
        let tree = Tree::new("unknown", &[("proc/cpuinfo", "")]);
        assert_eq!(Machine::at(&tree.0).settings_refusals(CORES).len(), 4);
    }

    #[test]
    fn one_busy_core_among_many_is_refused() {
        // 32 cores, each idle but for a loaded one: 97% idle over them all.
        let stat = |busy: u64, idle: u64| {
            let mut text = "cpu  9 9 9 9 9 9 9 9 0 0\n".to_owned();
            for cpu in 0..32 {
                let (busy, idle) = if cpu == 7 { (busy, 0) } else { (0, idle) };
                text += &format!("cpu{cpu} {busy} 0 0 {idle} 0 0 0 0 0 0\n");
            }
            parse_stat(&text)
        };
        assert_eq!(busy_refusals(&stat(0, 0), &stat(20, 1000)).len(), 2);
        assert_eq!(
            busy_refusals(&stat(0, 0), &stat(0, 1000)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_load_spread_over_many_cores_is_refused() {
        let stat = |busy: u64, idle: u64| {
            let mut text = String::new();
            for cpu in 0..32 {
                text += &format!(
                    "cpu{cpu} {busy} 0 0 {idle} 0 0 0 0
"
                );
            }
            parse_stat(&text)
        };
        let refusals = busy_refusals(&stat(0, 0), &stat(31, 969));
        assert_eq!(refusals, ["other processes use 1.0 cores"]);
        assert_ne!(
            busy_refusals(&parse_stat(""), &parse_stat("")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn cores_are_physical_fast_and_not_cpu_0() {
        let mut files = vec![(
            "sys/devices/system/cpu/online".to_owned(),
            "0-9\n".to_owned(),
        )];
        // Four fast cores of two threads, then two slow ones of one.
        for (cpu, siblings, speed) in [
            (0, "0-1", 5000),
            (1, "0-1", 5000),
            (2, "2-3", 5000),
            (3, "2-3", 5000),
            (4, "4-5", 5000),
            (5, "4-5", 5000),
            (6, "6-7", 5000),
            (7, "6-7", 5000),
            (8, "8", 3000),
            (9, "9", 3000),
        ] {
            let dir = format!("sys/devices/system/cpu/cpu{cpu}");
            files.push((
                format!("{dir}/topology/thread_siblings_list"),
                siblings.to_owned(),
            ));
            files.push((format!("{dir}/cpufreq/cpuinfo_max_freq"), speed.to_string()));
        }
        let files: Vec<_> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let tree = Tree::new("cores", &files);
        let cores = Machine::at(&tree.0).choose_cores().expect("cores");
        assert_eq!(
            cores,
            Cores {
                client: 2,
                path: 4,
                server: 6
            }
        );
        assert_eq!(parse_cpus("0-2,5"), [0, 1, 2, 5]);
        assert!(Cores::parse("1,2,3").is_ok());
        assert!(Cores::parse("1,1,3").is_err() && Cores::parse("1,2").is_err());
    }

    #[test]
    fn throttle_counters_are_summed_or_unknown() {
        let tree = Tree::new(
            "throttle",
            &[
                (
                    "sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count",
                    "2\n",
                ),
                (
                    "sys/devices/system/cpu/cpu3/thermal_throttle/package_throttle_count",
                    "3\n",
                ),
            ],
        );
        assert_eq!(Machine::at(&tree.0).throttle_count(CORES), Some(5));
        let empty = Tree::new("no-throttle", &[("proc/stat", "")]);
        assert_eq!(Machine::at(&empty.0).throttle_count(CORES), None);
    }
}
