//! The root helper: sets the CPU governor and turbo for a batch, steers the
//! lab's packets to their cores, and puts the CPU settings back.
//!
//! It is one process that lives as long as the batch, because only then is
//! the restore certain: it restores when its stdin closes, which happens
//! however the batch ends, and needs no second password for it.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::{fs, io};

use crate::Result;
use crate::command::run;

/// One changed file and the value to put back.
struct Setting {
    path: PathBuf,
    original: String,
}

/// The CPU settings of the machine under a root directory, put back on drop.
struct CpuSettings {
    changed: Vec<Setting>,
}

impl CpuSettings {
    /// Sets the `performance` governor on every core and turns turbo off,
    /// where the kernel offers each.
    fn apply(root: &Path) -> io::Result<Self> {
        let mut settings = Self {
            changed: Vec::new(),
        };
        let cpus = root.join("sys/devices/system/cpu");
        for (file, value) in [("intel_pstate/no_turbo", "1"), ("cpufreq/boost", "0")] {
            settings.set(cpus.join(file), Some(value))?;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(&cpus)?
            .filter_map(|entry| Some(entry.ok()?.path().join("cpufreq")))
            .filter(|path| path.join("scaling_governor").exists())
            .collect();
        entries.sort();
        for cpufreq in entries {
            // The governor overrides the energy preference, so that is put
            // back too, after the governor.
            settings.set(cpufreq.join("energy_performance_preference"), None)?;
            settings.set(cpufreq.join("scaling_governor"), Some("performance"))?;
        }
        Ok(settings)
    }

    /// Records `path`'s value, and writes `value` if there is one. A file the
    /// kernel does not have is skipped.
    fn set(&mut self, path: PathBuf, value: Option<&str>) -> io::Result<()> {
        let Ok(original) = fs::read_to_string(&path) else {
            return Ok(());
        };
        // Recorded first, so a failed write is put back as well.
        self.changed.push(Setting { path, original });
        let path = &self.changed[self.changed.len() - 1].path;
        match value {
            Some(value) => fs::write(path, value),
            None => Ok(()),
        }
    }
}

impl Drop for CpuSettings {
    fn drop(&mut self) {
        for Setting { path, original } in self.changed.iter().rev() {
            if let Err(error) = fs::write(path, original.trim()) {
                eprintln!("netlab: could not restore {}: {error}", path.display());
            }
        }
    }
}

/// The helper's side: applies the settings, then answers one `steer` request
/// per line until stdin closes.
pub(crate) fn serve() -> Result<()> {
    let settings = CpuSettings::apply(Path::new("/"))?;
    println!("ok");
    for line in io::stdin().lines() {
        match steer(&line?) {
            Ok(()) => println!("ok"),
            Err(error) => println!("{}", error.to_string().replace('\n', " ")),
        }
    }
    drop(settings);
    Ok(())
}

/// `PID INTERFACE CORE`: packets that arrive on INTERFACE, in the network
/// namespace of PID, are processed on CORE.
fn steer(request: &str) -> Result<()> {
    let mut words = request.split_whitespace();
    let (Some(pid), Some(interface), Some(core)) = (words.next(), words.next(), words.next())
    else {
        return Err("expected PID INTERFACE CORE".into());
    };
    let pid: u32 = pid.parse()?;
    let mask = cpu_mask(core.parse()?);
    // sysfs shows the network namespace it was mounted in, so it is mounted
    // again inside.
    run(Command::new("nsenter")
        .arg(format!("--net=/proc/{pid}/ns/net"))
        .args(["unshare", "--mount", "sh", "-ec"])
        .arg("mount -t sysfs sysfs /sys; echo \"$1\" > \"/sys/class/net/$2/queues/rx-0/rps_cpus\"")
        .args(["sh", &mask, interface]))?;
    Ok(())
}

/// The kernel's bitmap of one CPU: 32-bit hexadecimal words, high to low.
fn cpu_mask(cpu: usize) -> String {
    let mut mask = format!("{:x}", 1_u32 << (cpu % 32));
    for _ in 0..cpu / 32 {
        mask += ",00000000";
    }
    mask
}

/// The batch's side of a running helper.
pub(crate) struct Guard {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Guard {
    /// Starts the helper through `sudo`, which may ask for a password on the
    /// terminal unless `ask` is false.
    pub(crate) fn start(ask: bool) -> Result<Self> {
        let mut command = Command::new("sudo");
        if !ask {
            command.arg("-n");
        }
        // A signal to the whole process group, as Ctrl-C sends, must not end
        // the helper before it restores; ignored signals stay ignored
        // across `exec`.
        let mut child = command
            .args(["sh", "-c", "trap '' INT TERM HUP; exec \"$0\" guard"])
            .arg(std::env::current_exe()?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| format!("sudo: {error}"))?;
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("stdout is piped"));
        let mut guard = Self {
            child,
            stdin,
            stdout,
        };
        guard
            .answer()
            .map_err(|error| format!("the root helper did not start: {error}"))?;
        Ok(guard)
    }

    /// Has packets arriving on `interface` in the namespace of `pid`
    /// processed on `core`.
    pub(crate) fn steer(&mut self, pid: u32, interface: &str, core: usize) -> Result<()> {
        let stdin = self.stdin.as_mut().expect("open until drop");
        writeln!(stdin, "{pid} {interface} {core}")?;
        self.answer()
    }

    fn answer(&mut self) -> Result<()> {
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        match line.trim() {
            "ok" => Ok(()),
            "" => Err("it ended".into()),
            error => Err(error.into()),
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Closing stdin is what makes the helper restore.
        drop(self.stdin.take());
        match self.child.wait() {
            Ok(status) if status.success() => {}
            result => eprintln!("netlab: the root helper failed: {result:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{CpuSettings, cpu_mask, steer};
    use crate::machine::tests::Tree;

    #[test]
    fn settings_are_applied_then_restored() {
        let files = [
            ("sys/devices/system/cpu/intel_pstate/no_turbo", "0\n"),
            (
                "sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
                "powersave\n",
            ),
            (
                "sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference",
                "balance_power\n",
            ),
            (
                "sys/devices/system/cpu/cpu1/cpufreq/scaling_governor",
                "schedutil\n",
            ),
            ("sys/devices/system/cpu/cpu1/online", "1\n"),
        ];
        let tree = Tree::new("guard", &files);
        let read = || {
            files.map(|(path, _)| {
                fs::read_to_string(tree.0.join(path))
                    .expect("read")
                    .trim()
                    .to_owned()
            })
        };
        let settings = CpuSettings::apply(&tree.0).expect("apply");
        assert_eq!(
            read(),
            ["1", "performance", "balance_power", "performance", "1"]
        );
        drop(settings);
        assert_eq!(read(), files.map(|(_, text)| text.trim().to_owned()));
        assert!(!tree.0.join("sys/devices/system/cpu/cpufreq/boost").exists());
    }

    #[test]
    fn masks_are_kernel_bitmaps() {
        assert_eq!(cpu_mask(3), "8");
        assert_eq!(cpu_mask(33), "2,00000000");
        assert!(steer("1 eth0").is_err() && steer("x eth0 1").is_err());
    }
}
