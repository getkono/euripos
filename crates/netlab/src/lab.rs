//! The three network namespaces: client, path and server. They live in a user
//! namespace of their own, so building them needs no root.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

use crate::Result;
use crate::command::run;
use crate::guard::Guard;
use crate::machine::Cores;
use crate::profile::{Profile, Protocol};

const SERVER: &str = "10.83.2.2";

/// The origin the clients request over `protocol`.
pub(crate) fn origin(protocol: Protocol) -> String {
    format!("https://{SERVER}:{}", protocol.port())
}

/// The qdisc tree of each direction, for the environment record.
pub(crate) const QDISCS: &str = "netem (delay, loss, slotted jitter) > tbf (rate, 100 ms buffer)";

/// Offloads that would hand netem several packets as one.
const OFFLOADS: &str = "tso off gso off gro off";

/// A process that ends when this value drops or this process ends: it reads
/// its stdin, whose only writer is here.
struct Held(Child);

impl Held {
    /// Starts `command` and waits for the line it prints once it is ready.
    fn start(command: &mut Command) -> Result<Self> {
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut held = Self(child);
        let mut line = String::new();
        BufReader::new(held.0.stdout.take().expect("stdout is piped")).read_line(&mut line)?;
        if line.trim() == "ready" {
            Ok(held)
        } else {
            Err(format!("{command:?} did not start").into())
        }
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

/// Keeps the namespaces it runs in alive while its stdin is open.
const HOLD: [&str; 3] = ["sh", "-c", "echo ready; exec cat"];

pub(crate) struct Lab {
    // Dropped in this order: the server before the namespaces it runs in.
    _server: Held,
    client: Held,
    server: Held,
    path: Held,
    ca: PathBuf,
    cores: Cores,
    steered: bool,
}

impl Lab {
    /// Builds the namespaces and starts the server. With `guard`, packets
    /// are processed on the core of the role that receives them.
    pub(crate) fn build(dir: &Path, cores: Cores, guard: Option<&mut Guard>) -> Result<Self> {
        let path = Held::start(
            Command::new("unshare")
                .args(["--user", "--map-root-user", "--net"])
                .args(HOLD),
        )?;
        let namespace = || {
            Held::start(
                Command::new("nsenter")
                    .arg(format!("--user=/proc/{}/ns/user", path.pid()))
                    .args(["--preserve-credentials", "unshare", "--net"])
                    .args(HOLD),
            )
        };
        let (client, server) = (namespace()?, namespace()?);
        configure(&path, &client, &server)?;
        let steered = guard.is_some();
        if let Some(guard) = guard {
            for (holder, interface, core) in [
                (&client, "client", cores.client),
                (&path, "to-client", cores.path),
                (&path, "to-server", cores.path),
                (&server, "server", cores.server),
            ] {
                guard.steer(holder.pid(), interface, core)?;
            }
        }
        let ca = dir.join("ca.pem");
        let process = Held::start(
            enter(&path, &server, "taskset")
                .args(["-c", &cores.server.to_string()])
                .arg(std::env::current_exe()?)
                .args(["server", SERVER])
                .arg(&ca),
        )?;
        Ok(Self {
            _server: process,
            client,
            server,
            path,
            ca,
            cores,
            steered,
        })
    }

    /// The controlled variables this lab sets.
    pub(crate) fn environment(&self) -> Result<[(String, Value); 3]> {
        let mut offloads = Vec::new();
        for (holder, interface) in [
            (&self.client, "client"),
            (&self.path, "to-client"),
            (&self.path, "to-server"),
            (&self.server, "server"),
        ] {
            let features = run(enter(&self.path, holder, "ethtool").args(["-k", interface]))?;
            let on = |name: &str| {
                features
                    .lines()
                    .any(|line| line.starts_with(&format!("{name}: on")))
            };
            offloads.push(json!({
                "interface": interface,
                "tso": on("tcp-segmentation-offload"),
                "gso": on("generic-segmentation-offload"),
                "gro": on("generic-receive-offload"),
            }));
        }
        Ok([
            ("offloads".into(), json!(offloads)),
            ("qdiscs".into(), json!(QDISCS)),
            ("packets_steered_to_role_cores".into(), json!(self.steered)),
        ])
    }

    /// Replaces the path: both directions of `profile`, with empty queues and
    /// loss drawn from `seed`.
    pub(crate) fn shape(&self, profile: &Profile, seed: u64) -> Result<()> {
        let mut script = String::new();
        for (interface, kbit, seed) in [
            ("to-client", profile.down_kbit, seed * 2),
            ("to-server", profile.up_kbit, seed * 2 + 1),
        ] {
            script += &format!(
                "tc qdisc del dev {interface} root 2>/dev/null || true\n\
                 tc qdisc add dev {interface} root handle 1: netem {}\n\
                 tc qdisc add dev {interface} parent 1:1 handle 10: tbf {}\n",
                profile.netem(seed),
                Profile::tbf(kbit),
            );
        }
        self.sh(&self.path, &script)
    }

    /// Runs a client to its end and returns what it printed, and the bytes
    /// its interface sent and received. A client still running after `limit`
    /// is an error.
    pub(crate) fn run_client(
        &self,
        client: &Path,
        args: &[String],
        limit: Duration,
    ) -> Result<(String, [u64; 2])> {
        let before = self.wire_bytes()?;
        // An environment of its own: this shell's proxy settings would send
        // the requests elsewhere, and the system bus would tell the client
        // about the host's network rather than the lab's.
        // `setpriv` ends the client when this process dies, however it dies.
        let printed = run(enter(&self.path, &self.client, "setpriv")
            .args(["--pdeathsig", "TERM", "timeout"])
            .args(["--kill-after=5", &limit.as_secs().to_string()])
            .args(["taskset", "-c", &self.cores.client.to_string(), "env", "-i"])
            .arg(format!("SSL_CERT_FILE={}", self.ca.display()))
            .arg("DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent")
            .arg(client)
            .args(args))?;
        let after = self.wire_bytes()?;
        Ok((printed, [after[0] - before[0], after[1] - before[1]]))
    }

    fn wire_bytes(&self) -> Result<[u64; 2]> {
        let table = std::fs::read_to_string(format!("/proc/{}/net/dev", self.client.pid()))?;
        parse_wire_bytes(&table).ok_or_else(|| "no counters for the client's interface".into())
    }

    fn sh(&self, holder: &Held, script: &str) -> Result<()> {
        sh(&self.path, holder, script)
    }
}

/// `program`, inside the network namespace of `holder`. `user` is the holder
/// of the user namespace all three share.
fn enter(user: &Held, holder: &Held, program: &str) -> Command {
    let mut command = Command::new("nsenter");
    command
        .arg(format!("--user=/proc/{}/ns/user", user.pid()))
        .arg("--preserve-credentials")
        .arg(format!("--net=/proc/{}/ns/net", holder.pid()))
        .arg(program);
    command
}

fn sh(user: &Held, holder: &Held, script: &str) -> Result<()> {
    run(enter(user, holder, "sh").args(["-ec", script]))?;
    Ok(())
}

/// client (10.83.1.2) - (10.83.1.1) path (10.83.2.1) - (10.83.2.2) server.
fn configure(path: &Held, client: &Held, server: &Held) -> Result<()> {
    // Before the links exist, so no interface sends router solicitations.
    let quiet = "echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6\n";
    sh(path, client, quiet)?;
    sh(path, server, quiet)?;
    let mut script = format!("{quiet}echo 1 > /proc/sys/net/ipv4/ip_forward\n");
    for (name, subnet, holder) in [("client", 1, client), ("server", 2, server)] {
        // Permanent neighbours: an ARP exchange lost to netem would add a
        // second to whichever run it fell in.
        script += &format!(
            "ip link add to-{name} address 02:00:00:00:0{subnet}:01 type veth \
                peer name {name} address 02:00:00:00:0{subnet}:02 netns {pid}\n\
             ethtool -K to-{name} {OFFLOADS}\n\
             ip addr add 10.83.{subnet}.1/30 dev to-{name}\n\
             ip link set to-{name} up\n\
             ip neigh replace 10.83.{subnet}.2 lladdr 02:00:00:00:0{subnet}:02 dev to-{name} nud permanent\n",
            pid = holder.pid(),
        );
    }
    sh(path, path, &script)?;
    for (name, subnet, holder) in [("client", 1, client), ("server", 2, server)] {
        // The kernel remembers a destination's congestion state between
        // connections, which would carry one run into the next.
        sh(
            path,
            holder,
            &format!(
                "ethtool -K {name} {OFFLOADS}\n\
                 ip link set lo up\n\
                 ip addr add 10.83.{subnet}.2/30 dev {name}\n\
                 ip link set {name} up\n\
                 ip neigh replace 10.83.{subnet}.1 lladdr 02:00:00:00:0{subnet}:01 dev {name} nud permanent\n\
                 ip route add default via 10.83.{subnet}.1\n\
                 echo 1 > /proc/sys/net/ipv4/tcp_no_metrics_save\n"
            ),
        )?;
    }
    Ok(())
}

/// Bytes sent and received on `client` in `/proc/net/dev`.
fn parse_wire_bytes(table: &str) -> Option<[u64; 2]> {
    let line = table
        .lines()
        .find_map(|line| line.trim().strip_prefix("client:"))?;
    let mut fields = line.split_whitespace();
    let received = fields.next()?.parse().ok()?;
    let sent = fields.nth(7)?.parse().ok()?;
    Some([sent, received])
}

#[cfg(test)]
mod tests {
    use super::parse_wire_bytes;

    #[test]
    fn wire_bytes_come_from_the_client_interface() {
        let table = "Inter-|   Receive\n face |bytes\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n\
            client:  1500 3 0 0 0 0 0 0 700 2 0 0 0 0 0 0\n";
        assert_eq!(parse_wire_bytes(table), Some([700, 1500]));
        assert_eq!(parse_wire_bytes("lo: 1"), None);
    }
}
