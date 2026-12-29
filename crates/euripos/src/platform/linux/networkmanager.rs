//! `NetworkManager`'s `Metered` property over the system D-Bus.
//!
//! Where `NetworkManager` is absent, or the system bus is, metering is
//! `Unknown` (scope, Principle 4).

use std::future::poll_fn;
use std::pin::pin;

use futures_core::Stream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep};

use super::{RETRY_MAX, retry_after};
use crate::Metering;

const DESTINATION: &str = "org.freedesktop.NetworkManager";
const PATH: &str = "/org/freedesktop/NetworkManager";
const INTERFACE: &str = "org.freedesktop.NetworkManager";

/// Follow `NetworkManager`'s `Metered` on the current runtime.
///
/// The receiver holds `Unknown` until `NetworkManager` answers, and again if
/// it goes away. Its first change is the first answer: `NetworkManager`'s
/// value, or `Unknown` where it, or the system bus, is absent.
pub(super) fn watch_metering() -> watch::Receiver<Metering> {
    let (tx, rx) = watch::channel(Metering::Unknown);
    tokio::spawn(async move {
        let follow = |bus| follow(bus, DESTINATION, &tx);
        keep_following(zbus::Connection::system, follow, &tx).await;
        // Keep the sender, so the receiver reads `Unknown` rather than closed.
        std::future::pending::<()>().await;
    });
    rx
}

/// Runs `follow` ([`follow`]) on the bus `connect` reaches, on a new
/// connection each time one fails. Returns only where the first cannot be
/// made: a host with no bus, which is not asked for one again.
async fn keep_following<B, C, F>(
    connect: impl Fn() -> C,
    follow: impl Fn(B) -> F,
    tx: &watch::Sender<Metering>,
) where
    C: Future<Output = zbus::Result<B>>,
    F: Future<Output = zbus::Result<()>>,
{
    let Ok(mut connection) = connect().await else {
        tx.send_replace(Metering::Unknown);
        return;
    };
    let mut failures = 0;
    loop {
        let since = Instant::now();
        let _ = follow(connection).await;
        tx.send_replace(Metering::Unknown);
        if since.elapsed() > RETRY_MAX {
            // It worked for a while, so this is a new failure.
            failures = 0;
        }
        connection = loop {
            failures += 1;
            sleep(retry_after(failures)).await;
            if let Ok(connection) = connect().await {
                break connection;
            }
        };
    }
}

/// Publish to `tx` the `Metered` of whichever process owns `destination`
/// on `connection`, and `Unknown` while none does. Returns only on a bus
/// error.
async fn follow(
    connection: zbus::Connection,
    destination: &str,
    tx: &watch::Sender<Metering>,
) -> zbus::Result<()> {
    let bus = zbus::fdo::DBusProxy::new(&connection).await?;
    // Subscribed before the owner is asked for, so no change falls between.
    let mut owners = pin!(
        bus.receive_name_owner_changed_with_args(&[(0, destination)])
            .await?
    );
    if !bus.name_has_owner(destination.try_into()?).await? {
        tx.send_replace(Metering::Unknown);
    }
    loop {
        let change = tokio::select! {
            result = follow_owner(&connection, destination, tx) => return result,
            change = poll_fn(|cx| owners.as_mut().poll_next(cx)) => change,
        };
        let Some(change) = change else {
            return Ok(());
        };
        // The owner left: its last value no longer holds.
        if change.args()?.new_owner().is_none() {
            tx.send_replace(Metering::Unknown);
        }
        // Follow the next owner, if any, through a proxy of its own.
    }
}

/// Publish to `tx` the `Metered` the current owner of `destination` reports.
///
/// A proxy caches properties and keeps that cache when the owner leaves, so
/// each owner gets a fresh proxy, whose first value is that owner's.
async fn follow_owner(
    connection: &zbus::Connection,
    destination: &str,
    tx: &watch::Sender<Metering>,
) -> zbus::Result<()> {
    let proxy = zbus::Proxy::new(connection, destination, PATH, INTERFACE).await?;
    // Yields the current value first, then each change.
    let mut changes = pin!(proxy.receive_property_changed::<u32>("Metered").await);
    while let Some(change) = poll_fn(|cx| changes.as_mut().poll_next(cx)).await {
        tx.send_replace(change.get().await.map_or(Metering::Unknown, metering));
    }
    Ok(())
}

/// The metering `NetworkManager`'s `NMMetered` value reports.
///
/// `NM_METERED_YES` (1) and `NM_METERED_GUESS_YES` (3) are metered;
/// `NM_METERED_NO` (2) and `NM_METERED_GUESS_NO` (4) are not;
/// `NM_METERED_UNKNOWN` (0) and anything newer are `Unknown`. A guess counts
/// as the value it guesses: `NetworkManager` guesses yes from evidence on the
/// network itself (an Android hotspot's DHCP option, a cellular or Bluetooth
/// device), and treating a likely-metered link as unmetered costs the user
/// money, while the reverse costs only a deferred background transfer.
pub(super) fn metering(value: u32) -> Metering {
    match value {
        1 | 3 => Metering::Metered,
        2 | 4 => Metering::Unmetered,
        _ => Metering::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::poll_fn;
    use std::io::{BufRead as _, BufReader};
    use std::path::Path;
    use std::pin::Pin;
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use futures_core::Stream as _;
    use tokio::sync::{mpsc, watch};
    use tokio::time::{Instant, sleep, timeout};

    use super::{DESTINATION, follow, keep_following, metering};
    use crate::Metering;

    // The owner-tracking path, against a name this test owns on the session
    // bus: the system bus does not let an unprivileged process own a name.
    // CI starts a session bus for every Linux job that runs tests, so there a
    // missing bus fails the test instead of skipping it.
    #[tokio::test]
    async fn metering_is_answered_with_no_owner_and_unknown_once_the_owner_leaves() {
        let (watcher, owner) = match (
            zbus::Connection::session().await,
            zbus::Connection::session().await,
        ) {
            (Ok(watcher), Ok(owner)) => (watcher, owner),
            (Err(error), _) | (_, Err(error)) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "no session bus in CI: {error}"
                );
                eprintln!("skipped: no session bus: {error}");
                return;
            }
        };
        let name = format!("org.euripos.Test.P{}", std::process::id());
        let tx = Arc::new(watch::channel(Metering::Metered).0);
        let mut rx = tx.subscribe();
        let follower = {
            let (tx, name) = (Arc::clone(&tx), name.clone());
            tokio::spawn(async move { follow(watcher, &name, &tx).await })
        };
        let within = Duration::from_secs(5);

        // Nobody owns the name: the answer is `Unknown`, at once.
        timeout(within, rx.changed()).await.unwrap().unwrap();
        assert_eq!(*rx.borrow_and_update(), Metering::Unknown);

        // An owner that answered metered, then left.
        owner.request_name(name.as_str()).await.unwrap();
        tx.send_replace(Metering::Metered);
        rx.borrow_and_update();
        owner.release_name(name.as_str()).await.unwrap();
        timeout(within, rx.changed()).await.unwrap().unwrap();
        assert_eq!(*rx.borrow_and_update(), Metering::Unknown);

        follower.abort();
    }

    /// A message bus of its own at `path`, killed on drop; `None` where the
    /// host has no `dbus-daemon`, except in CI, whose Linux jobs have one.
    fn bus(path: &Path) -> Option<Bus> {
        let _ = std::fs::remove_file(path);
        let daemon = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--print-address"])
            .arg(format!("--address=unix:path={}", path.display()))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut daemon = match daemon {
            Ok(daemon) => Bus(daemon),
            Err(error) => {
                assert!(std::env::var_os("CI").is_none(), "dbus-daemon: {error}");
                return None;
            }
        };
        // It prints its address once it listens.
        let mut address = String::new();
        let output = daemon.0.stdout.take().unwrap();
        BufReader::new(output).read_line(&mut address).unwrap();
        assert!(address.starts_with("unix:path="), "{address}");
        Some(daemon)
    }

    struct Bus(Child);

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn builder(address: &str) -> zbus::connection::Builder<'static> {
        zbus::connection::Builder::address(address)
    }

    /// A stand-in for `NetworkManager` on the bus at `address`, as `name`: it
    /// answers every call, which are all for its properties, that it is
    /// metered.
    async fn manager(address: &str, name: &'static str) -> tokio::task::JoinHandle<()> {
        let mut calls = builder(address)
            .name(name)
            .build_message_stream()
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Ok(call)) = poll_fn(|cx| Pin::new(&mut calls).poll_next(cx)).await {
                let header = call.header();
                if header.message_type() == zbus::message::Type::MethodCall {
                    let properties = HashMap::from([("Metered", zbus::Variant::U32(1))]);
                    let bus = zbus::Connection::from(&calls);
                    let _ = bus.reply(&header, &properties).await;
                }
            }
        })
    }

    #[tokio::test]
    async fn metering_is_followed_again_once_the_bus_is_back() {
        const NAME: &str = "org.euripos.Test";
        let path = std::env::temp_dir().join(format!("euripos-bus-{}", std::process::id()));
        let address = format!("unix:path={}", path.display());
        let Some(first) = bus(&path) else {
            eprintln!("skipped: no dbus-daemon");
            return;
        };
        let serving = manager(&address, NAME).await;
        let (tx, mut rx) = watch::channel(Metering::Unknown);
        let connect = {
            let address = address.clone();
            move || builder(&address).build()
        };
        let follower = tokio::spawn(async move {
            keep_following(connect, |bus| follow(bus, NAME, &tx), &tx).await;
        });
        let mut reads = async |metering| {
            timeout(Duration::from_secs(30), rx.wait_for(|now| *now == metering))
                .await
                .expect("the metering is followed")
                .unwrap();
        };
        reads(Metering::Metered).await;

        drop(first);
        reads(Metering::Unknown).await;
        serving.abort();

        let _second = bus(&path).unwrap();
        let _serving = manager(&address, NAME).await;
        reads(Metering::Metered).await;

        follower.abort();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(start_paused = true)]
    async fn a_bus_that_keeps_failing_is_tried_less_often_until_it_has_worked() {
        /// What each attempt to connect gives: a connection that lasts this
        /// long, or none.
        const ATTEMPTS: [Option<Duration>; 13] = [
            Some(Duration::ZERO),
            None,
            None,
            // One that fails at once is no recovery.
            Some(Duration::ZERO),
            None,
            None,
            None,
            None,
            // Nor is one that worked for less than the longest wait.
            Some(Duration::from_secs(50)),
            Some(Duration::from_secs(70)),
            None,
            None,
            None,
        ];
        let (attempted, mut attempts) = mpsc::unbounded_channel();
        let script = Mutex::new(ATTEMPTS.into_iter());
        let connect = move || {
            attempted.send(Instant::now()).unwrap();
            let life = script.lock().unwrap().next().flatten();
            async move { life.ok_or(zbus::Error::InvalidReply) }
        };
        let follow = |life| async move {
            sleep(life).await;
            Err(zbus::Error::InvalidReply)
        };
        let (tx, _rx) = watch::channel(Metering::Unknown);
        let follower = tokio::spawn(async move { keep_following(connect, follow, &tx).await });

        let mut last = attempts.recv().await.unwrap();
        let mut waits = Vec::new();
        for life in &ATTEMPTS[..ATTEMPTS.len() - 1] {
            let next = attempts.recv().await.unwrap();
            let failed = last + life.unwrap_or_default();
            waits.push(next.duration_since(failed).as_secs());
            last = next;
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60, 1, 2, 4]);
        follower.abort();
    }

    #[tokio::test]
    async fn a_host_without_a_bus_is_not_asked_again() {
        let (tx, mut rx) = watch::channel(Metering::Unknown);
        let absent = || async { Err(zbus::Error::InvalidReply) };
        // Returns, rather than waiting to try again.
        timeout(
            Duration::from_secs(30),
            keep_following(absent, |bus| follow(bus, DESTINATION, &tx), &tx),
        )
        .await
        .unwrap();
        // The answer is in.
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), Metering::Unknown);
    }

    #[test]
    fn networkmanager_metered_values_map_as_documented() {
        assert_eq!(metering(0), Metering::Unknown);
        assert_eq!(metering(1), Metering::Metered);
        assert_eq!(metering(2), Metering::Unmetered);
        assert_eq!(metering(3), Metering::Metered);
        assert_eq!(metering(4), Metering::Unmetered);
        assert_eq!(metering(5), Metering::Unknown);
    }
}
