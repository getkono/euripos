//! The network monitor: one per process, it keeps the current
//! [`NetworkFacts`] and tells consumers when the network changes.
//!
//! A platform supplies a [`Source`]: a way to read the facts now and a signal
//! that they may have changed. The monitor decides what counts as a change,
//! the same way on every platform. A platform signal is only a reason to look
//! again: the monitor reads the facts once the signals settle, and publishes
//! them only when they differ from what it published last. A new network, or
//! the loss of one, is published only once a second reading confirms it, so a
//! moment in which the platform reports nothing, or a flood of signals that
//! change nothing, never reads as a network change. See
//! `docs/design/network-context.md`.

use std::fmt;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use crate::NetworkFacts;
use crate::facts::NetworkId;
use crate::marker::NotUnwindSafe;
use crate::platform;

/// How long the platform must stay quiet after a signal before the facts are
/// read.
const SETTLE: Duration = Duration::from_millis(50);

/// The longest a stream of signals may delay a reading.
const MAX_SETTLE: Duration = Duration::from_secs(1);

/// How long after a reading that shows a new network, or none, the second
/// reading that confirms it is taken.
const CONFIRM: Duration = Duration::from_millis(500);

/// How long the first caller of [`NetworkMonitor::global`] waits for the
/// first reading.
const STARTUP: Duration = Duration::from_millis(500);

/// What a platform reports about the network.
pub(crate) trait Source {
    /// The facts as the platform reports them now. It may block briefly on
    /// a local system call: the monitor has its thread to itself.
    fn observe(&mut self) -> NetworkFacts;

    /// How many blocks the platform put on this process's traffic and then
    /// ended on the same network, counted from when the source opened, as of
    /// the last [`observe`](Self::observe). Counted by the platform as each
    /// block ends, so a block that begins and ends between two readings is
    /// still counted. Only Android blocks traffic (Doze, App Standby).
    fn resumes(&self) -> u64 {
        0
    }

    /// Resolves when something the facts are read from may have changed.
    ///
    /// Cancel-safe: the monitor drops it to stop waiting.
    fn changed(&mut self) -> impl Future<Output = ()>;
}

/// What the monitor publishes: the facts, and the platform's count of ended
/// blocks ([`Source::resumes`]). The count is internal, so it stays out of
/// [`NetworkFacts`] and the public impls derived on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reading {
    pub(crate) facts: NetworkFacts,
    pub(crate) resumes: u64,
}

impl Reading {
    const UNKNOWN: Self = Self {
        facts: NetworkFacts::UNKNOWN,
        resumes: 0,
    };

    fn of<S: Source>(source: &mut S) -> Self {
        let facts = source.observe();
        Self {
            facts,
            resumes: source.resumes(),
        }
    }
}

/// A change between two published readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkEvent {
    /// Traffic now leaves through another network.
    Changed(NetworkId),
    /// The network is the same, and another fact about it changed.
    FactsChanged,
    /// The network is the same, and the platform stopped blocking this
    /// process's traffic on it (Android's Doze or App Standby ended):
    /// connections that sat idle through the block may be dead.
    Resumed,
    /// No network is left to send traffic through.
    Lost,
}

impl NetworkEvent {
    /// The event that turns `from` into `to`, if they differ.
    ///
    /// A resume is told from the count of ended blocks, not from a blocked
    /// state in the two readings: a block that began and ended between them
    /// leaves the facts as they were.
    pub(crate) fn between(from: &Reading, to: &Reading) -> Option<Self> {
        match (from.facts.network, to.facts.network) {
            (_, Some(network)) if from.facts.network != to.facts.network => {
                Some(Self::Changed(network))
            }
            (Some(_), None) => Some(Self::Lost),
            _ if from.resumes != to.resumes => Some(Self::Resumed),
            _ if from.facts != to.facts => Some(Self::FactsChanged),
            _ => None,
        }
    }
}

/// One uninterrupted stay on a network: what the pool keys connections by, so
/// that none outlives the network it was made on. See
/// `docs/design/network-context.md`, "Connections across a network change".
///
/// A stay ends when the network it is on is replaced or lost, and a return to
/// the same network is another stay. A network that becomes known where none
/// was ends nothing: no connection is known to have lost its network.
///
/// Two stays are equal when they are the same one; every stay in a process
/// comes from its one monitor.
#[derive(Debug, Clone)]
pub(crate) struct Stay {
    number: u64,
    now: watch::Receiver<u64>,
}

impl Stay {
    /// The stay `now`, which holds the current one's number, is on.
    pub(crate) fn current(now: &watch::Receiver<u64>) -> Self {
        let now = now.clone();
        let number = *now.borrow();
        Self { number, now }
    }

    pub(crate) fn is_over(&self) -> bool {
        *self.now.borrow() != self.number
    }

    /// Resolves once the stay is over.
    pub(crate) async fn over(mut self) {
        let number = self.number;
        if self.now.wait_for(|now| *now != number).await.is_err() {
            // The monitor stopped: no change will be seen.
            std::future::pending::<()>().await;
        }
    }
}

impl PartialEq for Stay {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}

impl Eq for Stay {}

impl Hash for Stay {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.number.hash(state);
    }
}

/// The count of ended blocks ([`Source::resumes`]) as it was when this was
/// taken: what the pool drops its connections by when the platform stops
/// blocking this process's traffic. See `docs/design/android.md`, "Resume after
/// Doze".
///
/// It is apart from the [`Stay`], which a block leaves as it was: ending that
/// would fail the requests in flight.
#[derive(Debug, Clone)]
pub(crate) struct Resumes {
    count: u64,
    now: watch::Receiver<Reading>,
}

impl Resumes {
    /// The count in the last of the `readings` published.
    pub(crate) fn current(readings: &watch::Receiver<Reading>) -> Self {
        let now = readings.clone();
        let count = now.borrow().resumes;
        Self { count, now }
    }

    pub(crate) fn count(&self) -> u64 {
        self.count
    }

    /// Resolves once another block has ended.
    pub(crate) async fn next(mut self) {
        let count = self.count;
        let next = self.now.wait_for(|reading| reading.resumes != count);
        if next.await.is_err() {
            // The monitor stopped: no resume will be seen.
            std::future::pending::<()>().await;
        }
    }
}

/// Publishes `reading`, and ends the stay if it leaves the network published
/// before it.
///
/// The stay ends while the facts are locked, so both orders hold: whoever
/// reads the new facts finds the stay over, and whoever sees the stay end
/// reads the facts that ended it.
fn publish(facts: &watch::Sender<Reading>, stay: &watch::Sender<u64>, reading: Reading) {
    facts.send_modify(|published| {
        let before = std::mem::replace(published, reading);
        let event = NetworkEvent::between(&before, published);
        if before.facts.network.is_some()
            && matches!(event, Some(NetworkEvent::Changed(_) | NetworkEvent::Lost))
        {
            stay.send_modify(|number| *number += 1);
        }
    });
}

/// The process-wide network monitor.
pub(crate) struct NetworkMonitor {
    facts: watch::Receiver<Reading>,
    /// The number of the current [`Stay`].
    stay: watch::Receiver<u64>,
    /// Told of the first reading, until a caller has waited for it.
    first: Mutex<Option<mpsc::Receiver<()>>>,
}

impl NetworkMonitor {
    /// The monitor, started on first use, once its first reading is in or
    /// the first caller has waited [`STARTUP`] for it. `None` where the
    /// platform reports nothing about the network, or the monitor could not
    /// start.
    pub(crate) fn global() -> Option<&'static Self> {
        let monitor = Self::started()?;
        let mut first = monitor.first.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(first) = first.take() {
            // Bounded: a monitor slower than this starts out `Unknown`.
            let _ = first.recv_timeout(STARTUP);
        }
        Some(monitor)
    }

    /// The current stay, from a monitor this starts if need be, without
    /// waiting for its first reading: a connection made before that has no
    /// known network to lose. `None` where [`global`](Self::global) is.
    pub(crate) fn stay() -> Option<Stay> {
        Self::started().map(|monitor| Stay::current(&monitor.stay))
    }

    /// The blocks ended so far, from a monitor this starts if need be, without
    /// waiting for its first reading. `None` where [`global`](Self::global) is.
    pub(crate) fn resumes() -> Option<Resumes> {
        Self::started().map(|monitor| Resumes::current(&monitor.facts))
    }

    fn started() -> Option<&'static Self> {
        static MONITOR: OnceLock<Option<NetworkMonitor>> = OnceLock::new();
        MONITOR.get_or_init(Self::start).as_ref()
    }

    /// Start the monitor on a thread of its own.
    ///
    /// The monitor runs on its own current-thread runtime, so it outlives
    /// the runtime of whichever caller started it and needs none.
    fn start() -> Option<Self> {
        if !platform::OBSERVES_NETWORK {
            return None;
        }
        let (tx, rx) = watch::channel(Reading::UNKNOWN);
        let (stay_tx, stay) = watch::channel(0);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("euripos-network".into())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    let Some(source) = platform::network_source().await else {
                        return;
                    };
                    run(source, |reading| {
                        publish(&tx, &stay_tx, reading);
                        // The first reading is in; a caller may have given up waiting.
                        let _ = ready_tx.try_send(());
                    })
                    .await;
                });
            })
            .ok()?;
        Some(Self {
            facts: rx,
            stay,
            first: Mutex::new(Some(ready_rx)),
        })
    }

    /// The facts published last.
    pub(crate) fn facts(&self) -> NetworkFacts {
        self.facts.borrow().facts.clone()
    }

    /// The facts now and each change to them, from a monitor this starts if
    /// need be, without waiting for its first reading. Where
    /// [`global`](Self::global) is `None`, nothing is known and nothing
    /// changes.
    pub(crate) fn watch() -> NetworkFactsWatcher {
        Self::started().map_or_else(
            // The sender is gone, as a stopped monitor's is.
            || NetworkFactsWatcher::new(watch::channel(Reading::UNKNOWN).1),
            Self::watcher,
        )
    }

    /// `self.facts` is never marked as seen, so a clone of it has the latest
    /// reading still to see, or the first one to wait for.
    fn watcher(&self) -> NetworkFactsWatcher {
        NetworkFactsWatcher::new(self.facts.clone())
    }

    /// The changes published from now on.
    #[cfg(test)]
    pub(crate) fn changes(&self) -> Changes {
        let mut facts = self.facts.clone();
        let last = facts.borrow_and_update().clone();
        Changes { facts, last }
    }
}

/// The changes a monitor publishes, in order. Changes published faster than
/// they are read are folded into one, from the last reading read to the
/// newest.
#[cfg(test)]
pub(crate) struct Changes {
    facts: watch::Receiver<Reading>,
    last: Reading,
}

#[cfg(test)]
impl Changes {
    /// Resolves to the next change, or `None` once the monitor has stopped.
    pub(crate) async fn next(&mut self) -> Option<NetworkEvent> {
        loop {
            self.facts.changed().await.ok()?;
            let next = self.facts.borrow_and_update().clone();
            let event = NetworkEvent::between(&self.last, &next);
            self.last = next;
            if event.is_some() {
                return event;
            }
        }
    }
}

/// Follows what the platform reports about the network, without polling.
///
/// Made by [`Client::watch_network_facts`](crate::Client::watch_network_facts).
/// [`next`](Self::next) resolves to the facts as they are, and then each time
/// any of them changes:
///
/// - A change of [`NetworkFacts::network`] alone is reported, so a caller can
///   restart what it measures per network.
/// - Facts equal to the ones returned last are not. In particular, the end of
///   Doze on Android is not reported when the network is the same after it.
/// - A caller that reads slowly gets the latest facts, not every one between:
///   it does not learn of a network the device left and came back to since
///   the last call.
///
/// A new network, or the loss of one, is reported once it has lasted about
/// half a second. Dropping the watcher affects nothing else.
#[must_use = "a watcher reports nothing until `next` is awaited"]
pub struct NetworkFactsWatcher {
    readings: watch::Receiver<Reading>,
    /// The facts returned last.
    last: Option<NetworkFacts>,
    _unwind: NotUnwindSafe,
}

impl NetworkFactsWatcher {
    fn new(readings: watch::Receiver<Reading>) -> Self {
        Self {
            readings,
            last: None,
            _unwind: NotUnwindSafe::default(),
        }
    }

    /// Resolves to the current facts on the first call, and to the facts
    /// after the next change on each later one.
    ///
    /// The first call waits for the process's first reading of the network,
    /// if that is not in yet, without blocking the thread. Where the platform
    /// reports nothing about the network, it resolves to facts that are all
    /// `Unknown`.
    ///
    /// Resolves to `None` once no change can follow, because nothing watches
    /// the network. It needs no runtime, and is cancel-safe: dropping the
    /// future loses no change.
    pub async fn next(&mut self) -> Option<NetworkFacts> {
        loop {
            let facts = if self.readings.changed().await.is_ok() {
                self.readings.borrow_and_update().facts.clone()
            } else if self.last.is_none() {
                // The monitor ended before its first reading.
                NetworkFacts::UNKNOWN
            } else {
                return None;
            };
            if self.last.as_ref() != Some(&facts) {
                self.last = Some(facts.clone());
                return Some(facts);
            }
        }
    }
}

impl fmt::Debug for NetworkFactsWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkFactsWatcher")
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

/// What to do with a reading.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Publish this reading.
    Publish(Reading),
    /// Read again after [`CONFIRM`]; publish nothing yet.
    Confirm,
    /// Nothing to publish.
    Hold,
}

/// Decides which readings are published.
///
/// A reading on the network published last is published as soon as any fact,
/// or the count of ended blocks, differs. A reading on another network, or on
/// none, is held until the next reading names the same network, so a reading
/// taken while the platform is mid-change is never published on its own.
struct Settler {
    published: Reading,
    candidate: Option<Reading>,
}

impl Settler {
    fn new(published: Reading) -> Self {
        Self {
            published,
            candidate: None,
        }
    }

    fn step(&mut self, reading: Reading) -> Step {
        if reading.facts.network == self.published.facts.network {
            self.candidate = None;
            if reading == self.published {
                return Step::Hold;
            }
        } else if self
            .candidate
            .take()
            .is_none_or(|candidate| candidate.facts.network != reading.facts.network)
        {
            self.candidate = Some(reading);
            return Step::Confirm;
        }
        self.published = reading.clone();
        Step::Publish(reading)
    }
}

/// Run the monitor over `source`, calling `publish` with the first reading
/// and with every change after it. Never returns.
async fn run<S: Source>(mut source: S, mut publish: impl FnMut(Reading)) {
    let first = Reading::of(&mut source);
    publish(first.clone());
    let mut settler = Settler::new(first);
    let mut confirm_at = None;
    loop {
        if let Some(at) = confirm_at.take() {
            absorb_until(&mut source, at).await;
        } else {
            source.changed().await;
            settle(&mut source).await;
        }
        match settler.step(Reading::of(&mut source)) {
            Step::Publish(reading) => publish(reading),
            Step::Confirm => confirm_at = Some(Instant::now() + CONFIRM),
            Step::Hold => {}
        }
    }
}

/// Wait until `source` has been quiet for [`SETTLE`], or [`MAX_SETTLE`] has
/// passed.
async fn settle<S: Source>(source: &mut S) {
    let deadline = Instant::now() + MAX_SETTLE;
    loop {
        let quiet = (Instant::now() + SETTLE).min(deadline);
        tokio::select! {
            () = source.changed() => {}
            () = sleep_until(quiet) => return,
        }
    }
}

/// Wait until `at`, taking every signal `source` gives meanwhile.
async fn absorb_until<S: Source>(source: &mut S, at: Instant) {
    loop {
        tokio::select! {
            () = source.changed() => {}
            () = sleep_until(at) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::pin::pin;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Duration;

    use tokio::sync::mpsc;
    use tokio::time::sleep;

    use super::{
        CONFIRM, MAX_SETTLE, NetworkEvent, NetworkMonitor, Reading, Resumes, Settler, Source, Stay,
        Step, publish, run,
    };
    use crate::facts::{IpAvailability, Metering, NetworkFacts, NetworkId};

    fn reading(facts: NetworkFacts) -> Reading {
        Reading { facts, resumes: 0 }
    }

    fn on(network: u32) -> Reading {
        reading(NetworkFacts {
            network: Some(NetworkId::from_key(&network)),
            ipv4: IpAvailability::Available,
            ..NetworkFacts::UNKNOWN
        })
    }

    fn metered(network: u32) -> Reading {
        let mut metered = on(network);
        metered.facts.metering = Metering::Metered;
        metered
    }

    fn lost() -> Reading {
        reading(NetworkFacts {
            ipv4: IpAvailability::Unavailable,
            ipv6: IpAvailability::Unavailable,
            ..NetworkFacts::UNKNOWN
        })
    }

    /// `reading` once the platform has ended `resumes` blocks.
    fn resumed(reading: Reading, resumes: u64) -> Reading {
        Reading { resumes, ..reading }
    }

    /// A monitor that publishes what `facts` receives.
    fn monitor(facts: tokio::sync::watch::Receiver<Reading>) -> NetworkMonitor {
        NetworkMonitor {
            facts,
            stay: tokio::sync::watch::channel(0).1,
            first: std::sync::Mutex::default(),
        }
    }

    /// What `future` resolves to without waiting, if it does.
    async fn ready<T>(future: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            value = future => Some(value),
            () = std::future::ready(()) => None,
        }
    }

    /// A waker that calls a function, on the thread that wakes it.
    struct OnWake<F>(F);

    impl<F: Fn() + Send + Sync + 'static> OnWake<F> {
        fn waker(call: F) -> Waker {
            Waker::from(Arc::new(Self(call)))
        }
    }

    impl<F: Fn() + Send + Sync + 'static> Wake for OnWake<F> {
        fn wake(self: Arc<Self>) {
            (self.0)();
        }
    }

    // No tokio runtime here: whatever polls the future is told to poll again.
    #[test]
    fn a_watcher_needs_no_runtime() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let mut watcher = monitor(rx).watcher();
        for reading in [on(1), on(2)] {
            let (wake, woken) = std::sync::mpsc::channel();
            let waker = OnWake::waker(move || wake.send(()).unwrap());
            let mut cx = Context::from_waker(&waker);
            let mut next = pin!(watcher.next());
            assert_eq!(next.as_mut().poll(&mut cx), Poll::Pending);
            tx.send_replace(reading.clone());
            assert_eq!(woken.try_recv(), Ok(()));
            assert_eq!(
                next.as_mut().poll(&mut cx),
                Poll::Ready(Some(reading.facts))
            );
        }
    }

    #[tokio::test]
    async fn a_watcher_waits_for_the_first_reading_and_then_reports_each_change() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let monitor = monitor(rx);
        let mut watcher = monitor.watcher();
        assert_eq!(ready(watcher.next()).await, None, "nothing is read yet");
        // The second differs from the first in its network alone, the third
        // from the second in its metering alone.
        for reading in [on(1), on(2), metered(2), lost()] {
            tx.send_replace(reading.clone());
            assert_eq!(ready(watcher.next()).await, Some(Some(reading.facts)));
            assert_eq!(ready(watcher.next()).await, None, "nothing changed");
        }
    }

    // Unknown facts are a reading like any other: the watcher does not wait
    // for better ones.
    #[tokio::test]
    async fn a_watcher_reports_a_first_reading_that_knows_nothing() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let mut watcher = monitor(rx).watcher();
        tx.send_replace(Reading::UNKNOWN);
        let first = ready(watcher.next()).await;
        assert_eq!(first, Some(Some(NetworkFacts::UNKNOWN)));
    }

    #[tokio::test]
    async fn a_watcher_leaves_out_readings_whose_facts_are_the_same() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let mut watcher = monitor(rx).watcher();
        tx.send_replace(on(1));
        assert_eq!(ready(watcher.next()).await, Some(Some(on(1).facts)));
        tx.send_replace(resumed(on(1), 1));
        assert_eq!(ready(watcher.next()).await, None, "only a block ended");
        tx.send_replace(on(2));
        tx.send_replace(on(1));
        assert_eq!(ready(watcher.next()).await, None, "it is back");
    }

    #[tokio::test]
    async fn a_slow_or_late_watcher_gets_the_latest_facts() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let monitor = monitor(rx);
        let mut slow = monitor.watcher();
        for reading in [on(1), on(2), metered(3)] {
            tx.send_replace(reading);
        }
        let mut late = monitor.watcher();
        for watcher in [&mut slow, &mut late] {
            assert_eq!(ready(watcher.next()).await, Some(Some(metered(3).facts)));
            assert_eq!(ready(watcher.next()).await, None);
        }
    }

    #[tokio::test]
    async fn a_dropped_watcher_leaves_the_monitor_and_other_watchers_as_they_were() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let monitor = monitor(rx);
        let mut kept = monitor.watcher();
        let mut dropped = monitor.watcher();
        tx.send_replace(on(1));
        assert_eq!(ready(dropped.next()).await, Some(Some(on(1).facts)));
        drop(dropped);
        assert_eq!(ready(kept.next()).await, Some(Some(on(1).facts)));
        tx.send_replace(on(2));
        assert_eq!(monitor.facts(), on(2).facts);
        assert_eq!(ready(kept.next()).await, Some(Some(on(2).facts)));
    }

    #[tokio::test]
    async fn a_watcher_ends_with_the_monitor_after_one_answer() {
        let (tx, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let monitor = monitor(rx);
        let mut before_a_reading = monitor.watcher();
        let mut after_one = monitor.watcher();
        tx.send_replace(on(1));
        assert_eq!(ready(after_one.next()).await, Some(Some(on(1).facts)));
        drop(tx);
        assert_eq!(ready(after_one.next()).await, Some(None));
        assert_eq!(
            ready(before_a_reading.next()).await,
            Some(Some(on(1).facts))
        );
        assert_eq!(ready(before_a_reading.next()).await, Some(None));

        // One that never read anything, as where nothing can be observed.
        let (_, rx) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let mut watcher = super::NetworkFactsWatcher::new(rx);
        let first = ready(watcher.next()).await;
        assert_eq!(first, Some(Some(NetworkFacts::UNKNOWN)));
        assert_eq!(ready(watcher.next()).await, Some(None));
    }

    #[test]
    fn a_stay_ends_when_its_network_is_left_and_not_otherwise() {
        let (facts, _facts) = tokio::sync::watch::channel(Reading::UNKNOWN);
        let (number, now) = tokio::sync::watch::channel(0);
        let unknown = Stay::current(&now);
        for reading in [on(1), metered(1), resumed(on(1), 1)] {
            publish(&facts, &number, reading);
            assert!(!unknown.is_over(), "no network was left");
        }
        publish(&facts, &number, on(2));
        assert!(unknown.is_over(), "network 1 was replaced");

        let second = Stay::current(&now);
        publish(&facts, &number, lost());
        assert!(second.is_over(), "network 2 was lost");
        let none = Stay::current(&now);
        publish(&facts, &number, on(2));
        assert!(!none.is_over(), "there was no network to leave");
        assert_ne!(Stay::current(&now), second, "a return is another stay");
    }

    // A request sent on the news of a change must not find a connection of
    // the network just left.
    #[test]
    fn a_stay_is_over_before_a_watcher_is_told_of_the_change() {
        let (facts, seen) = tokio::sync::watch::channel(on(1));
        let (number, now) = tokio::sync::watch::channel(0);
        let mut watcher = super::NetworkFactsWatcher::new(seen);
        for reading in [on(2), lost()] {
            let stay = Stay::current(&now);
            let (wake, over_when_woken) = std::sync::mpsc::channel();
            let waker = OnWake::waker(move || wake.send(stay.is_over()).unwrap());
            let mut next = pin!(watcher.next());
            let polled = next.as_mut().poll(&mut Context::from_waker(&waker));
            assert_eq!(polled, Poll::Pending);
            publish(&facts, &number, reading);
            assert_eq!(over_when_woken.try_recv(), Ok(true));
            assert!(next.poll(&mut Context::from_waker(&waker)).is_ready());
        }
    }

    /// A platform whose readings and signals the test sets.
    #[derive(Clone)]
    struct Fake {
        now: Rc<RefCell<Reading>>,
        readings: Rc<Cell<usize>>,
    }

    struct FakeSource {
        fake: Fake,
        signals: mpsc::UnboundedReceiver<()>,
        resumes: u64,
    }

    impl Source for FakeSource {
        fn observe(&mut self) -> NetworkFacts {
            self.fake.readings.set(self.fake.readings.get() + 1);
            let now = self.fake.now.borrow().clone();
            self.resumes = now.resumes;
            now.facts
        }

        fn resumes(&self) -> u64 {
            self.resumes
        }

        async fn changed(&mut self) {
            if self.signals.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Run the monitor over a fake platform that starts on `initial`, and
    /// return the fake, its signal sender and every published reading.
    fn start(initial: Reading) -> (Fake, mpsc::UnboundedSender<()>, Rc<RefCell<Vec<Reading>>>) {
        let fake = Fake {
            now: Rc::new(RefCell::new(initial)),
            readings: Rc::new(Cell::new(0)),
        };
        let (signal, signals) = mpsc::unbounded_channel();
        let published = Rc::new(RefCell::new(Vec::new()));
        let source = FakeSource {
            fake: fake.clone(),
            signals,
            resumes: 0,
        };
        let sink = Rc::clone(&published);
        tokio::task::spawn_local(run(source, move |reading| sink.borrow_mut().push(reading)));
        (fake, signal, published)
    }

    fn set(fake: &Fake, reading: Reading) {
        *fake.now.borrow_mut() = reading;
    }

    async fn local<F: Future>(test: F) -> F::Output {
        tokio::task::LocalSet::new().run_until(test).await
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_reading_is_published_at_once() {
        local(async {
            let (_fake, _signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            assert_eq!(*published.borrow(), [on(1)]);
        })
        .await;
    }

    // tailscale#17523: the platform briefly reports no interfaces, then the
    // same ones again.
    #[tokio::test(start_paused = true)]
    async fn a_brief_empty_reading_with_a_signal_back_is_not_a_change() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, lost());
            signal.send(()).unwrap();
            sleep(Duration::from_millis(200)).await;
            set(&fake, on(1));
            signal.send(()).unwrap();
            sleep(Duration::from_secs(10)).await;
            assert_eq!(*published.borrow(), [on(1)]);
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_brief_empty_reading_with_no_signal_back_is_not_a_change() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, lost());
            signal.send(()).unwrap();
            sleep(Duration::from_millis(100)).await;
            set(&fake, on(1));
            sleep(Duration::from_secs(10)).await;
            assert_eq!(*published.borrow(), [on(1)]);
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_brief_other_network_is_not_a_change() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, on(2));
            signal.send(()).unwrap();
            sleep(Duration::from_millis(100)).await;
            set(&fake, on(1));
            sleep(Duration::from_secs(10)).await;
            assert_eq!(*published.borrow(), [on(1)]);
        })
        .await;
    }

    // A flood of route signals, none of which changes the facts.
    #[tokio::test(start_paused = true)]
    async fn a_signal_flood_that_changes_nothing_is_not_a_change() {
        local(async {
            let (fake, signal, published) = start(on(1));
            for _ in 0..1_000 {
                for _ in 0..100 {
                    signal.send(()).unwrap();
                }
                sleep(Duration::from_millis(10)).await;
            }
            sleep(Duration::from_secs(10)).await;
            assert_eq!(*published.borrow(), [on(1)]);
            // 100 000 signals over 10 s are read about once per MAX_SETTLE,
            // not once per signal: the first reading, ten during the flood
            // and one after it, with one to spare.
            assert_eq!(MAX_SETTLE, Duration::from_secs(1));
            assert!(
                fake.readings.get() <= 13,
                "{} readings",
                fake.readings.get()
            );
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_lasting_new_network_is_published_once_confirmed() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, on(2));
            signal.send(()).unwrap();
            sleep(CONFIRM / 2).await;
            assert_eq!(*published.borrow(), [on(1)]);
            sleep(Duration::from_secs(10)).await;
            assert_eq!(*published.borrow(), [on(1), on(2)]);
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_lasting_loss_is_published_once_confirmed() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, lost());
            signal.send(()).unwrap();
            sleep(Duration::from_secs(10)).await;
            assert_eq!(*published.borrow(), [on(1), lost()]);
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_fact_change_on_the_same_network_is_published_without_confirmation() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, metered(1));
            signal.send(()).unwrap();
            sleep(CONFIRM / 2).await;
            assert_eq!(*published.borrow(), [on(1), metered(1)]);
        })
        .await;
    }

    #[test]
    fn the_settler_confirms_only_a_repeated_network() {
        let mut settler = Settler::new(on(1));
        assert_eq!(settler.step(on(2)), Step::Confirm);
        assert_eq!(settler.step(on(3)), Step::Confirm);
        assert_eq!(settler.step(on(3)), Step::Publish(on(3)));
        assert_eq!(settler.step(on(3)), Step::Hold);
        assert_eq!(settler.step(lost()), Step::Confirm);
        assert_eq!(settler.step(on(3)), Step::Hold);
        assert_eq!(settler.step(lost()), Step::Confirm);
        assert_eq!(settler.step(lost()), Step::Publish(lost()));
    }

    #[test]
    fn events_name_what_changed() {
        assert_eq!(
            NetworkEvent::between(&on(1), &on(2)),
            Some(NetworkEvent::Changed(NetworkId::from_key(&2_u32)))
        );
        assert_eq!(
            NetworkEvent::between(&lost(), &on(1)),
            Some(NetworkEvent::Changed(NetworkId::from_key(&1_u32)))
        );
        assert_eq!(
            NetworkEvent::between(&on(1), &lost()),
            Some(NetworkEvent::Lost)
        );
        assert_eq!(
            NetworkEvent::between(&on(1), &metered(1)),
            Some(NetworkEvent::FactsChanged)
        );
        assert_eq!(NetworkEvent::between(&on(1), &on(1)), None);
    }

    #[test]
    fn the_end_of_a_block_on_the_same_network_is_a_resume() {
        assert_eq!(
            NetworkEvent::between(&on(1), &resumed(on(1), 1)),
            Some(NetworkEvent::Resumed)
        );
        // Two blocks ended between readings are one resume.
        assert_eq!(
            NetworkEvent::between(&resumed(on(1), 1), &resumed(on(1), 3)),
            Some(NetworkEvent::Resumed)
        );
        // A resume names itself over another fact that changed with it.
        assert_eq!(
            NetworkEvent::between(&on(1), &resumed(metered(1), 1)),
            Some(NetworkEvent::Resumed)
        );
        // A resume onto another network is that network's change.
        assert_eq!(
            NetworkEvent::between(&on(1), &resumed(on(2), 1)),
            Some(NetworkEvent::Changed(NetworkId::from_key(&2_u32)))
        );
    }

    // Doze ends: its end is published at once, as any fact on the same
    // network is.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_a_block_is_published_without_confirmation() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            set(&fake, resumed(on(1), 1));
            signal.send(()).unwrap();
            sleep(CONFIRM / 2).await;
            assert_eq!(*published.borrow(), [on(1), resumed(on(1), 1)]);
        })
        .await;
    }

    // Doze ends before the signals settle, as when a frozen app thaws: the
    // facts after them equal those before the block.
    #[tokio::test(start_paused = true)]
    async fn a_block_ended_within_one_settle_window_is_a_resume() {
        local(async {
            let (fake, signal, published) = start(on(1));
            sleep(Duration::from_millis(1)).await;
            // The block begins: the platform signals and nothing else changes.
            signal.send(()).unwrap();
            sleep(Duration::from_millis(10)).await;
            set(&fake, resumed(on(1), 1));
            signal.send(()).unwrap();
            sleep(Duration::from_secs(10)).await;
            let published = published.borrow();
            let resumed = published
                .windows(2)
                .filter_map(|pair| NetworkEvent::between(&pair[0], &pair[1]))
                .any(|event| event == NetworkEvent::Resumed);
            assert!(resumed, "{published:?}");
        })
        .await;
    }

    // The end of a block and a later change on the same network, both
    // published before the reader reads.
    #[tokio::test(start_paused = true)]
    async fn a_block_and_its_end_folded_into_one_change_are_a_resume() {
        let (tx, rx) = tokio::sync::watch::channel(on(1));
        let monitor = monitor(rx);
        let mut changes = monitor.changes();
        tx.send_replace(resumed(on(1), 1));
        tx.send_replace(resumed(metered(1), 1));
        let next = tokio::time::timeout(Duration::from_secs(1), changes.next()).await;
        assert_eq!(next, Ok(Some(NetworkEvent::Resumed)));
    }

    #[tokio::test]
    async fn only_the_end_of_a_block_is_a_resume_to_the_pool() {
        let (tx, rx) = tokio::sync::watch::channel(resumed(on(1), 1));
        let before = Resumes::current(&rx);
        for reading in [metered(1), on(2), lost(), on(1)] {
            tx.send_replace(resumed(reading, 1));
            assert_eq!(ready(before.clone().next()).await, None);
        }
        // Folded with a later change, as `Changes` is.
        tx.send_replace(resumed(on(1), 2));
        tx.send_replace(resumed(metered(1), 2));
        assert_eq!(ready(before.clone().next()).await, Some(()));

        let after = Resumes::current(&rx);
        assert_eq!((before.count(), after.count()), (1, 2));
        drop(tx);
        assert_eq!(ready(after.next()).await, None, "the monitor stopped");
    }

    #[tokio::test]
    async fn changes_fold_published_facts_into_events() {
        let (tx, rx) = tokio::sync::watch::channel(on(1));
        let monitor = monitor(rx);
        let mut changes = monitor.changes();
        tx.send_replace(on(1));
        tx.send_replace(on(2));
        assert_eq!(
            changes.next().await,
            Some(NetworkEvent::Changed(NetworkId::from_key(&2_u32)))
        );
        tx.send_replace(on(2));
        tx.send_replace(lost());
        assert_eq!(changes.next().await, Some(NetworkEvent::Lost));
        drop(tx);
        assert_eq!(changes.next().await, None);
    }
}
