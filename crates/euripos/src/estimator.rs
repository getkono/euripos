//! The network quality estimator: what the client has measured on each
//! network it was on. It only observes. A client that asks for it sets its
//! HTTP/2 connections up by the estimates (docs/adr/0004-http2-flow-control.md).
//!
//! A transport feeds it [`Sample`]s through [`Estimator::record`]. The TCP one
//! does so from [`Observed`], the stream under every connection, and
//! [`Meter`], which it shares with the requests on the connection. See
//! docs/design/estimator.md.

use std::fmt;
use std::future::Future as _;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::monitor::{NetworkMonitor, Stay};
use crate::platform::RoundTrip;
use crate::{NetworkFacts, NetworkId};

/// How long until a sample counts half as much as a new one: the value
/// Chromium's estimator uses. This and the constants below are placeholders
/// until #224 measures them.
const HALF_LIFE: Duration = Duration::from_mins(1);

/// How many networks are remembered. Android names a network anew each time it
/// connects, so without a bound they would add up.
const NETWORKS: usize = 16;

/// How long after a connection's round-trip time was read it is read again.
/// The kernel smooths it already, so reading it more often adds little.
const RTT_INTERVAL: Duration = Duration::from_secs(1);

/// The least a throughput sample is taken from: fewer bytes say more about
/// how they were batched than about the rate.
const MIN_BYTES: u64 = 64 << 10;

/// The shortest time a throughput sample is taken over.
const MIN_RUN: Duration = Duration::from_millis(50);

/// How long a run of received bytes lasts before it is a sample and the next
/// one starts.
const RUN: Duration = Duration::from_secs(1);

/// The longest a run may take to reach [`MIN_BYTES`]. A slower one is taken
/// for a server that sends as it goes, such as an event stream.
const MAX_RUN: Duration = Duration::from_secs(10);

/// What the client has measured on one network, or what an app remembers of
/// it from an earlier run.
///
/// Each estimate is `None` where nothing measured it: the client never
/// reports a likely value in place of a measurement. Read one with
/// [`Client::network_quality`](crate::Client::network_quality), and give one
/// back with
/// [`Client::seed_network_quality`](crate::Client::seed_network_quality).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NetworkQuality {
    rtt: Option<Duration>,
    throughput: Option<u64>,
}

impl NetworkQuality {
    /// No estimate of anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// This, with `rtt` as the round-trip time. Zero is no estimate.
    #[must_use]
    pub fn with_rtt(mut self, rtt: Duration) -> Self {
        self.rtt = (!rtt.is_zero()).then_some(rtt);
        self
    }

    /// This, with `bytes_per_second` as the throughput. Zero is no estimate.
    #[must_use]
    pub fn with_throughput(mut self, bytes_per_second: u64) -> Self {
        self.throughput = (bytes_per_second > 0).then_some(bytes_per_second);
        self
    }

    /// The round-trip time to the servers, or the proxy, the client is
    /// connected to.
    ///
    /// It comes from the system's own measurement of each connection, which
    /// the client can read on Linux, Android, macOS and iOS. On Windows it is
    /// `None`, unless it was seeded.
    #[must_use]
    pub fn rtt(&self) -> Option<Duration> {
        self.rtt
    }

    /// The rate at which responses arrive on one connection, in bytes per
    /// second.
    ///
    /// It is what the client received, not what the network could carry: a
    /// slow server, or several connections sharing the network, make it
    /// lower. Responses too small or too short to tell a rate from are left
    /// out.
    #[must_use]
    pub fn throughput(&self) -> Option<u64> {
        self.throughput
    }
}

/// One measurement a transport made.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Sample {
    /// A round-trip time, longer than zero.
    Rtt(Duration),
    /// A rate of receiving, in bytes per second.
    Throughput(f64),
}

/// A mean of samples in which each counts half as much for every
/// [`HALF_LIFE`] that has passed since it was taken.
///
/// Time alone does not change the mean: it only makes the next sample count
/// for more.
#[derive(Debug, Clone, Copy)]
struct Decayed {
    sum: f64,
    weight: f64,
    at: Instant,
}

impl Decayed {
    fn new(value: f64, at: Instant) -> Self {
        Self {
            sum: value,
            weight: 1.0,
            at,
        }
    }

    fn add(&mut self, value: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at);
        let keep = 0.5_f64.powf(elapsed.as_secs_f64() / HALF_LIFE.as_secs_f64());
        self.sum = self.sum * keep + value;
        self.weight = self.weight * keep + 1.0;
        self.at = now;
    }

    fn mean(&self) -> f64 {
        self.sum / self.weight
    }
}

/// Adds `value` to the mean in `slot`, starting one if there is none.
fn add(slot: &mut Option<Decayed>, value: f64, now: Instant) {
    match slot {
        Some(mean) => mean.add(value, now),
        None => *slot = Some(Decayed::new(value, now)),
    }
}

/// What is known about one network.
struct Memory {
    network: NetworkId,
    /// In seconds.
    rtt: Option<Decayed>,
    /// In bytes per second.
    throughput: Option<Decayed>,
    /// When a sample or a seed was last added.
    used: Instant,
}

impl Memory {
    fn quality(&self) -> NetworkQuality {
        let rtt = self
            .rtt
            .and_then(|rtt| Duration::try_from_secs_f64(rtt.mean()).ok());
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a rate is positive, and one past u64::MAX saturates"
        )]
        let throughput = self.throughput.map(|rate| rate.mean().round() as u64);
        NetworkQuality { rtt, throughput }
    }
}

/// The estimates of one client and its clones, for each network it was on.
pub(crate) struct Estimator {
    networks: Mutex<Vec<Memory>>,
    /// The network the process is on now.
    current: Box<dyn Fn() -> Option<NetworkId> + Send + Sync>,
}

impl Default for Estimator {
    fn default() -> Self {
        Self::on(current_network)
    }
}

impl fmt::Debug for Estimator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Estimator").finish_non_exhaustive()
    }
}

impl Estimator {
    /// An estimator whose process is on the network `current` names.
    pub(crate) fn on(current: impl Fn() -> Option<NetworkId> + Send + Sync + 'static) -> Self {
        Self {
            networks: Mutex::default(),
            current: Box::new(current),
        }
    }

    /// What is known about `network`.
    pub(crate) fn quality(&self, network: NetworkId) -> NetworkQuality {
        lock(&self.networks)
            .iter()
            .find(|memory| memory.network == network)
            .map_or_else(NetworkQuality::new, Memory::quality)
    }

    /// Adds a sample a connection made during `stay` measured, and returns
    /// whether it did.
    ///
    /// It is dropped where the network has no identity, since two unknown
    /// networks are not one, and where the connection's network is gone. The
    /// network is the one the monitor published last, which for a moment
    /// after a change is the one the device left (docs/design/estimator.md,
    /// "Known limits").
    pub(crate) fn record(&self, stay: &Stay, sample: Sample) -> bool {
        // In this order: a stay is over before the facts that ended it can be
        // read, so one that is not over yet belongs to the network just read.
        let Some(network) = (self.current)() else {
            return false;
        };
        if stay.is_over() {
            return false;
        }
        let quality = self.update(network, |memory, now| match sample {
            Sample::Rtt(rtt) => add(&mut memory.rtt, rtt.as_secs_f64(), now),
            Sample::Throughput(rate) => add(&mut memory.throughput, rate, now),
        });
        tracing::trace!(
            ?network,
            ?sample,
            rtt = ?quality.rtt,
            throughput = ?quality.throughput,
            "network quality sampled"
        );
        true
    }

    /// Takes each estimate of `prior` for `network` that there is none of yet.
    /// It counts as one sample taken now.
    pub(crate) fn seed(&self, network: NetworkId, prior: &NetworkQuality) {
        if *prior == NetworkQuality::new() {
            return;
        }
        let quality = self.update(network, |memory, now| {
            if let (None, Some(rtt)) = (memory.rtt, prior.rtt) {
                memory.rtt = Some(Decayed::new(rtt.as_secs_f64(), now));
            }
            if let (None, Some(rate)) = (memory.throughput, prior.throughput) {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "an estimate is not exact to 53 bits"
                )]
                let rate = rate as f64;
                memory.throughput = Some(Decayed::new(rate, now));
            }
        });
        tracing::debug!(
            ?network,
            rtt = ?quality.rtt,
            throughput = ?quality.throughput,
            "network quality seeded"
        );
    }

    /// Applies `change` to what is known about `network`, making room for it
    /// in place of the network left alone the longest, and returns the result.
    fn update(
        &self,
        network: NetworkId,
        change: impl FnOnce(&mut Memory, Instant),
    ) -> NetworkQuality {
        let now = Instant::now();
        let mut networks = lock(&self.networks);
        let known = networks
            .iter()
            .position(|memory| memory.network == network)
            .unwrap_or_else(|| {
                let new = Memory {
                    network,
                    rtt: None,
                    throughput: None,
                    used: now,
                };
                let oldest = (0..networks.len()).min_by_key(|&index| networks[index].used);
                if let Some(oldest) = oldest.filter(|_| networks.len() >= NETWORKS) {
                    networks[oldest] = new;
                    oldest
                } else {
                    networks.push(new);
                    networks.len() - 1
                }
            });
        let memory = &mut networks[known];
        change(memory, now);
        memory.used = now;
        memory.quality()
    }
}

/// The network the monitor has published, without waiting for its first
/// reading: this runs where the thread must not block.
pub(crate) fn current_network() -> Option<NetworkId> {
    current_facts()?.network()
}

/// The facts the monitor has published, without waiting either.
pub(crate) fn current_facts() -> Option<NetworkFacts> {
    let mut watcher = NetworkMonitor::watch();
    // A new watcher has the latest reading still to give, so one poll gives
    // it.
    match pin!(watcher.next()).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(facts) => facts,
        Poll::Pending => None,
    }
}

/// Tells a subscriber which protocol a new connection speaks, and why.
pub(crate) fn protocol_chosen(tls: bool, h2: bool) {
    let (protocol, reason) = match (tls, h2) {
        (_, true) => ("h2", "the server chose it by ALPN"),
        (true, false) => ("http/1.1", "the server did not choose h2 by ALPN"),
        (false, false) => ("http/1.1", "a request without TLS uses no other"),
    };
    tracing::debug!(protocol, reason, "protocol chosen");
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Measures one connection, shared by its stream and the requests on it.
pub(crate) struct Meter {
    estimator: Arc<Estimator>,
    stay: Stay,
    received: Mutex<Received>,
}

/// What a connection is receiving.
#[derive(Default)]
struct Received {
    /// How many responses have their body arriving.
    responses: usize,
    /// Since when the stream has had nothing to read.
    waiting: Option<Instant>,
    /// The bytes that arrived since the first of those responses, or since
    /// the last sample.
    run: Option<Run>,
}

struct Run {
    since: Instant,
    /// When the last of `bytes` arrived.
    until: Instant,
    bytes: u64,
    /// How much of the time went by with nothing to read.
    waited: Duration,
}

impl Run {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            until: now,
            bytes: 0,
            waited: Duration::ZERO,
        }
    }

    /// The rate, if the run is long enough to tell one from, and the network
    /// rather than the reader set it: one that seldom waited for more bytes
    /// was reading what had arrived before.
    fn sample(&self) -> Option<Sample> {
        let elapsed = self.until.duration_since(self.since);
        if self.bytes < MIN_BYTES
            || !(MIN_RUN..=MAX_RUN).contains(&elapsed)
            || self.waited < elapsed / 2
        {
            return None;
        }
        #[expect(clippy::cast_precision_loss, reason = "a run is far below 2^53 bytes")]
        let bytes = self.bytes as f64;
        Some(Sample::Throughput(bytes / elapsed.as_secs_f64()))
    }
}

impl Meter {
    /// A meter for a connection made during `stay`.
    pub(crate) fn new(estimator: Arc<Estimator>, stay: Stay) -> Arc<Self> {
        Arc::new(Self {
            estimator,
            stay,
            received: Mutex::default(),
        })
    }

    /// The head of a response arrived: until the result is dropped, the
    /// connection is receiving its body.
    pub(crate) fn receive(self: &Arc<Self>) -> Receiving {
        let mut received = lock(&self.received);
        received.responses += 1;
        if received.run.is_none() {
            received.run = Some(Run::new(Instant::now()));
        }
        drop(received);
        Receiving(self.clone())
    }

    /// The stream has nothing to read.
    fn wait(&self) {
        lock(&self.received)
            .waiting
            .get_or_insert_with(Instant::now);
    }

    /// `bytes` arrived at `now`.
    fn read(&self, bytes: usize, now: Instant) {
        let mut received = lock(&self.received);
        let waiting = received.waiting.take();
        let Some(run) = &mut received.run else {
            return;
        };
        if let Some(waiting) = waiting {
            run.waited += now.saturating_duration_since(waiting.max(run.since));
        }
        run.bytes = run.bytes.saturating_add(bytes as u64);
        run.until = now;
        let elapsed = now.saturating_duration_since(run.since);
        let sample = if elapsed >= RUN && run.bytes >= MIN_BYTES || elapsed > MAX_RUN {
            std::mem::replace(run, Run::new(now)).sample()
        } else {
            None
        };
        drop(received);
        self.record(sample);
    }

    fn record(&self, sample: Option<Sample>) {
        if let Some(sample) = sample {
            self.estimator.record(&self.stay, sample);
        }
    }
}

/// A response whose body is arriving. See [`Meter::receive`].
pub(crate) struct Receiving(Arc<Meter>);

impl Drop for Receiving {
    fn drop(&mut self) {
        let mut received = lock(&self.0.received);
        received.responses -= 1;
        let sample = if received.responses == 0 {
            received.run.take().and_then(|run| run.sample())
        } else {
            None
        };
        drop(received);
        self.0.record(sample);
    }
}

/// A connection's stream, which measures it as it is read. It passes every
/// call on as it is.
pub(crate) struct Observed<IO> {
    io: IO,
    /// `None` for a connection to this host, or where the platform does not
    /// report the network: there is nothing to measure.
    meter: Option<Arc<Meter>>,
    /// Reads the platform's round-trip time of `io`. While it is pending the
    /// stream wakes its reader once there is an answer.
    rtt: fn(&mut IO) -> Poll<Option<RoundTrip>>,
    /// When it was last asked for.
    rtt_at: Option<Instant>,
    /// It was asked for and has not answered yet.
    rtt_pending: bool,
    /// [`RoundTrip::acked`] of the last one the estimator took.
    rtt_acked: Option<u64>,
}

impl<IO> Observed<IO> {
    pub(crate) fn new(
        io: IO,
        meter: Option<Arc<Meter>>,
        rtt: fn(&mut IO) -> Poll<Option<RoundTrip>>,
    ) -> Self {
        Self {
            io,
            meter,
            rtt,
            rtt_at: None,
            rtt_pending: false,
            rtt_acked: None,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Observed<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = Pin::new(&mut this.io).poll_read(cx, buf);
        let Some(meter) = &this.meter else {
            return read;
        };
        let bytes = buf.filled().len() - before;
        if read.is_pending() {
            meter.wait();
        } else if bytes > 0 {
            let now = Instant::now();
            meter.read(bytes, now);
            if this
                .rtt_at
                .is_none_or(|at| now.saturating_duration_since(at) >= RTT_INTERVAL)
            {
                this.rtt_at = Some(now);
                this.rtt_pending = true;
            }
        }
        if this.rtt_pending
            && let Poll::Ready(rtt) = (this.rtt)(&mut this.io)
        {
            this.rtt_pending = false;
            // While a connection only receives, its round-trip time stays the
            // one measured before: that is not another sample.
            if let Some(rtt) = rtt
                && this.rtt_acked != Some(rtt.acked)
                && meter.estimator.record(&meter.stay, Sample::Rtt(rtt.time))
            {
                this.rtt_acked = Some(rtt.acked);
            }
        }
        read
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Observed<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::task::Poll;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
    use tokio::sync::watch;
    use tokio::time::advance;
    use tracing::level_filters::LevelFilter;

    use super::{Estimator, HALF_LIFE, Meter, NETWORKS, NetworkQuality, Observed, Sample};
    use crate::NetworkId;
    use crate::monitor::Stay;
    use crate::platform::RoundTrip;

    fn network(number: usize) -> NetworkId {
        NetworkId::from_key(&number)
    }

    fn millis(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// An estimator on `network(0)`, a stay there, and what ends the stay.
    fn estimator() -> (Arc<Estimator>, Stay, watch::Sender<u64>) {
        let (number, now) = watch::channel(0);
        let estimator = Arc::new(Estimator::on(|| Some(network(0))));
        (estimator, Stay::current(&now), number)
    }

    #[tokio::test(start_paused = true)]
    async fn a_sample_counts_half_after_each_half_life() {
        let (estimator, stay, _number) = estimator();
        assert_eq!(estimator.quality(network(0)), NetworkQuality::new());

        estimator.record(&stay, Sample::Rtt(millis(100)));
        advance(HALF_LIFE).await;
        // Time alone changes nothing.
        assert_eq!(estimator.quality(network(0)).rtt(), Some(millis(100)));
        estimator.record(&stay, Sample::Rtt(millis(400)));
        // (100 / 2 + 400) / (1 / 2 + 1)
        assert_eq!(estimator.quality(network(0)).rtt(), Some(millis(300)));
        advance(HALF_LIFE * 2).await;
        estimator.record(&stay, Sample::Rtt(millis(100)));
        // (450 / 4 + 100) / (1.5 / 4 + 1)
        let rtt = estimator.quality(network(0)).rtt().expect("an estimate");
        assert_eq!(rtt.as_micros(), 154_545);
        // One estimate says nothing about the other.
        assert_eq!(estimator.quality(network(0)).throughput(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sample_from_a_network_that_is_gone_or_has_no_name_is_dropped() {
        let (estimator, stay, number) = estimator();
        number.send_modify(|number| *number += 1);
        estimator.record(&stay, Sample::Rtt(millis(100)));
        assert_eq!(estimator.quality(network(0)), NetworkQuality::new());

        let unnamed = Estimator::on(|| None);
        let (_number, now) = watch::channel(0);
        unnamed.record(&Stay::current(&now), Sample::Rtt(millis(100)));
        assert!(super::lock(&unnamed.networks).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_prior_gives_way_to_measurements_and_never_replaces_one() {
        let (estimator, stay, _number) = estimator();
        estimator.record(&stay, Sample::Rtt(millis(20)));
        let prior = NetworkQuality::new()
            .with_rtt(millis(200))
            .with_throughput(1_000_000);
        estimator.seed(network(0), &prior);
        let quality = estimator.quality(network(0));
        assert_eq!(quality.rtt(), Some(millis(20)));
        assert_eq!(quality.throughput(), Some(1_000_000));

        // It counts as one sample taken when it was given.
        advance(HALF_LIFE).await;
        estimator.record(&stay, Sample::Throughput(4_000_000.0));
        let quality = estimator.quality(network(0));
        assert_eq!(quality.throughput(), Some(3_000_000));

        // What was read is what a later run is given.
        estimator.seed(network(1), &quality);
        assert_eq!(estimator.quality(network(1)), quality);
    }

    #[test]
    fn a_zero_is_no_estimate() {
        let zero = NetworkQuality::new()
            .with_rtt(Duration::ZERO)
            .with_throughput(0);
        assert_eq!(zero, NetworkQuality::new());
        let estimator = Estimator::on(|| None);
        estimator.seed(network(0), &zero);
        assert!(super::lock(&estimator.networks).is_empty());
    }

    #[test]
    fn the_largest_prior_is_read_back_without_a_panic() {
        let estimator = Estimator::on(|| None);
        let largest = NetworkQuality::new()
            .with_rtt(Duration::MAX)
            .with_throughput(u64::MAX);
        estimator.seed(network(0), &largest);
        assert_eq!(estimator.quality(network(0)).throughput(), Some(u64::MAX));
    }

    #[tokio::test(start_paused = true)]
    async fn the_network_left_alone_the_longest_is_forgotten() {
        let estimator = Estimator::on(|| None);
        let prior = NetworkQuality::new().with_throughput(1);
        for number in 0..NETWORKS {
            estimator.seed(network(number), &prior);
            advance(millis(1)).await;
        }
        estimator.seed(network(0), &prior);
        advance(millis(1)).await;
        estimator.seed(network(NETWORKS), &prior);
        assert_eq!(super::lock(&estimator.networks).len(), NETWORKS);
        assert_eq!(estimator.quality(network(0)), prior);
        assert_eq!(estimator.quality(network(1)), NetworkQuality::new());
        assert_eq!(estimator.quality(network(NETWORKS)), prior);
    }

    /// A connection whose peer sends what the test writes to the second.
    fn connection(
        estimator: &Arc<Estimator>,
        stay: Stay,
        rtt: fn(&mut DuplexStream) -> Poll<Option<RoundTrip>>,
    ) -> (Observed<DuplexStream>, DuplexStream, Arc<Meter>) {
        let (near, far) = duplex(1 << 20);
        let meter = Meter::new(estimator.clone(), stay);
        (Observed::new(near, Some(meter.clone()), rtt), far, meter)
    }

    /// Sends `pieces` of `size` bytes, one every `every`, to a reader that
    /// reads each as it comes.
    async fn receive(
        near: &mut Observed<DuplexStream>,
        far: &mut DuplexStream,
        pieces: u64,
        size: usize,
        every: Duration,
    ) {
        let piece = vec![0; size];
        let mut buffer = vec![0; size];
        for _ in 0..pieces {
            let send = async {
                tokio::time::sleep(every).await;
                far.write_all(&piece).await.expect("send");
            };
            let (read, ()) = tokio::join!(near.read_exact(&mut buffer), send);
            read.expect("read");
        }
    }

    fn throughput(estimator: &Estimator) -> Option<u64> {
        estimator.quality(network(0)).throughput()
    }

    #[tokio::test(start_paused = true)]
    async fn throughput_is_the_rate_a_response_arrives_at() {
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, meter) = connection(&estimator, stay, |_| Poll::Ready(None));
        // What arrives before a response's head is not part of its body.
        receive(&mut near, &mut far, 10, 10_000, millis(1)).await;
        let response = meter.receive();
        receive(&mut near, &mut far, 20, 10_000, millis(10)).await;
        assert_eq!(throughput(&estimator), None);
        // Nor is the time after its last byte.
        advance(Duration::from_secs(5)).await;
        drop(response);
        assert_eq!(throughput(&estimator), Some(1_000_000));
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_response_is_sampled_while_it_arrives() {
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, meter) = connection(&estimator, stay, |_| Poll::Ready(None));
        let _response = meter.receive();
        receive(&mut near, &mut far, 101, 10_000, millis(10)).await;
        assert_eq!(throughput(&estimator), Some(1_000_000));
    }

    #[tokio::test(start_paused = true)]
    async fn responses_that_share_a_connection_are_measured_together() {
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, meter) = connection(&estimator, stay, |_| Poll::Ready(None));
        let first = meter.receive();
        receive(&mut near, &mut far, 5, 10_000, millis(10)).await;
        let second = meter.receive();
        drop(first);
        assert_eq!(throughput(&estimator), None);
        receive(&mut near, &mut far, 5, 10_000, millis(10)).await;
        drop(second);
        assert_eq!(throughput(&estimator), Some(1_000_000));
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_that_tells_no_rate_is_left_out() {
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, meter) = connection(&estimator, stay, |_| Poll::Ready(None));

        // Too few bytes, and small responses do not add up.
        for _ in 0..10 {
            let response = meter.receive();
            receive(&mut near, &mut far, 6, 10_000, millis(10)).await;
            drop(response);
        }
        assert_eq!(throughput(&estimator), None, "too few bytes");

        let response = meter.receive();
        receive(&mut near, &mut far, 10, 10_000, millis(1)).await;
        drop(response);
        assert_eq!(throughput(&estimator), None, "too short");

        // A server that sends as it goes: 64 KiB in 13 seconds.
        let response = meter.receive();
        receive(&mut near, &mut far, 200, 500, millis(100)).await;
        drop(response);
        assert_eq!(throughput(&estimator), None, "too slow to be a transfer");
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_slower_than_the_network_is_not_measured() {
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, meter) = connection(&estimator, stay, |_| Poll::Ready(None));
        far.write_all(&vec![0; 500_000]).await.expect("send");
        let response = meter.receive();
        let mut buffer = vec![0; 10_000];
        for _ in 0..50 {
            advance(millis(10)).await;
            near.read_exact(&mut buffer).await.expect("read");
        }
        drop(response);
        assert_eq!(throughput(&estimator), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_round_trip_time_is_read_once_a_second_while_bytes_arrive() {
        static READS: AtomicU64 = AtomicU64::new(0);
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, _meter) = connection(&estimator, stay, |_| {
            READS.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Some(RoundTrip {
                time: millis(40),
                acked: 1,
            }))
        });
        receive(&mut near, &mut far, 1, 1, millis(1)).await;
        assert_eq!(estimator.quality(network(0)).rtt(), Some(millis(40)));
        receive(&mut near, &mut far, 99, 1, millis(10)).await;
        assert_eq!(READS.load(Ordering::Relaxed), 1);
        receive(&mut near, &mut far, 1, 1, millis(10)).await;
        assert_eq!(READS.load(Ordering::Relaxed), 2);
        advance(Duration::from_mins(1)).await;
        assert_eq!(READS.load(Ordering::Relaxed), 2, "an idle one is not read");
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_trip_time_counts_once_until_it_is_measured_again() {
        static ACKED: AtomicU64 = AtomicU64::new(1);
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, _meter) = connection(&estimator, stay.clone(), |_| {
            Poll::Ready(Some(RoundTrip {
                time: millis(100),
                acked: ACKED.load(Ordering::Relaxed),
            }))
        });
        receive(&mut near, &mut far, 1, 1, millis(1)).await;
        // A download that sends nothing for as long as a half-life.
        receive(&mut near, &mut far, 60, 1, HALF_LIFE / 60).await;
        estimator.record(&stay, Sample::Rtt(millis(400)));
        // (100 / 2 + 400) / (1 / 2 + 1)
        assert_eq!(estimator.quality(network(0)).rtt(), Some(millis(300)));

        ACKED.store(2, Ordering::Relaxed);
        receive(&mut near, &mut far, 1, 1, Duration::from_secs(1)).await;
        let rtt = estimator.quality(network(0)).rtt().expect("an estimate");
        assert!(rtt < millis(300), "{rtt:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_trip_time_dropped_before_the_network_is_known_is_read_again() {
        static KNOWN: AtomicBool = AtomicBool::new(false);
        let (_number, now) = watch::channel(0);
        let estimator = Arc::new(Estimator::on(|| {
            KNOWN.load(Ordering::Relaxed).then(|| network(0))
        }));
        let (mut near, mut far, _meter) = connection(&estimator, Stay::current(&now), |_| {
            Poll::Ready(Some(RoundTrip {
                time: millis(40),
                acked: 1,
            }))
        });
        receive(&mut near, &mut far, 1, 1, millis(1)).await;
        KNOWN.store(true, Ordering::Relaxed);
        assert_eq!(estimator.quality(network(0)).rtt(), None);
        receive(&mut near, &mut far, 1, 1, Duration::from_secs(1)).await;
        assert_eq!(estimator.quality(network(0)).rtt(), Some(millis(40)));
    }

    /// As Network.framework's does, which collects it on a thread of its own.
    #[tokio::test(start_paused = true)]
    async fn a_round_trip_time_that_comes_later_is_taken_without_more_bytes() {
        static ASKED: AtomicU64 = AtomicU64::new(0);
        let (estimator, stay, _number) = estimator();
        let (mut near, mut far, _meter) = connection(&estimator, stay, |_| {
            if ASKED.fetch_add(1, Ordering::Relaxed) == 0 {
                return Poll::Pending;
            }
            Poll::Ready(Some(RoundTrip {
                time: millis(40),
                acked: 1,
            }))
        });
        receive(&mut near, &mut far, 1, 1, millis(1)).await;
        assert_eq!(estimator.quality(network(0)).rtt(), None);
        // The reader is woken and finds nothing to read, twice.
        for _ in 0..2 {
            let mut byte = [0; 1];
            let read = tokio::time::timeout(Duration::ZERO, near.read(&mut byte)).await;
            assert!(read.is_err(), "nothing was sent");
            assert_eq!(estimator.quality(network(0)).rtt(), Some(millis(40)));
        }
        assert_eq!(ASKED.load(Ordering::Relaxed), 2, "it is not asked again");
    }

    #[tokio::test]
    async fn a_connection_with_no_network_to_measure_is_not_measured() {
        let (near, mut far) = duplex(16);
        let mut near = Observed::new(near, None, |_| panic!("it is not measured"));
        far.write_all(b"ok").await.expect("send");
        let mut buffer = [0; 2];
        near.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ok");
    }

    /// Keeps the events of this module, each as its fields and message.
    #[derive(Clone)]
    struct Events {
        seen: Arc<std::sync::Mutex<Vec<String>>>,
        level: LevelFilter,
    }

    impl Events {
        fn up_to(level: LevelFilter) -> Self {
            let seen = Arc::default();
            Self { seen, level }
        }
    }

    impl tracing::Subscriber for Events {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.target() == "euripos::estimator" && *metadata.level() <= self.level
        }

        fn max_level_hint(&self) -> Option<LevelFilter> {
            Some(self.level)
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Text(String);
            impl tracing::field::Visit for Text {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write as _;
                    let _ = write!(self.0, "{field}={value:?} ");
                }
            }
            let mut text = Text(String::new());
            event.record(&mut text);
            super::lock(&self.seen).push(text.0);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn samples_priors_and_protocols_are_traced() {
        fn emit() {
            let (estimator, stay, _number) = estimator();
            estimator.record(&stay, Sample::Rtt(millis(40)));
            estimator.seed(network(0), &NetworkQuality::new().with_throughput(9));
            super::protocol_chosen(true, true);
            super::protocol_chosen(true, false);
            super::protocol_chosen(false, false);
        }
        // tracing caches for the whole process whether an event is wanted.
        // With one subscriber alive, it asks only the thread that reaches the
        // event first, which can be another test's, without a subscriber. With
        // two alive it asks both. The first one here wants nothing, so that no
        // thread reaches an event before the second one exists; that holds while
        // no other test in this binary installs a subscriber.
        let _nothing = tracing::Dispatch::new(Events::up_to(LevelFilter::OFF));
        let events = Events::up_to(LevelFilter::TRACE);
        tracing::subscriber::with_default(events.clone(), || {
            // Another test's thread that is first to reach every event.
            std::thread::spawn(emit).join().expect("emit");
            emit();
        });
        let events = super::lock(&events.seen).clone();
        let expected = [
            "sample=Rtt(40ms) rtt=Some(40ms) throughput=None",
            "rtt=Some(40ms) throughput=Some(9)",
            "protocol=\"h2\" reason=\"the server chose it by ALPN\"",
            "protocol=\"http/1.1\" reason=\"the server did not choose h2 by ALPN\"",
            "protocol=\"http/1.1\" reason=\"a request without TLS uses no other\"",
        ];
        assert_eq!(events.len(), expected.len(), "{events:?}");
        for (event, expected) in events.iter().zip(expected) {
            assert!(event.contains(expected), "{event}");
        }
    }
}
