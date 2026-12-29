//! The device sleeps, or the system freezes the app, and comes back.

use std::time::{Duration, Instant, SystemTime};

use crate::check::{
    Context, Stop, Verdict, facts, failed, get_ok, loopback_client, passed, skipped,
};
use crate::lifecycle::{self, Lifecycle, Watch};
use crate::server::FaultServer;

/// How often the wall clock is read while waiting for a suspend.
const TICK: Duration = Duration::from_secs(1);

/// The least time away that counts as a suspend.
const AWAY: Duration = Duration::from_secs(5);

/// A request on a connection from before the suspend succeeds after it.
pub(crate) async fn request_after(context: &Context<'_>) -> Verdict {
    let announce = context.someone()?;
    server_outlives_a_suspend(context)?;
    let server = FaultServer::start().await?;
    let local = server.url("/ok");
    // Without an origin, only the client's own state is checked: loopback
    // connections survive a suspend everywhere but on iOS.
    let (url, client) = match &context.settings.origin {
        Some(origin) => (origin.as_str(), context.app_client()),
        None => (local.as_str(), loopback_client()),
    };
    get_ok(&client, url).await?;
    // Each reading is compared with the one before it, the first from before the
    // instruction, so a suspend at any point from here on falls between two.
    let mut before = SystemTime::now();
    announce(
        "Suspend the device, or put the app in the background until the system freezes it, for \
         at least 15 seconds; then bring it back",
    );
    let start = Instant::now();
    let away = loop {
        tokio::time::sleep(TICK).await;
        let now = SystemTime::now();
        if let Some(away) = away(before, now) {
            break away;
        }
        before = now;
        if start.elapsed() >= context.settings.step_timeout() {
            return failed(format!(
                "no suspend was seen within {} s of the instruction",
                context.settings.step_timeout_secs
            ));
        }
    };
    network_is_back(context).await?;
    let start = Instant::now();
    let status = get_ok(&client, url).await?;
    Ok(passed(format!("{url} answered {status}"))
        .timing("away", away)
        .timing("recovery", start.elapsed()))
}

/// A request succeeds after the app's own events suspended its client and
/// resumed it.
pub(crate) async fn request_after_events(context: &Context<'_>) -> Verdict {
    if !context.settings.lifecycle_events {
        return skipped("needs an app that passes its moves to the background and back on");
    }
    server_outlives_a_suspend(context)?;
    after_events(context, &lifecycle::APP).await
}

/// [`request_after_events`], with the events that reach `lifecycle`.
async fn after_events(context: &Context<'_>, lifecycle: &Lifecycle) -> Verdict {
    let announce = context.someone()?;
    let server = FaultServer::start().await?;
    let local = server.url("/ok");
    let (url, client) = match &context.settings.origin {
        Some(origin) => (origin.as_str(), context.app_client()),
        None => (local.as_str(), loopback_client()),
    };
    get_ok(&client, url).await?;
    let watch = lifecycle.watch(client.clone());
    let told = SystemTime::now();
    announce(
        "Put the app in the background until the system freezes it, for at least 15 seconds; \
         then bring it back",
    );
    let timeout = context.settings.step_timeout();
    let (seen, frozen) = both_events(&watch, timeout, told, SystemTime::now).await?;
    network_is_back(context).await?;
    let start = Instant::now();
    let status = get_ok(&client, url).await?;
    let recovery = start.elapsed();
    // Only the suite's own server tells which connection a request came on.
    let requests = server.requests();
    if let [first, .., last] = requests.as_slice()
        && first.connection == last.connection
    {
        return failed("the request after the resume used the connection from before the suspend");
    }
    let since_told = |event: SystemTime| event.duration_since(told).unwrap_or_default();
    let (background, foreground) = seen;
    Ok(passed(format!(
        "suspended and resumed by the app's events, then {url} answered {status}"
    ))
    .timing("suspend_arrived", since_told(background))
    .timing("resume_arrived", since_told(foreground))
    .timing("frozen", frozen)
    .timing("recovery", recovery))
}

/// Waits until `watch` has seen the app leave and come back. Returns when each
/// event arrived, and how long the process was frozen since `told`, by the wall
/// clock `now` reads once a tick.
async fn both_events(
    watch: &Watch<'_>,
    timeout: Duration,
    told: SystemTime,
    mut now: impl FnMut() -> SystemTime,
) -> Result<((SystemTime, SystemTime), Duration), Stop> {
    // Counted in ticks, which a frozen process does not take: after a freeze
    // longer than the timeout, the event that ends it may be yet to arrive.
    let mut waited = Duration::ZERO;
    let mut frozen = Duration::ZERO;
    let mut before = told;
    loop {
        let seen = watch.seen();
        if let (Some(background), Some(foreground)) = (seen.background, seen.foreground) {
            return Ok(((background, foreground), frozen));
        }
        if waited >= timeout {
            let missing = match seen.background {
                None => "the app passed no move to the background on",
                Some(_) => "the app went to the background and passed no return on",
            };
            return failed(format!(
                "{missing} within {} s of the instruction",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(TICK).await;
        waited += TICK;
        let after = now();
        frozen += away(before, after).unwrap_or_default();
        before = after;
    }
}

/// A skip where a suspend may take the server a check would use with it.
fn server_outlives_a_suspend(context: &Context<'_>) -> Result<(), Stop> {
    if context.settings.origin.is_none() && std::env::consts::OS == "ios" {
        return skipped(
            "needs the `origin` setting: iOS may close a suspended app's sockets, the suite's own \
             server's among them",
        );
    }
    Ok(())
}

/// Waits for a network where the request is to leave the device: the radio
/// takes a while to come back, which is not the client's.
async fn network_is_back(context: &Context<'_>) -> Result<(), Stop> {
    if context.settings.origin.is_none() {
        return Ok(());
    }
    context
        .wait_until("a network after the resume", async || {
            facts().network().is_some()
        })
        .await
}

/// How long a request may take while Android may be blocking it.
const PROBE: Duration = Duration::from_secs(3);

/// A request on a connection from before Android's Doze, which blocks the
/// app's traffic while the app keeps running, succeeds after it.
pub(crate) async fn request_after_doze(context: &Context<'_>) -> Verdict {
    if std::env::consts::OS != "android" {
        return skipped("only Android has Doze");
    }
    let origin = context.origin()?;
    let announce = context.someone()?;
    let client = context.app_client();
    get_ok(&client, origin).await?;
    // On a connection of its own each time, so that `client` keeps the one
    // from before.
    let answers = async || {
        let probe = context.app_client_within(PROBE);
        get_ok(&probe, origin).await.is_ok()
    };
    announce(
        "Turn the screen off and force the device into Doze (`dumpsys deviceidle force-idle`)",
    );
    context
        .wait_until("the end of the app's traffic", async || !answers().await)
        .await?;
    announce("End the device's Doze (`dumpsys deviceidle unforce`) and turn the screen on");
    context.wait_until("a request after Doze", answers).await?;
    let start = Instant::now();
    let status = get_ok(&client, origin).await?;
    Ok(passed(format!("blocked in Doze, then answered {status}"))
        .timing("recovery", start.elapsed()))
}

/// How long the process was not running between two readings of the wall
/// clock [`TICK`] apart, if it was long enough for a suspend. The monotonic
/// clock does not tell: on some platforms it stops too.
fn away(before: SystemTime, after: SystemTime) -> Option<Duration> {
    let away = after.duration_since(before).ok()?.checked_sub(TICK)?;
    (away >= AWAY).then_some(away)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{AWAY, TICK, after_events, away, both_events, request_after_events};
    use crate::Settings;
    use crate::check::{Context, Stop, Verdict, loopback_client};
    use crate::lifecycle::Lifecycle;

    /// The check on the suite's own server, in an app that makes `moves` as it
    /// is told to: `true` is to the foreground.
    async fn told_to_move(moves: &[bool]) -> Verdict {
        let settings = Settings {
            step_timeout_secs: 0,
            ..Settings::default()
        };
        let lifecycle = Lifecycle::new();
        let announce = |_: &str| moves.iter().for_each(|&to| lifecycle.moved(to));
        let context = Context {
            settings: &settings,
            announce: Some(&announce),
            hand_over: None,
        };
        after_events(&context, &lifecycle).await
    }

    /// The check itself fails when the client kept its connection, which is
    /// what a client that is told nothing does here.
    #[tokio::test]
    async fn the_app_s_events_suspend_and_resume_the_client() {
        let verdict = told_to_move(&[false, true]).await;
        assert!(verdict.is_ok(), "{verdict:?}");
    }

    #[tokio::test]
    async fn an_event_that_does_not_arrive_fails_the_check() {
        for (moves, missing) in [
            (&[][..], "no move to the background"),
            (&[true], "no move to the background"),
            (&[false], "no return"),
        ] {
            let verdict = told_to_move(moves).await;
            assert!(
                matches!(&verdict, Err(Stop::Failed(why)) if why.contains(missing)),
                "{verdict:?}"
            );
        }
    }

    /// Waits up to three ticks, on tokio's paused clock, in an app whose wall
    /// clock moves by each of `ticks` in turn, and which makes the move beside
    /// it at the end of that tick. Returns how long it was frozen and how many
    /// ticks were taken.
    async fn wait_three_ticks(
        ticks: &[(Duration, Option<bool>)],
    ) -> (Result<Duration, Stop>, usize) {
        let lifecycle = Lifecycle::new();
        let watch = lifecycle.watch(loopback_client());
        let told = SystemTime::now();
        let mut wall = told;
        let mut taken = 0;
        let waited = both_events(&watch, 3 * TICK, told, || {
            let (passed, to) = ticks.get(taken).copied().unwrap_or((TICK, None));
            taken += 1;
            wall += passed;
            if let Some(to) = to {
                lifecycle.moved(to);
            }
            wall
        })
        .await;
        (waited.map(|(_, frozen)| frozen), taken)
    }

    #[tokio::test(start_paused = true)]
    async fn events_that_arrive_while_the_check_waits_are_seen() {
        // The last one arrives as the timeout does.
        let ticks = [(TICK, Some(false)), (TICK, None), (TICK, Some(true))];
        let (frozen, taken) = wait_three_ticks(&ticks).await;
        assert!(matches!(frozen, Ok(Duration::ZERO)), "{frozen:?}");
        assert_eq!(taken, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn only_ticks_count_towards_the_timeout() {
        let hour = Duration::from_secs(3600);
        let ticks = [(TICK, Some(false)), (TICK + hour, None), (TICK, Some(true))];
        let (frozen, _) = wait_three_ticks(&ticks).await;
        assert!(matches!(frozen, Ok(frozen) if frozen == hour), "{frozen:?}");

        let (missing, taken) = wait_three_ticks(&ticks[..2]).await;
        assert!(
            matches!(&missing, Err(Stop::Failed(why)) if why.contains("no return on within 3 s")),
            "{missing:?}"
        );
        assert_eq!(taken, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn frozen_adds_up_the_long_gaps_and_leaves_out_the_short_ones() {
        let ticks = [
            (TICK + AWAY, Some(false)),
            (TICK + AWAY / 2, None),
            (TICK + 2 * AWAY, Some(true)),
        ];
        let (frozen, _) = wait_three_ticks(&ticks).await;
        assert!(
            matches!(frozen, Ok(frozen) if frozen == 3 * AWAY),
            "{frozen:?}"
        );
    }

    #[tokio::test]
    async fn an_app_that_passes_no_events_on_skips_the_check() {
        let context = Context {
            settings: &Settings::default(),
            announce: Some(&|_: &str| panic!("nobody is to be told")),
            hand_over: None,
        };
        let verdict = request_after_events(&context).await;
        assert!(matches!(verdict, Err(Stop::Skipped(_))), "{verdict:?}");
    }

    #[test]
    fn only_a_long_gap_is_a_suspend() {
        let start = SystemTime::now();
        assert_eq!(away(start, start + TICK), None);
        assert_eq!(away(start, start + TICK + Duration::from_secs(2)), None);
        assert_eq!(away(start, start + TICK + AWAY), Some(AWAY));
        // The wall clock was set back.
        assert_eq!(away(start, start - TICK), None);
    }
}
