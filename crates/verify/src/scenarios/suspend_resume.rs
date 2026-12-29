//! The device sleeps, or the system freezes the app, and comes back.

use std::time::{Duration, Instant, SystemTime};

use crate::check::{
    Context, Stop, Verdict, facts, failed, get_ok, loopback_client, passed, skipped,
};
use crate::lifecycle::{self, Lifecycle};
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
    // Counted in ticks, which a frozen process does not take: after a freeze
    // longer than the timeout, the event that ends it may be yet to arrive.
    let mut waited = Duration::ZERO;
    let mut frozen = Duration::ZERO;
    let mut before = told;
    let (background, foreground) = loop {
        let seen = watch.seen();
        if let (Some(background), Some(foreground)) = (seen.background, seen.foreground) {
            break (background, foreground);
        }
        if waited >= context.settings.step_timeout() {
            let missing = match seen.background {
                None => "the app passed no move to the background on",
                Some(_) => "the app went to the background and passed no return on",
            };
            return failed(format!(
                "{missing} within {} s of the instruction",
                context.settings.step_timeout_secs
            ));
        }
        tokio::time::sleep(TICK).await;
        waited += TICK;
        let now = SystemTime::now();
        frozen += away(before, now).unwrap_or_default();
        before = now;
    };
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
    Ok(passed(format!(
        "suspended and resumed by the app's events, then {url} answered {status}"
    ))
    .timing("suspend_arrived", since_told(background))
    .timing("resume_arrived", since_told(foreground))
    .timing("frozen", frozen)
    .timing("recovery", recovery))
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

    use super::{AWAY, TICK, after_events, away, request_after_events};
    use crate::Settings;
    use crate::check::{Context, Stop, Verdict};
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
