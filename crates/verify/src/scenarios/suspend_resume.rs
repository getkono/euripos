//! The device sleeps, or the system freezes the app, and comes back.

use std::time::{Duration, Instant, SystemTime};

use crate::check::{Context, Verdict, facts, failed, get_ok, loopback_client, passed, skipped};
use crate::server::FaultServer;

/// How often the wall clock is read while waiting for a suspend.
const TICK: Duration = Duration::from_secs(1);

/// The least time away that counts as a suspend.
const AWAY: Duration = Duration::from_secs(5);

/// A request on a connection from before the suspend succeeds after it.
pub(crate) async fn request_after(context: &Context<'_>) -> Verdict {
    let announce = context.someone()?;
    if context.settings.origin.is_none() && std::env::consts::OS == "ios" {
        return skipped(
            "needs the `origin` setting: iOS may close a suspended app's sockets, the suite's own \
             server's among them",
        );
    }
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
    if context.settings.origin.is_some() {
        // The radio takes a while to come back, which is not the client's.
        context
            .wait_until("a network after the resume", async || {
                facts().network().is_some()
            })
            .await?;
    }
    let start = Instant::now();
    let status = get_ok(&client, url).await?;
    Ok(passed(format!("{url} answered {status}"))
        .timing("away", away)
        .timing("recovery", start.elapsed()))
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

    use super::{AWAY, TICK, away};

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
