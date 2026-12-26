//! The device moves to another network.

use std::time::Instant;

use crate::check::{Context, Stop, Verdict, app_client, facts, get, passed, skipped};

/// The facts name another network after the device moved to one.
pub(crate) async fn facts_follow(context: &Context<'_>) -> Verdict {
    move_network(context).await?;
    let facts = facts();
    Ok(passed(format!("now on {:?}", facts.interface())))
}

/// A request to an origin the client is connected to succeeds after the
/// device moved: the connection made on the old network does not hold it.
pub(crate) async fn request_after(context: &Context<'_>) -> Verdict {
    let origin = context.origin()?;
    context.someone()?;
    let client = app_client();
    get(&client, origin).await?;
    move_network(context).await?;
    let start = Instant::now();
    let (status, _) = get(&client, origin).await?;
    Ok(
        passed(format!("answered {status} on {:?}", facts().interface()))
            .timing("recovery", start.elapsed()),
    )
}

/// Has the device moved, and waits until the facts name the new network.
async fn move_network(context: &Context<'_>) -> Result<(), Stop> {
    let announce = context.someone()?;
    let before = facts().network();
    if before.is_none() {
        return skipped("the device is on no network to move from");
    }
    announce("Move the device to another network: Wi-Fi to cellular, or back, or another Wi-Fi");
    context
        .wait_until("another network", async || {
            let now = facts().network();
            now.is_some() && now != before
        })
        .await
}
