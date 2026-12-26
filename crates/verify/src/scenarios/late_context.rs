//! An Android app that gives euripos its `Context` only after first use
//! (docs/design/android.md, "Embedding").

use std::time::Duration;

use euripos::ErrorKind;

use super::facts;
use crate::check::{
    self, Context, Stop, Verdict, failed, get, get_ok, loopback_client, passed, skipped,
};
use crate::server::FaultServer;

/// The scenario's name. It is the first use of euripos in its process, so
/// the app runs it by name, in a new one.
pub(crate) const SCENARIO: &str = "late-context";

/// Without a `Context` the facts are unknown and `https` fails as TLS, and
/// both stay so once the app gives one. Plain `http` works throughout.
pub(crate) async fn stays_unavailable(context: &Context<'_>) -> Verdict {
    let Some(hand_over) = context.hand_over else {
        return skipped("runs only by name, in an Android app's new process");
    };
    unavailable("before the context").await?;
    if let Err(error) = hand_over() {
        return failed(format!("the context could not be given: {error}"));
    }
    unavailable("after the context").await?;
    Ok(passed(
        "facts unknown and https refused as TLS, before and after the context",
    ))
}

async fn unavailable(when: &str) -> Result<(), Stop> {
    let now = check::facts();
    if !facts::unknown(&now) {
        return failed(format!("{when}: {}", facts::list(&now)));
    }
    let server = FaultServer::start().await?;
    get_ok(&loopback_client(), &server.url("/ok")).await?;
    let server = FaultServer::start_untrusted().await?;
    let url = format!("https://{}/ok", server.address);
    match get(&loopback_client(), &url).await {
        Ok(_) => failed(format!("{when}: a self-signed certificate was accepted")),
        Err(error) if error.kind() != ErrorKind::Tls => failed(format!(
            "{when}: not a TLS failure: {}",
            check::describe(&error)
        )),
        // Only a verifier that works refuses the certificate itself.
        Err(_) if server.refused(Duration::from_secs(1)).await => {
            failed(format!("{when}: the certificate was verified"))
        }
        Err(_) => Ok(()),
    }
}
