//! Certificates against the device's own trust store.

use std::time::Duration;

use euripos::ErrorKind;

use crate::check::{
    Context, Verdict, describe, failed, get, get_ok, loopback_client, passed, skipped,
};
use crate::server::FaultServer;

/// A certificate nobody trusts is refused.
pub(crate) async fn untrusted_certificate(_: &Context<'_>) -> Verdict {
    let server = FaultServer::start_untrusted().await?;
    let url = format!("https://{}/ok", server.address);
    match get(&loopback_client(), &url).await {
        Ok(_) => failed("a self-signed certificate was accepted"),
        Err(error) if error.kind() == ErrorKind::Tls => {
            // The same kind says that the verifier could not start, which
            // the server tells apart: only a certificate that was looked at
            // is refused with an alert.
            if server.refused(Duration::from_secs(1)).await {
                Ok(passed(describe(&error)))
            } else {
                skipped(format!(
                    "the certificate was never verified: {}",
                    describe(&error)
                ))
            }
        }
        Err(error) => failed(format!("not a TLS failure: {}", describe(&error))),
    }
}

/// The origin's certificate is accepted.
pub(crate) async fn trusted_certificate(context: &Context<'_>) -> Verdict {
    let origin = context.origin()?;
    if !origin.starts_with("https://") {
        return skipped("the `origin` setting is not an https URL");
    }
    let status = get_ok(&context.app_client(), origin).await?;
    Ok(passed(format!("{origin} answered {status}")))
}
