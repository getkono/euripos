//! The `origin` of a device that reaches this machine, as an emulator does:
//! the fault server over TLS, with a certificate from an authority of its own
//! that the device is told to trust.

use std::convert::Infallible;
use std::io;
use std::path::Path;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};

use crate::server::FaultServer;

/// Serves an origin on a free loopback port for a device that knows this
/// machine as `host`, an IP address or a name. Writes the authority to trust
/// to `authority` as PEM, then calls `ready` with the origin's URL.
///
/// # Errors
///
/// When the server cannot start or `authority` cannot be written. It does
/// not return otherwise.
pub fn serve_origin(
    host: &str,
    authority: &Path,
    ready: impl FnOnce(&str),
) -> io::Result<Infallible> {
    let (issuer, pem) = issuer().map_err(io::Error::other)?;
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let certificate = CertificateParams::new([host.to_owned()])
        .and_then(|params| params.signed_by(&key, &issuer))
        .map_err(io::Error::other)?;
    std::fs::write(authority, pem)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let server = FaultServer::start_tls(certificate.der().clone(), &key).await?;
        ready(&format!("https://{host}:{}/ok", server.address.port()));
        std::future::pending().await
    })
}

/// A new certificate authority, and its certificate as PEM.
fn issuer() -> Result<(Issuer<'static, KeyPair>, String), rcgen::Error> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "euripos verify");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate()?;
    let pem = params.self_signed(&key)?.pem();
    Ok((Issuer::new(params, key), pem))
}

// Without a crypto provider euripos has no `https`.
#[cfg(all(test, feature = "crypto-ring"))]
mod tests {
    use std::sync::mpsc;

    use euripos::{Certificate, Client};

    use super::serve_origin;
    use crate::check::{get, loopback_client};

    /// Only the client that trusts the authority written accepts the
    /// origin's certificate.
    #[tokio::test]
    async fn the_origin_is_trusted_through_its_authority() {
        let authority =
            std::env::temp_dir().join(format!("verify-authority-{}.pem", std::process::id()));
        let (told, url) = mpsc::channel();
        let written = authority.clone();
        // It serves until the test process ends.
        std::thread::spawn(move || {
            serve_origin("127.0.0.1", &written, |url| {
                let _ = told.send(url.to_owned());
            })
        });
        let url = url.recv().expect("the origin's URL");
        let pem = std::fs::read(&authority).expect("the authority");
        std::fs::remove_file(&authority).expect("remove the authority");
        let roots = Certificate::from_pem(&pem).expect("a certificate");
        let trusting = Client::builder()
            .no_proxy()
            .only_root_certificates(roots)
            .build();
        let (status, _) = get(&trusting, &url).await.expect("an answer");
        assert!(status.is_success(), "{status}");
        assert!(get(&loopback_client(), &url).await.is_err());
    }
}
