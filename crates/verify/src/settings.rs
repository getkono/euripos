//! What a run is told about the device and its surroundings.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use euripos::http::Uri;
use serde::Deserialize;

use crate::scenarios::facts::FACTS;

/// The settings of one run. As JSON, an object whose every field is optional.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Settings {
    /// An `http` or `https` URL with a small response, which every network
    /// the device moves between reaches, and which answers with a success
    /// status. The checks that need a server off
    /// the device are skipped without it.
    pub origin: Option<String>,
    /// The loopback port the suite's proxy listens on, for a device already
    /// configured to use it; any free port when absent. The checks that use
    /// `origin` then go direct, as that proxy serves only its own checks.
    pub proxy_port: Option<u16>,
    /// A host that publishes HTTPS records offering `h3`, and serves `https`
    /// on port 443 with a certificate the device trusts.
    pub records_host: Option<String>,
    /// A host that publishes no HTTPS records, and serves `https` likewise.
    pub recordless_host: Option<String>,
    /// The facts the device is known to have, by
    /// `NetworkFacts` method name, as the value's `Debug` form.
    pub expect: BTreeMap<String, String>,
    /// How long to wait for the effect of an instruction.
    pub step_timeout_secs: u64,
    /// The name of a check to fail although it passes, to prove that a
    /// failure reaches whoever reads the report.
    #[serde(rename = "break")]
    pub break_check: Option<String>,
    /// The operating system's version, where the app knows better than the
    /// suite can tell.
    pub os_version: Option<String>,
    /// The device's model, likewise.
    pub device: Option<String>,
    /// Whether the app passes its moves to the background and back on to the
    /// suite. The check that needs them is skipped without it.
    pub lifecycle_events: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            origin: None,
            proxy_port: None,
            records_host: None,
            recordless_host: None,
            expect: BTreeMap::new(),
            step_timeout_secs: 120,
            break_check: None,
            os_version: None,
            device: None,
            lifecycle_events: false,
        }
    }
}

impl Settings {
    pub(crate) fn step_timeout(&self) -> Duration {
        Duration::from_secs(self.step_timeout_secs)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if let Some(origin) = &self.origin {
            let uri: Uri = origin
                .parse()
                .map_err(|error| format!("invalid origin `{origin}`: {error}"))?;
            if !matches!(uri.scheme_str(), Some("http" | "https")) {
                return Err(format!("origin `{origin}` is not an http or https URL"));
            }
        }
        for (setting, host) in [
            ("records_host", &self.records_host),
            ("recordless_host", &self.recordless_host),
        ] {
            if let Some(host) = host
                && !is_host_name(host)
            {
                return Err(format!("{setting} `{host}` is not a host name"));
            }
        }
        for name in self.expect.keys() {
            if !FACTS.iter().any(|(fact, _)| fact == name) {
                return Err(format!("unknown fact `{name}` to expect"));
            }
        }
        Ok(())
    }
}

/// Whether `host` is a name alone: not a URL, no port, and not an address,
/// which has no records.
fn is_host_name(host: &str) -> bool {
    host.parse::<IpAddr>().is_err()
        && !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}
