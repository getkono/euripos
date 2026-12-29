//! The scenarios, each a file of checks.

pub(crate) mod facts;
mod https_records;
pub(crate) mod late_context;
mod metering;
mod network_change;
mod proxy;
mod stale_connection;
mod suspend_resume;
mod tls;
mod windows_settings;
mod wpad;

use crate::check::Check;

/// `Check` of `$function`, which takes the [`Context`](crate::check::Context).
macro_rules! check {
    ($scenario:expr, $name:literal, $function:path) => {
        Check {
            scenario: $scenario,
            name: $name,
            run: |context| Box::pin($function(context)),
        }
    };
}

/// Every check, grouped by scenario, in the order they run.
pub(crate) static CHECKS: &[Check] = &[
    check!("facts", "network-is-named", facts::network_is_named),
    check!("facts", "expected-facts", facts::expected_facts),
    check!("metering", "metering", metering::metering),
    check!("metering", "constraint", metering::constraint),
    check!(
        "stale-connection",
        "closed-while-idle",
        stale_connection::closed_while_idle
    ),
    check!(
        "stale-connection",
        "reset-while-idle",
        stale_connection::reset_while_idle
    ),
    check!(
        "stale-connection",
        "reset-mid-request",
        stale_connection::reset_mid_request
    ),
    check!(
        "stale-connection",
        "stalled-response",
        stale_connection::stalled_response
    ),
    check!("tls", "untrusted-certificate", tls::untrusted_certificate),
    check!("tls", "trusted-certificate", tls::trusted_certificate),
    check!(
        late_context::SCENARIO,
        "late-context",
        late_context::stays_unavailable
    ),
    check!("https-records", "https-records", https_records::returned),
    check!("https-records", "no-https-records", https_records::absent),
    check!(
        "network-change",
        "facts-follow-a-change",
        network_change::facts_follow
    ),
    check!(
        "network-change",
        "request-after-a-change",
        network_change::request_after
    ),
    check!(
        "suspend-resume",
        "request-after-a-resume",
        suspend_resume::request_after
    ),
    check!(
        "suspend-resume",
        "request-after-lifecycle-events",
        suspend_resume::request_after_events
    ),
    check!(
        "doze",
        "request-after-doze",
        suspend_resume::request_after_doze
    ),
    // From here on, last: a device left on the suite's proxy, which is gone
    // once its check ends, would fail every request after it.
    check!("wpad", "wpad", wpad::discovered),
    check!(
        "windows-settings",
        "metered-setting",
        windows_settings::metered
    ),
    check!("windows-settings", "proxy-setting", windows_settings::proxy),
    check!("proxy", "proxy-credentials", proxy::credentials),
    check!("proxy", "configured-proxy", proxy::configured),
    check!("proxy", "pac-script", proxy::pac_script),
];
