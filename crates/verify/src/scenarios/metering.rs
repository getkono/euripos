//! Whether the network is metered, and whether the user asked apps to limit
//! their traffic.

use euripos::{Constraint, Metering, NetworkFacts};

use crate::check::{Context, Verdict, facts, failed, passed, settled_facts, skipped};

/// The metering is the expected one, or follows the device's setting.
pub(crate) async fn metering(context: &Context<'_>) -> Verdict {
    follows(
        context,
        "metering",
        "Change whether the current network is metered (Android and Windows: the network's own \
         setting; iOS and macOS: move between Wi-Fi and cellular or a phone's hotspot; Linux: `nmcli connection modify NAME connection.metered yes`, then `nmcli \
         device reapply DEVICE`)",
        &format!("{:?}", Metering::Unknown),
        |facts| format!("{:?}", facts.metering()),
    )
    .await
}

/// The constraint is the expected one, or follows the device's setting.
pub(crate) async fn constraint(context: &Context<'_>) -> Verdict {
    follows(
        context,
        "constraint",
        "Turn the device's data saving on or off (Android: Data Saver, on a metered network; iOS \
         and macOS: Low Data Mode; Windows: the data limit's background restriction)",
        &format!("{:?}", Constraint::Unknown),
        |facts| format!("{:?}", facts.constraint()),
    )
    .await
}

async fn follows(
    context: &Context<'_>,
    name: &str,
    instruction: &str,
    unknown: &str,
    read: fn(&NetworkFacts) -> String,
) -> Verdict {
    let before = read(&settled_facts().await);
    if let Some(expected) = context.settings.expect.get(name) {
        return if *expected == before {
            Ok(passed(before))
        } else {
            failed(format!("expected {expected}, reported {before}"))
        };
    }
    if before == unknown {
        return skipped(format!("the platform does not report the {name} here"));
    }
    let Some(announce) = context.announce else {
        return skipped(format!(
            "reported {before}; confirming it needs an `expect` setting or someone at the device"
        ));
    };
    announce(instruction);
    let mut after = before.clone();
    context
        .wait_until(&format!("a {name} other than {before}"), async || {
            after = read(&facts());
            after != before && after != unknown
        })
        .await?;
    Ok(passed(format!("{before}, then {after}")))
}
