//! What the client says of the network the device is on.

use std::fmt::Write as _;

use euripos::{IpAvailability, NetworkFacts};

use crate::check::{Context, Verdict, failed, passed, settled_facts, skipped};

/// How a fact's value is read, as its `Debug` form.
type Read = fn(&NetworkFacts) -> String;

/// Every fact with a value to compare, by its method's name.
pub(crate) const FACTS: [(&str, Read); 6] = [
    ("interface", |facts| format!("{:?}", facts.interface())),
    ("metering", |facts| format!("{:?}", facts.metering())),
    ("constraint", |facts| format!("{:?}", facts.constraint())),
    ("ipv4", |facts| format!("{:?}", facts.ipv4())),
    ("ipv6", |facts| format!("{:?}", facts.ipv6())),
    ("proxy", |facts| format!("{:?}", facts.proxy())),
];

/// Every fact as `name=value`, and whether the network has a name. The name
/// itself means nothing outside the process.
pub(crate) fn list(facts: &NetworkFacts) -> String {
    let mut text = format!("network named: {}", facts.network().is_some());
    for (name, read) in FACTS {
        let _ = write!(text, ", {name}={}", read(facts));
    }
    text
}

/// Whether nothing is known of the network.
pub(crate) fn unknown(facts: &NetworkFacts) -> bool {
    facts.network().is_none() && FACTS.iter().all(|(_, read)| read(facts) == "Unknown")
}

/// A network is named exactly when an IP version routes.
pub(crate) async fn network_is_named(_: &Context<'_>) -> Verdict {
    let facts = settled_facts().await;
    let list = list(&facts);
    let versions = [facts.ipv4(), facts.ipv6()];
    let named = facts.network().is_some();
    if versions.contains(&IpAvailability::Available) {
        if named {
            Ok(passed(list))
        } else {
            failed(format!("an IP version routes on no network: {list}"))
        }
    } else if versions == [IpAvailability::Unavailable; 2] {
        if named {
            failed(format!("a network is named and nothing routes: {list}"))
        } else {
            Ok(passed(list))
        }
    } else {
        skipped(format!(
            "the platform does not say whether IP routes: {list}"
        ))
    }
}

/// The facts the settings expect are the ones reported.
pub(crate) async fn expected_facts(context: &Context<'_>) -> Verdict {
    let facts = settled_facts().await;
    let list = list(&facts);
    let expect = &context.settings.expect;
    if expect.is_empty() {
        return skipped(format!("no `expect` setting to compare with: {list}"));
    }
    let wrong: Vec<_> = FACTS
        .iter()
        .filter_map(|(name, read)| {
            let expected = expect.get(*name)?;
            (*expected != read(&facts)).then(|| format!("{name} is not {expected}"))
        })
        .collect();
    if wrong.is_empty() {
        Ok(passed(list))
    } else {
        failed(format!("{}: {list}", wrong.join(", ")))
    }
}
