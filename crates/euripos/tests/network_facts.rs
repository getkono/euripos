//! `Client::network_facts` and `Client::watch_network_facts` through the
//! public API, on the host's real network.

use std::time::Duration;

use euripos::{Client, IpAvailability};

#[test]
fn a_network_is_named_exactly_when_a_route_to_the_internet_is_not_ruled_out() {
    let facts = Client::new().network_facts();
    let routed =
        facts.ipv4() == IpAvailability::Available || facts.ipv6() == IpAvailability::Available;
    let unrouted =
        facts.ipv4() == IpAvailability::Unavailable && facts.ipv6() == IpAvailability::Unavailable;
    // Where both versions are known, a network is named exactly when one
    // routes.
    if routed {
        assert!(facts.network().is_some(), "{facts:?}");
    } else if unrouted {
        assert!(facts.network().is_none(), "{facts:?}");
    } else if cfg!(target_abi = "sim") {
        // The iOS simulator names its network without saying which version
        // routes there.
        assert!(facts.network().is_some(), "{facts:?}");
    } else if cfg!(target_os = "android") {
        // Android's monitor asks the JVM of the app it runs in; these tests
        // run outside any app, so nothing is known.
        assert!(facts.network().is_none(), "{facts:?}");
    } else {
        panic!("every other platform knows both versions: {facts:?}");
    }
}

#[test]
fn facts_are_read_without_a_runtime_and_agree_between_clients() {
    let first = Client::new().network_facts();
    let second = Client::new().network_facts();
    // One monitor per process: both clients read the same network.
    assert_eq!(first.network(), second.network());
}

/// The first facts a watcher gives are read, not a placeholder for a reading
/// still to come: `network_facts` has nothing to add to them.
#[tokio::test]
async fn a_watcher_starts_with_the_facts_as_they_are() {
    let client = Client::new();
    let mut watcher = client.watch_network_facts();
    let first = tokio::time::timeout(Duration::from_secs(20), watcher.next())
        .await
        .expect("the first reading comes")
        .expect("the current facts come before the end");
    let now = client.network_facts();
    assert_eq!(first.network(), now.network());
    assert_eq!(first.ipv4(), now.ipv4());
}

#[tokio::test]
async fn facts_are_read_inside_a_runtime() {
    let facts = Client::new().network_facts();
    if cfg!(target_abi = "sim") {
        // The iOS simulator's path reports no IP version.
        assert_ne!(facts.ipv4(), IpAvailability::Unavailable, "{facts:?}");
    } else if cfg!(any(
        target_os = "linux",
        target_os = "windows",
        target_os = "macos",
        target_os = "ios"
    )) {
        // The Linux and Windows monitors read the system's routes, and the
        // Apple one its current path, so whether IPv4 is routed is known
        // whatever the host's network.
        assert_ne!(facts.ipv4(), IpAvailability::Unknown, "{facts:?}");
    } else {
        // Android's monitor asks the JVM of the app it runs in; these tests
        // run on the emulator outside any app, so nothing is known.
        assert_eq!(facts.ipv4(), IpAvailability::Unknown, "{facts:?}");
    }
}
