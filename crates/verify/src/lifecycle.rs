//! The app's moves to the background and back, which only an app is told of.
//! It passes them on through `euripos_verify_lifecycle`, or `Verify.lifecycle`
//! on Android, and they suspend and resume the client of the check that asked
//! for them, as an app does for its own (docs/design/api.md, "Lifecycle").

use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use euripos::Client;

/// The lifecycle of the app this process is.
pub(crate) static APP: Lifecycle = Lifecycle::new();

/// Where an app's events go: to the client of at most one check at a time.
pub(crate) struct Lifecycle(Mutex<Option<Watched>>);

struct Watched {
    client: Client,
    seen: Seen,
}

/// When the first move to the background arrived, and the first one back
/// after it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Seen {
    pub(crate) background: Option<SystemTime>,
    pub(crate) foreground: Option<SystemTime>,
}

/// Passes the events on to its client until dropped.
pub(crate) struct Watch<'a>(&'a Lifecycle);

impl Lifecycle {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Suspends and resumes `client` with the app from here on.
    pub(crate) fn watch(&self, client: Client) -> Watch<'_> {
        self.set(Some(Watched {
            client,
            seen: Seen::default(),
        }));
        Watch(self)
    }

    /// The app is in the foreground again, or in the background. Returns at
    /// once, and does nothing while no check asks for the events.
    pub(crate) fn moved(&self, foreground: bool) {
        let mut watched = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(Watched { client, seen }) = watched.as_mut() else {
            return;
        };
        let now = SystemTime::now();
        if foreground {
            client.resume();
            // One without a suspend before it is the app's launch.
            if seen.background.is_some() {
                seen.foreground.get_or_insert(now);
            }
        } else {
            client.suspend();
            seen.background.get_or_insert(now);
        }
    }

    fn set(&self, watched: Option<Watched>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = watched;
    }
}

impl Watch<'_> {
    pub(crate) fn seen(&self) -> Seen {
        let watched = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        watched
            .as_ref()
            .map_or_else(Seen::default, |watched| watched.seen)
    }
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        self.0.set(None);
    }
}

#[cfg(test)]
mod tests {
    use super::Lifecycle;
    use crate::check::loopback_client;

    #[test]
    fn a_foreground_event_counts_only_after_a_background_one() {
        let lifecycle = Lifecycle::new();
        // Nobody asked for it.
        lifecycle.moved(false);
        let watch = lifecycle.watch(loopback_client());
        lifecycle.moved(true);
        assert!(watch.seen().background.is_none());
        assert!(watch.seen().foreground.is_none());
        lifecycle.moved(false);
        assert!(watch.seen().background.is_some());
        assert!(watch.seen().foreground.is_none());
        lifecycle.moved(true);
        let first = watch.seen();
        assert!(first.foreground >= first.background);
        lifecycle.moved(false);
        lifecycle.moved(true);
        assert_eq!(watch.seen().background, first.background);
        assert_eq!(watch.seen().foreground, first.foreground);
    }
}
