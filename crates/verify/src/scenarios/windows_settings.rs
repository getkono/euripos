//! Facts that follow Windows' Settings, there and back, while the device
//! stays on its network.

use std::fmt::Debug;

use euripos::{Metering, ProxyConfig};

use crate::check::{Context, Verdict, facts, failed, passed, skipped};

/// The metering follows the network's "Metered connection" switch.
pub(crate) async fn metered(context: &Context<'_>) -> Verdict {
    if std::env::consts::OS != "windows" {
        return skipped("Windows only: `metering` checks the other platforms' settings");
    }
    let on = (
        "In Settings, Network & internet, the network's properties, turn \"Metered connection\" on",
        Metering::Metered,
    );
    let off = (
        "In Settings, Network & internet, the network's properties, turn \"Metered connection\" off",
        Metering::Unmetered,
    );
    let steps = match facts().metering() {
        Metering::Unmetered => [on, off],
        Metering::Metered => [off, on],
        other => return skipped(format!("the metering is reported {other:?} here")),
    };
    follow(context, &steps, || {
        let facts = facts();
        (facts.network(), facts.metering())
    })
    .await
}

/// The proxy configuration follows Settings through each of its values.
pub(crate) async fn proxy(context: &Context<'_>) -> Verdict {
    if std::env::consts::OS != "windows" {
        return skipped("Windows only: `proxy` checks the other platforms' settings");
    }
    let Some(steps) = proxy_steps(facts().proxy()) else {
        return skipped("the proxy configuration is not reported here");
    };
    follow(context, &steps, || {
        let facts = facts();
        (facts.network(), facts.proxy())
    })
    .await
}

/// The three configurations, ending with `current`, so that each step is a
/// change and the last undoes the others.
fn proxy_steps(current: ProxyConfig) -> Option<[(&'static str, ProxyConfig); 3]> {
    let mut steps = [
        (
            "In Settings, Network & internet, Proxy, turn off \"Automatically detect settings\", \
             the setup script and the manual proxy",
            ProxyConfig::Direct,
        ),
        (
            "In Settings, Network & internet, Proxy, turn off \"Automatically detect settings\" \
             and the setup script, and turn on a manual proxy: the one that was there before, or \
             else 127.0.0.1, port 9",
            ProxyConfig::Manual,
        ),
        (
            "In Settings, Network & internet, Proxy, turn off the manual proxy, and turn on \
             \"Automatically detect settings\" or the setup script, whichever was on before",
            ProxyConfig::Automatic,
        ),
    ];
    let position = steps.iter().position(|(_, config)| *config == current)?;
    steps.rotate_left(position + 1);
    Some(steps)
}

/// Gives each instruction and waits for the value it leads to, on the network
/// the device was on at the start; one look at another network, or at none,
/// fails the check. `read` returns the network and the value.
async fn follow<N: PartialEq, T: PartialEq + Debug>(
    context: &Context<'_>,
    steps: &[(&str, T)],
    read: impl Fn() -> (Option<N>, T),
) -> Verdict {
    let announce = context.someone()?;
    let (network, before) = read();
    if network.is_none() {
        return skipped("the device is on no network whose settings to change");
    }
    let mut seen = format!("{before:?}");
    let mut moved = false;
    for (instruction, expected) in steps {
        announce(instruction);
        context
            .wait_until(&format!("{expected:?} after {seen}"), async || {
                let (now, value) = read();
                moved |= now != network;
                value == *expected
            })
            .await?;
        seen = format!("{seen}, then {expected:?}");
        if moved {
            return failed(format!(
                "{seen}, but the network changed too, so the setting may not be what was followed"
            ));
        }
    }
    Ok(passed(format!("{seen}, on the same network")))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    use euripos::ProxyConfig::{self, Automatic, Direct, Manual};

    use super::{follow, proxy_steps};
    use crate::Settings;
    use crate::check::{Context, Stop, Verdict};

    /// Follows two steps, `1` then `0`, on a device whose state each
    /// instruction changes with `act`; its state is the network and the value.
    async fn run(state: (Option<u8>, u8), act: impl Fn(&str) -> (Option<u8>, u8)) -> Verdict {
        let state = Cell::new(state);
        let announce = |instruction: &str| state.set(act(instruction));
        let settings = Settings {
            step_timeout_secs: 0,
            ..Settings::default()
        };
        let context = Context {
            hand_over: None,
            settings: &settings,
            announce: Some(&announce),
        };
        follow(&context, &[("on", 1), ("off", 0)], || state.get()).await
    }

    #[tokio::test]
    async fn a_value_that_goes_there_and_back_on_one_network_passes() {
        let verdict = run((Some(7), 0), |step| (Some(7), u8::from(step == "on"))).await;
        assert!(verdict.is_ok(), "{verdict:?}");
    }

    #[tokio::test]
    async fn a_value_that_does_not_come_back_fails() {
        let verdict = run((Some(7), 0), |_| (Some(7), 1)).await;
        assert!(
            matches!(&verdict, Err(Stop::Failed(why)) if why.starts_with("0 after 0, then 1")),
            "{verdict:?}"
        );
    }

    #[tokio::test]
    async fn a_value_that_changed_with_the_network_fails() {
        for network in [Some(8), None] {
            let verdict = run((Some(7), 0), |step| (network, u8::from(step == "on"))).await;
            assert!(
                matches!(&verdict, Err(Stop::Failed(why)) if why.contains("network changed")),
                "{verdict:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_network_that_was_left_and_joined_again_fails() {
        for away in [Some(8), None] {
            // At the start, then one state for each look: the network is away
            // and back before the value arrives.
            let states = RefCell::new(VecDeque::from([
                (Some(7), 0),
                (away, 0),
                (Some(7), 1),
                (Some(7), 0),
            ]));
            let settings = Settings {
                step_timeout_secs: 10,
                ..Settings::default()
            };
            let context = Context {
                hand_over: None,
                settings: &settings,
                announce: Some(&|_: &str| {}),
            };
            let verdict = follow(&context, &[("on", 1), ("off", 0)], || {
                states.borrow_mut().pop_front().expect("a look too many")
            })
            .await;
            assert!(
                matches!(&verdict, Err(Stop::Failed(why)) if why.contains("network changed")),
                "{away:?}: {verdict:?}"
            );
        }
    }

    #[tokio::test]
    async fn without_a_network_nothing_is_asked() {
        let asked = RefCell::new(0);
        let verdict = run((None, 0), |_| {
            *asked.borrow_mut() += 1;
            (None, 0)
        })
        .await;
        assert!(matches!(verdict, Err(Stop::Skipped(_))), "{verdict:?}");
        assert_eq!(asked.into_inner(), 0);
    }

    #[test]
    fn the_proxy_steps_visit_every_configuration_and_end_at_the_first() {
        for (current, expected) in [
            (Direct, [Manual, Automatic, Direct]),
            (Manual, [Automatic, Direct, Manual]),
            (Automatic, [Direct, Manual, Automatic]),
        ] {
            let steps = proxy_steps(current).expect("a known configuration");
            assert_eq!(steps.map(|(_, config)| config), expected);
        }
        assert!(proxy_steps(ProxyConfig::Unknown).is_none());
    }
}
