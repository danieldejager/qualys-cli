//! Agent loop that fetches the bulletin RSS on the configured schedule.
//!
//! Tests drive the loop with a fake clock and sleeper, so they do not wait
//! for a real hour.

use std::time::Duration;

pub struct AgentHooks<'a> {
    pub interval_secs: u64,
    pub once: bool,
    pub fetch: &'a mut dyn FnMut() -> Result<String, String>,
    pub sleep: &'a mut dyn FnMut(Duration),
    pub stop: &'a dyn Fn() -> bool,
    pub log: &'a mut dyn FnMut(&str),
}

/// Fetch immediately, then wait `interval_secs` between later fetches.
/// A failed fetch is logged and the loop continues unless `once` is set.
pub fn run_loop(hooks: &mut AgentHooks<'_>) -> Result<(), String> {
    loop {
        if (hooks.stop)() {
            return Ok(());
        }
        match (hooks.fetch)() {
            Ok(note) => (hooks.log)(&note),
            Err(e) => {
                (hooks.log)(&format!("fetch failed: {e}"));
                if hooks.once {
                    return Err(e);
                }
            }
        }
        if hooks.once || (hooks.stop)() {
            return Ok(());
        }
        (hooks.sleep)(Duration::from_secs(hooks.interval_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn loop_fetches_then_waits_the_interval() {
        let fetches = Cell::new(0u32);
        let waited = Cell::new(0u64);
        let stop_after = Cell::new(false);
        let mut fetch = || {
            fetches.set(fetches.get() + 1);
            if fetches.get() >= 2 {
                stop_after.set(true);
            }
            Ok(format!("fetch {}", fetches.get()))
        };
        let mut sleep = |d: Duration| waited.set(waited.get() + d.as_secs());
        let stop = || stop_after.get();
        let mut notes = Vec::new();
        let mut log = |s: &str| notes.push(s.to_string());
        let mut hooks = AgentHooks {
            interval_secs: 3600,
            once: false,
            fetch: &mut fetch,
            sleep: &mut sleep,
            stop: &stop,
            log: &mut log,
        };
        run_loop(&mut hooks).unwrap();
        assert_eq!(fetches.get(), 2);
        assert_eq!(waited.get(), 3600);
        assert_eq!(notes, vec!["fetch 1", "fetch 2"]);
    }

    #[test]
    fn once_returns_the_fetch_error() {
        let mut fetch = || Err("HTTP 503".into());
        let mut sleep = |_d: Duration| panic!("once must not sleep");
        let stop = || false;
        let mut log = |_s: &str| {};
        let mut hooks = AgentHooks {
            interval_secs: 3600,
            once: true,
            fetch: &mut fetch,
            sleep: &mut sleep,
            stop: &stop,
            log: &mut log,
        };
        let e = run_loop(&mut hooks).unwrap_err();
        assert!(e.contains("HTTP 503"), "{e}");
    }
}
