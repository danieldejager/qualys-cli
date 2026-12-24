//! AusCert fetch schedule. Default interval is 1 hour.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_INTERVAL_SECS: u64 = 3600;
pub const MIN_INTERVAL_SECS: u64 = 60;
pub const MAX_INTERVAL_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    #[serde(default = "default_interval")]
    pub interval: String,
}

fn default_interval() -> String {
    "1h".into()
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            interval: format_interval(DEFAULT_INTERVAL_SECS),
        }
    }
}

impl Schedule {
    pub fn interval_seconds(&self) -> Result<u64, String> {
        parse_interval(&self.interval)
    }
}

pub fn load(path: &Path) -> Result<Schedule, String> {
    if !path.is_file() {
        return Ok(Schedule::default());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let sched: Schedule = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    sched.interval_seconds()?;
    Ok(sched)
}

pub fn save(path: &Path, sched: &Schedule) -> Result<(), String> {
    sched.interval_seconds()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let text = toml::to_string_pretty(sched).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// Parse `1h`, `30m`, `90s` or a plain second count.
pub fn parse_interval(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("interval is empty: use seconds or a suffix such as 1h".into());
    }
    let seconds = if let Ok(n) = value.parse::<u64>() {
        n
    } else {
        let (number, unit) = value.split_at(value.len() - 1);
        let amount: u64 = number.parse().map_err(|_| {
            format!("could not parse interval '{value}': use seconds or a suffix such as 1h")
        })?;
        match unit {
            "s" | "S" => amount,
            "m" | "M" => amount.saturating_mul(60),
            "h" | "H" => amount.saturating_mul(3600),
            _ => {
                return Err(format!(
                    "could not parse interval '{value}': use seconds or a suffix such as 1h"
                ))
            }
        }
    };
    if seconds < MIN_INTERVAL_SECS {
        return Err(format!(
            "interval must be at least {MIN_INTERVAL_SECS} seconds"
        ));
    }
    if seconds > MAX_INTERVAL_SECS {
        return Err(format!(
            "interval must be at most {MAX_INTERVAL_SECS} seconds"
        ));
    }
    Ok(seconds)
}

pub fn format_interval(seconds: u64) -> String {
    if seconds.is_multiple_of(3600) {
        format!("{}h", seconds / 3600)
    } else if seconds.is_multiple_of(60) {
        format!("{}m", seconds / 60)
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_one_hour_and_values_are_checked() {
        assert_eq!(Schedule::default().interval_seconds().unwrap(), 3600);
        assert_eq!(parse_interval("1h").unwrap(), 3600);
        assert_eq!(parse_interval("30m").unwrap(), 1800);
        assert!(parse_interval("10s").is_err());
        assert!(parse_interval("nope").is_err());
    }
}
