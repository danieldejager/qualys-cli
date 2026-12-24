//! Freshness of the qualys-cli bulletin store, and one fetch when stale.

use super::db::Store;
use crate::trend;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessReport {
    pub database: String,
    pub interval_seconds: u64,
    pub last_success_at: Option<String>,
    pub bulletins_stale: bool,
    pub last_fetch_failed: bool,
    pub last_error: Option<String>,
    pub fetched: bool,
    pub fetch_note: Option<String>,
}

pub fn stamp_stale(stamp: Option<&str>, interval: u64, now: i64) -> bool {
    let Some(s) = stamp.filter(|v| !v.is_empty()) else {
        return true;
    };
    match trend::parse_datetime(s) {
        Some(t) => now.saturating_sub(t) > interval as i64,
        None => true,
    }
}

pub fn assess(
    store: &Store,
    path: &Path,
    interval: u64,
    now: i64,
) -> Result<FreshnessReport, String> {
    let last = store.last_success_at()?;
    let latest = store.latest_fetch()?;
    let failed = latest.as_ref().is_some_and(|r| !r.success);
    let err = latest
        .as_ref()
        .filter(|r| !r.success)
        .map(|r| r.error_summary.clone())
        .filter(|s| !s.is_empty());
    Ok(FreshnessReport {
        database: path.display().to_string(),
        interval_seconds: interval,
        last_success_at: last.clone(),
        bulletins_stale: stamp_stale(last.as_deref(), interval, now),
        last_fetch_failed: failed,
        last_error: err,
        fetched: false,
        fetch_note: None,
    })
}

pub fn needs_fetch(r: &FreshnessReport) -> bool {
    r.bulletins_stale
}
