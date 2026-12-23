//! Freshness of das-hound data, service liveness, and a one-shot fetch.
//!
//! A fetch is needed when the last successful bulletin fetch is older than
//! the configured interval, when MSINs should have been collected and are
//! stale, or when the collector is not running. The fetch is done by
//! invoking the installed `das-hound fetch` binary. This CLI never writes
//! the das-hound database itself.

use super::db::{self, Db, Freshness};
use crate::trend;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Heartbeat is written every 30 seconds. Three missed beats is stale.
pub const HEARTBEAT_STALE_SECS: i64 = 90;
/// das-hound default when meta.interval_seconds is unset.
pub const DEFAULT_INTERVAL_SECS: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessReport {
    pub database: String,
    pub interval_seconds: u64,
    pub last_success_bulletins: Option<String>,
    pub last_success_msins: Option<String>,
    pub service_running_flag: bool,
    pub service_considered_running: bool,
    pub service_pid: Option<u32>,
    pub heartbeat_unix: Option<i64>,
    pub heartbeat_stale: bool,
    pub bulletins_stale: bool,
    pub msins_stale: bool,
    pub msins_skipped: bool,
    pub fetched: bool,
    pub fetch_note: Option<String>,
}

pub fn interval_of(f: &Freshness) -> u64 {
    f.interval_seconds
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_INTERVAL_SECS)
}

pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

pub fn heartbeat_stale(heartbeat: Option<i64>, now: i64) -> bool {
    !matches!(
        heartbeat,
        Some(t) if now.saturating_sub(t) <= HEARTBEAT_STALE_SECS && t <= now + 60
    )
}

pub fn service_considered_running(f: &Freshness, now: i64) -> bool {
    if !f.service_running {
        return false;
    }
    if heartbeat_stale(f.service_heartbeat_unix, now) {
        return false;
    }
    match f.service_pid {
        Some(pid) => pid_alive(pid),
        None => true,
    }
}

fn stamp_stale(stamp: Option<&str>, interval: u64, now: i64) -> bool {
    let Some(s) = stamp.filter(|v| !v.is_empty()) else {
        return true;
    };
    match trend::parse_datetime(s) {
        Some(t) => now.saturating_sub(t) > interval as i64,
        None => true,
    }
}

pub fn assess(db: &Db, path: &Path, now: i64) -> Result<FreshnessReport, String> {
    let f = db.freshness()?;
    let interval = interval_of(&f);
    let latest_msin = db.latest_fetch(db::SOURCE_MSINS)?;
    let msins_skipped = latest_msin.as_ref().is_some_and(|r| r.skipped);
    let bulletins_stale = stamp_stale(f.last_success_bulletins.as_deref(), interval, now);
    let msins_stale = if msins_skipped {
        false
    } else {
        stamp_stale(f.last_success_msins.as_deref(), interval, now)
    };
    let running = service_considered_running(&f, now);
    Ok(FreshnessReport {
        database: path.display().to_string(),
        interval_seconds: interval,
        last_success_bulletins: f.last_success_bulletins,
        last_success_msins: f.last_success_msins,
        service_running_flag: f.service_running,
        service_considered_running: running,
        service_pid: f.service_pid,
        heartbeat_unix: f.service_heartbeat_unix,
        heartbeat_stale: heartbeat_stale(f.service_heartbeat_unix, now),
        bulletins_stale,
        msins_stale,
        msins_skipped,
        fetched: false,
        fetch_note: None,
    })
}

pub fn needs_fetch(r: &FreshnessReport) -> bool {
    !r.service_considered_running || r.bulletins_stale || r.msins_stale
}

pub fn find_das_hound(env: &dyn Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    if let Some(p) = env("DAS_HOUND_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "DAS_HOUND_BIN is set but {} is not a file",
            path.display()
        ));
    }
    which("das-hound").ok_or_else(|| {
        "das-hound is not on PATH and DAS_HOUND_BIN is not set; install das-hound or pass --no-fetch only when the database is already fresh".into()
    })
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// Run `das-hound fetch --database PATH`. Never logs secrets.
pub fn run_fetch(bin: &Path, database: &Path) -> Result<String, String> {
    let output = Command::new(bin)
        .arg("fetch")
        .arg("--database")
        .arg(database)
        .output()
        .map_err(|e| format!("could not run {} fetch: {e}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    if !output.status.success() {
        let summary = first_line(&combined);
        return Err(format!("das-hound fetch failed: {summary}"));
    }
    Ok(first_line(&combined))
}

fn first_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no output")
        .chars()
        .take(240)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auscert::db::{write_fixture, Bulletin, FixtureSpec};

    #[test]
    fn stale_when_service_down_or_old() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("das-hound.db");
        let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
        write_fixture(
            &path,
            &FixtureSpec {
                meta: vec![
                    ("interval_seconds".into(), "3600".into()),
                    (
                        "last_success_bulletins".into(),
                        "2026-12-23T11:30:00Z".into(),
                    ),
                    ("last_success_msins".into(), "2026-12-23T11:30:00Z".into()),
                    ("service_running".into(), "0".into()),
                ],
                bulletins: vec![Bulletin {
                    bulletin_id: "ESB-2099.0001".into(),
                    title: "t".into(),
                    ..Bulletin::default()
                }],
                ..FixtureSpec::default()
            },
        )
        .unwrap();
        let db = Db::open_readonly(&path).unwrap();
        let r = assess(&db, &path, now).unwrap();
        assert!(!r.service_considered_running);
        assert!(needs_fetch(&r));
        assert!(!r.bulletins_stale);
    }

    #[test]
    fn skipped_msin_is_not_stale() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("das-hound.db");
        let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
        write_fixture(
            &path,
            &FixtureSpec {
                meta: vec![
                    ("interval_seconds".into(), "3600".into()),
                    (
                        "last_success_bulletins".into(),
                        "2026-12-23T11:30:00Z".into(),
                    ),
                    ("service_running".into(), "1".into()),
                    ("service_heartbeat_unix".into(), now.to_string()),
                    ("service_pid".into(), std::process::id().to_string()),
                ],
                fetches: vec![crate::auscert::db::FetchRun {
                    source: "msins".into(),
                    success: true,
                    skipped: true,
                    error_summary: "MSIN fetch skipped because no AusCert API key is configured"
                        .into(),
                    finished_at: "2026-12-23T11:30:00Z".into(),
                }],
                ..FixtureSpec::default()
            },
        )
        .unwrap();
        let db = Db::open_readonly(&path).unwrap();
        let r = assess(&db, &path, now).unwrap();
        assert!(r.msins_skipped);
        assert!(!r.msins_stale);
        assert!(r.service_considered_running);
        assert!(!needs_fetch(&r));
    }
}
