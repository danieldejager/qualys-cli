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
    pub msins_failed: bool,
    pub msins_error: Option<String>,
    pub bulletins_failed: bool,
    pub bulletins_error: Option<String>,
    pub fetched: bool,
    pub fetch_note: Option<String>,
    pub warning: Option<String>,
}

impl FreshnessReport {
    /// MSINs are usable for compare and SLA only when the latest MSIN fetch
    /// succeeded and the stored success stamp is still inside the interval.
    pub fn msins_collected(&self) -> bool {
        !self.msins_skipped && !self.msins_failed && !self.msins_stale
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOutcome {
    pub note: String,
    pub warning: Option<String>,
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
    let latest_bulletin = db.latest_fetch(db::SOURCE_BULLETINS)?;
    let latest_msin = db.latest_fetch(db::SOURCE_MSINS)?;
    let bulletins_failed = latest_bulletin
        .as_ref()
        .is_some_and(|r| !r.success && !r.skipped);
    let bulletins_error = latest_bulletin
        .as_ref()
        .filter(|r| !r.success)
        .map(|r| redact(&r.error_summary))
        .filter(|s| !s.is_empty());
    let msins_skipped = latest_msin.as_ref().is_some_and(|r| r.skipped);
    let msins_failed = latest_msin
        .as_ref()
        .is_some_and(|r| !r.success && !r.skipped);
    let msins_error = latest_msin
        .as_ref()
        .filter(|r| !r.success || r.skipped)
        .map(|r| redact(&r.error_summary))
        .filter(|s| !s.is_empty());
    let bulletins_stale =
        bulletins_failed || stamp_stale(f.last_success_bulletins.as_deref(), interval, now);
    let msins_stale = if msins_skipped {
        false
    } else {
        msins_failed || stamp_stale(f.last_success_msins.as_deref(), interval, now)
    };
    let running = service_considered_running(&f, now);
    let warning = msin_warning(msins_skipped, msins_failed, msins_error.as_deref());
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
        msins_failed,
        msins_error,
        bulletins_failed,
        bulletins_error,
        fetched: false,
        fetch_note: None,
        warning,
    })
}

fn msin_warning(skipped: bool, failed: bool, error: Option<&str>) -> Option<String> {
    if skipped {
        let detail = error.unwrap_or("MSIN fetch was skipped");
        return Some(format!(
            "MSINs were not collected: {detail}. Compare and SLA cover bulletins only."
        ));
    }
    if failed {
        let detail = error.unwrap_or("MSIN fetch failed");
        return Some(format!(
            "MSINs were not collected: {detail}. Compare and SLA cover bulletins only."
        ));
    }
    None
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
///
/// das-hound exits 1 when any source failed, including the case where
/// bulletins were stored and only MSINs failed. The database fetch_runs
/// rows decide that split. Bulletin failure stays fatal.
pub fn run_fetch(bin: &Path, database: &Path) -> Result<FetchOutcome, String> {
    let output = Command::new(bin)
        .arg("fetch")
        .arg("--database")
        .arg(database)
        .output()
        .map_err(|e| format!("could not run {} fetch: {e}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = redact(&format!("{stdout}{stderr}"));
    interpret_fetch(database, output.status.success(), &combined)
}

fn interpret_fetch(database: &Path, exit_ok: bool, log: &str) -> Result<FetchOutcome, String> {
    let db = if database.is_file() {
        Db::open_readonly(database).ok()
    } else {
        None
    };
    let bulletin = db
        .as_ref()
        .and_then(|d| d.latest_fetch(db::SOURCE_BULLETINS).ok().flatten());
    let msin = db
        .as_ref()
        .and_then(|d| d.latest_fetch(db::SOURCE_MSINS).ok().flatten());

    let bulletin_ok = bulletin.as_ref().is_some_and(|r| r.success && !r.skipped);
    let msin_skipped = msin.as_ref().is_some_and(|r| r.skipped);
    let msin_failed = msin.as_ref().is_some_and(|r| !r.success && !r.skipped);
    let msin_ok = msin.as_ref().is_some_and(|r| r.success) || msin_skipped;

    if bulletin_ok && (msin_ok || msin_failed || msin_skipped) {
        let warning = if msin_failed || msin_skipped {
            let detail = msin
                .as_ref()
                .map(|r| redact(&r.error_summary))
                .filter(|s| !s.is_empty())
                .or_else(|| warn_or_error_line(log))
                .unwrap_or_else(|| "MSIN fetch did not succeed".into());
            Some(format!(
                "MSINs were not collected: {detail}. Compare and SLA cover bulletins only."
            ))
        } else {
            None
        };
        let note = if exit_ok {
            "bulletins collected".into()
        } else {
            "bulletins collected; das-hound exited non-zero because another source failed".into()
        };
        return Ok(FetchOutcome { note, warning });
    }

    let mut parts = Vec::new();
    if let Some(run) = bulletin.as_ref().filter(|r| !r.success) {
        let detail = redact(&run.error_summary);
        if !detail.is_empty() {
            parts.push(format!("bulletins: {detail}"));
        }
    }
    if let Some(run) = msin.as_ref().filter(|r| !r.success && !r.skipped) {
        let detail = redact(&run.error_summary);
        if !detail.is_empty() {
            parts.push(format!("msins: {detail}"));
        }
    }
    if parts.is_empty() {
        if let Some(line) = warn_or_error_line(log) {
            parts.push(line);
        } else if let Some(line) = summary_line(log) {
            parts.push(line);
        } else {
            parts.push("no fetch_runs error was recorded".into());
        }
    }
    Err(format!("das-hound fetch failed: {}", parts.join("; ")))
}

fn warn_or_error_line(log: &str) -> Option<String> {
    log.lines().map(str::trim).find_map(|line| {
        let upper = line.to_ascii_uppercase();
        if upper.contains(" WARN ")
            || upper.contains(" ERROR ")
            || upper.starts_with("WARN ")
            || upper.starts_with("ERROR ")
            || line.contains("bulletins_error:")
            || line.contains("msins_note:")
        {
            Some(clip(&redact(line)))
        } else {
            None
        }
    })
}

fn summary_line(log: &str) -> Option<String> {
    log.lines().map(str::trim).find_map(|line| {
        if line.starts_with("bulletins:") || line.starts_with("msins:") {
            Some(clip(&redact(line)))
        } else {
            None
        }
    })
}

fn clip(s: &str) -> String {
    s.chars().take(300).collect()
}

/// Redact values that look like API keys, tokens or auth header values.
pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for key in [
        "API-Key",
        "API_KEY",
        "api-key",
        "api_key",
        "Authorization",
        "authorization",
        "Bearer",
        "token",
        "Token",
        "password",
        "Password",
    ] {
        out = redact_after(&out, key);
    }
    out
}

fn redact_after(input: &str, key: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    let key_l = key.to_ascii_lowercase();
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(at) = lower.find(&key_l) else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..at]);
        out.push_str(&rest[at..at + key.len()]);
        let after = &rest[at + key.len()..];
        let trimmed = after.trim_start_matches([' ', '\t', ':', '=', '"', '\'']);
        let skipped = after.len() - trimmed.len();
        out.push_str(&after[..skipped]);
        let end = if key.eq_ignore_ascii_case("Authorization") {
            trimmed.find(['\n', '\r']).unwrap_or(trimmed.len())
        } else {
            trimmed
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == ';')
                .unwrap_or(trimmed.len())
        };
        if end > 0 {
            out.push_str("[redacted]");
            rest = &trimmed[end..];
        } else {
            rest = trimmed;
        }
    }
    out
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
        assert!(!r.msins_collected());
        assert!(r.warning.as_deref().unwrap_or("").contains("not collected"));
    }

    #[test]
    fn redact_hides_key_and_authorization_values() {
        let raw = "WARN MSIN fetch failed API-Key: super-secret-key Authorization: Bearer tok_abc";
        let clean = redact(raw);
        assert!(!clean.contains("super-secret-key"), "{clean}");
        assert!(!clean.contains("tok_abc"), "{clean}");
        assert!(clean.contains("[redacted]"), "{clean}");
        assert!(clean.contains("MSIN fetch failed"), "{clean}");
    }
}
