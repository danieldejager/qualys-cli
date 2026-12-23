//! Read-only access to the das-hound SQLite database.
//!
//! The connection is opened with SQLITE_OPEN_READ_ONLY. This module never
//! creates tables, never migrates, and never writes.

use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use std::path::Path;

pub const SOURCE_BULLETINS: &str = "bulletins";
pub const SOURCE_MSINS: &str = "msins";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Bulletin {
    pub bulletin_id: String,
    pub title: String,
    pub link: String,
    pub published_at: String,
    pub product: String,
    pub publisher: String,
    pub operating_system: String,
    pub resolution: String,
    pub cve_names: Vec<String>,
    pub cvss_max: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Msin {
    pub id: String,
    pub severity: String,
    pub endpoint_hostname: String,
    pub endpoint_ip: String,
    pub endpoint_port: Option<i64>,
    pub exposure_name: String,
    pub cves: Vec<String>,
    pub observed_datetime: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRun {
    pub source: String,
    pub success: bool,
    pub skipped: bool,
    pub error_summary: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Freshness {
    pub interval_seconds: Option<u64>,
    pub last_success_bulletins: Option<String>,
    pub last_success_msins: Option<String>,
    pub service_running: bool,
    pub service_pid: Option<u32>,
    pub service_heartbeat_unix: Option<i64>,
}

pub struct Db {
    conn: Connection,
}

impl Db {
    /// Open an existing database read-only. Missing file is an error.
    pub fn open_readonly(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Err(format!(
                "das-hound database not found at {}",
                path.display()
            ));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| format!("could not open {} read-only: {e}", path.display()))?;
        // Confirm we cannot write. A write attempt must fail.
        if conn
            .execute(
                "CREATE TABLE IF NOT EXISTS auscert_write_probe (id INTEGER)",
                [],
            )
            .is_ok()
        {
            return Err(format!(
                "refusing to use {}: the database opened writable",
                path.display()
            ));
        }
        Ok(Self { conn })
    }

    pub fn freshness(&self) -> Result<Freshness, String> {
        Ok(Freshness {
            interval_seconds: self.meta("interval_seconds")?.and_then(|v| v.parse().ok()),
            last_success_bulletins: self.meta("last_success_bulletins")?,
            last_success_msins: self.meta("last_success_msins")?,
            service_running: self.meta("service_running")?.as_deref() == Some("1"),
            service_pid: self.meta("service_pid")?.and_then(|v| v.parse().ok()),
            service_heartbeat_unix: self
                .meta("service_heartbeat_unix")?
                .and_then(|v| v.parse().ok()),
        })
    }

    pub fn latest_fetch(&self, source: &str) -> Result<Option<FetchRun>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT source, success, skipped, error_summary, finished_at
                 FROM fetch_runs WHERE source = ?1 ORDER BY id DESC LIMIT 1",
            )
            .map_err(sql)?;
        let mut rows = stmt.query([source]).map_err(sql)?;
        match rows.next().map_err(sql)? {
            Some(row) => Ok(Some(FetchRun {
                source: row.get::<_, String>(0).map_err(sql)?,
                success: row.get::<_, i64>(1).map_err(sql)? != 0,
                skipped: row.get::<_, i64>(2).map_err(sql)? != 0,
                error_summary: row
                    .get::<_, Option<String>>(3)
                    .map_err(sql)?
                    .unwrap_or_default(),
                finished_at: row
                    .get::<_, Option<String>>(4)
                    .map_err(sql)?
                    .unwrap_or_default(),
            })),
            None => Ok(None),
        }
    }

    pub fn bulletins(&self) -> Result<Vec<Bulletin>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT bulletin_id, title, link, published_at, product, publisher,
                        operating_system, resolution, cve_names, cvss_max
                 FROM bulletins ORDER BY bulletin_id",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map([], |row| {
                let cve_json: String = row.get(8)?;
                Ok(Bulletin {
                    bulletin_id: row.get(0)?,
                    title: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    link: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    published_at: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    product: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    publisher: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    operating_system: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    resolution: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    cve_names: parse_json_list(&cve_json),
                    cvss_max: row.get(9)?,
                })
            })
            .map_err(sql)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sql)?);
        }
        Ok(out)
    }

    pub fn msins(&self) -> Result<Vec<Msin>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, severity, endpoint_hostname, endpoint_ip, endpoint_port,
                        exposure_name, cves, observed_datetime
                 FROM msins ORDER BY id",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map([], |row| {
                let cve_json: String = row.get(6)?;
                Ok(Msin {
                    id: row.get(0)?,
                    severity: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    endpoint_hostname: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    endpoint_ip: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    endpoint_port: row.get(4)?,
                    exposure_name: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    cves: parse_json_list(&cve_json),
                    observed_datetime: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                })
            })
            .map_err(sql)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sql)?);
        }
        Ok(out)
    }

    pub fn bulletin_count(&self) -> Result<i64, String> {
        self.conn
            .query_row("SELECT COUNT(*) FROM bulletins", [], |r| r.get(0))
            .map_err(sql)
    }

    pub fn msin_count(&self) -> Result<i64, String> {
        self.conn
            .query_row("SELECT COUNT(*) FROM msins", [], |r| r.get(0))
            .map_err(sql)
    }

    fn meta(&self, key: &str) -> Result<Option<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM meta WHERE key = ?1")
            .map_err(sql)?;
        let mut rows = stmt.query([key]).map_err(sql)?;
        match rows.next().map_err(sql)? {
            Some(row) => Ok(Some(row.get(0).map_err(sql)?)),
            None => Ok(None),
        }
    }
}

fn parse_json_list(raw: &str) -> Vec<String> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Item {
        Text(String),
        Other(#[allow(dead_code)] serde_json::Value),
    }
    let parsed: Vec<Item> = serde_json::from_str(raw).unwrap_or_default();
    parsed
        .into_iter()
        .filter_map(|i| match i {
            Item::Text(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        })
        .collect()
}

fn sql(e: rusqlite::Error) -> String {
    format!("das-hound database read failed: {e}")
}

/// Write a synthetic database for tests. Production code never calls this.
#[cfg(test)]
pub fn write_fixture(path: &Path, spec: &FixtureSpec) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        r#"
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE bulletins (
            guid TEXT PRIMARY KEY,
            bulletin_id TEXT NOT NULL,
            title TEXT NOT NULL,
            link TEXT,
            published_at TEXT,
            product TEXT,
            publisher TEXT,
            operating_system TEXT,
            resolution TEXT,
            cve_names TEXT NOT NULL DEFAULT '[]',
            cvss_max REAL,
            raw_text TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE msins (
            id TEXT PRIMARY KEY,
            severity TEXT,
            endpoint_hostname TEXT,
            endpoint_ip TEXT,
            endpoint_port INTEGER,
            exposure_id TEXT,
            exposure_taxonomy TEXT,
            exposure_type TEXT,
            exposure_name TEXT,
            source TEXT,
            source_documentation TEXT,
            cves TEXT NOT NULL DEFAULT '[]',
            observed_datetime TEXT,
            observed_epoch_time INTEGER,
            raw_json TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE fetch_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            source TEXT NOT NULL,
            success INTEGER NOT NULL,
            skipped INTEGER NOT NULL DEFAULT 0,
            error_summary TEXT,
            items_upserted INTEGER NOT NULL DEFAULT 0
        );
        "#,
    )
    .map_err(|e| e.to_string())?;
    for (k, v) in &spec.meta {
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2)",
            rusqlite::params![k, v],
        )
        .map_err(|e| e.to_string())?;
    }
    for b in &spec.bulletins {
        conn.execute(
            "INSERT INTO bulletins (
                guid, bulletin_id, title, link, published_at, product, publisher,
                operating_system, resolution, cve_names, cvss_max, raw_text,
                first_seen_at, last_seen_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?13)",
            rusqlite::params![
                format!("https://example.invalid/bulletins/{}/", b.bulletin_id),
                b.bulletin_id,
                b.title,
                b.link,
                b.published_at,
                b.product,
                b.publisher,
                b.operating_system,
                b.resolution,
                serde_json::to_string(&b.cve_names).unwrap(),
                b.cvss_max,
                "synthetic bulletin",
                "2026-12-23T00:00:00Z",
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    for m in &spec.msins {
        conn.execute(
            "INSERT INTO msins (
                id, severity, endpoint_hostname, endpoint_ip, endpoint_port,
                exposure_name, cves, observed_datetime, raw_json,
                first_seen_at, last_seen_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?10)",
            rusqlite::params![
                m.id,
                m.severity,
                m.endpoint_hostname,
                m.endpoint_ip,
                m.endpoint_port,
                m.exposure_name,
                serde_json::to_string(&m.cves).unwrap(),
                m.observed_datetime,
                "{}",
                "2026-12-23T00:00:00Z",
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    for run in &spec.fetches {
        conn.execute(
            "INSERT INTO fetch_runs (
                started_at, finished_at, source, success, skipped, error_summary, items_upserted
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            rusqlite::params![
                run.finished_at,
                run.finished_at,
                run.source,
                run.success as i64,
                run.skipped as i64,
                run.error_summary,
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
#[derive(Default)]
pub struct FixtureSpec {
    pub meta: Vec<(String, String)>,
    pub bulletins: Vec<Bulletin>,
    pub msins: Vec<Msin>,
    pub fetches: Vec<FetchRun>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_open_rejects_writes_and_reads_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("das-hound.db");
        let spec = FixtureSpec {
            meta: vec![
                ("schema_version".into(), "1".into()),
                ("interval_seconds".into(), "3600".into()),
                ("service_running".into(), "1".into()),
            ],
            bulletins: vec![Bulletin {
                bulletin_id: "ESB-2099.0001".into(),
                title: "Synthetic bulletin".into(),
                link: "https://example.invalid/b".into(),
                published_at: "2026-12-01T00:00:00Z".into(),
                product: "Example".into(),
                publisher: "Example".into(),
                operating_system: "Linux".into(),
                resolution: "Patch".into(),
                cve_names: vec!["CVE-2099-0001".into()],
                cvss_max: Some(9.0),
            }],
            msins: vec![Msin {
                id: "msin-synth-1".into(),
                severity: "high".into(),
                endpoint_hostname: "host01.example.test".into(),
                endpoint_ip: "192.0.2.10".into(),
                endpoint_port: Some(443),
                exposure_name: "Synthetic exposure".into(),
                cves: vec!["CVE-2099-0001".into()],
                observed_datetime: "2026-12-02T00:00:00Z".into(),
            }],
            fetches: vec![],
        };
        write_fixture(&path, &spec).unwrap();
        let db = Db::open_readonly(&path).unwrap();
        assert_eq!(db.bulletin_count().unwrap(), 1);
        assert_eq!(db.msin_count().unwrap(), 1);
        assert_eq!(db.bulletins().unwrap()[0].cve_names, vec!["CVE-2099-0001"]);
        assert!(db.freshness().unwrap().service_running);
        let write = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        assert!(write
            .execute("INSERT INTO meta(key, value) VALUES ('x', 'y')", [])
            .is_err());
    }
}
