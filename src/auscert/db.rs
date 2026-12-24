//! SQLite store for AusCert bulletins collected by qualys-cli.
//!
//! Each fetch upserts the latest feed items and keeps bulletins that have
//! dropped off the feed, so history grows past the latest 100.

use rusqlite::{params, Connection};
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Bulletin {
    pub bulletin_id: String,
    pub guid: String,
    pub title: String,
    pub link: String,
    pub published_at: String,
    pub product: String,
    pub publisher: String,
    pub operating_system: String,
    pub resolution: String,
    pub cve_names: Vec<String>,
    pub cvss_max: Option<f64>,
    pub raw_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRun {
    pub success: bool,
    pub error_summary: String,
    pub finished_at: String,
    pub items_upserted: i64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bulletins (
                bulletin_id TEXT PRIMARY KEY,
                guid TEXT NOT NULL,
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
                last_seen_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_bulletins_guid ON bulletins(guid);
            CREATE TABLE IF NOT EXISTS cve_kb_cache (
                cve TEXT PRIMARY KEY,
                saved_at TEXT NOT NULL,
                qids TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fetch_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                success INTEGER NOT NULL,
                error_summary TEXT,
                items_upserted INTEGER NOT NULL DEFAULT 0
            );
            "#,
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { conn })
    }

    pub fn upsert_bulletin(&self, b: &Bulletin, now: &str) -> Result<(), String> {
        let cves = serde_json::to_string(&b.cve_names).map_err(|e| e.to_string())?;
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT bulletin_id FROM bulletins WHERE bulletin_id = ?1 OR guid = ?2 OR (link IS NOT NULL AND link != '' AND link = ?3)",
                params![b.bulletin_id, b.guid, b.link],
                |row| row.get(0),
            )
            .optional_row()?;
        if let Some(id) = existing {
            self.conn
                .execute(
                    "UPDATE bulletins SET
                        bulletin_id = ?1, guid = ?2, title = ?3, link = ?4, published_at = ?5,
                        product = ?6, publisher = ?7, operating_system = ?8, resolution = ?9,
                        cve_names = ?10, cvss_max = ?11, raw_text = ?12, last_seen_at = ?13
                     WHERE bulletin_id = ?14",
                    params![
                        b.bulletin_id,
                        b.guid,
                        b.title,
                        b.link,
                        b.published_at,
                        b.product,
                        b.publisher,
                        b.operating_system,
                        b.resolution,
                        cves,
                        b.cvss_max,
                        b.raw_text,
                        now,
                        id,
                    ],
                )
                .map_err(sql)?;
        } else {
            self.conn
                .execute(
                    "INSERT INTO bulletins (
                        bulletin_id, guid, title, link, published_at, product, publisher,
                        operating_system, resolution, cve_names, cvss_max, raw_text,
                        first_seen_at, last_seen_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
                    params![
                        b.bulletin_id,
                        b.guid,
                        b.title,
                        b.link,
                        b.published_at,
                        b.product,
                        b.publisher,
                        b.operating_system,
                        b.resolution,
                        cves,
                        b.cvss_max,
                        b.raw_text,
                        now,
                    ],
                )
                .map_err(sql)?;
        }
        Ok(())
    }

    pub fn record_fetch(
        &self,
        started_at: &str,
        finished_at: &str,
        success: bool,
        error_summary: Option<&str>,
        items_upserted: i64,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO fetch_runs (started_at, finished_at, success, error_summary, items_upserted)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    started_at,
                    finished_at,
                    success as i64,
                    error_summary,
                    items_upserted
                ],
            )
            .map_err(sql)?;
        if success {
            self.set_meta("last_success_at", finished_at)?;
        }
        self.set_meta("last_fetch_at", finished_at)?;
        Ok(())
    }

    pub fn last_success_at(&self) -> Result<Option<String>, String> {
        self.meta("last_success_at")
    }

    pub fn latest_fetch(&self) -> Result<Option<FetchRun>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT success, error_summary, finished_at, items_upserted
                 FROM fetch_runs ORDER BY id DESC LIMIT 1",
            )
            .map_err(sql)?;
        let mut rows = stmt.query([]).map_err(sql)?;
        match rows.next().map_err(sql)? {
            Some(row) => Ok(Some(FetchRun {
                success: row.get::<_, i64>(0).map_err(sql)? != 0,
                error_summary: row
                    .get::<_, Option<String>>(1)
                    .map_err(sql)?
                    .unwrap_or_default(),
                finished_at: row
                    .get::<_, Option<String>>(2)
                    .map_err(sql)?
                    .unwrap_or_default(),
                items_upserted: row.get(3).map_err(sql)?,
            })),
            None => Ok(None),
        }
    }

    pub fn bulletins(&self) -> Result<Vec<Bulletin>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT bulletin_id, guid, title, link, published_at, product, publisher,
                        operating_system, resolution, cve_names, cvss_max, raw_text
                 FROM bulletins ORDER BY bulletin_id",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map([], |row| {
                let cve_json: String = row.get(9)?;
                Ok(Bulletin {
                    bulletin_id: row.get(0)?,
                    guid: row.get(1)?,
                    title: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    link: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    published_at: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    product: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    publisher: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    operating_system: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    resolution: row.get::<_, Option<String>>(8)?.unwrap_or_default(),
                    cve_names: serde_json::from_str(&cve_json).unwrap_or_default(),
                    cvss_max: row.get(10)?,
                    raw_text: row.get::<_, Option<String>>(11)?.unwrap_or_default(),
                })
            })
            .map_err(sql)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sql)?);
        }
        Ok(out)
    }

    pub fn bulletin_by_id(&self, id: &str) -> Result<Option<Bulletin>, String> {
        let all = self.bulletins()?;
        Ok(all
            .into_iter()
            .find(|b| b.bulletin_id.eq_ignore_ascii_case(id)))
    }

    pub fn cve_cache_all(&self) -> Result<Vec<(String, String, String)>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT cve, saved_at, qids FROM cve_kb_cache")
            .map_err(sql)?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(sql)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sql)?);
        }
        Ok(out)
    }

    pub fn put_cve_cache(&self, cve: &str, saved_at: &str, qids_json: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO cve_kb_cache (cve, saved_at, qids) VALUES (?1, ?2, ?3)
                 ON CONFLICT(cve) DO UPDATE SET saved_at = excluded.saved_at, qids = excluded.qids",
                params![cve, saved_at, qids_json],
            )
            .map_err(sql)?;
        Ok(())
    }

    pub fn bulletin_count(&self) -> Result<i64, String> {
        self.conn
            .query_row("SELECT COUNT(*) FROM bulletins", [], |r| r.get(0))
            .map_err(sql)
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(sql)?;
        Ok(())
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

trait OptionalRow<T> {
    fn optional_row(self) -> Result<Option<T>, String>;
}

impl<T> OptionalRow<T> for rusqlite::Result<T> {
    fn optional_row(self) -> Result<Option<T>, String> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(sql(e)),
        }
    }
}

fn sql(e: rusqlite::Error) -> String {
    format!("bulletin store error: {e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: &str) -> Bulletin {
        Bulletin {
            bulletin_id: id.into(),
            guid: format!("https://example.invalid/{id}/"),
            title: format!("{id} title"),
            link: format!("https://example.invalid/{id}/"),
            cve_names: vec!["CVE-2099-0001".into()],
            raw_text: "raw".into(),
            ..Bulletin::default()
        }
    }

    #[test]
    fn upsert_keeps_history_and_dedups() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("bulletins.db")).unwrap();
        store
            .upsert_bulletin(&sample("ESB-2099.0001"), "2026-12-23T12:00:00Z")
            .unwrap();
        store
            .upsert_bulletin(&sample("ESB-2099.0001"), "2026-12-23T13:00:00Z")
            .unwrap();
        store
            .upsert_bulletin(&sample("ESB-2099.0002"), "2026-12-23T13:00:00Z")
            .unwrap();
        assert_eq!(store.bulletin_count().unwrap(), 2);
        assert_eq!(store.bulletins().unwrap()[0].bulletin_id, "ESB-2099.0001");
    }
}
