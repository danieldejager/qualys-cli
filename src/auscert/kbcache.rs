//! CVE to Knowledge Base QID cache for AusCert lookups.
//!
//! Each CVE is stored once, with the QIDs it matched, their title and
//! severity, and the time saved. A CVE with no match is stored too.
//! Entries stay until the user refreshes. There is no automatic expiry.

use super::db::Store;
use crate::config::Settings;
use crate::kb::{self, Fetcher, Vuln};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedQid {
    pub qid: String,
    pub title: String,
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub cve: String,
    pub saved_at: String,
    pub qids: Vec<CachedQid>,
}

#[derive(Debug, Default)]
pub struct CveCache {
    entries: HashMap<String, CacheEntry>,
}

impl CveCache {
    pub fn load(store: &Store) -> Result<Self, String> {
        let mut entries = HashMap::new();
        for (cve, saved_at, qids) in store.cve_cache_all()? {
            let parsed: Vec<CachedQid> = serde_json::from_str(&qids).unwrap_or_default();
            entries.insert(
                cve.clone(),
                CacheEntry {
                    cve,
                    saved_at,
                    qids: parsed,
                },
            );
        }
        Ok(Self { entries })
    }

    pub fn get(&self, cve: &str) -> Option<&CacheEntry> {
        self.entries.get(cve)
    }

    pub fn put(&mut self, store: &Store, entry: CacheEntry) -> Result<(), String> {
        let json = serde_json::to_string(&entry.qids).map_err(|e| e.to_string())?;
        store.put_cve_cache(&entry.cve, &entry.saved_at, &json)?;
        self.entries.insert(entry.cve.clone(), entry);
        Ok(())
    }
}

fn memory() -> &'static Mutex<HashMap<PathBuf, CveCache>> {
    static MEM: OnceLock<Mutex<HashMap<PathBuf, CveCache>>> = OnceLock::new();
    MEM.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drop the in-memory copy for one store. Tests use this to prove SQLite
/// persistence after the process cache is gone.
#[cfg(test)]
pub(crate) fn forget_memory(db_path: &Path) {
    if let Ok(mut mem) = memory().lock() {
        mem.remove(&cache_key(db_path));
        mem.remove(db_path);
    }
}

fn cache_key(db_path: &Path) -> PathBuf {
    std::fs::canonicalize(db_path).unwrap_or_else(|_| db_path.to_path_buf())
}

pub fn open_cache(db_path: &Path) -> Result<(Store, CveCache), String> {
    let store = Store::open(db_path)?;
    let key = cache_key(db_path);
    // SQLite is the durable copy. Memory is overlaid on top so a stale
    // empty snapshot cannot hide rows that were already saved.
    let mut cache = CveCache::load(&store)?;
    let mut mem = memory()
        .lock()
        .map_err(|_| "CVE cache lock failed".to_string())?;
    if let Some(cached) = mem.get(&key) {
        for (cve, entry) in &cached.entries {
            cache.entries.insert(cve.clone(), entry.clone());
        }
    }
    mem.insert(
        key,
        CveCache {
            entries: cache.entries.clone(),
        },
    );
    Ok((store, cache))
}

fn remember(db_path: &Path, cache: &CveCache) {
    if let Ok(mut mem) = memory().lock() {
        mem.insert(
            cache_key(db_path),
            CveCache {
                entries: cache.entries.clone(),
            },
        );
    }
}

/// One CVE lookup against the cache and the Knowledge Base.
pub struct ResolveJob<'a> {
    pub db_path: &'a Path,
    pub settings: &'a Settings,
    pub username: &'a str,
    pub password: &'a str,
    pub cve: &'a str,
    pub refresh: bool,
    pub saved_at: &'a str,
}

/// Look up one CVE, using the cache unless `refresh` is set.
/// Returns the entry and whether it came from the cache.
/// A failed lookup is not written.
pub fn resolve_cve(
    cache: &mut CveCache,
    store: &Store,
    kb_fetch: &Fetcher,
    job: &ResolveJob<'_>,
) -> Result<(CacheEntry, bool), String> {
    if !job.refresh {
        if let Some(hit) = cache.get(job.cve) {
            return Ok((hit.clone(), true));
        }
    }
    let vulns = kb::cve_vulns(kb_fetch, job.settings, job.username, job.password, job.cve)?;
    let entry = CacheEntry {
        cve: job.cve.to_string(),
        saved_at: job.saved_at.to_string(),
        qids: vulns.iter().map(qid_from_vuln).collect(),
    };
    cache.put(store, entry.clone())?;
    remember(job.db_path, cache);
    Ok((entry, false))
}

fn qid_from_vuln(v: &Vuln) -> CachedQid {
    CachedQid {
        qid: v.qid.clone(),
        title: v.title.clone(),
        severity: v.severity.clone(),
    }
}

pub fn cache_note(from_cache: usize, looked_up: usize, saved_at: Option<&str>) -> Option<String> {
    if from_cache == 0 && looked_up == 0 {
        return None;
    }
    match (from_cache, looked_up, saved_at) {
        (n, 0, Some(when)) => Some(format!("{n} CVE(s) from cache, saved {when}")),
        (n, 0, None) => Some(format!("{n} CVE(s) from cache")),
        (0, n, _) => Some(format!("{n} CVE(s) looked up now")),
        (c, n, Some(when)) => Some(format!(
            "{c} CVE(s) from cache, saved {when}; {n} looked up now"
        )),
        (c, n, None) => Some(format!("{c} CVE(s) from cache; {n} looked up now")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntest::TestError;
    use crate::kb::Fetcher;
    use std::cell::Cell;

    #[allow(clippy::too_many_arguments)]
    fn resolve_cve_at(
        db: &Path,
        cache: &mut CveCache,
        store: &Store,
        fetch: &Fetcher,
        settings: &Settings,
        username: &str,
        password: &str,
        cve: &str,
        refresh: bool,
        saved_at: &str,
    ) -> Result<(CacheEntry, bool), String> {
        resolve_cve(
            cache,
            store,
            fetch,
            &ResolveJob {
                db_path: db,
                settings,
                username,
                password,
                cve,
                refresh,
                saved_at,
            },
        )
    }

    fn settings() -> Settings {
        Settings {
            profile: "default".into(),
            url: "https://qualysapi.example.test".into(),
            username: Some("alice".into()),
            timeout_secs: 5,
            verify_tls: true,
            proxy: None,
        }
    }

    const HIT: &str = r#"<?xml version="1.0"?><KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST><VULN><QID>900001</QID><SEVERITY_LEVEL>4</SEVERITY_LEVEL><TITLE>Synthetic Example</TITLE></VULN></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;
    const EMPTY: &str = r#"<?xml version="1.0"?><KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    fn kb(
        _: &Settings,
        _: &str,
        _: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        CALLS.with(|c| c.set(c.get() + 1));
        let cve = form.iter().find(|(k, _)| *k == "cve").map(|(_, v)| *v);
        if cve == Some("CVE-2099-0001") {
            Ok((200, HIT.into()))
        } else {
            Ok((200, EMPTY.into()))
        }
    }

    fn kb_fail(
        _: &Settings,
        _: &str,
        _: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        CALLS.with(|c| c.set(c.get() + 1));
        let cve = form.iter().find(|(k, _)| *k == "cve").map(|(_, v)| *v);
        if cve == Some("CVE-2099-0002") {
            Ok((500, "no".into()))
        } else {
            Ok((200, HIT.into()))
        }
    }

    #[test]
    fn cache_hit_miss_shared_nomatch_persist_and_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let (store, mut cache) = open_cache(&db).unwrap();
        let settings = settings();
        CALLS.with(|c| c.set(0));
        let (first, cached) = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0001",
            false,
            "2026-12-23T12:00:00Z",
        )
        .unwrap();
        assert!(!cached);
        assert_eq!(first.qids[0].qid, "900001");
        let (_, cached) = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0001",
            false,
            "2026-12-23T13:00:00Z",
        )
        .unwrap();
        assert!(cached);
        CALLS.with(|c| assert_eq!(c.get(), 1));

        let (miss, cached) = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0002",
            false,
            "2026-12-23T12:00:00Z",
        )
        .unwrap();
        assert!(!cached);
        assert!(miss.qids.is_empty());
        let (_, cached) = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0002",
            false,
            "2026-12-23T13:00:00Z",
        )
        .unwrap();
        assert!(cached);

        forget_memory(&db);
        drop(store);
        let (store, mut cache) = open_cache(&db).unwrap();
        let (again, cached) = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0001",
            false,
            "2026-12-24T00:00:00Z",
        )
        .unwrap();
        assert!(cached);
        assert_eq!(again.saved_at, "2026-12-23T12:00:00Z");

        let (fresh, cached) = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0001",
            true,
            "2026-12-24T01:00:00Z",
        )
        .unwrap();
        assert!(!cached);
        assert_eq!(fresh.saved_at, "2026-12-24T01:00:00Z");
    }

    #[test]
    fn partial_failure_keeps_completed_cve() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let (store, mut cache) = open_cache(&db).unwrap();
        let settings = settings();
        resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb_fail,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0001",
            false,
            "2026-12-23T12:00:00Z",
        )
        .unwrap();
        let err = resolve_cve_at(
            &db,
            &mut cache,
            &store,
            &kb_fail,
            &settings,
            "alice",
            "pw",
            "CVE-2099-0002",
            false,
            "2026-12-23T12:00:00Z",
        )
        .unwrap_err();
        assert!(!err.is_empty());
        forget_memory(&db);
        let (store, cache) = open_cache(&db).unwrap();
        assert!(cache.get("CVE-2099-0001").is_some());
        assert!(cache.get("CVE-2099-0002").is_none());
        let _ = store;
    }
}
