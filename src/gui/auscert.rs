//! AusCert lookups for `qualys gui`.
//!
//! The bulletin list is read from the local store. Qualys is called only
//! after Enter on a bulletin or a QID. CVE lookup stays one Knowledge Base
//! request per CVE. Host lookup asks for New, Active and Re-Opened only.

use crate::config::Settings;
use crate::hosts::{self, Collected, Host};
use crate::kb::{self, Fetcher};
use std::sync::atomic::{AtomicBool, Ordering};

/// One Knowledge Base hit for a bulletin CVE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QidRow {
    pub qid: String,
    pub title: String,
    pub severity: String,
    pub cve: String,
}

/// QIDs found for one bulletin, plus CVEs with no Knowledge Base match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulletinLookup {
    pub bulletin_id: String,
    pub rows: Vec<QidRow>,
    pub unmatched: Vec<String>,
    pub cache_note: Option<String>,
}

pub fn unmatched_note(unmatched: &[String]) -> Option<String> {
    if unmatched.is_empty() {
        None
    } else {
        Some(format!("No Knowledge Base match: {}", unmatched.join(", ")))
    }
}

/// Inputs for one bulletin Knowledge Base lookup.
pub struct BulletinJob<'a> {
    pub settings: &'a Settings,
    pub username: &'a str,
    pub password: &'a str,
    pub bulletin_id: &'a str,
    pub cves: &'a [String],
    pub cancel: &'a AtomicBool,
    pub db_path: &'a std::path::Path,
    pub refresh: bool,
    pub saved_at: &'a str,
}

/// Look up each CVE separately.
/// `progress(done, total, cached, looked_up)` runs after each CVE.
/// A set cancel flag stops before the next request and returns Cancelled.
pub fn lookup_bulletin(
    kb_fetch: &Fetcher,
    job: &BulletinJob<'_>,
    progress: &mut dyn FnMut(usize, usize, usize, usize),
) -> Result<BulletinLookup, String> {
    let settings = job.settings;
    let username = job.username;
    let password = job.password;
    let bulletin_id = job.bulletin_id;
    let cves = job.cves;
    let cancel = job.cancel;
    let (store, mut cache) = crate::auscert::kbcache::open_cache(job.db_path)?;
    let mut rows = Vec::new();
    let mut unmatched = Vec::new();
    let mut from_cache = 0usize;
    let mut looked_up = 0usize;
    let mut saved_at: Option<String> = None;
    let total = cves.len();
    progress(0, total, 0, 0);
    for (i, raw) in cves.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let cve = match kb::parse_cve(raw) {
            Ok(id) => id,
            Err(_) => {
                unmatched.push(raw.clone());
                progress(i + 1, total, from_cache, looked_up);
                continue;
            }
        };
        let (entry, cached) = crate::auscert::kbcache::resolve_cve(
            &mut cache,
            &store,
            kb_fetch,
            &crate::auscert::kbcache::ResolveJob {
                db_path: job.db_path,
                settings,
                username,
                password,
                cve: &cve,
                refresh: job.refresh,
                saved_at: job.saved_at,
            },
        )?;
        if cached {
            from_cache += 1;
            saved_at = Some(match saved_at {
                Some(prev) if prev <= entry.saved_at => prev,
                _ => entry.saved_at.clone(),
            });
        } else {
            looked_up += 1;
        }
        if entry.qids.is_empty() {
            unmatched.push(cve.clone());
        }
        for q in entry.qids {
            rows.push(QidRow {
                qid: q.qid,
                title: q.title,
                severity: q.severity,
                cve: cve.clone(),
            });
        }
        progress(i + 1, total, from_cache, looked_up);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }
    Ok(BulletinLookup {
        bulletin_id: bulletin_id.to_string(),
        rows,
        unmatched,
        cache_note: crate::auscert::kbcache::cache_note(from_cache, looked_up, saved_at.as_deref()),
    })
}

/// Hosts with an open detection for `qid`. The request status is
/// New, Active and Re-Opened. Fixed rows are dropped if a body still has them.
pub fn lookup_hosts(
    det_fetch: &Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    qid: u64,
    cancel: &AtomicBool,
) -> Result<(Vec<Host>, Option<String>), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }
    let form = hosts::detection_form(&[qid], hosts::DEFAULT_STATUS, hosts::DEFAULT_LIMIT);
    let Collected {
        hosts, truncated, ..
    } = hosts::collect(det_fetch, settings, username, password, &form, None)?;
    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }
    Ok((open_hosts(hosts, &qid.to_string()), truncated))
}

#[derive(Clone)]
struct CachedHosts {
    hosts: Vec<Host>,
    truncated: Option<String>,
}

fn host_memory() -> &'static std::sync::Mutex<std::collections::HashMap<(u64, String), CachedHosts>>
{
    static MEM: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(u64, String), CachedHosts>>,
    > = std::sync::OnceLock::new();
    MEM.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// GUI host lookup. Successful results, including an empty list, stay in
/// memory for this process. Failed and cancelled lookups are not stored.
pub fn lookup_hosts_gui(
    det_fetch: &Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    qid: u64,
    cancel: &AtomicBool,
    refresh: bool,
) -> Result<(Vec<Host>, Option<String>, bool), String> {
    let key = (qid, hosts::DEFAULT_STATUS.to_string());
    if !refresh {
        if let Ok(mem) = host_memory().lock() {
            if let Some(hit) = mem.get(&key) {
                return Ok((hit.hosts.clone(), hit.truncated.clone(), true));
            }
        }
    }
    let (hosts, truncated) = lookup_hosts(det_fetch, settings, username, password, qid, cancel)?;
    if let Ok(mut mem) = host_memory().lock() {
        mem.insert(
            key,
            CachedHosts {
                hosts: hosts.clone(),
                truncated: truncated.clone(),
            },
        );
    }
    Ok((hosts, truncated, false))
}

#[cfg(test)]
pub(crate) fn clear_host_memory() {
    if let Ok(mut mem) = host_memory().lock() {
        mem.clear();
    }
}

pub fn open_status(status: &str) -> bool {
    matches!(
        status.trim(),
        "New" | "Active" | "Re-Opened" | "Reopened" | "Re-opened"
    )
}

/// Keep a host when it has this QID with status New, Active or Re-Opened.
pub fn open_hosts(hosts: Vec<Host>, qid: &str) -> Vec<Host> {
    hosts
        .into_iter()
        .filter(|h| {
            h.detections
                .iter()
                .any(|d| d.qid == qid && open_status(&d.status))
        })
        .map(|mut h| {
            h.detections
                .retain(|d| d.qid == qid && open_status(&d.status));
            h
        })
        .collect()
}

pub fn bulletin_matches(id: &str, title: &str, cves: &[String], query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    id.to_ascii_lowercase().contains(&q)
        || title.to_ascii_lowercase().contains(&q)
        || cves.iter().any(|c| c.to_ascii_lowercase().contains(&q))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::conntest::TestError;
    use crate::hosts::Detection;
    use std::cell::{Cell, RefCell};

    thread_local! {
        static SEEN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static CALLS: Cell<usize> = const { Cell::new(0) };
        static HOST_CALLS: Cell<usize> = const { Cell::new(0) };
        static CANCEL: AtomicBool = const { AtomicBool::new(false) };
    }

    fn det_count(
        _: &Settings,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        HOST_CALLS.with(|c| c.set(c.get() + 1));
        Ok((
            200,
            r#"<?xml version="1.0"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#.into(),
        ))
    }

    fn kb_hit(
        _: &Settings,
        _: &str,
        _: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        let cve = form
            .iter()
            .find(|(k, _)| *k == "cve")
            .map(|(_, v)| (*v).to_string())
            .unwrap_or_default();
        SEEN.with(|seen| seen.borrow_mut().push(cve.clone()));
        if cve == "CVE-2099-0001" {
            Ok((200, KB_HIT.into()))
        } else {
            Ok((200, KB_EMPTY.into()))
        }
    }

    fn kb_count(
        _: &Settings,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        CALLS.with(|c| c.set(c.get() + 1));
        Ok((200, KB_HIT.into()))
    }

    fn kb_then_cancel(
        _: &Settings,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        CALLS.with(|c| c.set(c.get() + 1));
        CANCEL.with(|c| c.store(true, Ordering::Relaxed));
        Ok((200, KB_HIT.into()))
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

    const KB_HIT: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT>
  <RESPONSE>
    <VULN_LIST>
      <VULN>
        <QID>900001</QID>
        <SEVERITY_LEVEL>4</SEVERITY_LEVEL>
        <TITLE>Synthetic Example</TITLE>
        <CVE_LIST><CVE><ID>CVE-2099-0001</ID></CVE></CVE_LIST>
      </VULN>
    </VULN_LIST>
  </RESPONSE>
</KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;

    const KB_EMPTY: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT>
  <RESPONSE><VULN_LIST></VULN_LIST></RESPONSE>
</KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;

    #[test]
    fn qid_list_keeps_unmatched_cve_notes() {
        SEEN.with(|seen| seen.borrow_mut().clear());
        let cancel = AtomicBool::new(false);
        let mut marks = Vec::new();
        let cves = ["CVE-2099-0001".into(), "CVE-2099-0002".into()];
        let settings = settings();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let got = lookup_bulletin(
            &kb_hit,
            &BulletinJob {
                settings: &settings,
                username: "alice",
                password: "pw",
                bulletin_id: "ESB-2099.0001",
                cves: &cves,
                cancel: &cancel,
                db_path: &db,
                refresh: false,
                saved_at: "2026-12-23T12:00:00Z",
            },
            &mut |done, total, _, _| marks.push((done, total)),
        )
        .unwrap();
        SEEN.with(|seen| {
            assert_eq!(seen.borrow().as_slice(), ["CVE-2099-0001", "CVE-2099-0002"]);
        });
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.rows[0].qid, "900001");
        assert_eq!(got.rows[0].cve, "CVE-2099-0001");
        assert_eq!(got.rows[0].severity, "4");
        assert_eq!(got.unmatched, ["CVE-2099-0002"]);
        assert_eq!(
            unmatched_note(&got.unmatched).as_deref(),
            Some("No Knowledge Base match: CVE-2099-0002")
        );
        assert_eq!(marks.last().copied(), Some((2, 2)));
    }

    #[test]
    fn cancelled_lookup_stops_before_the_next_cve() {
        CALLS.with(|c| c.set(0));
        let cancel = AtomicBool::new(true);
        let cves = ["CVE-2099-0001".into(), "CVE-2099-0002".into()];
        let settings = settings();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let err = lookup_bulletin(
            &kb_count,
            &BulletinJob {
                settings: &settings,
                username: "alice",
                password: "pw",
                bulletin_id: "ESB-2099.0001",
                cves: &cves,
                cancel: &cancel,
                db_path: &db,
                refresh: false,
                saved_at: "2026-12-23T12:00:00Z",
            },
            &mut |_, _, _, _| {},
        )
        .unwrap_err();
        assert_eq!(err, "Cancelled");
        CALLS.with(|c| assert_eq!(c.get(), 0));
    }

    #[test]
    fn cancel_keeps_completed_cve_in_the_cache() {
        CALLS.with(|c| c.set(0));
        CANCEL.with(|c| c.store(false, Ordering::Relaxed));
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let cves = ["CVE-2099-0001".into(), "CVE-2099-0002".into()];
        let settings = settings();
        let err = CANCEL.with(|flag| {
            lookup_bulletin(
                &kb_then_cancel,
                &BulletinJob {
                    settings: &settings,
                    username: "alice",
                    password: "pw",
                    bulletin_id: "ESB-2099.0001",
                    cves: &cves,
                    cancel: flag,
                    db_path: &db,
                    refresh: false,
                    saved_at: "2026-12-23T12:00:00Z",
                },
                &mut |_, _, _, _| {},
            )
            .unwrap_err()
        });
        assert_eq!(err, "Cancelled");
        CALLS.with(|c| assert_eq!(c.get(), 1));
        crate::auscert::kbcache::forget_memory(&db);
        let (_store, cache) = crate::auscert::kbcache::open_cache(&db).unwrap();
        assert!(cache.get("CVE-2099-0001").is_some());
        assert!(cache.get("CVE-2099-0002").is_none());
    }

    fn host(ip: &str, status: &str) -> Host {
        Host {
            ip: ip.into(),
            detections: vec![Detection {
                qid: "900001".into(),
                status: status.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn host_filter_drops_fixed_and_other_qids() {
        let hosts = vec![
            host("192.0.2.10", "Active"),
            host("192.0.2.11", "Fixed"),
            host("192.0.2.12", "New"),
            host("192.0.2.13", "Re-Opened"),
            Host {
                ip: "192.0.2.14".into(),
                detections: vec![Detection {
                    qid: "900002".into(),
                    status: "Active".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ];
        let kept = open_hosts(hosts, "900001");
        let ips: Vec<_> = kept.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips, ["192.0.2.10", "192.0.2.12", "192.0.2.13"]);
    }

    #[test]
    fn second_bulletin_lookup_uses_the_cve_cache() {
        SEEN.with(|seen| seen.borrow_mut().clear());
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let cves: Vec<String> = (1..=11).map(|n| format!("CVE-2099-{n:04}")).collect();
        let settings = settings();
        let cancel = AtomicBool::new(false);
        let job = |refresh: bool| BulletinJob {
            settings: &settings,
            username: "alice",
            password: "pw",
            bulletin_id: "ESB-2099.0001",
            cves: &cves,
            cancel: &cancel,
            db_path: &db,
            refresh,
            saved_at: "2026-12-23T12:00:00Z",
        };
        lookup_bulletin(&kb_hit, &job(false), &mut |_, _, _, _| {}).unwrap();
        let first = SEEN.with(|seen| seen.borrow().len());
        assert_eq!(first, 11);
        let second = lookup_bulletin(&kb_hit, &job(false), &mut |_, _, _, _| {}).unwrap();
        assert_eq!(SEEN.with(|seen| seen.borrow().len()), 11);
        assert_eq!(
            second.cache_note.as_deref(),
            Some("11 CVE(s) from cache, saved 2026-12-23T12:00:00Z")
        );
        crate::auscert::kbcache::forget_memory(&db);
        lookup_bulletin(&kb_hit, &job(false), &mut |_, _, _, _| {}).unwrap();
        assert_eq!(SEEN.with(|seen| seen.borrow().len()), 11);
    }

    #[test]
    fn gui_host_cache_skips_a_repeat_lookup_until_refresh() {
        clear_host_memory();
        HOST_CALLS.with(|c| c.set(0));
        let cancel = AtomicBool::new(false);
        let first = lookup_hosts_gui(
            &det_count,
            &settings(),
            "alice",
            "pw",
            900001,
            &cancel,
            false,
        )
        .unwrap();
        assert!(!first.2);
        let second = lookup_hosts_gui(
            &det_count,
            &settings(),
            "alice",
            "pw",
            900001,
            &cancel,
            false,
        )
        .unwrap();
        assert!(second.2);
        HOST_CALLS.with(|c| assert_eq!(c.get(), 1));
        let refreshed = lookup_hosts_gui(
            &det_count,
            &settings(),
            "alice",
            "pw",
            900001,
            &cancel,
            true,
        )
        .unwrap();
        assert!(!refreshed.2);
        HOST_CALLS.with(|c| assert_eq!(c.get(), 2));
        clear_host_memory();
    }

    #[test]
    fn host_lists_are_not_cached() {
        HOST_CALLS.with(|c| c.set(0));
        let cancel = AtomicBool::new(false);
        lookup_hosts(&det_count, &settings(), "alice", "pw", 900001, &cancel).unwrap();
        lookup_hosts(&det_count, &settings(), "alice", "pw", 900001, &cancel).unwrap();
        HOST_CALLS.with(|c| assert_eq!(c.get(), 2));
    }

    #[test]
    fn host_lookup_requests_open_status_only() {
        let det = |_: &Settings, _: &str, _: &str, form: &[(&str, &str)]| {
            let status = form.iter().find(|(k, _)| *k == "status").map(|(_, v)| *v);
            assert_eq!(status, Some("New,Active,Re-Opened"));
            let qids = form.iter().find(|(k, _)| *k == "qids").map(|(_, v)| *v);
            assert_eq!(qids, Some("900001"));
            Ok::<_, TestError>((
                200,
                r#"<?xml version="1.0"?>
<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>
<HOST><ID>1</ID><IP>192.0.2.10</IP><DNS>host01.example.test</DNS>
<DETECTION_LIST>
<DETECTION><QID>900001</QID><STATUS>Active</STATUS></DETECTION>
<DETECTION><QID>900001</QID><STATUS>Fixed</STATUS></DETECTION>
</DETECTION_LIST></HOST>
<HOST><ID>2</ID><IP>192.0.2.11</IP><DNS>host02.example.test</DNS>
<DETECTION_LIST>
<DETECTION><QID>900001</QID><STATUS>Fixed</STATUS></DETECTION>
</DETECTION_LIST></HOST>
</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#
                    .into(),
            ))
        };
        let cancel = AtomicBool::new(false);
        let (hosts, _) = lookup_hosts(&det, &settings(), "alice", "pw", 900001, &cancel).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "192.0.2.10");
        assert!(hosts[0].detections.iter().all(|d| d.status != "Fixed"));
    }

    #[test]
    fn search_matches_id_title_or_cve() {
        let cves = vec!["CVE-2099-0001".into()];
        assert!(bulletin_matches(
            "ESB-2099.0001",
            "Example product",
            &cves,
            "esb-2099"
        ));
        assert!(bulletin_matches(
            "ESB-2099.0001",
            "Example product",
            &cves,
            "PRODUCT"
        ));
        assert!(bulletin_matches(
            "ESB-2099.0001",
            "Example product",
            &cves,
            "cve-2099-0001"
        ));
        assert!(!bulletin_matches(
            "ESB-2099.0001",
            "Example product",
            &cves,
            "ESB-2099.0002"
        ));
    }
}
