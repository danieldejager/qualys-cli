//! AusCert command tests. Fixtures are synthetic.

use super::compare;
use super::*;
use crate::config::{self, ConfigFile, ProfileFile};
use crate::conntest::TestError;
use crate::secrets::fake::MemStore;
use crate::trend;
use std::path::PathBuf;

const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
const BASE: &str = "https://qualysapi.example.test";

const FEED: &str = r#"<?xml version="1.0"?>
<rss version="2.0"><channel>
<item>
  <title>ESB-2099.0001 Synthetic bulletin</title>
  <link>https://example.invalid/bulletins/ESB-2099.0001/</link>
  <guid>https://example.invalid/bulletins/ESB-2099.0001/</guid>
  <pubDate>Mon, 01 Dec 2026 00:00:00 GMT</pubDate>
  <description>Product: Example
Publisher: Example
CVE Names: CVE-2099-0001
</description>
</item>
</channel></rss>"#;

const CVE_KB: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT>
  <RESPONSE>
    <VULN_LIST>
      <VULN>
        <QID>900001</QID>
        <SEVERITY_LEVEL>4</SEVERITY_LEVEL>
        <TITLE>Synthetic Example</TITLE>
        <PATCHABLE>1</PATCHABLE>
        <CVE_LIST>
          <CVE><ID>CVE-2099-0001</ID></CVE>
        </CVE_LIST>
      </VULN>
    </VULN_LIST>
  </RESPONSE>
</KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;

const DET: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<HOST_LIST_VM_DETECTION_OUTPUT>
  <RESPONSE>
    <HOST_LIST>
      <HOST>
        <ID>1001</ID>
        <IP>192.0.2.10</IP>
        <DNS>host01.example.test</DNS>
        <DETECTION_LIST>
          <DETECTION>
            <QID>900001</QID>
            <TYPE>Confirmed</TYPE>
            <SEVERITY>4</SEVERITY>
            <STATUS>Active</STATUS>
            <FIRST_FOUND_DATETIME>2026-12-01T00:00:00Z</FIRST_FOUND_DATETIME>
            <LAST_FOUND_DATETIME>2026-12-20T00:00:00Z</LAST_FOUND_DATETIME>
            <TIMES_FOUND>3</TIMES_FOUND>
          </DETECTION>
        </DETECTION_LIST>
      </HOST>
    </HOST_LIST>
  </RESPONSE>
</HOST_LIST_VM_DETECTION_OUTPUT>"#;

fn setup() -> (tempfile::TempDir, PathBuf, MemStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = ConfigFile::default();
    cfg.profiles.insert(
        "default".into(),
        ProfileFile {
            url: Some(BASE.into()),
            username: Some("alice".into()),
            timeout_secs: Some(5),
            ..Default::default()
        },
    );
    config::save(&path, &cfg).unwrap();
    let store = MemStore::default();
    store.map.borrow_mut().insert("default".into(), PW.into());
    (dir, path, store)
}

fn kb_fetch(
    _: &crate::config::Settings,
    _: &str,
    _: &str,
    form: &[(&str, &str)],
) -> Result<(u16, String), TestError> {
    let cve = form.iter().find(|(k, _)| *k == "cve").map(|(_, v)| *v);
    let ids = form.iter().find(|(k, _)| *k == "ids").map(|(_, v)| *v);
    if cve == Some("CVE-2099-0001") || ids == Some("900001") {
        Ok((200, CVE_KB.into()))
    } else {
        Ok((
            200,
            "<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>".into(),
        ))
    }
}

fn det_fetch(
    _: &crate::config::Settings,
    _: &str,
    _: &str,
    _: &[(&str, &str)],
) -> Result<(u16, String), TestError> {
    Ok((200, DET.into()))
}

fn rss_ok(_: &str) -> Result<String, String> {
    Ok(FEED.into())
}

fn rss_fail(_: &str) -> Result<String, String> {
    Err("RSS download failed: HTTP 503".into())
}

#[test]
fn stale_store_fetches_once_then_status_succeeds() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("bulletins.db");
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        rss_fetch: Some(&rss_ok),
    };
    run_status(
        &Common {
            database: Some(db.clone()),
            ..Common::default()
        },
        &mut ctx,
    )
    .unwrap();
    let stdout = String::from_utf8(out).unwrap();
    let stderr = String::from_utf8(err).unwrap();
    assert!(stdout.contains("bulletins: 1"), "{stdout}");
    assert!(stderr.contains("fetched once"), "{stderr}");
    let opened = db::Store::open(&db).unwrap();
    assert_eq!(opened.bulletin_count().unwrap(), 1);
}

#[test]
fn second_fetch_keeps_old_bulletins() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("bulletins.db");
    store_rss_for_test(&db, FEED, now).unwrap();
    let later = FEED.replace("ESB-2099.0001", "ESB-2099.0002");
    store_rss_for_test(&db, &later, now).unwrap();
    let store = db::Store::open(&db).unwrap();
    assert_eq!(store.bulletin_count().unwrap(), 2);
}

#[test]
fn fetch_failure_reports_the_real_error_and_hides_stale_rows() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("bulletins.db");
    store_rss_for_test(&db, FEED, now - 10_000).unwrap();
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        rss_fetch: Some(&rss_fail),
    };
    let e = run_status(
        &Common {
            database: Some(db),
            ..Common::default()
        },
        &mut ctx,
    )
    .unwrap_err();
    assert!(e.contains("HTTP 503"), "{e}");
    assert!(e.contains("Stale data is not shown as current"), "{e}");
    assert!(out.is_empty());
}

#[test]
fn no_fetch_refuses_stale_data() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("bulletins.db");
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        rss_fetch: Some(&rss_ok),
    };
    let e = run_status(
        &Common {
            database: Some(db),
            no_fetch: true,
            ..Common::default()
        },
        &mut ctx,
    )
    .unwrap_err();
    assert!(e.contains("--no-fetch"), "{e}");
    assert!(e.contains("Stale data is not shown as current"), "{e}");
}

#[test]
fn compare_matches_bulletin_and_has_no_msin_text() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("bulletins.db");
    store_rss_for_test(&db, FEED, now).unwrap();
    fs_policy(dir.path());
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        rss_fetch: Some(&rss_fail),
    };
    run_compare(
        &CompareArgs {
            common: Common {
                database: Some(db),
                policy_dir: Some(dir.path().join("auscert")),
                ..Common::default()
            },
            ..CompareArgs::default()
        },
        &mut ctx,
        false,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("ESB-2099.0001"), "{text}");
    assert!(text.contains("900001"), "{text}");
    assert!(text.contains("192.0.2.10"), "{text}");
    assert!(!text.to_ascii_lowercase().contains("msin"), "{text}");
    assert!(!text.contains(PW), "{text}");
}

#[test]
fn sla_json_matches_schema() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("bulletins.db");
    store_rss_for_test(&db, FEED, now).unwrap();
    fs_policy(dir.path());
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        rss_fetch: Some(&rss_ok),
    };
    run_compare(
        &CompareArgs {
            common: Common {
                database: Some(db),
                policy_dir: Some(dir.path().join("auscert")),
                json: true,
                ..Common::default()
            },
            as_of: Some("2026-12-23T12:00:00Z".into()),
            ..CompareArgs::default()
        },
        &mut ctx,
        true,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    crate::jsonschema::check_named("auscert-sla", &v).unwrap();
    assert_eq!(v["rows"][0]["sla_class"], "severity 4");
    assert!(!text.contains("msin"));
}

#[test]
fn configure_default_and_interval() {
    let (dir, path, store) = setup();
    let home = dir.path().join("auscert-home");
    let home_s = home.to_string_lossy().into_owned();
    let env = move |k: &str| {
        if k == "QUALYS_AUSCERT_HOME" {
            Some(home_s.clone())
        } else {
            None
        }
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: 0,
        rss_fetch: None,
    };
    run_configure(
        &ConfigureArgs {
            interval: None,
            json: false,
            output: None,
        },
        &mut ctx,
    )
    .unwrap();
    run_configure(
        &ConfigureArgs {
            interval: Some("2h".into()),
            json: false,
            output: None,
        },
        &mut ctx,
    )
    .unwrap();
    let bad = run_configure(
        &ConfigureArgs {
            interval: Some("10s".into()),
            json: false,
            output: None,
        },
        &mut ctx,
    );
    assert!(bad.is_err());
    drop(ctx);
    let shown = String::from_utf8(out).unwrap();
    assert!(shown.contains("interval: 1h"), "{shown}");
    assert!(shown.contains("interval: 2h"), "{shown}");
}

#[test]
fn csv_export_guards_formula_cells() {
    let row = compare::MatchRow {
        alert_kind: "bulletin".into(),
        alert_id: "ESB-2099.0001".into(),
        alert_title: "=CMD()".into(),
        match_kind: "unmatched".into(),
        host_name: String::new(),
        host_ip: String::new(),
        host_id: String::new(),
        qid: String::new(),
        title: String::new(),
        qualys_severity: String::new(),
        status: String::new(),
        patchable: String::new(),
        cves: String::new(),
        first_found: String::new(),
        last_fixed: String::new(),
        note: String::new(),
    };
    let csv = compare_csv_or_json(
        "csv",
        &compare::CompareResult {
            rows: vec![row],
            ..compare::CompareResult::default()
        },
    );
    assert!(csv.contains("'=CMD()"), "{csv}");
}

#[test]
fn status_json_matches_schema() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("bulletins.db");
    store_rss_for_test(&db, FEED, now).unwrap();
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        rss_fetch: Some(&rss_fail),
    };
    run_status(
        &Common {
            database: Some(db),
            json: true,
            ..Common::default()
        },
        &mut ctx,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    crate::jsonschema::check_named("auscert-status", &v).unwrap();
}

fn fs_policy(dir: &std::path::Path) {
    let p = dir.join("auscert");
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(
        p.join("sla.toml"),
        "severity_5_outside_policy_days = 14\nseverity_5_patchable_days = 7\nseverity_4_days = 21\nseverity_3_days = 30\n",
    )
    .unwrap();
    std::fs::write(p.join("outside-policy.toml"), "qids = []\ncves = []\n").unwrap();
}
