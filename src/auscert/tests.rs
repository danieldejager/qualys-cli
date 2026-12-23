//! AusCert command tests. Fixtures are synthetic.

use super::compare;
use super::*;
use crate::auscert::db::{write_fixture, Bulletin, FetchRun, FixtureSpec, Msin};
use crate::config::{self, ConfigFile, ProfileFile};
use crate::conntest::TestError;
use crate::secrets::fake::MemStore;
use crate::trend;
use std::path::PathBuf;

const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
const BASE: &str = "https://unused.invalid";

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

fn fresh_spec(now: i64) -> FixtureSpec {
    let stamp = format_unix(now);
    FixtureSpec {
        meta: vec![
            ("schema_version".into(), "1".into()),
            ("interval_seconds".into(), "3600".into()),
            ("last_success_bulletins".into(), stamp.clone()),
            ("last_success_msins".into(), stamp),
            ("service_running".into(), "1".into()),
            ("service_heartbeat_unix".into(), now.to_string()),
            ("service_pid".into(), std::process::id().to_string()),
        ],
        bulletins: vec![Bulletin {
            bulletin_id: "ESB-2099.0001".into(),
            title: "Synthetic bulletin".into(),
            cve_names: vec!["CVE-2099-0001".into()],
            ..Bulletin::default()
        }],
        msins: vec![Msin {
            id: "msin-synth-1".into(),
            severity: "high".into(),
            endpoint_hostname: "host01.example.test".into(),
            endpoint_ip: "192.0.2.10".into(),
            exposure_name: "Synthetic exposure".into(),
            cves: vec!["CVE-2099-0001".into()],
            ..Msin::default()
        }],
        fetches: vec![FetchRun {
            source: "msins".into(),
            success: true,
            skipped: false,
            error_summary: String::new(),
            finished_at: format_unix(now),
        }],
    }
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

#[test]
fn compare_matches_bulletin_and_msin() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("das-hound.db");
    write_fixture(&db, &fresh_spec(now)).unwrap();
    fs_policy(dir.path());
    let env = |_: &str| None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let fetch = |_p: &Path| -> Result<String, String> { panic!("must not fetch") };
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &det_fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: now,
        fetch_once: Some(&fetch),
    };
    let args = CompareArgs {
        common: Common {
            database: Some(db),
            policy_dir: Some(dir.path().join("auscert")),
            no_fetch: false,
            json: false,
            ..Common::default()
        },
        source: Some("all".into()),
        ..CompareArgs::default()
    };
    run_compare(&args, &mut ctx, false).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("ESB-2099.0001"), "{text}");
    assert!(text.contains("msin-synth-1"), "{text}");
    assert!(text.contains("900001"), "{text}");
    assert!(text.contains("192.0.2.10"), "{text}");
    assert!(
        text.contains("host_and_cve") || text.contains("Match:"),
        "{text}"
    );
    assert!(!text.contains(PW), "{text}");
}

#[test]
fn sla_uses_policy_days_and_qualys_severity() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("das-hound.db");
    write_fixture(&db, &fresh_spec(now)).unwrap();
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
        fetch_once: None,
    };
    let args = CompareArgs {
        common: Common {
            database: Some(db),
            policy_dir: Some(dir.path().join("auscert")),
            json: true,
            ..Common::default()
        },
        as_of: Some("2026-12-23T12:00:00Z".into()),
        ..CompareArgs::default()
    };
    run_compare(&args, &mut ctx, true).unwrap();
    let text = String::from_utf8(out).unwrap();
    let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    crate::jsonschema::check_named("auscert-sla", &v).unwrap();
    assert_eq!(v["rows"][0]["qualys_severity"], "4");
    assert_eq!(v["rows"][0]["sla_days"], 21);
    assert_eq!(v["rows"][0]["verdict"], "breached");
    assert!(!text.contains(PW));
}

#[test]
fn stale_without_fetch_is_refused() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("das-hound.db");
    let mut spec = fresh_spec(now);
    spec.meta
        .retain(|(k, _)| k != "service_running" && k != "last_success_bulletins");
    spec.meta.push(("service_running".into(), "0".into()));
    spec.meta.push((
        "last_success_bulletins".into(),
        "2026-12-01T00:00:00Z".into(),
    ));
    write_fixture(&db, &spec).unwrap();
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
        fetch_once: None,
    };
    let args = Common {
        database: Some(db),
        no_fetch: true,
        ..Common::default()
    };
    let e = run_status(&args, &mut ctx).unwrap_err();
    assert!(e.contains("not current"), "{e}");
    assert!(e.contains("Stale data is not shown as current"), "{e}");
}

#[test]
fn fetch_once_when_stale_then_reads() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("das-hound.db");
    let mut spec = fresh_spec(now);
    spec.meta.retain(|(k, _)| k != "service_running");
    spec.meta.push(("service_running".into(), "0".into()));
    write_fixture(&db, &spec).unwrap();
    let db2 = db.clone();
    let fetch = move |p: &Path| -> Result<String, String> {
        assert_eq!(p, db2.as_path());
        // Simulate das-hound updating freshness without this CLI writing.
        let conn = rusqlite::Connection::open(p).unwrap();
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('service_running', '0')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('last_success_bulletins', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [format_unix(now)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('last_success_msins', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [format_unix(now)],
        )
        .unwrap();
        Ok("fetched".into())
    };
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
        fetch_once: Some(&fetch),
    };
    run_status(
        &Common {
            database: Some(db),
            ..Common::default()
        },
        &mut ctx,
    )
    .unwrap();
    let err_text = String::from_utf8(err).unwrap();
    assert!(err_text.contains("fetched once"), "{err_text}");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("fetched: true"), "{text}");
}

#[test]
fn fetch_failure_does_not_show_stale_rows() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("das-hound.db");
    let mut spec = fresh_spec(now);
    spec.meta.retain(|(k, _)| k != "service_running");
    spec.meta.push(("service_running".into(), "0".into()));
    write_fixture(&db, &spec).unwrap();
    let fetch = |_p: &Path| -> Result<String, String> { Err("collector unavailable".into()) };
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
        fetch_once: Some(&fetch),
    };
    let e = run_compare(
        &CompareArgs {
            common: Common {
                database: Some(db),
                ..Common::default()
            },
            ..CompareArgs::default()
        },
        &mut ctx,
        false,
    )
    .unwrap_err();
    assert!(e.contains("fetch failed"), "{e}");
    assert!(e.contains("Stale data is not shown as current"), "{e}");
    assert!(out.is_empty());
}

#[test]
fn csv_export_guards_formula_cells() {
    let row = compare::MatchRow {
        alert_kind: "bulletin".into(),
        alert_id: "ESB-2099.0001".into(),
        alert_title: "=CMD()".into(),
        alert_severity: String::new(),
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
fn init_policy_writes_examples_without_day_counts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let env = |_: &str| None;
    let store = MemStore::default();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let fetch = det_fetch;
    let mut ctx = AuscertCtx {
        config_path: path,
        env: &env,
        store: &store,
        det_fetch: &fetch,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: 0,
        fetch_once: None,
    };
    run_init(
        &InitArgs {
            policy_dir: Some(dir.path().join("auscert")),
            force: false,
            json: false,
            output: None,
        },
        &mut ctx,
    )
    .unwrap();
    let sla = std::fs::read_to_string(dir.path().join("auscert/sla.toml")).unwrap();
    assert!(sla.contains("severity_5_patchable_days"));
    assert!(!sla.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#') && t.contains('=')
    }));
}

#[test]
fn status_json_matches_schema() {
    let now = trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
    let (dir, path, store) = setup();
    let db = dir.path().join("das-hound.db");
    write_fixture(&db, &fresh_spec(now)).unwrap();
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
        fetch_once: None,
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
