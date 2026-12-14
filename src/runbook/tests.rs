//! End-to-end tests over the synthetic fixtures: the mocked API path,
//! workbook read back with calamine, and data hygiene.

use super::api::tests::{fixture_post, PW};
use super::*;
use crate::config::{self, ConfigFile, ProfileFile};
use crate::secrets::fake::MemStore;
use calamine::{Data, Reader, Xlsx};
use std::cell::RefCell;
use std::io::Read;

const EXPECTED: &str = include_str!("../testdata/runbook_expected_summary.json");

fn setup() -> (tempfile::TempDir, PathBuf, MemStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = ConfigFile::default();
    cfg.profiles.insert(
        "default".into(),
        ProfileFile {
            url: Some("https://qualysapi.example.test".into()),
            username: Some("alice".into()),
            timeout_secs: Some(5),
            ..Default::default()
        },
    );
    config::save(&path, &cfg).unwrap();
    std::fs::write(dir.path().join(conf::SITES_FILE), conf::EXAMPLES[0].1).unwrap();
    let store = MemStore::default();
    store.map.borrow_mut().insert("default".into(), PW.into());
    (dir, path, store)
}

fn job(dir: &Path) -> Job {
    Job {
        out_dir: dir.join("out"),
        date: Some("2026-12-01".into()),
        ..Default::default()
    }
}

fn exec(j: &Job, path: &Path, store: &MemStore) -> Executed {
    let env_fn = |_: &str| None;
    let sleep = |_: Duration| {};
    let env = Env {
        config_path: path.to_path_buf(),
        env: &env_fn,
        store,
        post: &fixture_post,
        sleep: &sleep,
    };
    let mut lines = Vec::new();
    let r = execute(j, &env, &mut |l: &str| lines.push(l.to_string())).unwrap();
    assert!(lines.iter().any(|l| l.starts_with("Wrote ")), "{lines:?}");
    r
}

/// The mocked API pull for Web-Tier, as execute gets it.
fn api_rows() -> Vec<engine::Finding> {
    let st = api::tests::settings("https://qualysapi.example.test");
    let sleep = |_: Duration| {};
    let mut prog = |_: &str| {};
    let mut c = api::Client {
        post: &fixture_post,
        sleep: &sleep,
        settings: &st,
        username: "alice",
        password: PW,
        verbose: false,
        progress: &mut prog,
    };
    api::pull(
        &mut c,
        &["Web-Tier".into()],
        "any",
        &Opts::default(),
        1000,
        false,
    )
    .unwrap()
    .items
}

type Book = Vec<(String, Vec<Vec<String>>)>;

fn cell_text(d: &Data) -> String {
    match d {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Float(f) => f.to_string(),
        Data::Int(i) => i.to_string(),
        other => other.to_string(),
    }
}

fn read_book(path: &Path) -> Book {
    let mut x: Xlsx<_> = calamine::open_workbook(path).unwrap();
    x.sheet_names()
        .iter()
        .map(|n| {
            let r = x.worksheet_range(n).unwrap();
            let (r0, _) = r.start().unwrap_or((0, 0));
            let mut rows = vec![Vec::new(); r0 as usize];
            rows.extend(
                r.rows()
                    .map(|row| row.iter().map(cell_text).collect::<Vec<_>>()),
            );
            (n.clone(), rows)
        })
        .collect()
}

fn sheet_xml(path: &Path, index: usize) -> String {
    let f = std::fs::File::open(path).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut s = String::new();
    z.by_name(&format!("xl/worksheets/sheet{}.xml", index + 1))
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    s
}

const TABS: [&str; 12] = [
    "Summary",
    "Patching Workflow",
    "RunSheet-Windows",
    "RunSheet-Linux",
    "Application Runbook",
    "EOL Runbook",
    "Zero-Day Mitigations",
    "Registry Change Guide",
    "Master Run Sheet",
    "Vuln-to-Host Pivot",
    "Infrastructure Team",
    "Application Team",
];

#[test]
fn api_path_writes_the_full_workbook_and_matches_expected_numbers() {
    let (d, path, store) = setup();
    let mut j = job(d.path());
    j.selections = vec![Selection::Tags {
        names: vec!["Web-Tier".into()],
        match_mode: "any".into(),
    }];
    let ex = exec(&j, &path, &store);
    assert!(!ex.qa_failed, "{:#?}", ex.doc.workbooks[0].qa);
    let w = &ex.doc.workbooks[0];
    let file = PathBuf::from(w.output.clone().unwrap());
    assert!(
        file.ends_with("RUNBOOK-Web-Tier-001-20261201.xlsx"),
        "{file:?}"
    );
    // Expected numbers for the fixture.
    let mut doc = w.clone();
    doc.output = None;
    doc.qa = Vec::new();
    doc.notes = Vec::new();
    let got = serde_json::to_value(&doc).unwrap();
    if std::env::var_os("RUNBOOK_UPDATE_EXPECTED").is_some() {
        let pretty = serde_json::to_string_pretty(&got).unwrap() + "\n";
        std::fs::write("src/testdata/runbook_expected_summary.json", pretty).unwrap();
    }
    let want: serde_json::Value = serde_json::from_str(EXPECTED).unwrap();
    assert_eq!(got, want, "{}", serde_json::to_string_pretty(&got).unwrap());
    crate::jsonschema::check_named("runbook", &serde_json::to_value(&ex.doc).unwrap()).unwrap();

    let book = read_book(&file);
    let names: Vec<&str> = book.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, TABS);
    let tab = |n: &str| &book.iter().find(|(x, _)| x == n).unwrap().1;
    // Rows 1 and 2 are the title and subtitle; headers are on row 4.
    assert_eq!(tab("Master Run Sheet")[0][0], "Master Run Sheet");
    assert!(tab("Master Run Sheet")[1][0].contains("Source: Qualys API"));
    assert_eq!(&tab("Master Run Sheet")[3][..3], ["QID", "Title", "Owner"]);
    assert_eq!(
        &tab("Patching Workflow")[3],
        &[
            "Phase",
            "Target (PROPOSED)",
            "Owner and tool",
            "Action",
            "Validation gate",
            "Host-actions",
            "%"
        ]
    );
    assert_eq!(
        &tab("Vuln-to-Host Pivot")[3][..2],
        ["QID / Server", "Title / IP"]
    );
    // Narrative cells are marked PROPOSED.
    assert!(tab("Patching Workflow")[4].contains(&"PROPOSED - owner to confirm".to_string()));
    // No dashes anywhere.
    for (_, rows) in &book {
        for row in rows {
            for c in row {
                assert!(!c.contains(['\u{2013}', '\u{2014}']), "{c}");
            }
        }
    }
    // Sheet XML: freeze at A4, landscape, fit to width, footer, tab colour,
    // autofilter on Master, outline on pivot, merges on rows 1 and 2.
    for (i, n) in TABS.iter().enumerate() {
        let x = sheet_xml(&file, i);
        assert!(x.contains(r#"topLeftCell="A4""#), "{n}: freeze");
        assert!(x.contains(r#"orientation="landscape""#), "{n}: landscape");
        assert!(
            x.contains(r#"fitToWidth="1""#) || x.contains("fitToPage"),
            "{n}: fit"
        );
        assert!(x.contains("<tabColor"), "{n}: tab colour");
        assert!(
            x.contains("&amp;CRUNBOOK-Web-Tier-001") || x.contains("&amp;C"),
            "{n}: footer"
        );
        assert!(x.contains(r#"showGridLines="0""#), "{n}: gridlines");
        assert!(
            x.contains(r#"<mergeCell ref="A1:"#) && x.contains(r#"<mergeCell ref="A2:"#),
            "{n}: merges"
        );
    }
    let master = sheet_xml(&file, 8);
    assert!(master.contains(r#"<autoFilter ref="A4:N"#), "autofilter");
    let pivot = sheet_xml(&file, 9);
    assert!(pivot.contains(r#"outlineLevel="1""#) && pivot.contains(r#"hidden="1""#));
    assert!(pivot.contains(r#"summaryBelow="0""#));
    let summary = sheet_xml(&file, 0);
    assert!(
        summary.contains("<f>D") && summary.contains("SUM("),
        "formulas for % and totals"
    );
    // Severity fills: the palette colours are in the styles.
    let mut z = zip::ZipArchive::new(std::fs::File::open(&file).unwrap()).unwrap();
    let mut styles = String::new();
    z.by_name("xl/styles.xml")
        .unwrap()
        .read_to_string(&mut styles)
        .unwrap();
    for c in ["C00000", "ED7D31", "FFC000", "1E1E1E", "1F3864"] {
        assert!(styles.contains(c), "style colour {c}");
    }
    assert!(styles.contains("Consolas"));
}

#[test]
fn site_all_writes_one_workbook_per_site() {
    let (d, path, store) = setup();
    let sites = conf::load_sites(d.path()).unwrap();
    let a = Args {
        sites: vec!["all".into()],
        ..Default::default()
    };
    let mut j = plan(&a, &sites).unwrap();
    j.out_dir = d.path().join("out");
    j.date = Some("2026-12-01".into());
    assert_eq!(
        j.selections,
        vec![
            Selection::Site("SITE-A".into()),
            Selection::Site("SITE-B".into())
        ]
    );
    let ex = exec(&j, &path, &store);
    assert_eq!(ex.doc.workbooks.len(), 2);
    let a_doc = &ex.doc.workbooks[0];
    let b_doc = &ex.doc.workbooks[1];
    assert!(b_doc
        .output
        .as_ref()
        .unwrap()
        .ends_with("RUNBOOK-SITE-B-001-20261201.xlsx"));
    assert!(a_doc
        .output
        .as_ref()
        .unwrap()
        .ends_with("RUNBOOK-SITE-A-001-20261201.xlsx"));
    // Site owner and team from sites.toml land on the Summary.
    let book = read_book(Path::new(a_doc.output.as_ref().unwrap()));
    let flat: Vec<String> = book[0].1.iter().flatten().cloned().collect();
    assert!(flat.contains(&"Site team".to_string()));
    // Never overwrite without --force: a second run adds a suffix.
    let ex2 = exec(&j, &path, &store);
    assert!(ex2.doc.workbooks[0]
        .output
        .as_ref()
        .unwrap()
        .ends_with("-1.xlsx"));
    j.force = true;
    let ex3 = exec(&j, &path, &store);
    assert_eq!(ex3.doc.workbooks[0].output, a_doc.output);
}

#[test]
fn plan_validates_sources_sites_tags_and_severity() {
    let sites = conf::builtin().sites;
    let p = |a: Args| plan(&a, &sites);
    assert!(p(Args::default()).unwrap_err().contains("required"));
    let both = Args {
        tags: vec!["Web-Tier".into()],
        sites: vec!["SITE-A".into()],
        ..Default::default()
    };
    assert!(p(both).unwrap_err().contains("not both"));
    let j = p(Args {
        sites: vec!["SITE-B,SITE-A".into(), "SITE-B".into()],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        j.selections,
        vec![
            Selection::Site("SITE-B".into()),
            Selection::Site("SITE-A".into())
        ]
    );
    // A site that is not in sites.toml is still passed straight through as a tag.
    let j = p(Args {
        sites: vec!["SITE-Z".into()],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        j.selections[0].tags(),
        (vec!["SITE-Z".to_string()], "any".to_string())
    );
    let j = p(Args {
        tags: vec!["Web-Tier".into(), "SITE-A".into()],
        tag_match: Some("all".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        j.selections[0].tags(),
        (
            vec!["Web-Tier".to_string(), "SITE-A".to_string()],
            "all".to_string()
        )
    );
    assert_eq!(j.sevs, vec![5, 4, 3]);
    assert!(p(Args {
        tags: vec!["Web-Tier".into()],
        sev: Some("2,3".into()),
        ..Default::default()
    })
    .is_err());
    assert!(plan(
        &Args {
            sites: vec!["all".into()],
            ..Default::default()
        },
        &[]
    )
    .unwrap_err()
    .contains("no sites"));
    assert!(p(Args {
        sites: vec!["all".into()],
        xlsx: Some("x.xlsx".into()),
        ..Default::default()
    })
    .unwrap_err()
    .contains("--out-dir"));
    assert!(p(Args {
        tag_match: Some("all".into()),
        sites: vec!["SITE-A".into()],
        ..Default::default()
    })
    .unwrap_err()
    .contains("--tag-match"));
}

#[test]
fn zero_findings_is_success_with_a_summary_only_workbook() {
    let (d, _path, _store) = setup();
    let cfg = conf::builtin();
    let b = build_one(
        Vec::new(),
        &job(d.path()),
        &cfg,
        "SITE-C",
        "test",
        None,
        vec![],
        exclude::for_api(0),
        None,
    )
    .unwrap();
    assert!(!b.qa_failed);
    let p = d.path().join("z.xlsx");
    std::fs::write(&p, &b.bytes).unwrap();
    let book = read_book(&p);
    assert_eq!(book.len(), 1);
    let flat: Vec<String> = book[0].1.iter().flatten().cloned().collect();
    assert!(flat.contains(&"No open findings".to_string()));
}

#[test]
fn formula_injection_is_stored_as_text() {
    let mut s = sheet::Sheet::new("T", &[10.0, 10.0], 0, &sheet::Meta::default(), "T", "");
    s.s(3, 0, "=cmd|' /C calc'!A0", sheet::St::Body);
    s.s(3, 1, "@SUM(A1)", sheet::St::Body);
    s.s(4, 0, "-2+3", sheet::St::Body);
    s.s(4, 1, "\tx", sheet::St::Body);
    let bytes = xlsx::render(&[s], &conf::builtin().programme).unwrap();
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("f.xlsx");
    std::fs::write(&p, bytes).unwrap();
    let book = read_book(&p);
    let rows = &book[0].1;
    assert_eq!(rows[3][0], "'=cmd|' /C calc'!A0");
    assert_eq!(rows[3][1], "'@SUM(A1)");
    assert_eq!(rows[4][0], "'-2+3");
    assert_eq!(rows[4][1], "'\tx");
    let x = sheet_xml(&p, 0);
    assert!(!x.contains("<f>cmd"), "no formula element for data");
}

#[test]
fn run_json_list_sites_and_init_rules() {
    let (d, path, store) = setup();
    let env_fn = |_: &str| None;
    let sleep = |_: Duration| {};
    let env = Env {
        config_path: path.clone(),
        env: &env_fn,
        store: &store,
        post: &fixture_post,
        sleep: &sleep,
    };
    let mut out = Vec::new();
    let a = Args {
        list_sites: true,
        ..Default::default()
    };
    assert_eq!(run(&a, &env, &mut out).unwrap(), Exit::Ok);
    assert_eq!(String::from_utf8(out).unwrap(), "SITE-A\nSITE-B\n");
    let mut out = Vec::new();
    let a = Args {
        init_rules: true,
        ..Default::default()
    };
    run(&a, &env, &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("rules.csv"));
    assert!(d.path().join("runbook/programme.toml").is_file());
    let mut out = Vec::new();
    let a = Args {
        tags: vec!["Web-Tier".into()],
        out_dir: Some(d.path().join("o")),
        json: true,
        ..Default::default()
    };
    assert_eq!(run(&a, &env, &mut out).unwrap(), Exit::Ok);
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains(PW));
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["workbooks"][0]["headline"]["host_actions"], 20);
    let e = run(&Args::default(), &env, &mut Vec::new()).unwrap_err();
    assert!(e.starts_with("usage: "), "{e}");
}

#[test]
fn fixtures_contain_only_documentation_addresses_and_example_names() {
    let ip = regex::Regex::new(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b").unwrap();
    let host = regex::Regex::new(r"\b[a-z0-9-]+\.example\.[a-z]+\b|\b[a-z0-9-]+\.[a-z0-9.-]+\.(com|net|org|local|corp|internal)\b").unwrap();
    let mut files: Vec<PathBuf> = std::fs::read_dir("src/testdata")
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("runbook_")
        })
        .collect();
    files.extend(
        std::fs::read_dir("examples/runbook")
            .unwrap()
            .map(|e| e.unwrap().path()),
    );
    for f in files {
        let t = std::fs::read_to_string(&f).unwrap();
        for c in ip.captures_iter(&t) {
            let p = format!("{}.{}.{}", &c[1], &c[2], &c[3]);
            // Version strings such as 5.14.0-100 are not addresses.
            let looks_like_version = c[1].parse::<u32>().unwrap_or(0) < 10;
            assert!(
                looks_like_version || ["192.0.2", "198.51.100", "203.0.113"].contains(&p.as_str()),
                "{}: {}",
                f.display(),
                &c[0]
            );
        }
        for m in host.find_iter(&t) {
            let s = m.as_str();
            assert!(s.ends_with(".example.test"), "{}: {s}", f.display());
        }
    }
}

#[test]
fn type_both_is_accepted_and_all_is_an_alias() {
    use engine::VulnType;
    assert_eq!(VulnType::parse(Some("both")), Ok(VulnType::Both));
    assert_eq!(VulnType::parse(Some("BOTH")), Ok(VulnType::Both));
    assert_eq!(VulnType::parse(Some("all")), Ok(VulnType::Both));
    assert_eq!(VulnType::Both.as_str(), "both");
    let e = VulnType::parse(Some("ig")).unwrap_err();
    assert!(e.contains("confirmed, potential or both"), "{e}");
    let sites = conf::builtin().sites;
    let j = plan(
        &Args {
            sites: vec!["SITE-A".into()],
            vtype: Some("both".into()),
            ..Default::default()
        },
        &sites,
    )
    .unwrap();
    assert_eq!(j.vtype, VulnType::Both);
    // Both sends no include_vuln_type, so confirmed and potential come back.
    let form = api::detection_form(&["SITE-A".into()], "any", &[5, 4, 3], VulnType::Both, 1000);
    assert!(!form.iter().any(|(k, _)| *k == "include_vuln_type"));
}

#[test]
fn truncated_results_fail_qa() {
    let (d, _path, _store) = setup();
    let cfg = conf::builtin();
    let rows = api_rows();
    let ok = build_one(
        rows.clone(),
        &job(d.path()),
        &cfg,
        "SITE-A",
        "t",
        None,
        vec![],
        exclude::for_api(0),
        None,
    )
    .unwrap();
    assert!(!ok.qa_failed);
    assert!(ok.doc.qa.iter().any(|c| c.id == 15 && c.passed));
    let cut = build_one(
        rows,
        &job(d.path()),
        &cfg,
        "SITE-A",
        "t",
        None,
        vec![],
        exclude::for_api(0),
        Some("page cap of 100 reached".into()),
    )
    .unwrap();
    assert!(cut.qa_failed);
    let c15 = cut.doc.qa.iter().find(|c| c.id == 15).unwrap();
    assert!(!c15.passed && c15.detail.contains("page cap"), "{c15:?}");
    let failed: Vec<u8> = cut
        .doc
        .qa
        .iter()
        .filter(|c| !c.passed)
        .map(|c| c.id)
        .collect();
    assert_eq!(failed, vec![15]);
}

#[test]
fn site_all_saves_good_sites_and_reports_failed_ones() {
    let (d, path, store) = setup();
    let failing = |p: &str, s: &Settings, u: &str, pw: &str, f: &[(&str, &str)]| {
        if f.iter()
            .any(|(k, v)| *k == "tag_set_include" && *v == "SITE-B")
        {
            return Ok(api::Reply {
                status: 500,
                body: String::new(),
                rate: crate::conntest::last_rate_headers(),
            });
        }
        fixture_post(p, s, u, pw, f)
    };
    let env_fn = |_: &str| None;
    let sleep = |_: Duration| {};
    let env = Env {
        config_path: path.clone(),
        env: &env_fn,
        store: &store,
        post: &failing,
        sleep: &sleep,
    };
    let a = Args {
        sites: vec!["all".into()],
        out_dir: Some(d.path().join("o")),
        ..Default::default()
    };
    let mut out = Vec::new();
    assert_eq!(run(&a, &env, &mut out).unwrap(), Exit::Failed);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("SITE-A:") && text.contains("Workbook: "),
        "{text}"
    );
    assert!(text.contains("SITE-B: failed: "), "{text}");
    assert!(!text.contains(PW));
    let saved: Vec<_> = std::fs::read_dir(d.path().join("o")).unwrap().collect();
    assert_eq!(saved.len(), 1);
    // JSON lists the failure next to the saved workbook.
    let mut out = Vec::new();
    let a = Args { json: true, ..a };
    assert_eq!(run(&a, &env, &mut out).unwrap(), Exit::Failed);
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["workbooks"].as_array().unwrap().len(), 1);
    assert_eq!(v["failures"][0]["selector"], "SITE-B");
    crate::jsonschema::check_named("runbook", &v).unwrap();
    // A single selection still fails the whole run with the error.
    let one = Args {
        sites: vec!["SITE-B".into()],
        out_dir: Some(d.path().join("o")),
        ..Default::default()
    };
    assert!(run(&one, &env, &mut Vec::new()).is_err());
}

#[test]
fn tab_names_cut_on_character_boundaries() {
    use sheet::{tab_name, MAX_TAB_CHARS};
    let long = "RunSheet-Ünïcödé Sërvér Ëdïtïön 2099 Ωmega";
    let n = tab_name(long, &[]);
    assert_eq!(n.chars().count(), MAX_TAB_CHARS);
    assert!(long.starts_with(&n));
    let emoji = "RunSheet-🖥️🖥️🖥️🖥️🖥️🖥️🖥️🖥️🖥️🖥️🖥️🖥️🖥️";
    let e = tab_name(emoji, &[]);
    assert!(e.encode_utf16().count() <= MAX_TAB_CHARS, "{e}");
    assert!(emoji.starts_with(&e));
    assert_eq!(tab_name("RunSheet-a/b:c*d?[e]", &[]), "RunSheet-abcde");
    assert_eq!(tab_name("[]", &[]), "Sheet");
    // Two groups that cut to the same name stay unique.
    let first = tab_name(long, &[]);
    let second = tab_name(long, std::slice::from_ref(&first));
    assert_ne!(first, second);
    assert!(second.ends_with("~2") && second.encode_utf16().count() <= MAX_TAB_CHARS);
    // The workbook writer accepts them.
    let sheets: Vec<sheet::Sheet> = [first, second, tab_name(emoji, &[])]
        .iter()
        .map(|n| sheet::Sheet::new(n, &[10.0], 0, &sheet::Meta::default(), "T", ""))
        .collect();
    xlsx::render(&sheets, &conf::builtin().programme).unwrap();
}

#[test]
fn invalid_zero_day_regex_is_a_config_error() {
    let d = tempfile::tempdir().unwrap();
    let rules = d.path().join("runbook");
    std::fs::create_dir_all(&rules).unwrap();
    let programme = conf::EXAMPLES
        .iter()
        .find(|(n, _)| *n == "programme.toml")
        .unwrap()
        .1;
    let bad = programme
        .lines()
        .map(|l| {
            if l.starts_with("zero_day_regex") {
                "zero_day_regex = \"no patch ((\"".to_string()
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(rules.join("programme.toml"), bad).unwrap();
    let e = conf::load(d.path(), &rules).unwrap_err();
    assert!(e.contains("invalid zero_day_regex"), "{e}");
    assert!(e.contains("programme.toml"), "{e}");
}

#[test]
fn auth_failure_stops_a_multi_site_run_at_once() {
    let (d, path, store) = setup();
    let calls = std::cell::RefCell::new(Vec::<String>::new());
    let post = |p: &str, _s: &Settings, _u: &str, _pw: &str, f: &[(&str, &str)]| {
        let tag = f
            .iter()
            .find(|(k, _)| *k == "tag_set_include")
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        calls.borrow_mut().push(format!("{p} {tag}"));
        Ok(api::Reply {
            status: 401,
            body: String::new(),
            rate: crate::conntest::last_rate_headers(),
        })
    };
    let env_fn = |_: &str| None;
    let sleep = |_: Duration| {};
    let env = Env {
        config_path: path.clone(),
        env: &env_fn,
        store: &store,
        post: &post,
        sleep: &sleep,
    };
    let a = Args {
        sites: vec!["all".into()],
        out_dir: Some(d.path().join("o")),
        json: true,
        ..Default::default()
    };
    let mut out = Vec::new();
    assert_eq!(run(&a, &env, &mut out).unwrap(), Exit::Failed);
    // One request for the first site, none for SITE-B.
    assert_eq!(calls.borrow().len(), 1, "{:?}", calls.borrow());
    assert!(calls.borrow()[0].ends_with(" SITE-A"));
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["workbooks"].as_array().unwrap().len(), 0);
    assert_eq!(v["failures"][0]["selector"], "SITE-A");
    assert!(v["failures"][0]["error"]
        .as_str()
        .unwrap()
        .contains("HTTP 401"));
    assert_eq!(v["failures"][1]["selector"], "SITE-B");
    assert!(v["failures"][1]["error"]
        .as_str()
        .unwrap()
        .starts_with("not attempted"));
    assert!(
        !d.path().join("o").exists() || std::fs::read_dir(d.path().join("o")).unwrap().count() == 0
    );
    // Other errors still save the rest (see site_all_saves_good_sites_and_reports_failed_ones).
    assert!(!api::is_auth_error("HTTP 500 from the API"));
}

/// Behaves like Qualys for the two filters: a superseded QID is in the
/// first detection page unless filter_superseded_qids=1 is sent. A detection
/// marked AFFECT_RUNNING_KERNEL=0 is always there, to prove the second guard.
fn filtering_post(sent: &RefCell<Vec<Vec<(String, String)>>>) -> Box<api::Poster<'_>> {
    Box::new(
        move |path: &str, s: &crate::config::Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            let mut r = fixture_post(path, s, u, p, f)?;
            if path == crate::conntest::DETECTION_PATH {
                sent.borrow_mut().push(
                    f.iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                );
                if !f.iter().any(|(k, _)| *k == "id_min") {
                    let has = |k: &str| f.iter().any(|(a, b)| *a == k && *b == "1");
                    let mut extra = String::from(NON_RUNNING);
                    if !has("filter_superseded_qids") {
                        extra.push_str(SUPERSEDED);
                    }
                    r.body = r.body.replacen(
                        "</DETECTION_LIST>",
                        &format!("{extra}</DETECTION_LIST>"),
                        1,
                    );
                }
            }
            Ok(r)
        },
    )
}

const NON_RUNNING: &str = "<DETECTION><UNIQUE_VULN_ID>100990</UNIQUE_VULN_ID><QID>900016</QID><TYPE>Confirmed</TYPE><SEVERITY>4</SEVERITY><RESULTS><![CDATA[kernel 5.14.0-90 installed, not the running kernel]]></RESULTS><STATUS>Active</STATUS><FIRST_FOUND_DATETIME>2026-10-01T00:00:00Z</FIRST_FOUND_DATETIME><LAST_FOUND_DATETIME>2026-12-01T00:00:00Z</LAST_FOUND_DATETIME><TIMES_FOUND>3</TIMES_FOUND><AFFECT_RUNNING_KERNEL>0</AFFECT_RUNNING_KERNEL></DETECTION>";
const SUPERSEDED: &str = "<DETECTION><UNIQUE_VULN_ID>100991</UNIQUE_VULN_ID><QID>900098</QID><TYPE>Confirmed</TYPE><SEVERITY>4</SEVERITY><RESULTS><![CDATA[superseded update]]></RESULTS><STATUS>Active</STATUS><FIRST_FOUND_DATETIME>2026-10-01T00:00:00Z</FIRST_FOUND_DATETIME><LAST_FOUND_DATETIME>2026-12-01T00:00:00Z</LAST_FOUND_DATETIME><TIMES_FOUND>3</TIMES_FOUND></DETECTION>";

#[test]
fn every_detection_request_filters_and_excluded_rows_never_reach_the_workbook() {
    let (d, path, store) = setup();
    let sent = RefCell::new(Vec::new());
    let post = filtering_post(&sent);
    // The mock really does add the superseded row when the filter is missing.
    let st = api::tests::settings("https://qualysapi.example.test");
    let bare = post(
        crate::conntest::DETECTION_PATH,
        &st,
        "alice",
        PW,
        &[("action", "list")],
    )
    .unwrap();
    assert!(bare.body.contains("900098") && bare.body.contains("900016"));
    sent.borrow_mut().clear();

    let mut j = job(d.path());
    j.selections = vec![
        Selection::Site("SITE-A".into()),
        Selection::Site("SITE-B".into()),
    ];
    let env_fn = |_: &str| None;
    let sleep = |_: Duration| {};
    let env = Env {
        config_path: path.clone(),
        env: &env_fn,
        store: &store,
        post: &*post,
        sleep: &sleep,
    };
    let ex = execute(&j, &env, &mut |_: &str| {}).unwrap();
    assert_eq!(ex.doc.workbooks.len(), 2);

    // Every detection request, paged ones included, sends both filters.
    let forms = sent.borrow();
    assert!(forms.len() >= 4, "{}", forms.len());
    for f in forms.iter() {
        let get = |k: &str| f.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str());
        assert_eq!(get("filter_superseded_qids"), Some("1"));
        assert_eq!(get("arf_kernel_filter"), Some("1"));
        assert_eq!(get("severities"), Some("3,4,5"));
    }

    for w in &ex.doc.workbooks {
        let x = &w.exclusions;
        assert_eq!(x.superseded.applied, exclude::Applied::AtSource);
        assert_eq!(x.superseded.removed, None);
        assert_eq!(x.non_running_kernel.removed, Some(1));
        let book = read_book(Path::new(w.output.as_ref().unwrap()));
        let flat: Vec<String> = book
            .iter()
            .flat_map(|(_, r)| r.iter().flatten().cloned())
            .collect();
        assert!(!flat
            .iter()
            .any(|c| c.contains("900098") || c.contains("900016")));
        assert!(!flat.iter().any(|c| c.contains("not the running kernel")));
        assert!(
            flat.iter().any(|c| c.contains("ELSA-2026-007")),
            "running kernel kept"
        );
        let summary = &book[0].1;
        let row = |label: &str| {
            summary
                .iter()
                .find(|r| r.first().map(String::as_str) == Some(label))
                .unwrap()
                .clone()
        };
        assert_eq!(row(sheet::L_EX_KERNEL)[1], "1");
        assert_eq!(row(sheet::L_EX_SUPERSEDED)[1], "at source");
    }
    let v = serde_json::to_value(&ex.doc).unwrap();
    assert_eq!(
        v["workbooks"][0]["exclusions"]["non_running_kernel"]["removed"],
        1
    );
    assert!(v["workbooks"][0]["exclusions"]["superseded"]["removed"].is_null());
    crate::jsonschema::check_named("runbook", &v).unwrap();
}

fn win(qid: u64, title: &str, host: &str) -> engine::Finding {
    engine::Finding {
        host_id: qid.to_string(),
        ip: "192.0.2.50".into(),
        dns: format!("{host}.example.test"),
        os: "Windows Server 2022".into(),
        qid,
        title: title.into(),
        vuln_status: "Active".into(),
        vtype: "confirmed".into(),
        severity: 4,
        ..Default::default()
    }
}

fn summary_text(b: &Built, dir: &Path, name: &str) -> (Vec<String>, Book) {
    let p = dir.join(name);
    std::fs::write(&p, &b.bytes).unwrap();
    let book = read_book(&p);
    let flat = book[0].1.iter().flatten().cloned().collect();
    (flat, book)
}

#[test]
fn app_owned_windows_standard_patching_is_p5_and_off_the_windows_run_sheet() {
    let (d, _path, _store) = setup();
    let mut cfg = conf::builtin();
    let t = "priority,title_regex,results_regex,qid_list,product_family,ownership,deployment_method,summary_category,phase_override,reboot,flag_for_review,review_reason,notes\n0,Example App Patch,,,Example App,Application Team,Standard OS patching,Example App,,confirm,no,,\n";
    cfg.rules.extend(conf::parse_rules(t, "x").unwrap());
    cfg.rules.sort_by_key(|r| r.priority);
    let findings = vec![
        win(900701, "Example App Patch", "host21"),
        win(
            900702,
            "Microsoft Windows Security Update for March 2026",
            "host21",
        ),
    ];
    let b = build_one(
        findings,
        &job(d.path()),
        &cfg,
        "SITE-A",
        "t",
        None,
        vec![],
        exclude::for_api(0),
        None,
    )
    .unwrap();
    let phase = |n: &str| b.doc.phases.iter().find(|p| p.name == n).map(|p| p.qids);
    assert_eq!(phase("P5"), Some(1));
    assert_eq!(phase("P1"), Some(1), "only the Windows update");
    let c5 = b.doc.qa.iter().find(|c| c.id == 5).unwrap();
    assert!(c5.passed, "{c5:?}");
    assert!(!b.qa_failed, "{:#?}", b.doc.qa);
    let (_, book) = summary_text(&b, d.path(), "p5.xlsx");
    let run = &book
        .iter()
        .find(|(n, _)| n == "RunSheet-Windows")
        .unwrap()
        .1;
    let cells: Vec<&String> = run.iter().flatten().collect();
    assert!(cells.iter().any(|c| c.contains("900702")));
    assert!(!cells.iter().any(|c| c.contains("900701")));
    // The app-owned item is in the Application Runbook instead.
    let app = &book
        .iter()
        .find(|(n, _)| n == "Application Runbook")
        .unwrap()
        .1;
    let cells: Vec<&String> = app.iter().flatten().collect();
    // It is grouped by product family with its scope, not listed by QID.
    let at = cells
        .iter()
        .position(|c| *c == "Example App")
        .expect("family row");
    assert_eq!(cells[at + 1], "1 QIDs, 1 host-actions: host21.example.test");
    assert_eq!(cells[at + 2], "Standard OS patching");
    assert!(
        !cells.iter().any(|c| *c == "Microsoft Windows"),
        "{cells:?}"
    );
}

#[test]
fn guards_warn_on_example_rules_empty_app_team_and_unmatched_qids() {
    let (d, _path, _store) = setup();
    let cfg = conf::builtin();
    assert!(!cfg.defaults_used.is_empty());
    // Only infrastructure findings, and three of four QIDs match no rule.
    let findings = vec![
        win(
            900801,
            "Microsoft Windows Security Update for March 2026",
            "host22",
        ),
        win(900802, "Example Unknown Product One", "host22"),
        win(900803, "Example Unknown Product Two", "host22"),
        win(900804, "Example Unknown Product Three", "host22"),
    ];
    let b = build_one(
        findings,
        &job(d.path()),
        &cfg,
        "SITE-A",
        "t",
        None,
        vec![],
        exclude::for_api(0),
        None,
    )
    .unwrap();
    let w = &b.doc.warnings;
    assert_eq!(w.len(), 3, "{w:#?}");
    assert!(w[0].starts_with("WARNING: built-in example rules are in use for rules.csv"));
    assert!(w[1].starts_with("Application Team has no findings"));
    assert!(
        w[1].contains("rules.csv") && w[1].contains("eol.toml"),
        "{}",
        w[1]
    );
    assert!(
        w[2].starts_with("3 of 4 distinct QIDs (75%) matched no rule"),
        "{}",
        w[2]
    );
    // Warnings, not failures: the 15 checks keep their numbering and pass.
    assert_eq!(b.doc.qa.len(), 15);
    assert!(b
        .doc
        .qa
        .iter()
        .enumerate()
        .all(|(i, c)| c.id as usize == i + 1));
    assert!(!b.qa_failed, "{:#?}", b.doc.qa);
    let (flat, _) = summary_text(&b, d.path(), "g.xlsx");
    for x in w {
        assert!(
            flat.iter().filter(|c| *c == x).count() >= 2,
            "callout and QA list: {x}"
        );
    }
    assert!(flat.iter().any(|c| c.starts_with("QA warnings")));
}

#[test]
fn guards_stay_quiet_with_local_rules_and_matched_qids() {
    let (d, _path, _store) = setup();
    let mut cfg = conf::builtin();
    cfg.defaults_used.clear();
    // One of four QIDs unmatched is 25%, which is not more than the limit.
    let findings = vec![
        win(
            900901,
            "Microsoft Windows Security Update for March 2026",
            "host23",
        ),
        win(900902, "Oracle Java SE Critical Patch Update", "host23"),
        win(900903, "Apache Tomcat Multiple Vulnerabilities", "host23"),
        win(900904, "Example Unknown Product", "host23"),
    ];
    let b = build_one(
        findings,
        &job(d.path()),
        &cfg,
        "SITE-A",
        "t",
        None,
        vec![],
        exclude::for_api(0),
        None,
    )
    .unwrap();
    assert!(b.doc.warnings.is_empty(), "{:#?}", b.doc.warnings);
    // An empty Application Team without the fallback still warns, but lists
    // no missing files.
    let only_infra = vec![win(900905, "Microsoft Windows Security Update", "host23")];
    let w = qa::warnings(&engine::build(only_infra, &cfg, &Opts::default()), &cfg);
    assert_eq!(w.len(), 1);
    assert!(!w[0].contains("Missing local rule files"));
}
