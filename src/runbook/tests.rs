//! End-to-end tests over the synthetic fixtures: API (mocked) and CSV paths,
//! workbook read back with calamine, and data hygiene.

use super::api::tests::{fixture_post, PW};
use super::*;
use crate::config::{self, ConfigFile, ProfileFile};
use crate::secrets::fake::MemStore;
use calamine::{Data, Reader, Xlsx};
use std::io::Read;

const CSV: &str = "examples/runbook/scan_report_synthetic.csv";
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
fn csv_path_gives_the_same_tab_contents_as_the_api_path() {
    let (d, path, store) = setup();
    let cfg = conf::load(d.path(), &d.path().join("none")).unwrap();
    let j = job(d.path());
    let api_findings = {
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
    };
    // The mocked API ignores the tag, so compare against the whole CSV.
    let csv_findings = csvin::load(Path::new(CSV)).unwrap();
    let a = build_one(
        api_findings,
        &j,
        &cfg,
        "Web-Tier",
        "parity",
        None,
        vec![],
        None,
    )
    .unwrap();
    let b = build_one(
        csv_findings,
        &j,
        &cfg,
        "Web-Tier",
        "parity",
        None,
        vec![],
        None,
    )
    .unwrap();
    assert!(!a.qa_failed && !b.qa_failed);
    let pa = d.path().join("a.xlsx");
    let pb = d.path().join("b.xlsx");
    std::fs::write(&pa, &a.bytes).unwrap();
    std::fs::write(&pb, &b.bytes).unwrap();
    assert_eq!(read_book(&pa), read_book(&pb));
    let _ = (path, store);
}

#[test]
fn site_all_writes_one_workbook_per_site_and_csv_mode_filters_by_tag() {
    let (d, path, store) = setup();
    let sites = conf::load_sites(d.path()).unwrap();
    let a = Args {
        sites: vec!["all".into()],
        from_csv: Some(PathBuf::from(CSV)),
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
    assert_eq!(a_doc.headline.servers, 4);
    assert_eq!(b_doc.headline.servers, 2);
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
        from_csv: Some("x.csv".into()),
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
