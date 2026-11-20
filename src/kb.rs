//! `qualys kb --qid <QID[,QID...]>`: look up QIDs in the Qualys Knowledge Base.
//!
//! POST {url}/api/2.0/fo/knowledge_base/vuln/ with action=list, details=All,
//! ids=<comma list>, through the same client as the configure connection test.
//!
//! Parameter names were checked against Qualys API Collection v4.0
//! (docs/api-collection-v4-check.md). That collection has no sample XML, so
//! the element names are still the ones below. The parser is tolerant:
//! unknown elements are ignored and missing fields are shown as blank.
//! Tests use clearly labelled SYNTHETIC fixtures.

use crate::config::{self, Overrides, Settings};
use crate::conntest::{map_status, scrub_secret, with_response_detail, TestError};
use crate::secrets::SecretStore;
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;

/// Most QIDs accepted in one call. details=All responses are large, so this
/// keeps one request (and its response) to a sensible size.
pub const MAX_QIDS: usize = 100;

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    /// Raw --qid values; each may hold a comma separated list.
    pub qids: Vec<String>,
    pub raw: bool,
    /// When set, parse and HTTP errors may include a short response snippet.
    pub verbose: bool,
    /// Print one JSON document instead of the text view.
    pub json: bool,
    /// When set with json, write the document here instead of stdout.
    pub output: Option<std::path::PathBuf>,
}

/// Qualys severity names for levels 1 to 5. Anything else is an empty string.
/// The names follow Qualys (Minimal, Medium, Serious, Critical, Urgent).
/// They are derived from the parsed severity text and may change if the API
/// collection check renames a field.
pub fn severity_name(sev: &str) -> &'static str {
    match sev.trim() {
        "1" => "Minimal",
        "2" => "Medium",
        "3" => "Serious",
        "4" => "Critical",
        "5" => "Urgent",
        _ => "",
    }
}

/// Performs the POST: (settings, username, password, form) -> (status, body).
pub type Fetcher =
    dyn Fn(&Settings, &str, &str, &[(&str, &str)]) -> Result<(u16, String), TestError>;

pub struct Ctx<'a> {
    pub config_path: PathBuf,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub store: &'a dyn SecretStore,
    pub fetch: &'a Fetcher,
    pub out: &'a mut dyn Write,
}

/// Validate QIDs: digits only, non-zero, deduplicated, at most [`MAX_QIDS`].
pub fn parse_qids(values: &[String]) -> Result<Vec<u64>, String> {
    let mut out: Vec<u64> = Vec::new();
    for v in values {
        for part in v.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid QID '{p}': QIDs must be numbers"));
            }
            let n: u64 = p
                .parse()
                .map_err(|_| format!("invalid QID '{p}': number too large"))?;
            if n == 0 {
                return Err("invalid QID '0': QIDs start at 1".into());
            }
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    if out.is_empty() {
        return Err("no QID given: use --qid <QID[,QID...]>".into());
    }
    if out.len() > MAX_QIDS {
        return Err(format!(
            "too many QIDs ({}): at most {MAX_QIDS} per call",
            out.len()
        ));
    }
    Ok(out)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Cve {
    pub id: String,
    pub url: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Vuln {
    pub qid: String,
    pub vuln_type: String,
    pub severity: String,
    pub title: String,
    pub category: String,
    pub published: String,
    pub modified: String,
    pub patchable: String,
    pub pci_flag: String,
    pub diagnosis: String,
    pub consequence: String,
    pub solution: String,
    pub cves: Vec<Cve>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Vulns(Vec<Vuln>),
    ApiError { code: String, text: String },
}

pub fn child_text(n: roxmltree::Node, name: &str) -> String {
    n.children()
        .find(|c| c.has_tag_name(name))
        .map(|c| {
            c.descendants()
                .filter(|d| d.is_text())
                .filter_map(|d| d.text())
                .collect::<String>()
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

/// Tolerant parser. Element names UNCONFIRMED (see module docs).
pub fn parse(xml: &str) -> Result<Parsed, String> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(xml, opts)
        .map_err(|e| format!("could not parse the API response as XML: {e}"))?;
    let root = doc.root_element();
    let name = root.tag_name().name();
    if name == "SIMPLE_RETURN" {
        let resp = root
            .children()
            .find(|c| c.has_tag_name("RESPONSE"))
            .unwrap_or(root);
        return Ok(Parsed::ApiError {
            code: child_text(resp, "CODE"),
            text: child_text(resp, "TEXT"),
        });
    }
    if !name.ends_with("VULN_LIST_OUTPUT") {
        return Err(format!(
            "unexpected response (root element '{name}'); try --raw to inspect it"
        ));
    }
    let vulns = root
        .descendants()
        .filter(|n| n.has_tag_name("VULN"))
        .filter(|n| {
            n.parent_element()
                .is_some_and(|p| p.has_tag_name("VULN_LIST"))
        })
        .map(|v| Vuln {
            qid: child_text(v, "QID"),
            vuln_type: child_text(v, "VULN_TYPE"),
            severity: child_text(v, "SEVERITY_LEVEL"),
            title: child_text(v, "TITLE"),
            category: child_text(v, "CATEGORY"),
            published: child_text(v, "PUBLISHED_DATETIME"),
            modified: child_text(v, "LAST_SERVICE_MODIFICATION_DATETIME"),
            patchable: child_text(v, "PATCHABLE"),
            pci_flag: child_text(v, "PCI_FLAG"),
            diagnosis: child_text(v, "DIAGNOSIS"),
            consequence: child_text(v, "CONSEQUENCE"),
            solution: child_text(v, "SOLUTION"),
            cves: v
                .children()
                .filter(|c| c.has_tag_name("CVE_LIST"))
                .flat_map(|l| l.children().filter(|c| c.has_tag_name("CVE")))
                .map(|c| Cve {
                    id: child_text(c, "ID"),
                    url: child_text(c, "URL"),
                })
                .collect(),
        })
        .collect();
    Ok(Parsed::Vulns(vulns))
}

/// HTML tags become spaces and whitespace is collapsed. Shared by `kb` and
/// `findings`.
pub fn plain_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn yes_no(s: &str) -> &str {
    match s {
        "1" => "yes",
        "0" => "no",
        other => other,
    }
}

pub fn render(v: &Vuln) -> String {
    let mut s = String::new();
    let line = |s: &mut String, k: &str, val: &str| s.push_str(&format!("{k:<15}{val}\n"));
    line(&mut s, "QID:", &v.qid);
    line(&mut s, "Title:", &v.title);
    line(&mut s, "Severity:", &v.severity);
    line(&mut s, "Type:", &v.vuln_type);
    line(&mut s, "Category:", &v.category);
    line(&mut s, "Published:", &v.published);
    line(&mut s, "Last modified:", &v.modified);
    line(&mut s, "Patchable:", yes_no(&v.patchable));
    line(&mut s, "PCI flag:", yes_no(&v.pci_flag));
    if v.cves.is_empty() {
        line(&mut s, "CVEs:", "");
    } else {
        s.push_str("CVEs:\n");
        for c in &v.cves {
            if c.url.is_empty() {
                s.push_str(&format!("  {}\n", c.id));
            } else {
                s.push_str(&format!("  {}  {}\n", c.id, c.url));
            }
        }
    }
    line(&mut s, "Diagnosis:", &plain_text(&v.diagnosis));
    line(&mut s, "Consequence:", &plain_text(&v.consequence));
    line(&mut s, "Solution:", &plain_text(&v.solution));
    s
}

/// Resolve settings, username and password the same way for every API
/// command: QUALYS_PASSWORD first, then the secret store.
pub fn credentials(
    profile_flag: Option<&str>,
    config_path: &std::path::Path,
    env: &dyn Fn(&str) -> Option<String>,
    store: &dyn SecretStore,
) -> Result<(Settings, String, String), String> {
    let profile = config::resolve_profile(profile_flag, env);
    let file = config::load(config_path)?;
    let settings = config::resolve(&profile, &file, env, &Overrides::default())?;
    let username = settings
        .username
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| format!("no username for profile '{profile}': run qualys configure"))?;
    let password = match env("QUALYS_PASSWORD").filter(|p| !p.is_empty()) {
        Some(p) => p,
        None => match store.get(&profile) {
            Ok(Some(p)) if !p.is_empty() => p,
            Ok(_) => {
                return Err(format!(
                    "no stored password for profile '{profile}': run qualys configure or set QUALYS_PASSWORD"
                ))
            }
            Err(e) => {
                return Err(format!(
                    "{e}; set QUALYS_PASSWORD or run qualys configure"
                ))
            }
        },
    };
    Ok((settings, username, password))
}

/// One request through `fetch`: checks the HTTP status and scrubs the
/// password from errors and from the body. A failed request is never
/// returned. A `SIMPLE_RETURN` code and text are appended when the error
/// body parses as one. A short body snippet is appended only when
/// [`crate::conntest::verbose`] is on. Shared by `kb`, `hosts` and `gui`.
pub fn post_checked(
    fetch: &Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    form: &[(&str, &str)],
) -> Result<String, String> {
    let scrub = |m: String| scrub_secret(&m, password);
    let (status, body) =
        fetch(settings, username, password, form).map_err(|e| scrub(e.to_string()))?;
    let body = scrub(body);
    if let Err(e) = map_status(status) {
        let mut msg = e.to_string();
        if let Ok(Parsed::ApiError { code, text }) = parse(&body) {
            if !code.is_empty() || !text.is_empty() {
                msg.push_str(&format!("; Qualys API error {code}: {text}"));
            }
        }
        return Err(scrub(with_response_detail(msg, status, &body)));
    }
    Ok(body)
}

/// Validate one CVE id: CVE-YYYY-NNNN with 4 to 12 digits in the last part,
/// any case, normalised to upper case. Shared by `hosts --cve` and `gui`.
pub fn parse_cve(input: &str) -> Result<String, String> {
    let s = input.trim();
    let up = s.to_ascii_uppercase();
    let mut parts = up.split('-');
    let ok = parts.next() == Some("CVE")
        && parts
            .next()
            .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|n| (4..=12).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none();
    if ok {
        Ok(up)
    } else {
        Err(format!(
            "invalid CVE id '{s}': use CVE-YYYY-NNNN (4 or more digits in the last part)"
        ))
    }
}

/// Look up the QIDs matching one CVE: POST to the KB endpoint with
/// action=list, details=Basic, cve=<CVE>. Shared by `hosts --cve` and `gui`.
pub fn cve_vulns(
    fetch: &Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    cve: &str,
) -> Result<Vec<Vuln>, String> {
    let form = [("action", "list"), ("details", "Basic"), ("cve", cve)];
    let body = post_checked(fetch, settings, username, password, &form)?;
    parse_vulns(&body, password)
}

/// Parse a KB list body into vulnerabilities; a Qualys error becomes Err.
pub fn parse_vulns(body: &str, password: &str) -> Result<Vec<Vuln>, String> {
    let scrub = |m: String| scrub_secret(&m, password);
    if body.trim().is_empty() {
        return Err(
            "the API returned an empty body (HTTP 200 or 204); rerun with --verbose to see the request"
                .into(),
        );
    }
    let parsed = parse(body).map_err(|e| scrub(with_response_detail(e, 200, body)))?;
    match parsed {
        Parsed::ApiError { code, text } => Err(scrub(format!("Qualys API error {code}: {text}"))),
        Parsed::Vulns(v) => Ok(v),
    }
}

pub fn run(args: &Args, ctx: &mut Ctx) -> Result<(), String> {
    // Validate before anything else, so bad input never causes a request.
    let qids = parse_qids(&args.qids)?;
    let (settings, username, password) = credentials(
        args.profile.as_deref(),
        &ctx.config_path,
        ctx.env,
        ctx.store,
    )?;
    let scrub = |m: String| scrub_secret(&m, &password);
    let ids = qids
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let form = [
        ("action", "list"),
        ("details", "All"),
        ("ids", ids.as_str()),
    ];
    crate::conntest::set_verbose(args.verbose);
    let body = post_checked(ctx.fetch, &settings, &username, &password, &form)?;
    let w = |e: std::io::Error| format!("output error: {e}");
    if args.raw {
        ctx.out.write_all(body.as_bytes()).map_err(w)?;
        if !body.ends_with('\n') {
            writeln!(ctx.out).map_err(w)?;
        }
        return Ok(());
    }
    let vulns = parse_vulns(&body, &password)?;
    let mut missing = Vec::new();
    let mut found: Vec<&Vuln> = Vec::new();
    for q in &qids {
        let q = q.to_string();
        match vulns.iter().find(|v| v.qid == q) {
            Some(v) => found.push(v),
            None => missing.push(q),
        }
    }
    if args.json {
        write_kb_json(ctx.out, args.output.as_deref(), &found, &missing, &password)?;
        return if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "QID not found in the Knowledge Base: {}",
                missing.join(", ")
            ))
        };
    }
    let mut first = true;
    for v in found {
        if !first {
            writeln!(ctx.out).map_err(w)?;
        }
        first = false;
        ctx.out.write_all(scrub(render(v)).as_bytes()).map_err(w)?;
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "QID not found in the Knowledge Base: {}",
            missing.join(", ")
        ))
    }
}

#[derive(Serialize)]
struct CveJson<'a> {
    id: &'a str,
    url: &'a str,
}

#[derive(Serialize)]
struct VulnJson<'a> {
    qid: &'a str,
    title: &'a str,
    severity: &'a str,
    severity_label: &'static str,
    vuln_type: &'a str,
    category: &'a str,
    published: &'a str,
    modified: &'a str,
    patchable: &'a str,
    pci_flag: &'a str,
    diagnosis: &'a str,
    consequence: &'a str,
    solution: &'a str,
    cves: Vec<CveJson<'a>>,
}

#[derive(Serialize)]
struct KbJson<'a> {
    qids: Vec<VulnJson<'a>>,
    not_found: &'a [String],
}

fn write_kb_json(
    out: &mut dyn Write,
    output: Option<&std::path::Path>,
    found: &[&Vuln],
    missing: &[String],
    password: &str,
) -> Result<(), String> {
    let doc = KbJson {
        qids: found
            .iter()
            .map(|v| VulnJson {
                qid: &v.qid,
                title: &v.title,
                severity: &v.severity,
                severity_label: severity_name(&v.severity),
                vuln_type: &v.vuln_type,
                category: &v.category,
                published: &v.published,
                modified: &v.modified,
                patchable: &v.patchable,
                pci_flag: &v.pci_flag,
                diagnosis: &v.diagnosis,
                consequence: &v.consequence,
                solution: &v.solution,
                cves: v
                    .cves
                    .iter()
                    .map(|c| CveJson {
                        id: &c.id,
                        url: &c.url,
                    })
                    .collect(),
            })
            .collect(),
        not_found: missing,
    };
    crate::jsonout::write_json_to(out, output, &doc, password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigFile, ProfileFile};
    use crate::conntest::{self, mock};
    use crate::secrets::fake::MemStore;

    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
    const FIXTURE: &str = include_str!("testdata/kb_vuln_list_synthetic.xml");
    const NO_MATCH: &str = include_str!("testdata/kb_no_match_synthetic.xml");
    const API_ERR: &str = include_str!("testdata/simple_return_error_synthetic.xml");

    struct Out {
        result: Result<(), String>,
        stdout: String,
    }

    fn setup() -> (tempfile::TempDir, PathBuf, MemStore) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = ConfigFile::default();
        cfg.profiles.insert(
            "default".into(),
            ProfileFile {
                url: Some("https://unused.invalid".into()),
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

    fn go(args: &Args, path: &std::path::Path, store: &MemStore, fetch: &Fetcher) -> Out {
        let env = |_: &str| None;
        let mut buf = Vec::new();
        let result = {
            let mut ctx = Ctx {
                config_path: path.to_path_buf(),
                env: &env,
                store,
                fetch,
                out: &mut buf,
            };
            run(args, &mut ctx)
        };
        Out {
            result,
            stdout: String::from_utf8(buf).unwrap(),
        }
    }

    fn args(q: &str) -> Args {
        Args {
            qids: vec![q.into()],
            ..Default::default()
        }
    }

    /// Runs against a mock server and returns output plus the raw request.
    fn against_mock(a: &Args, status: u16, body: &str) -> (Out, String) {
        let (_d, path, store) = setup();
        let (base, rx) = mock::serve_with(status, body);
        let fetch = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form(&base, s, u, p, f)
        };
        let out = go(a, &path, &store, &fetch);
        let req = rx.recv().unwrap();
        assert!(!out.stdout.contains(PW));
        if let Err(e) = &out.result {
            assert!(!e.contains(PW));
        }
        (out, req)
    }

    fn assert_request(req: &str, ids: &str) {
        assert!(
            req.starts_with("POST /api/2.0/fo/knowledge_base/vuln/ HTTP/1.1"),
            "{req}"
        );
        let lower = req.to_ascii_lowercase();
        assert!(lower.contains("x-requested-with: qualys-cli"));
        let auth = format!(
            "authorization: basic {}",
            conntest::base64(format!("alice:{PW}").as_bytes())
        )
        .to_ascii_lowercase();
        assert!(lower.contains(&auth), "{req}");
        assert!(lower.contains("content-type: application/x-www-form-urlencoded"));
        assert!(
            req.ends_with(&format!("action=list&details=All&ids={ids}")),
            "{req}"
        );
        assert!(!req.contains(PW));
    }

    #[test]
    fn qid_validation() {
        assert_eq!(
            parse_qids(&["1, 2,2".into(), "3".into()]).unwrap(),
            vec![1, 2, 3]
        );
        assert!(parse_qids(&["12a".into()]).is_err());
        assert!(parse_qids(&["-1".into()]).is_err());
        assert!(parse_qids(&["0".into()]).is_err());
        assert!(parse_qids(&[",".into()]).is_err());
        assert!(parse_qids(&["99999999999999999999999".into()]).is_err());
        let many: Vec<String> = (1..=MAX_QIDS as u64 + 1).map(|n| n.to_string()).collect();
        assert!(parse_qids(&many).unwrap_err().contains("too many"));
        let ok: Vec<String> = (1..=MAX_QIDS as u64).map(|n| n.to_string()).collect();
        assert_eq!(parse_qids(&ok).unwrap().len(), MAX_QIDS);
    }

    #[test]
    fn invalid_qid_makes_no_request() {
        let (_d, path, store) = setup();
        let fetch = |_: &Settings,
                     _: &str,
                     _: &str,
                     _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> { panic!("must not be called") };
        let out = go(&args("abc"), &path, &store, &fetch);
        assert!(out.result.unwrap_err().contains("must be numbers"));
    }

    #[test]
    fn parses_synthetic_fixture() {
        let Parsed::Vulns(v) = parse(FIXTURE).unwrap() else {
            panic!()
        };
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].qid, "900001");
        assert_eq!(v[0].severity, "4");
        assert_eq!(v[0].cves.len(), 2);
        assert_eq!(v[0].cves[1].id, "CVE-2099-0002");
        assert_eq!(v[1].severity, "");
        assert!(v[1].cves.is_empty());
    }

    #[test]
    fn ok_200_renders_and_sends_correct_request() {
        let (out, req) = against_mock(&args("900001,900002"), 200, FIXTURE);
        out.result.unwrap();
        assert_request(&req, "900001%2C900002");
        let s = out.stdout;
        assert!(s.contains("QID:           900001"));
        assert!(s.contains("Title:         Synthetic Example Remote Code Execution"));
        assert!(s.contains("Severity:      4"));
        assert!(s.contains("\n  CVE-2099-0001  https://example.invalid/CVE-2099-0001\n"));
        assert!(s.contains("\n  CVE-2099-0002  "));
        assert!(s.contains("Diagnosis:     Synthetic diagnosis text."));
        assert!(s.contains("Patchable:     yes"));
        assert!(s.contains("QID:           900002"));
        assert!(!s.contains("ignored"));
    }

    #[test]
    fn partial_and_no_match_exit_non_zero() {
        let (out, _) = against_mock(&args("900001,123"), 200, FIXTURE);
        assert!(out.stdout.contains("900001"));
        assert_eq!(
            out.result.unwrap_err(),
            "QID not found in the Knowledge Base: 123"
        );
        let (out, req) = against_mock(&args("42"), 200, NO_MATCH);
        assert_request(&req, "42");
        assert!(out.stdout.is_empty());
        assert!(out.result.unwrap_err().contains("not found"));
    }

    #[test]
    fn api_error_xml() {
        let (out, _) = against_mock(&args("1"), 200, API_ERR);
        let e = out.result.unwrap_err();
        assert!(e.contains("1905"), "{e}");
        assert!(e.contains("parameter ids has invalid value"), "{e}");
    }

    #[test]
    fn http_errors() {
        // The body echoes the password to prove it is never shown.
        let leaky = format!("<html>{PW}</html>");
        for (status, want) in [
            (401, "HTTP 401"),
            (403, "HTTP 403"),
            (429, "HTTP 429"),
            (500, "HTTP status 500"),
            (503, "HTTP status 503"),
        ] {
            let (out, req) = against_mock(&args("1"), status, &leaky);
            assert_request(&req, "1");
            let e = out.result.unwrap_err();
            assert!(e.contains(want), "{status}: {e}");
            assert!(!e.contains("<html>"));
            assert!(out.stdout.is_empty());
        }
    }

    #[test]
    fn raw_prints_body_and_scrubs() {
        let a = Args {
            raw: true,
            ..args("900001")
        };
        let (out, _) = against_mock(&a, 200, FIXTURE);
        out.result.unwrap();
        assert!(out.stdout.contains("<KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"));
        let leaky = format!("<X>{PW}</X>");
        let (out, _) = against_mock(&a, 200, &leaky);
        out.result.unwrap();
        assert!(out.stdout.contains("[redacted]"));
    }

    #[test]
    fn missing_password_or_username() {
        let (_d, path, _) = setup();
        let empty = MemStore::default();
        let fetch = |_: &Settings,
                     _: &str,
                     _: &str,
                     _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> { panic!("must not be called") };
        let e = go(&args("1"), &path, &empty, &fetch).result.unwrap_err();
        assert!(e.contains("no stored password"));
        let other = Args {
            profile: Some("nobody".into()),
            ..args("1")
        };
        let e = go(&other, &path, &empty, &fetch).result.unwrap_err();
        assert!(e.contains("no username"));
    }

    #[test]
    fn network_error_is_scrubbed() {
        let (_d, path, store) = setup();
        let fetch = |_: &Settings,
                     _: &str,
                     p: &str,
                     _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> {
            Err(TestError::Network(format!("boom {p}")))
        };
        let e = go(&args("1"), &path, &store, &fetch).result.unwrap_err();
        assert!(!e.contains(PW));
        assert!(e.contains("[redacted]"));
    }

    #[test]
    fn empty_body_is_not_a_parse_error() {
        let (out, _) = against_mock(&args("900001"), 200, "");
        let e = out.result.unwrap_err();
        assert!(e.contains("empty body"), "{e}");
        assert!(!e.contains("could not parse"), "{e}");
        assert!(!e.contains("root node"), "{e}");
        assert!(!e.contains("body starts"), "{e}");
        let (out, _) = against_mock(&args("900001"), 204, "");
        let e = out.result.unwrap_err();
        assert!(e.contains("empty body"), "{e}");
        assert!(!e.contains("root node"), "{e}");
    }

    #[test]
    fn json_uses_parser_fields_and_hides_the_password() {
        let a = Args {
            json: true,
            ..args("900001,900099")
        };
        let (out, _) = against_mock(&a, 200, FIXTURE);
        let e = out.result.unwrap_err();
        assert!(e.contains("900099"), "{e}");
        assert!(!out.stdout.contains(PW), "{}", out.stdout);
        let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        crate::jsonschema::check_named("kb", &v).unwrap();
        assert_eq!(v["qids"][0]["qid"], "900001");
        assert_eq!(v["qids"][0]["severity"], "4");
        assert_eq!(v["qids"][0]["severity_label"], "Critical");
        assert_eq!(
            v["qids"][0]["title"],
            "Synthetic Example Remote Code Execution"
        );
        assert_eq!(v["qids"][0]["cves"][0]["id"], "CVE-2099-0001");
        assert_eq!(v["not_found"][0], "900099");
    }
}
