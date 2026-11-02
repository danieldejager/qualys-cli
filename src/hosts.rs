//! `qualys hosts --qid <QID[,QID...]>`: list hosts with a detection for a QID.
//!
//! POST {url}/api/2.0/fo/asset/host/vm/detection/ with action=list,
//! qids=<list>, status=<list>, truncation_limit=<n> and optional ips / ids,
//! through the same client, auth and headers as `qualys kb`.
//!
//! IMPORTANT: the XML element names used by the parser come from general
//! Qualys API knowledge and are UNCONFIRMED until one real response has been
//! seen. The parser is tolerant: unknown elements are ignored and missing
//! fields are shown as blank. Tests use clearly labelled SYNTHETIC fixtures
//! with invented values only (192.0.2.x addresses, example.invalid names).
//!
//! Pagination: when a response is truncated it carries RESPONSE/WARNING with
//! a next-batch URL. That URL is checked (same scheme and host as the
//! configured base URL, otherwise refused, so credentials never go to another
//! host) and then the next page is requested with the documented
//! `id_min=<n>` approach: the same POST as the first page plus id_min, where
//! n is the id_min in the WARNING URL if present, else last host ID + 1.

use crate::config::Settings;
use crate::conntest::scrub_secret;
use crate::kb::{self, child_text, Ctx};

/// Default and maximum truncation_limit (hosts per page).
pub const DEFAULT_LIMIT: u32 = 1000;
pub const MAX_LIMIT: u32 = 10_000;
/// Hard cap on pages requested in one run.
pub const MAX_PAGES: usize = 100;
/// Hard cap on hosts printed in one run.
pub const MAX_HOSTS: usize = 10_000;
pub const DEFAULT_STATUS: &str = "New,Active,Re-Opened";
const KNOWN_STATUS: [&str; 4] = ["New", "Active", "Re-Opened", "Fixed"];

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    pub qids: Vec<String>,
    pub status: Option<String>,
    pub limit: Option<u32>,
    pub ips: Option<String>,
    pub ids: Option<String>,
    pub raw: bool,
}

pub fn parse_status(s: Option<&str>) -> Result<String, String> {
    let Some(s) = s else {
        return Ok(DEFAULT_STATUS.into());
    };
    let mut out: Vec<&str> = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let known = KNOWN_STATUS
            .iter()
            .find(|k| k.eq_ignore_ascii_case(part))
            .ok_or_else(|| {
                format!(
                    "invalid status '{part}': use New, Active, Re-Opened or Fixed (comma separated)"
                )
            })?;
        if !out.contains(known) {
            out.push(known);
        }
    }
    if out.is_empty() {
        return Err("empty --status: use New, Active, Re-Opened or Fixed".into());
    }
    Ok(out.join(","))
}

pub fn parse_limit(l: Option<u32>) -> Result<u32, String> {
    match l {
        None => Ok(DEFAULT_LIMIT),
        Some(n) if (1..=MAX_LIMIT).contains(&n) => Ok(n),
        Some(n) => Err(format!("invalid --limit {n}: use 1 to {MAX_LIMIT}")),
    }
}

fn check_list(name: &str, v: &Option<String>, allowed: fn(char) -> bool) -> Result<(), String> {
    if let Some(v) = v {
        if v.trim().is_empty() || !v.chars().all(allowed) {
            return Err(format!("invalid --{name} value '{v}'"));
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Detection {
    pub qid: String,
    pub dtype: String,
    pub severity: String,
    pub status: String,
    pub first_found: String,
    pub last_found: String,
    pub times_found: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Host {
    pub id: String,
    pub ip: String,
    pub tracking: String,
    pub os: String,
    pub dns: String,
    pub netbios: String,
    pub last_scan: String,
    pub detections: Vec<Detection>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Page {
        hosts: Vec<Host>,
        /// Some(url) when truncated; url may be empty if WARNING had none.
        next: Option<String>,
    },
    ApiError {
        code: String,
        text: String,
    },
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
    let resp = root
        .children()
        .find(|c| c.has_tag_name("RESPONSE"))
        .unwrap_or(root);
    if name == "SIMPLE_RETURN" {
        return Ok(Parsed::ApiError {
            code: child_text(resp, "CODE"),
            text: child_text(resp, "TEXT"),
        });
    }
    if name != "HOST_LIST_VM_DETECTION_OUTPUT" {
        return Err(format!(
            "unexpected response (root element '{name}'); try --raw to inspect it"
        ));
    }
    let hosts = resp
        .children()
        .filter(|c| c.has_tag_name("HOST_LIST"))
        .flat_map(|l| l.children().filter(|c| c.has_tag_name("HOST")))
        .map(|h| {
            let last_scan = match child_text(h, "LAST_SCAN_DATETIME") {
                s if s.is_empty() => child_text(h, "LAST_VM_SCANNED_DATE"),
                s => s,
            };
            Host {
                id: child_text(h, "ID"),
                ip: child_text(h, "IP"),
                tracking: child_text(h, "TRACKING_METHOD"),
                os: child_text(h, "OS"),
                dns: child_text(h, "DNS"),
                netbios: child_text(h, "NETBIOS"),
                last_scan,
                detections: h
                    .children()
                    .filter(|c| c.has_tag_name("DETECTION_LIST"))
                    .flat_map(|l| l.children().filter(|c| c.has_tag_name("DETECTION")))
                    .map(|d| Detection {
                        qid: child_text(d, "QID"),
                        dtype: child_text(d, "TYPE"),
                        severity: child_text(d, "SEVERITY"),
                        status: child_text(d, "STATUS"),
                        first_found: child_text(d, "FIRST_FOUND_DATETIME"),
                        last_found: child_text(d, "LAST_FOUND_DATETIME"),
                        times_found: child_text(d, "TIMES_FOUND"),
                    })
                    .collect(),
            }
        })
        .collect();
    let next = resp
        .children()
        .find(|c| c.has_tag_name("WARNING"))
        .map(|w| child_text(w, "URL"));
    Ok(Parsed::Page { hosts, next })
}

/// Split a URL into (lowercased scheme, lowercased host[:port], rest).
fn split_url(u: &str) -> Option<(String, String, &str)> {
    let (scheme, rest) = u.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(end);
    if auth.is_empty() || auth.contains('@') {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), auth.to_ascii_lowercase(), tail))
}

/// Check the WARNING next-batch URL against the configured base URL and
/// return the id_min it carries, if any. Refuses any other scheme or host.
pub fn check_next_url(next: &str, base: &str) -> Result<Option<u64>, String> {
    let refuse = || {
        "refusing to follow the next-page URL: it is not https on the configured API host"
            .to_string()
    };
    let (bs, bh, _) = split_url(base).ok_or_else(refuse)?;
    let (ns, nh, tail) = split_url(next.trim()).ok_or_else(refuse)?;
    if ns != "https" || bs != "https" || nh != bh {
        return Err(refuse());
    }
    let query = tail.split_once('?').map(|(_, q)| q).unwrap_or("");
    let query = query.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix("id_min=") {
            return v
                .parse::<u64>()
                .map(Some)
                .map_err(|_| "next-page URL has an invalid id_min".to_string());
        }
    }
    Ok(None)
}

pub fn name_of(h: &Host) -> &str {
    if !h.dns.is_empty() {
        &h.dns
    } else {
        &h.netbios
    }
}

pub fn render(h: &Host, qids: &[String]) -> String {
    let mut s = String::new();
    let line = |s: &mut String, k: &str, v: &str| s.push_str(&format!("{k:<15}{v}\n"));
    line(&mut s, "IP:", &h.ip);
    line(&mut s, "Name:", name_of(h));
    line(&mut s, "OS:", &h.os);
    line(&mut s, "Host ID:", &h.id);
    line(&mut s, "Last scan:", &h.last_scan);
    let dets: Vec<&Detection> = h
        .detections
        .iter()
        .filter(|d| qids.contains(&d.qid))
        .collect();
    for d in dets {
        line(&mut s, "QID:", &d.qid);
        line(&mut s, "  Status:", &d.status);
        line(&mut s, "  Severity:", &d.severity);
        line(&mut s, "  Type:", &d.dtype);
        line(&mut s, "  First found:", &d.first_found);
        line(&mut s, "  Last found:", &d.last_found);
        line(&mut s, "  Times found:", &d.times_found);
    }
    s
}

/// Form for a Host List Detection request: action, qids, status, limit.
pub fn detection_form(qids: &[u64], status: &str, limit: u32) -> Vec<(&'static str, String)> {
    let qid_list = qids
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    vec![
        ("action", "list".into()),
        ("qids", qid_list),
        ("status", status.into()),
        ("truncation_limit", limit.to_string()),
    ]
}

/// Receives each raw page body (page number, scrubbed body) in --raw mode.
pub type RawSink<'a> = dyn FnMut(usize, &str) -> Result<(), String> + 'a;

/// Result of [`collect`].
#[derive(Debug, Default)]
pub struct Collected {
    pub hosts: Vec<Host>,
    /// Some(reason) when a page or host cap stopped the paging early.
    pub truncated: Option<String>,
    /// Raw mode only: a page could not be parsed, so paging stopped quietly.
    pub stopped: bool,
}

/// Request every page of a Host List Detection query with safe pagination
/// (see module docs). Shared by `hosts` and `gui`. With `raw`, each page is
/// passed to the sink and an unparsable page stops quietly.
pub fn collect(
    fetch: &kb::Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    base_form: &[(&'static str, String)],
    mut raw: Option<&mut RawSink>,
) -> Result<Collected, String> {
    let scrub = |m: String| scrub_secret(&m, password);
    let mut id_min: Option<u64> = None;
    let mut hosts: Vec<Host> = Vec::new();
    let mut truncated: Option<String> = None;
    for page in 1..=MAX_PAGES {
        let mut form = base_form.to_vec();
        if let Some(n) = id_min {
            form.push(("id_min", n.to_string()));
        }
        let form_ref: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        // Never echo bodies of failed requests.
        let body = kb::post_checked(fetch, settings, username, password, &form_ref)?;
        if let Some(sink) = raw.as_mut() {
            sink(page, &body)?;
        }
        let parsed = match parse(&body) {
            Ok(p) => p,
            Err(_) if raw.is_some() => {
                return Ok(Collected {
                    stopped: true,
                    ..Default::default()
                })
            }
            Err(e) => return Err(scrub(e)),
        };
        let (page_hosts, next) = match parsed {
            Parsed::ApiError { code, text } => {
                return Err(scrub(format!("Qualys API error {code}: {text}")))
            }
            Parsed::Page { hosts, next } => (hosts, next),
        };
        let last_id = page_hosts.last().and_then(|h| h.id.parse::<u64>().ok());
        hosts.extend(page_hosts);
        let Some(next) = next else {
            break;
        };
        if hosts.len() >= MAX_HOSTS {
            truncated = Some(format!("host cap of {MAX_HOSTS} reached"));
            break;
        }
        let from_url = if next.is_empty() {
            None
        } else {
            check_next_url(&next, &settings.url).map_err(scrub)?
        };
        let n = from_url
            .or(last_id.map(|i| i + 1))
            .ok_or("truncated response without a usable next-page position")?;
        if id_min.is_some_and(|prev| n <= prev) {
            return Err("next-page position did not advance; stopping".into());
        }
        id_min = Some(n);
        if page == MAX_PAGES {
            truncated = Some(format!("page cap of {MAX_PAGES} reached"));
        }
    }
    if hosts.len() > MAX_HOSTS {
        hosts.truncate(MAX_HOSTS);
    }
    Ok(Collected {
        hosts,
        truncated,
        stopped: false,
    })
}

pub fn run(args: &Args, ctx: &mut Ctx) -> Result<(), String> {
    // Validate before anything else, so bad input never causes a request.
    let qids = kb::parse_qids(&args.qids)?;
    let status = parse_status(args.status.as_deref())?;
    let limit = parse_limit(args.limit)?;
    check_list("ips", &args.ips, |c| {
        c.is_ascii_hexdigit() || ".:,-/ ".contains(c)
    })?;
    check_list("ids", &args.ids, |c| {
        c.is_ascii_digit() || ",- ".contains(c)
    })?;
    let (settings, username, password): (Settings, String, String) = kb::credentials(
        args.profile.as_deref(),
        &ctx.config_path,
        ctx.env,
        ctx.store,
    )?;
    let scrub = |m: String| scrub_secret(&m, &password);
    let qid_strs: Vec<String> = qids.iter().map(u64::to_string).collect();
    let mut base_form = detection_form(&qids, &status, limit);
    if let Some(ips) = &args.ips {
        base_form.push(("ips", ips.replace(' ', "")));
    }
    if let Some(ids) = &args.ids {
        base_form.push(("ids", ids.replace(' ', "")));
    }
    let w = |e: std::io::Error| format!("output error: {e}");
    let out = &mut *ctx.out;
    let mut raw_sink = |page: usize, body: &str| -> Result<(), String> {
        writeln!(out, "=== page {page} (raw XML) ===").map_err(w)?;
        out.write_all(body.as_bytes()).map_err(w)?;
        if !body.ends_with('\n') {
            writeln!(out).map_err(w)?;
        }
        Ok(())
    };
    let sink: Option<&mut RawSink> = if args.raw { Some(&mut raw_sink) } else { None };
    let Collected {
        mut hosts,
        truncated,
        stopped,
    } = collect(ctx.fetch, &settings, &username, &password, &base_form, sink)?;
    if stopped {
        return Ok(());
    }
    if args.raw {
        if let Some(t) = truncated {
            writeln!(ctx.out, "TRUNCATED: {t}; more results exist").map_err(w)?;
        }
        return Ok(());
    }
    if hosts.len() > MAX_HOSTS {
        hosts.truncate(MAX_HOSTS);
    }
    if hosts.is_empty() {
        writeln!(
            ctx.out,
            "No hosts found for QID {} with status {}.",
            qid_strs.join(","),
            base_form[2].1
        )
        .map_err(w)?;
        return Ok(());
    }
    for (i, h) in hosts.iter().enumerate() {
        if i > 0 {
            writeln!(ctx.out).map_err(w)?;
        }
        ctx.out
            .write_all(scrub(render(h, &qid_strs)).as_bytes())
            .map_err(w)?;
    }
    writeln!(ctx.out).map_err(w)?;
    writeln!(ctx.out, "{} host(s) found.", hosts.len()).map_err(w)?;
    if let Some(t) = truncated {
        writeln!(
            ctx.out,
            "TRUNCATED: {t}; more hosts exist. Narrow with --ips, --ids or --status."
        )
        .map_err(w)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, ConfigFile, ProfileFile};
    use crate::conntest::{self, mock, TestError, DETECTION_PATH};
    use crate::kb::Fetcher;
    use crate::secrets::fake::MemStore;
    use std::path::{Path, PathBuf};

    // All fixtures are SYNTHETIC: invented values only, element names unconfirmed.
    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
    const FIXTURE: &str = include_str!("testdata/hosts_detection_synthetic.xml");
    const EMPTY: &str = include_str!("testdata/hosts_empty_synthetic.xml");
    const PAGE1: &str = include_str!("testdata/hosts_page1_synthetic.xml");
    const PAGE2: &str = include_str!("testdata/hosts_page2_synthetic.xml");
    const API_ERR: &str = include_str!("testdata/simple_return_error_synthetic.xml");
    const BASE: &str = "https://unused.invalid";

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

    fn go(args: &Args, path: &Path, store: &MemStore, fetch: &Fetcher) -> Out {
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

    /// Serves `replies` in order on 127.0.0.1; returns output and requests.
    fn against_mock(a: &Args, replies: Vec<(u16, String)>) -> (Out, Vec<String>) {
        let (_d, path, store) = setup();
        let n = replies.len();
        let (base, rx) = mock::serve_seq(replies);
        let fetch = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form_to(&base, DETECTION_PATH, s, u, p, f)
        };
        let out = go(a, &path, &store, &fetch);
        let reqs: Vec<String> = (0..n)
            .map_while(|_| rx.recv_timeout(std::time::Duration::from_millis(500)).ok())
            .collect();
        assert!(!out.stdout.contains(PW));
        if let Err(e) = &out.result {
            assert!(!e.contains(PW));
        }
        (out, reqs)
    }

    fn one(a: &Args, status: u16, body: &str) -> (Out, String) {
        let (o, mut r) = against_mock(a, vec![(status, body.to_string())]);
        (o, r.remove(0))
    }

    fn assert_request(req: &str, form: &str) {
        assert!(
            req.starts_with("POST /api/2.0/fo/asset/host/vm/detection/ HTTP/1.1"),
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
        assert!(req.ends_with(&format!("\r\n\r\n{form}")), "{req}");
        assert!(!req.contains(PW));
    }

    const DEFAULT_FORM: &str =
        "action=list&qids=900001&status=New%2CActive%2CRe-Opened&truncation_limit=1000";

    #[test]
    fn option_validation() {
        assert_eq!(parse_status(None).unwrap(), DEFAULT_STATUS);
        assert_eq!(
            parse_status(Some("fixed, active,Active")).unwrap(),
            "Fixed,Active"
        );
        assert!(parse_status(Some("Closed")).is_err());
        assert!(parse_status(Some(",")).is_err());
        assert_eq!(parse_limit(None).unwrap(), 1000);
        assert!(parse_limit(Some(0)).is_err());
        assert!(parse_limit(Some(MAX_LIMIT + 1)).is_err());
    }

    #[test]
    fn bad_input_makes_no_request() {
        let (_d, path, store) = setup();
        let fetch = |_: &Settings,
                     _: &str,
                     _: &str,
                     _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> { panic!("must not be called") };
        for a in [
            args("abc"),
            args("0"),
            Args {
                status: Some("Bogus".into()),
                ..args("1")
            },
            Args {
                ips: Some("192.0.2.1;rm".into()),
                ..args("1")
            },
            Args {
                ids: Some("1a".into()),
                ..args("1")
            },
            Args {
                limit: Some(0),
                ..args("1")
            },
        ] {
            assert!(go(&a, &path, &store, &fetch).result.is_err());
        }
    }

    #[test]
    fn parses_synthetic_fixture() {
        let Parsed::Page { hosts, next } = parse(FIXTURE).unwrap() else {
            panic!()
        };
        assert!(next.is_none());
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].ip, "192.0.2.10");
        assert_eq!(hosts[0].detections[0].times_found, "5");
        assert_eq!(hosts[1].os, "");
        assert_eq!(hosts[1].detections[0].severity, "");
    }

    #[test]
    fn ok_200_renders_and_sends_correct_request() {
        let (out, req) = one(&args("900001"), 200, FIXTURE);
        out.result.unwrap();
        assert_request(&req, DEFAULT_FORM);
        let s = out.stdout;
        assert!(s.contains("IP:            192.0.2.10\n"));
        assert!(s.contains("Name:          host-a.example.invalid\n"));
        assert!(s.contains("OS:            Synthetic OS 1.0\n"));
        assert!(s.contains("Host ID:       1001\n"));
        assert!(s.contains("  Status:      Active\n"));
        assert!(s.contains("  Severity:    4\n"));
        assert!(s.contains("  First found: 2025-12-01T00:00:00Z\n"));
        assert!(s.contains("  Times found: 5\n"));
        assert!(s.contains("Name:          HOSTB\n"));
        assert!(s.contains("2 host(s) found."));
        assert!(!s.contains("ignored"));
        assert!(!s.contains("TRUNCATED"));
    }

    #[test]
    fn options_go_into_form() {
        let a = Args {
            status: Some("Fixed".into()),
            limit: Some(5),
            ips: Some("192.0.2.1-192.0.2.9".into()),
            ids: Some("1,2".into()),
            ..args("900001,900002,900001")
        };
        let (out, req) = one(&a, 200, EMPTY);
        out.result.unwrap();
        assert_request(
            &req,
            "action=list&qids=900001%2C900002&status=Fixed&truncation_limit=5&ips=192.0.2.1-192.0.2.9&ids=1%2C2",
        );
    }

    #[test]
    fn no_hosts_is_ok() {
        let (out, _) = one(&args("900001"), 200, EMPTY);
        out.result.unwrap();
        assert!(out.stdout.contains("No hosts found for QID 900001"));
    }

    #[test]
    fn api_error_xml() {
        let (out, _) = one(&args("1"), 200, API_ERR);
        let e = out.result.unwrap_err();
        assert!(e.contains("Qualys API error 1905"), "{e}");
        assert!(e.contains("invalid value"), "{e}");
    }

    #[test]
    fn http_errors() {
        let leaky = format!("<html>{PW}</html>");
        for (status, want) in [
            (401, "HTTP 401"),
            (403, "HTTP 403"),
            (429, "HTTP 429"),
            (500, "HTTP status 500"),
        ] {
            let (out, _) = one(&args("1"), status, &leaky);
            let e = out.result.unwrap_err();
            assert!(e.contains(want), "{status}: {e}");
            assert!(!e.contains("<html>"));
            assert!(out.stdout.is_empty());
        }
    }

    fn page1(next: &str) -> String {
        PAGE1.replace("NEXT_URL", next)
    }

    #[test]
    fn two_page_flow_uses_id_min() {
        let next = format!(
            "{BASE}/api/2.0/fo/asset/host/vm/detection/?action=list&qids=900001&id_min=2002"
        );
        let (out, reqs) = against_mock(
            &args("900001"),
            vec![(200, page1(&next)), (200, PAGE2.to_string())],
        );
        out.result.unwrap();
        assert_eq!(reqs.len(), 2);
        assert_request(&reqs[0], DEFAULT_FORM);
        assert_request(&reqs[1], &format!("{DEFAULT_FORM}&id_min=2002"));
        assert!(out.stdout.contains("page1.example.invalid"));
        assert!(out.stdout.contains("page2.example.invalid"));
        assert!(out.stdout.contains("2 host(s) found."));
    }

    #[test]
    fn next_url_without_id_min_uses_last_id_plus_one() {
        let next = format!("{BASE}/api/2.0/fo/asset/host/vm/detection/?action=list");
        let (out, reqs) = against_mock(
            &args("900001"),
            vec![(200, page1(&next)), (200, PAGE2.to_string())],
        );
        out.result.unwrap();
        assert_request(&reqs[1], &format!("{DEFAULT_FORM}&id_min=2002"));
    }

    #[test]
    fn next_url_on_other_host_is_refused() {
        for bad in [
            "https://evil.example.invalid/api/2.0/fo/asset/host/vm/detection/?id_min=2",
            "http://unused.invalid/api/2.0/fo/asset/host/vm/detection/?id_min=2",
            "https://unused.invalid@evil.example.invalid/?id_min=2",
            "https://unused.invalid:8443/?id_min=2",
        ] {
            let (out, reqs) = against_mock(
                &args("900001"),
                vec![(200, page1(bad)), (200, PAGE2.to_string())],
            );
            assert_eq!(reqs.len(), 1, "{bad}: second request must not happen");
            assert!(out.result.unwrap_err().contains("refusing"), "{bad}");
        }
    }

    #[test]
    fn page_cap_marks_truncated() {
        let next = format!("{BASE}/x?action=list");
        let mut replies = Vec::new();
        for i in 0..MAX_PAGES {
            let id = 3000 + i;
            replies.push((
                200,
                page1(&next).replace("<ID>2001</ID>", &format!("<ID>{id}</ID>")),
            ));
        }
        let (out, reqs) = against_mock(&args("900001"), replies);
        out.result.unwrap();
        assert_eq!(reqs.len(), MAX_PAGES);
        assert!(out.stdout.contains(&format!("{MAX_PAGES} host(s) found.")));
        assert!(out.stdout.contains("TRUNCATED: page cap"));
    }

    #[test]
    fn raw_prints_all_pages_labelled() {
        let next = format!("{BASE}/x?id_min=2002");
        let a = Args {
            raw: true,
            ..args("900001")
        };
        let (out, reqs) = against_mock(&a, vec![(200, page1(&next)), (200, PAGE2.to_string())]);
        out.result.unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(out.stdout.contains("=== page 1 (raw XML) ==="));
        assert!(out.stdout.contains("=== page 2 (raw XML) ==="));
        assert!(out.stdout.contains("page2.example.invalid"));
        let leaky = format!("<X>{PW}</X>");
        let (out, _) = one(&a, 200, &leaky);
        out.result.unwrap();
        assert!(out.stdout.contains("[redacted]"));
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
}
