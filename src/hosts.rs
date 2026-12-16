//! `qualys hosts --qid <QID[,QID...]>`: list hosts with a detection for a QID.
//! `qualys hosts --cve <CVE[,CVE...]>`: the same, after resolving each CVE to
//! its QIDs with the shared Knowledge Base lookup ([`kb::cve_vulns`]). The
//! resolved QIDs are deduplicated and must fit in one request (at most
//! [`kb::MAX_QIDS`], the same cap as `--qid`); more is a clear error, never
//! silently batched. A CVE with no QID is an error and Host List Detection
//! is not called.
//!
//! POST {url}/api/2.0/fo/asset/host/vm/detection/ with action=list,
//! optional qids=<list>, status=<list>, output_format=XML,
//! truncation_limit=<n>, optional ips / ids, and, when --tag is set,
//! use_tags=1, tag_set_by=name, tag_include_selector=any|all,
//! tag_set_include=<names>,
//! through the same client, auth and headers as `qualys kb`.
//!
//! Parameter names were checked against Qualys API Collection v4.0
//! (docs/api-collection-v4-check.md). That collection has no sample XML, so
//! the element names are still the ones below. The parser is tolerant:
//! unknown elements are ignored and missing fields are shown as blank.
//! Tests use clearly labelled SYNTHETIC fixtures with invented values only
//! (192.0.2.x addresses, example.invalid names).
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
use serde::Serialize;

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
    /// Raw --cve values; each may hold a comma separated list. Used when
    /// non-empty, instead of `qids`.
    pub cves: Vec<String>,
    pub status: Option<String>,
    pub limit: Option<u32>,
    pub ips: Option<String>,
    pub ids: Option<String>,
    pub raw: bool,
    /// When set, parse errors may include a short response snippet.
    pub verbose: bool,
    /// Print one JSON document instead of the text view.
    pub json: bool,
    /// When set with json, write the document here instead of stdout.
    pub output: Option<std::path::PathBuf>,
    /// `csv` or `json`: also write the host table to a new file.
    pub export: Option<String>,
    /// Asset tag names. Alone, or with QIDs. Sent as tag_set_include.
    pub tags: Vec<String>,
    /// `any` or `all` when `tags` is non-empty. None means any.
    pub tag_match: Option<String>,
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

/// Split repeatable, comma-separated tag names. Names are case sensitive.
/// Empty pieces and control characters are rejected. Duplicates are dropped.
pub fn parse_tag_names(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in raw {
        if item.trim().is_empty() {
            return Err("empty --tag: give a tag name".into());
        }
        for part in item.split(',') {
            let name = part.trim();
            if name.is_empty() {
                return Err("empty tag name in --tag: names are comma separated".into());
            }
            if name.chars().any(|c| c.is_control()) {
                return Err(format!("invalid tag name '{name}'"));
            }
            if !out.iter().any(|e: &String| e == name) {
                out.push(name.to_string());
            }
        }
    }
    if out.len() > 100 {
        return Err(format!(
            "too many tags ({}): at most 100 names per call",
            out.len()
        ));
    }
    Ok(out)
}

/// `any` (default) or `all`, matching tag_include_selector.
pub fn parse_tag_match(s: Option<&str>) -> Result<String, String> {
    match s.unwrap_or("any").trim().to_ascii_lowercase().as_str() {
        "any" => Ok("any".into()),
        "all" => Ok("all".into()),
        other => Err(format!("invalid --tag-match '{other}': use any or all")),
    }
}

/// Host List Detection tag filter. No-op when `tags` is empty.
pub fn apply_tags(form: &mut Vec<(&'static str, String)>, tags: &[String], match_mode: &str) {
    if tags.is_empty() {
        return;
    }
    form.push(("use_tags", "1".into()));
    form.push(("tag_set_by", "name".into()));
    form.push(("tag_include_selector", match_mode.into()));
    form.push(("tag_set_include", tags.join(",")));
}

pub fn check_list(name: &str, v: &Option<String>, allowed: fn(char) -> bool) -> Result<(), String> {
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
    pub last_fixed: String,
    pub last_reopened: String,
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
    /// `DNS_DATA/HOSTNAME` when the body includes it. Empty otherwise.
    /// Not part of the hosts JSON document.
    pub hostname: String,
    /// `DNS_DATA/FQDN` when the body includes it. Empty otherwise.
    pub fqdn: String,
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

fn dns_data_text(host: roxmltree::Node, name: &str) -> String {
    host.children()
        .find(|c| c.has_tag_name("DNS_DATA"))
        .map(|d| child_text(d, name))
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
                hostname: dns_data_text(h, "HOSTNAME"),
                fqdn: dns_data_text(h, "FQDN"),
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
                        last_fixed: child_text(d, "LAST_FIXED_DATETIME"),
                        last_reopened: child_text(d, "LAST_REOPENED_DATETIME"),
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
        .filter(|d| qids.is_empty() || qids.contains(&d.qid))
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

/// Form for a Host List Detection request: action, optional qids, status, limit.
/// `qids` is omitted when empty so a tag-only search lists every detection
/// on the matching hosts.
pub fn detection_form(qids: &[u64], status: &str, limit: u32) -> Vec<(&'static str, String)> {
    let mut form = vec![("action", "list".into())];
    if !qids.is_empty() {
        let qid_list = qids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        form.push(("qids", qid_list));
    }
    form.extend([
        ("status", status.into()),
        // The collection's Host List Detection examples set this. XML is also
        // the API default; sending it keeps a CSV account preference from
        // changing the body the parser reads.
        ("output_format", "XML".into()),
        ("truncation_limit", limit.to_string()),
    ]);
    form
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
    /// The first page came back with HTTP 200 or 204 and an empty body.
    pub empty: bool,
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
    let mut empty = false;
    for page in 1..=MAX_PAGES {
        let mut form = base_form.to_vec();
        if let Some(n) = id_min {
            form.push(("id_min", n.to_string()));
        }
        let form_ref: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        // Failed requests are described, never returned.
        let body = kb::post_checked(fetch, settings, username, password, &form_ref)?;
        if body.trim().is_empty() {
            // 200 or 204 with no body: no (more) detections. Do not parse it.
            if page == 1 {
                empty = true;
            }
            break;
        }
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
            Err(e) => return Err(scrub(crate::conntest::with_response_detail(e, 200, &body))),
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
        empty,
    })
}

/// Validate --cve values: comma separated, each CVE-YYYY-NNNN (any case,
/// normalised to upper case), deduplicated. No network.
pub fn parse_cves(values: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for part in values.iter().flat_map(|v| v.split(',')) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let c = kb::parse_cve(p)?;
        if !out.contains(&c) {
            out.push(c);
        }
    }
    if out.is_empty() {
        return Err("no CVE given: use --cve <CVE[,CVE...]>".into());
    }
    if out.len() > kb::MAX_QIDS {
        return Err(format!(
            "too many CVEs ({}): at most {} per call",
            out.len(),
            kb::MAX_QIDS
        ));
    }
    Ok(out)
}

/// One stderr line per CVE, for example "CVE-2024-12345 -> QIDs 123, 456".
pub fn resolution_line(cve: &str, qids: &[u64]) -> String {
    let list = qids
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let word = if qids.len() == 1 { "QID" } else { "QIDs" };
    format!("{cve} -> {word} {list}")
}

/// Resolve CVEs to deduplicated QIDs through the KB endpoint. Returns the
/// QIDs and one [`resolution_line`] per CVE. Fails when any CVE has no QID
/// or the union exceeds [`kb::MAX_QIDS`].
pub fn resolve_cves(
    kb_fetch: &kb::Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    cves: &[String],
) -> Result<(Vec<u64>, Vec<String>), String> {
    let mut all: Vec<u64> = Vec::new();
    let mut lines = Vec::new();
    let mut unmatched = Vec::new();
    for cve in cves {
        let mut mine: Vec<u64> = Vec::new();
        for v in kb::cve_vulns(kb_fetch, settings, username, password, cve)? {
            if let Ok(n) = v.qid.parse::<u64>() {
                if n > 0 && !mine.contains(&n) {
                    mine.push(n);
                }
            }
        }
        if mine.is_empty() {
            unmatched.push(cve.clone());
            continue;
        }
        lines.push(resolution_line(cve, &mine));
        for n in mine {
            if !all.contains(&n) {
                all.push(n);
            }
        }
    }
    if !unmatched.is_empty() {
        return Err(format!(
            "no QID in the Knowledge Base matches {}; hosts were not looked up",
            unmatched.join(", ")
        ));
    }
    if all.len() > kb::MAX_QIDS {
        return Err(format!(
            "the CVE(s) resolve to {} QIDs, more than the {} per call limit; use fewer CVEs or --qid",
            all.len(),
            kb::MAX_QIDS
        ));
    }
    Ok((all, lines))
}

/// `kb_fetch` posts to the Knowledge Base endpoint (used for --cve only);
/// `ctx.fetch` posts to Host List Detection.
pub fn run(args: &Args, ctx: &mut Ctx, kb_fetch: &kb::Fetcher) -> Result<(), String> {
    // Validate before anything else, so bad input never causes a request.
    let cves = if args.cves.is_empty() {
        None
    } else {
        Some(parse_cves(&args.cves)?)
    };
    let mut qids = match &cves {
        None if args.qids.is_empty() => Vec::new(),
        None => kb::parse_qids(&args.qids)?,
        Some(_) => Vec::new(),
    };
    let tags = parse_tag_names(&args.tags)?;
    if tags.is_empty() && args.tag_match.is_some() {
        return Err("--tag-match needs at least one --tag".into());
    }
    if qids.is_empty() && cves.is_none() && tags.is_empty() {
        return Err("no QID, CVE or tag given".into());
    }
    let tag_match = if tags.is_empty() {
        None
    } else {
        Some(parse_tag_match(args.tag_match.as_deref())?)
    };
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
    crate::conntest::set_verbose(args.verbose);
    if let Some(cves) = &cves {
        let (resolved, lines) = resolve_cves(kb_fetch, &settings, &username, &password, cves)?;
        for l in lines {
            eprintln!("{l}");
        }
        qids = resolved;
    }
    let scrub = |m: String| scrub_secret(&m, &password);
    let qid_strs: Vec<String> = qids.iter().map(u64::to_string).collect();
    let mut base_form = detection_form(&qids, &status, limit);
    if let Some(ips) = &args.ips {
        base_form.push(("ips", ips.replace(' ', "")));
    }
    if let Some(ids) = &args.ids {
        base_form.push(("ids", ids.replace(' ', "")));
    }
    if let Some(mode) = &tag_match {
        apply_tags(&mut base_form, &tags, mode);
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
        empty,
    } = collect(ctx.fetch, &settings, &username, &password, &base_form, sink)?;
    let exported = export_table(args.export.as_deref(), &qid_strs, &tags, &hosts)?;
    if let Some(path) = &exported {
        if !args.json {
            eprintln!("Exported hosts to {}", path.display());
        }
    }
    let export_path = exported.map(|p| p.display().to_string());
    if empty {
        if args.json {
            return write_hosts_json(
                ctx.out,
                args.output.as_deref(),
                &qid_strs,
                &status,
                &[],
                HostsJsonExtra {
                    truncated: None,
                    note: Some(
                        "No detections returned: the API answered with an empty body (HTTP 200 or 204)."
                            .into(),
                    ),
                    export_path,
                    tags: tags.clone(),
                    tag_match: tag_match.clone(),
                },
                &password,
            );
        }
        writeln!(
            ctx.out,
            "No detections returned: the API answered with an empty body (HTTP 200 or 204)."
        )
        .map_err(w)?;
        writeln!(ctx.out, "Rerun with --verbose to see the request.").map_err(w)?;
        return Ok(());
    }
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
    if args.json {
        return write_hosts_json(
            ctx.out,
            args.output.as_deref(),
            &qid_strs,
            &status,
            &hosts,
            HostsJsonExtra {
                truncated,
                note: None,
                export_path,
                tags: tags.clone(),
                tag_match: tag_match.clone(),
            },
            &password,
        );
    }
    if hosts.is_empty() {
        if !qid_strs.is_empty() && !tags.is_empty() {
            writeln!(
                ctx.out,
                "No hosts found for QID {} with tag {} ({}) and status {}. If the tag name is wrong or new, check it.",
                qid_strs.join(","),
                tags.join(","),
                tag_match.as_deref().unwrap_or("any"),
                status
            )
            .map_err(w)?;
            return Ok(());
        }
        if qid_strs.is_empty() {
            writeln!(
                ctx.out,
                "No hosts found for tag {} ({}) with status {}.",
                tags.join(","),
                tag_match.as_deref().unwrap_or("any"),
                status
            )
        } else {
            writeln!(
                ctx.out,
                "No hosts found for QID {} with status {}.",
                qid_strs.join(","),
                status
            )
        }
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

#[derive(Serialize)]
struct DetJson<'a> {
    qid: &'a str,
    #[serde(rename = "type")]
    dtype: &'a str,
    severity: &'a str,
    severity_label: &'static str,
    status: &'a str,
    first_found: &'a str,
    last_found: &'a str,
    times_found: &'a str,
    last_fixed: &'a str,
    last_reopened: &'a str,
}

#[derive(Serialize)]
struct HostJson<'a> {
    id: &'a str,
    ip: &'a str,
    tracking: &'a str,
    os: &'a str,
    dns: &'a str,
    netbios: &'a str,
    name: &'a str,
    last_scan: &'a str,
    detections: Vec<DetJson<'a>>,
}

fn slice_is_empty<T>(s: &&[T]) -> bool {
    s.is_empty()
}

#[derive(Serialize)]
struct HostsJson<'a> {
    qids: &'a [String],
    status: &'a str,
    truncated: Option<String>,
    note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_path: Option<String>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    tags: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    tag_match: Option<&'a str>,
    hosts: Vec<HostJson<'a>>,
}

/// `csv` or `json`. Writes a new file and returns its path.
pub fn export_stem(qids: &[String], tags: &[String]) -> String {
    if !qids.is_empty() {
        if qids.len() == 1 {
            format!("qid-{}-hosts", qids[0])
        } else {
            format!("qids-{}-hosts", qids.join("-"))
        }
    } else if tags.len() == 1 {
        format!("tag-{}-hosts", file_token(&tags[0]))
    } else {
        let names = tags
            .iter()
            .map(|t| file_token(t))
            .collect::<Vec<_>>()
            .join("-");
        format!("tags-{names}-hosts")
    }
}

pub(crate) fn file_token(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "tag".into()
    } else {
        out
    }
}

fn export_table(
    format: Option<&str>,
    qids: &[String],
    tags: &[String],
    hosts: &[Host],
) -> Result<Option<std::path::PathBuf>, String> {
    let Some(format) = format else {
        return Ok(None);
    };
    let format = format.to_ascii_lowercase();
    if format != "csv" && format != "json" {
        return Err(format!("invalid --export '{format}': use csv or json"));
    }
    let dir = std::env::current_dir().map_err(|e| format!("output error: {e}"))?;
    let stem = export_stem(qids, tags);
    let data = if format == "csv" {
        export_csv(qids, hosts)
    } else {
        export_json_text(qids, hosts)
    };
    write_fresh(&dir, &stem, &format, data.as_bytes()).map(Some)
}

fn export_csv(qids: &[String], hosts: &[Host]) -> String {
    let multi = qids.len() != 1;
    let mut header = if multi {
        "QID,".to_string()
    } else {
        String::new()
    };
    header.push_str("IP,HOSTNAME,OS,LAST_DETECTED,STATUS,HOST_ID\r\n");
    let mut out = header;
    for h in hosts {
        let dets: Vec<&Detection> = h
            .detections
            .iter()
            .filter(|d| qids.is_empty() || qids.contains(&d.qid))
            .collect();
        let rows: Vec<&Detection> = if dets.is_empty() { Vec::new() } else { dets };
        if rows.is_empty() {
            continue;
        }
        for d in rows {
            if multi {
                out.push_str(&d.qid);
                out.push(',');
            }
            out.push_str(&csv_cell(&h.ip));
            out.push(',');
            out.push_str(&csv_cell(name_of(h)));
            out.push(',');
            out.push_str(&csv_cell(&h.os));
            out.push(',');
            out.push_str(&csv_cell(&d.last_found));
            out.push(',');
            out.push_str(&csv_cell(&d.status));
            out.push(',');
            out.push_str(&csv_cell(&h.id));
            out.push_str("\r\n");
        }
    }
    out
}

pub(crate) fn csv_cell(v: &str) -> String {
    let mut s = String::new();
    if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        s.push('\'');
    }
    s.push_str(v);
    if s.contains([',', '"', '\n', '\r']) || s.starts_with('\'') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

fn export_json_text(qids: &[String], hosts: &[Host]) -> String {
    let rows: Vec<serde_json::Value> = hosts
        .iter()
        .flat_map(|h| {
            h.detections
                .iter()
                .filter(|d| qids.is_empty() || qids.contains(&d.qid))
                .map(|d| {
                    serde_json::json!({
                        "QID": d.qid,
                        "IP": h.ip,
                        "HOSTNAME": name_of(h),
                        "OS": h.os,
                        "LAST_DETECTED": d.last_found,
                        "STATUS": d.status,
                        "HOST_ID": h.id,
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect();
    serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into())
}

pub(crate) fn write_fresh(
    dir: &std::path::Path,
    stem: &str,
    ext: &str,
    data: &[u8],
) -> Result<std::path::PathBuf, String> {
    for n in 0..=999 {
        let name = if n == 0 {
            format!("{stem}.{ext}")
        } else {
            format!("{stem}-{n}.{ext}")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(data)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err(format!(
        "too many existing {stem} files in {}",
        dir.display()
    ))
}

/// Write the host table as `csv` or `json` under `stem.ext`, never overwriting.
pub fn export_named(
    dir: &std::path::Path,
    stem: &str,
    qids: &[String],
    hosts: &[Host],
    ext: &str,
) -> Result<std::path::PathBuf, String> {
    let data = if ext == "json" {
        export_json_text(qids, hosts)
    } else {
        export_csv(qids, hosts)
    };
    write_fresh(dir, stem, ext, data.as_bytes())
}

/// JSON file of the same columns as the GUI CSV export.
pub fn export_gui_json(
    dir: &std::path::Path,
    qid: &str,
    hosts: &[Host],
) -> Result<std::path::PathBuf, String> {
    let data = export_json_text(&[qid.to_string()], hosts);
    write_fresh(dir, &format!("qid-{qid}-hosts"), "json", data.as_bytes())
}

struct HostsJsonExtra {
    truncated: Option<String>,
    note: Option<String>,
    export_path: Option<String>,
    tags: Vec<String>,
    tag_match: Option<String>,
}

fn write_hosts_json(
    out: &mut dyn std::io::Write,
    output: Option<&std::path::Path>,
    qids: &[String],
    status: &str,
    hosts: &[Host],
    extra: HostsJsonExtra,
    password: &str,
) -> Result<(), String> {
    let doc = HostsJson {
        qids,
        status,
        truncated: extra.truncated,
        note: extra.note,
        export_path: extra.export_path,
        tags: &extra.tags,
        tag_match: extra.tag_match.as_deref(),
        hosts: hosts
            .iter()
            .map(|h| HostJson {
                id: &h.id,
                ip: &h.ip,
                tracking: &h.tracking,
                os: &h.os,
                dns: &h.dns,
                netbios: &h.netbios,
                name: name_of(h),
                last_scan: &h.last_scan,
                detections: h
                    .detections
                    .iter()
                    .filter(|d| qids.is_empty() || qids.contains(&d.qid))
                    .map(|d| DetJson {
                        qid: &d.qid,
                        dtype: &d.dtype,
                        severity: &d.severity,
                        severity_label: kb::severity_name(&d.severity),
                        status: &d.status,
                        first_found: &d.first_found,
                        last_found: &d.last_found,
                        times_found: &d.times_found,
                        last_fixed: &d.last_fixed,
                        last_reopened: &d.last_reopened,
                    })
                    .collect(),
            })
            .collect(),
    };
    crate::jsonout::write_json_to(out, output, &doc, password)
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
        go_with(args, path, store, fetch, fetch)
    }

    fn go_with(
        args: &Args,
        path: &Path,
        store: &MemStore,
        fetch: &Fetcher,
        kb_fetch: &Fetcher,
    ) -> Out {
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
            run(args, &mut ctx, kb_fetch)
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
        "action=list&qids=900001&status=New%2CActive%2CRe-Opened&output_format=XML&truncation_limit=1000";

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
            "action=list&qids=900001%2C900002&status=Fixed&output_format=XML&truncation_limit=5&ips=192.0.2.1-192.0.2.9&ids=1%2C2",
        );
    }

    #[test]
    fn tags_are_sent_with_a_qid() {
        let a = Args {
            tags: vec!["Web,DB".into(), "Linux".into()],
            tag_match: Some("ALL".into()),
            ..args("900001")
        };
        let (out, req) = one(&a, 200, EMPTY);
        out.result.unwrap();
        assert_request(
            &req,
            "action=list&qids=900001&status=New%2CActive%2CRe-Opened&output_format=XML&truncation_limit=1000&use_tags=1&tag_set_by=name&tag_include_selector=all&tag_set_include=Web%2CDB%2CLinux",
        );
    }

    #[test]
    fn tag_only_omits_qids_and_defaults_to_any() {
        let a = Args {
            tags: vec![" Web ".into(), "Web".into()],
            ..Default::default()
        };
        let (out, req) = one(&a, 200, EMPTY);
        out.result.unwrap();
        assert_request(
            &req,
            "action=list&status=New%2CActive%2CRe-Opened&output_format=XML&truncation_limit=1000&use_tags=1&tag_set_by=name&tag_include_selector=any&tag_set_include=Web",
        );
    }

    #[test]
    fn bad_tag_match_is_rejected_before_a_request() {
        let a = Args {
            tags: vec!["Web".into()],
            tag_match: Some("none".into()),
            ..Default::default()
        };
        let (out, reqs) = against_mock(&a, vec![]);
        let e = out.result.unwrap_err();
        assert!(reqs.is_empty(), "{reqs:?}");
        assert!(e.contains("any or all"), "{e}");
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

    // ---- --cve ----
    const KB_FIXTURE: &str = include_str!("testdata/kb_vuln_list_synthetic.xml");
    const KB_NO_MATCH: &str = include_str!("testdata/kb_no_match_synthetic.xml");

    fn cve_args(c: &str) -> Args {
        Args {
            cves: vec![c.into()],
            ..Default::default()
        }
    }

    /// KB and detection requests go to one sequential mock, each on its own path.
    fn against_mock_cve(a: &Args, replies: Vec<(u16, String)>) -> (Out, Vec<String>) {
        let (_d, path, store) = setup();
        let n = replies.len();
        let (base, rx) = mock::serve_seq(replies);
        let b2 = base.clone();
        let det = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form_to(&base, DETECTION_PATH, s, u, p, f)
        };
        let kbf = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form_to(&b2, conntest::KB_PATH, s, u, p, f)
        };
        let out = go_with(a, &path, &store, &det, &kbf);
        let reqs: Vec<String> = (0..n)
            .map_while(|_| rx.recv_timeout(std::time::Duration::from_millis(500)).ok())
            .collect();
        assert!(!out.stdout.contains(PW));
        if let Err(e) = &out.result {
            assert!(!e.contains(PW));
        }
        (out, reqs)
    }

    fn assert_kb_request(req: &str, cve: &str) {
        assert!(
            req.starts_with("POST /api/2.0/fo/knowledge_base/vuln/ HTTP/1.1"),
            "{req}"
        );
        assert!(
            req.ends_with(&format!("\r\n\r\naction=list&details=Basic&cve={cve}")),
            "{req}"
        );
        assert!(!req.contains(PW));
    }

    #[test]
    fn cve_validation() {
        assert_eq!(
            parse_cves(&[
                "cve-2024-12345, CVE-2024-12345".into(),
                "Cve-1999-0527".into()
            ])
            .unwrap(),
            vec!["CVE-2024-12345".to_string(), "CVE-1999-0527".to_string()]
        );
        for bad in [
            "CVE-24-1234",
            "CVE-2024-123",
            "CVE-2024-",
            "CVE2024-1234",
            "CVE-20a4-1234",
            "CVE-2024-1234-5",
            "CVE-2024-1234;rm",
            "6600963",
            "",
            ",",
        ] {
            let e = parse_cves(&[bad.into()]).unwrap_err();
            assert!(e.contains("CVE"), "{bad}: {e}");
        }
        assert!(parse_cves(&["CVE-24-1".into()])
            .unwrap_err()
            .contains("invalid CVE id 'CVE-24-1'"));
    }

    #[test]
    fn invalid_cve_makes_no_request() {
        let (_d, path, store) = setup();
        let fetch = |_: &Settings,
                     _: &str,
                     _: &str,
                     _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> { panic!("must not be called") };
        for a in [
            cve_args("CVE-2024-12"),
            cve_args("CVE-2024-1234,nope"),
            Args {
                status: Some("Bogus".into()),
                ..cve_args("CVE-2024-1234")
            },
        ] {
            assert!(go(&a, &path, &store, &fetch).result.is_err());
        }
    }

    #[test]
    fn resolution_line_format() {
        assert_eq!(
            resolution_line("CVE-2024-12345", &[123, 456]),
            "CVE-2024-12345 -> QIDs 123, 456"
        );
        assert_eq!(resolution_line("CVE-2024-1", &[7]), "CVE-2024-1 -> QID 7");
    }

    #[test]
    fn cve_end_to_end_resolves_then_lists_hosts() {
        let (out, reqs) = against_mock_cve(
            &cve_args("cve-2099-0001"),
            vec![(200, KB_FIXTURE.into()), (200, FIXTURE.into())],
        );
        out.result.unwrap();
        assert_eq!(reqs.len(), 2);
        assert_kb_request(&reqs[0], "CVE-2099-0001");
        assert_request(
            &reqs[1],
            "action=list&qids=900001%2C900002&status=New%2CActive%2CRe-Opened&output_format=XML&truncation_limit=1000",
        );
        // Same per-host output as --qid.
        let (qout, _) = one(&args("900001,900002"), 200, FIXTURE);
        assert_eq!(out.stdout, qout.stdout);
        assert!(out.stdout.contains("2 host(s) found."));
    }

    #[test]
    fn several_cves_dedupe_qids_and_keep_options() {
        let a = Args {
            status: Some("Fixed".into()),
            limit: Some(5),
            ..cve_args("CVE-2099-0001,CVE-2099-0002")
        };
        let (out, reqs) = against_mock_cve(
            &a,
            vec![
                (200, KB_FIXTURE.into()),
                (200, KB_FIXTURE.into()),
                (200, EMPTY.into()),
            ],
        );
        out.result.unwrap();
        assert_eq!(reqs.len(), 3);
        assert_kb_request(&reqs[1], "CVE-2099-0002");
        assert_request(
            &reqs[2],
            "action=list&qids=900001%2C900002&status=Fixed&output_format=XML&truncation_limit=5",
        );
    }

    #[test]
    fn cve_without_qid_does_not_call_hosts() {
        let (_d, path, store) = setup();
        let det =
            |_: &Settings,
             _: &str,
             _: &str,
             _: &[(&str, &str)]|
             -> Result<(u16, String), TestError> { panic!("hosts must not be called") };
        let kbf = |_: &Settings,
                   _: &str,
                   _: &str,
                   _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> { Ok((200, KB_NO_MATCH.into())) };
        let e = go_with(&cve_args("CVE-2099-9999"), &path, &store, &det, &kbf)
            .result
            .unwrap_err();
        assert_eq!(
            e,
            "no QID in the Knowledge Base matches CVE-2099-9999; hosts were not looked up"
        );
    }

    #[test]
    fn too_many_resolved_qids_fails_before_hosts() {
        let mut list = String::new();
        for q in 1..=kb::MAX_QIDS + 1 {
            list.push_str(&format!("<VULN><QID>{q}</QID></VULN>"));
        }
        let body = format!(
            "<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST>{list}</VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"
        );
        let (_d, path, store) = setup();
        let det =
            |_: &Settings,
             _: &str,
             _: &str,
             _: &[(&str, &str)]|
             -> Result<(u16, String), TestError> { panic!("hosts must not be called") };
        let kbf = move |_: &Settings,
                        _: &str,
                        _: &str,
                        _: &[(&str, &str)]|
              -> Result<(u16, String), TestError> { Ok((200, body.clone())) };
        let e = go_with(&cve_args("CVE-2099-0001"), &path, &store, &det, &kbf)
            .result
            .unwrap_err();
        assert!(e.contains("resolve to 101 QIDs"), "{e}");
    }

    #[test]
    fn cve_kb_api_error_is_reported() {
        let (out, reqs) = against_mock_cve(&cve_args("CVE-2099-0001"), vec![(200, API_ERR.into())]);
        assert_eq!(reqs.len(), 1);
        assert!(out.result.unwrap_err().contains("Qualys API error 1905"));
    }

    #[test]
    fn empty_body_is_not_a_parse_error() {
        for status in [200u16, 204] {
            let (out, _) = one(&args("900001"), status, "");
            out.result.unwrap();
            assert!(
                out.stdout.contains("empty body"),
                "{status}: {}",
                out.stdout
            );
            assert!(!out.stdout.contains("could not parse"), "{}", out.stdout);
            assert!(!out.stdout.contains("root node"), "{}", out.stdout);
            assert!(!out.stdout.contains("body starts"), "{}", out.stdout);
        }
    }

    #[test]
    fn json_uses_parser_fields_and_hides_the_password() {
        let a = Args {
            json: true,
            ..args("900001")
        };
        let (out, _) = one(&a, 200, FIXTURE);
        out.result.unwrap();
        assert!(!out.stdout.contains(PW), "{}", out.stdout);
        let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        crate::jsonschema::check_named("hosts", &v).unwrap();
        assert_eq!(v["qids"][0], "900001");
        assert_eq!(v["hosts"][0]["ip"], "192.0.2.10");
        assert_eq!(v["hosts"][0]["dns"], "host-a.example.invalid");
        assert_eq!(v["hosts"][0]["name"], "host-a.example.invalid");
        assert_eq!(v["hosts"][0]["detections"][0]["severity"], "4");
        assert_eq!(v["hosts"][0]["detections"][0]["severity_label"], "Critical");
        assert_eq!(v["hosts"][0]["detections"][0]["type"], "Confirmed");
        assert!(v["truncated"].is_null());
    }

    #[test]
    fn export_csv_and_json_share_columns() {
        let hosts = vec![Host {
            id: "h1".into(),
            ip: "192.0.2.10".into(),
            os: "ExampleOS".into(),
            dns: "host-a.example.invalid".into(),
            detections: vec![Detection {
                qid: "900001".into(),
                status: "Active".into(),
                last_found: "2026-01-02".into(),
                ..Detection::default()
            }],
            ..Host::default()
        }];
        let csv = export_csv(&["900001".into()], &hosts);
        assert!(csv.starts_with("IP,HOSTNAME,OS,LAST_DETECTED,STATUS,HOST_ID\r\n"));
        assert!(!csv.contains("QID,"));
        assert!(csv.contains("192.0.2.10,host-a.example.invalid,ExampleOS,2026-01-02,Active,h1"));
        let multi = export_csv(&["900001".into(), "900002".into()], &hosts);
        assert!(multi.starts_with("QID,IP,"));
        let json = export_json_text(&["900001".into()], &hosts);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v[0]["QID"], "900001");
        assert_eq!(v[0]["HOSTNAME"], "host-a.example.invalid");
        assert_eq!(v[0]["HOST_ID"], "h1");
    }
}
