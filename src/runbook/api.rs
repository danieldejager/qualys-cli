//! Qualys calls for `qualys runbook`.
//!
//! 1. Host List Detection: POST {url}/api/2.0/fo/asset/host/vm/detection/
//!    with action=list, output_format=XML, status=Active,New,Re-Opened
//!    (Re-Opened is split off locally), severities (3 to 5 only),
//!    show_igs=0, include_vuln_type (unless --type both),
//!    filter_superseded_qids=1 and arf_kernel_filter=1 (always on),
//!    show_tags=1, show_results=1, show_qds=1, show_qds_factors=1,
//!    show_reopened_info=1, show_asset_id=1, truncation_limit and the tag
//!    filter use_tags=1, tag_set_by=name, tag_include_selector=any|all,
//!    tag_set_include=<names>. arf_kernel_filter=1 excludes kernel
//!    related vulnerabilities found on non-running kernels, and
//!    filter_superseded_qids=1 drops QIDs superseded by another QID. Both are
//!    documented on the Host List Detection page:
//!    https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm
//!    Any detection still marked AFFECT_RUNNING_KERNEL=0 is dropped and
//!    counted; see [super::exclude].
//! 2. KnowledgeBase: POST {url}/api/2.0/fo/knowledge_base/vuln/ with
//!    action=list, details=All, ids in batches of 100.
//! 3. Only with --scores, Host List: POST {url}/api/2.0/fo/asset/host/ with
//!    action=list, ids=<host IDs>, show_trurisk=1, details=Basic,
//!    truncation_limit. Reads ASSET_RISK_SCORE, ASSET_CRITICALITY_SCORE and
//!    TRURISK_SCORE. The deprecated show_ars is not used.
//!
//! Paging uses the same safe id_min approach as `qualys hosts` (next URL on
//! the configured host only, strictly increasing id_min, page and host caps).
//! Requests are sequential. On HTTP 409 or 429 the client reads
//! X-RateLimit-ToWait-Sec, waits (at most 120 s) and retries once.

use super::engine::Finding;
use crate::config::Settings;
use crate::conntest::{self, RateHeaders, TestError};
use crate::hosts::{check_next_url, MAX_HOSTS, MAX_PAGES};
use crate::kb::{self, child_text};
use std::collections::HashMap;
use std::time::Duration;

pub const HOST_LIST_PATH: &str = "/api/2.0/fo/asset/host/";
pub const MAX_WAIT_SECS: u64 = 120;
const DEFAULT_WAIT_SECS: u64 = 30;

/// One reply: status, body and the rate-limit headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub rate: RateHeaders,
}

/// POST to (path, settings, username, password, form).
pub type Poster<'a> =
    dyn Fn(&str, &Settings, &str, &str, &[(&str, &str)]) -> Result<Reply, TestError> + 'a;

/// The real client, through the shared `conntest` code.
pub fn live_poster(
    path: &str,
    s: &Settings,
    u: &str,
    p: &str,
    form: &[(&str, &str)],
) -> Result<Reply, TestError> {
    let (status, body) = conntest::post_form_to(&s.url, path, s, u, p, form)?;
    Ok(Reply {
        status,
        body,
        rate: conntest::last_rate_headers(),
    })
}

/// Everything a pull needs.
pub struct Client<'a> {
    pub post: &'a Poster<'a>,
    pub sleep: &'a dyn Fn(Duration),
    pub settings: &'a Settings,
    pub username: &'a str,
    pub password: &'a str,
    pub verbose: bool,
    pub progress: &'a mut dyn FnMut(&str),
}

impl Client<'_> {
    /// One request with one retry on 409/429, then the same status checks
    /// as the other commands (password scrubbed, API error text appended).
    fn post_checked(&mut self, path: &str, form: &[(&str, &str)]) -> Result<String, String> {
        let pw = self.password;
        let scrub = |m: String| conntest::scrub_secret(&m, pw);
        let mut r = (self.post)(path, self.settings, self.username, pw, form)
            .map_err(|e| scrub(e.to_string()))?;
        if self.verbose {
            log_rate(&r.rate);
        }
        if r.status == 409 || r.status == 429 {
            let secs = wait_secs(&r.rate);
            (self.progress)(&format!(
                "note: Qualys rate or concurrency limit (HTTP {}); waiting {secs} s and retrying once",
                r.status
            ));
            (self.sleep)(Duration::from_secs(secs));
            r = (self.post)(path, self.settings, self.username, pw, form)
                .map_err(|e| scrub(e.to_string()))?;
            if self.verbose {
                log_rate(&r.rate);
            }
        }
        let body = scrub(r.body);
        if let Err(e) = conntest::map_status(r.status) {
            let mut msg = e.to_string();
            if r.status == 409 {
                msg.push_str(" (concurrency limit reached: wait and try again)");
            }
            if let Ok(kb::Parsed::ApiError { code, text }) = kb::parse(&body) {
                if !code.is_empty() || !text.is_empty() {
                    msg.push_str(&format!("; Qualys API error {code}: {text}"));
                }
            }
            return Err(scrub(conntest::with_response_detail(msg, r.status, &body)));
        }
        Ok(body)
    }
}

/// True for an HTTP 401 from Qualys. A multi-site run stops on it instead of
/// trying the same credentials again for every remaining site.
pub fn is_auth_error(e: &str) -> bool {
    e.starts_with(&conntest::TestError::AuthFailed.to_string())
}

/// Seconds to wait before the retry: X-RateLimit-ToWait-Sec, capped.
pub fn wait_secs(rate: &RateHeaders) -> u64 {
    rate.to_wait_sec
        .unwrap_or(DEFAULT_WAIT_SECS)
        .clamp(1, MAX_WAIT_SECS)
}

fn log_rate(r: &RateHeaders) {
    if r.remaining.is_some() || r.concurrency_running.is_some() || r.to_wait_sec.is_some() {
        eprintln!(
            "debug: X-RateLimit-Remaining {} X-Concurrency-Limit-Running {} X-RateLimit-ToWait-Sec {}",
            r.remaining.as_deref().unwrap_or("-"),
            r.concurrency_running.as_deref().unwrap_or("-"),
            r.to_wait_sec.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
        );
    }
}

/// Host List Detection form for a runbook pull.
pub fn detection_form(
    tags: &[String],
    tag_match: &str,
    sevs: &[u8],
    vtype: super::engine::VulnType,
    limit: u32,
) -> Vec<(&'static str, String)> {
    let mut sev: Vec<u8> = sevs.to_vec();
    sev.sort_unstable();
    let mut form: Vec<(&'static str, String)> = vec![
        ("action", "list".into()),
        ("output_format", "XML".into()),
        ("status", "Active,New,Re-Opened".into()),
        (
            "severities",
            sev.iter().map(u8::to_string).collect::<Vec<_>>().join(","),
        ),
        ("show_igs", "0".into()),
    ];
    if vtype != super::engine::VulnType::Both {
        form.push(("include_vuln_type", vtype.as_str().into()));
    }
    form.extend([
        ("filter_superseded_qids", "1".into()),
        ("arf_kernel_filter", "1".into()),
        ("show_tags", "1".into()),
        ("show_results", "1".into()),
        ("show_qds", "1".into()),
        ("show_qds_factors", "1".into()),
        ("show_reopened_info", "1".into()),
        ("show_asset_id", "1".into()),
        ("truncation_limit", limit.to_string()),
    ]);
    crate::hosts::apply_tags(&mut form, tags, tag_match);
    form
}

pub fn host_list_form(ids: &[String], limit: u32) -> Vec<(&'static str, String)> {
    vec![
        ("action", "list".into()),
        ("ids", ids.join(",")),
        ("show_trurisk", "1".into()),
        ("details", "Basic".into()),
        ("truncation_limit", limit.to_string()),
    ]
}

// ---------------------------------------------------------------- parsers

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DetHost {
    pub id: String,
    pub asset_id: String,
    pub ip: String,
    pub tracking: String,
    pub os: String,
    pub dns: String,
    pub netbios: String,
    pub tags: Vec<String>,
    pub detections: Vec<Finding>,
}

#[derive(Debug, PartialEq)]
pub enum Page<T> {
    Items { items: Vec<T>, next: Option<String> },
    ApiError { code: String, text: String },
}

fn doc_opts<'a>() -> roxmltree::ParsingOptions<'a> {
    roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    }
}

fn simple_return(root: roxmltree::Node) -> Option<(String, String)> {
    if root.tag_name().name() != "SIMPLE_RETURN" {
        return None;
    }
    let resp = root
        .children()
        .find(|c| c.has_tag_name("RESPONSE"))
        .unwrap_or(root);
    Some((child_text(resp, "CODE"), child_text(resp, "TEXT")))
}

fn next_url(resp: roxmltree::Node) -> Option<String> {
    resp.children()
        .find(|c| c.has_tag_name("WARNING"))
        .map(|w| child_text(w, "URL"))
}

/// Parse a Host List Detection page with the extra runbook fields.
pub fn parse_detection(xml: &str) -> Result<Page<DetHost>, String> {
    let doc = roxmltree::Document::parse_with_options(xml, doc_opts())
        .map_err(|e| format!("could not parse the API response as XML: {e}"))?;
    let root = doc.root_element();
    if let Some((code, text)) = simple_return(root) {
        return Ok(Page::ApiError { code, text });
    }
    if root.tag_name().name() != "HOST_LIST_VM_DETECTION_OUTPUT" {
        return Err(format!(
            "unexpected response (root element '{}')",
            root.tag_name().name()
        ));
    }
    let resp = root
        .children()
        .find(|c| c.has_tag_name("RESPONSE"))
        .unwrap_or(root);
    let items = resp
        .children()
        .filter(|c| c.has_tag_name("HOST_LIST"))
        .flat_map(|l| l.children().filter(|c| c.has_tag_name("HOST")))
        .map(|h| {
            let tags: Vec<String> = h
                .children()
                .filter(|c| c.has_tag_name("TAGS"))
                .flat_map(|t| t.children().filter(|c| c.has_tag_name("TAG")))
                .map(|t| child_text(t, "NAME"))
                .filter(|n| !n.is_empty())
                .collect();
            let mut host = DetHost {
                id: child_text(h, "ID"),
                asset_id: child_text(h, "ASSET_ID"),
                ip: child_text(h, "IP"),
                tracking: child_text(h, "TRACKING_METHOD"),
                os: child_text(h, "OS"),
                dns: child_text(h, "DNS"),
                netbios: child_text(h, "NETBIOS"),
                tags,
                detections: Vec::new(),
            };
            host.detections = h
                .children()
                .filter(|c| c.has_tag_name("DETECTION_LIST"))
                .flat_map(|l| l.children().filter(|c| c.has_tag_name("DETECTION")))
                .map(|d| {
                    let qds = d.children().find(|c| c.has_tag_name("QDS"));
                    Finding {
                        host_id: host.id.clone(),
                        ip: host.ip.clone(),
                        dns: host.dns.clone(),
                        netbios: host.netbios.clone(),
                        os: host.os.clone(),
                        tracking: host.tracking.clone(),
                        tags: host.tags.clone(),
                        qid: child_text(d, "QID").parse().unwrap_or(0),
                        vuln_status: child_text(d, "STATUS"),
                        vtype: child_text(d, "TYPE").to_ascii_lowercase(),
                        severity: child_text(d, "SEVERITY").parse().unwrap_or(0),
                        port: child_text(d, "PORT"),
                        protocol: child_text(d, "PROTOCOL"),
                        fqdn: child_text(d, "FQDN"),
                        ssl: child_text(d, "SSL"),
                        first_detected: child_text(d, "FIRST_FOUND_DATETIME"),
                        last_detected: child_text(d, "LAST_FOUND_DATETIME"),
                        times_detected: child_text(d, "TIMES_FOUND"),
                        last_fixed: child_text(d, "LAST_FIXED_DATETIME"),
                        results: child_text(d, "RESULTS"),
                        running_kernel: match child_text(d, "AFFECT_RUNNING_KERNEL").as_str() {
                            "1" => Some(true),
                            "0" => Some(false),
                            _ => None,
                        },
                        qds: qds
                            .and_then(|q| q.text())
                            .map(|t| t.trim().to_string())
                            .unwrap_or_default(),
                        qds_factors: d
                            .children()
                            .filter(|c| c.has_tag_name("QDS_FACTORS"))
                            .flat_map(|l| l.children().filter(|c| c.has_tag_name("QDS_FACTOR")))
                            .map(|q| {
                                (
                                    q.attribute("name").unwrap_or("").to_string(),
                                    q.text().unwrap_or("").trim().to_string(),
                                )
                            })
                            .collect(),
                        ..Default::default()
                    }
                })
                .collect();
            host
        })
        .collect();
    Ok(Page::Items {
        items,
        next: next_url(resp),
    })
}

/// Knowledge Base fields the runbook needs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KbInfo {
    pub title: String,
    pub category: String,
    pub solution: String,
    pub threat: String,
    pub pci: String,
    pub cves: Vec<String>,
    pub vendor_refs: Vec<String>,
    pub bugtraq: Vec<String>,
    pub cvss: String,
    pub cvss3: String,
    pub exploits: usize,
}

fn list_ids(v: roxmltree::Node, list: &str, item: &str) -> Vec<String> {
    v.children()
        .filter(|c| c.has_tag_name(list))
        .flat_map(|l| l.children().filter(|c| c.has_tag_name(item)))
        .map(|c| child_text(c, "ID"))
        .filter(|s| !s.is_empty())
        .collect()
}

fn base_temporal(v: roxmltree::Node, name: &str) -> String {
    v.children()
        .find(|c| c.has_tag_name(name))
        .map(|c| {
            let b = child_text(c, "BASE");
            let t = child_text(c, "TEMPORAL");
            match (b.is_empty(), t.is_empty()) {
                (false, false) => format!("{b} / {t}"),
                (false, true) => b,
                _ => t,
            }
        })
        .unwrap_or_default()
}

pub fn parse_kb(xml: &str) -> Result<HashMap<u64, KbInfo>, String> {
    let doc = roxmltree::Document::parse_with_options(xml, doc_opts())
        .map_err(|e| format!("could not parse the API response as XML: {e}"))?;
    let root = doc.root_element();
    if let Some((code, text)) = simple_return(root) {
        return Err(format!("Qualys API error {code}: {text}"));
    }
    if !root.tag_name().name().ends_with("VULN_LIST_OUTPUT") {
        return Err(format!(
            "unexpected response (root element '{}')",
            root.tag_name().name()
        ));
    }
    let mut out = HashMap::new();
    for v in root
        .descendants()
        .filter(|n| n.has_tag_name("VULN"))
        .filter(|n| {
            n.parent_element()
                .is_some_and(|p| p.has_tag_name("VULN_LIST"))
        })
    {
        let Ok(qid) = child_text(v, "QID").parse::<u64>() else {
            continue;
        };
        let exploits = v.descendants().filter(|n| n.has_tag_name("EXPLT")).count();
        out.insert(
            qid,
            KbInfo {
                title: child_text(v, "TITLE"),
                category: child_text(v, "CATEGORY"),
                solution: child_text(v, "SOLUTION"),
                threat: child_text(v, "DIAGNOSIS"),
                pci: child_text(v, "PCI_FLAG"),
                cves: list_ids(v, "CVE_LIST", "CVE"),
                vendor_refs: list_ids(v, "VENDOR_REFERENCE_LIST", "VENDOR_REFERENCE"),
                bugtraq: list_ids(v, "BUGTRAQ_LIST", "BUGTRAQ"),
                cvss: base_temporal(v, "CVSS"),
                cvss3: base_temporal(v, "CVSS_V3"),
                exploits,
            },
        );
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scores {
    pub id: String,
    pub ars: String,
    pub acs: String,
    pub trurisk: String,
}

pub fn parse_host_list(xml: &str) -> Result<Page<Scores>, String> {
    let doc = roxmltree::Document::parse_with_options(xml, doc_opts())
        .map_err(|e| format!("could not parse the API response as XML: {e}"))?;
    let root = doc.root_element();
    if let Some((code, text)) = simple_return(root) {
        return Ok(Page::ApiError { code, text });
    }
    if root.tag_name().name() != "HOST_LIST_OUTPUT" {
        return Err(format!(
            "unexpected response (root element '{}')",
            root.tag_name().name()
        ));
    }
    let resp = root
        .children()
        .find(|c| c.has_tag_name("RESPONSE"))
        .unwrap_or(root);
    let items = resp
        .children()
        .filter(|c| c.has_tag_name("HOST_LIST"))
        .flat_map(|l| l.children().filter(|c| c.has_tag_name("HOST")))
        .map(|h| Scores {
            id: child_text(h, "ID"),
            ars: child_text(h, "ASSET_RISK_SCORE"),
            acs: child_text(h, "ASSET_CRITICALITY_SCORE"),
            trurisk: child_text(h, "TRURISK_SCORE"),
        })
        .collect();
    Ok(Page::Items {
        items,
        next: next_url(resp),
    })
}

// ---------------------------------------------------------------- paging

/// Result of a paged pull.
#[derive(Debug, Default)]
pub struct Pulled<T> {
    pub items: Vec<T>,
    pub truncated: Option<String>,
    /// Detections dropped because they still came back with
    /// AFFECT_RUNNING_KERNEL=0 (see [super::exclude]).
    pub dropped_non_running: usize,
}

fn paginate<T>(
    c: &mut Client,
    path: &str,
    what: &str,
    base: &[(&'static str, String)],
    parse: fn(&str) -> Result<Page<T>, String>,
    id_of: fn(&T) -> &str,
) -> Result<Pulled<T>, String> {
    let mut id_min: Option<u64> = None;
    let mut items: Vec<T> = Vec::new();
    let mut truncated = None;
    for page in 1..=MAX_PAGES {
        let mut form = base.to_vec();
        if let Some(n) = id_min {
            form.push(("id_min", n.to_string()));
        }
        let form_ref: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = c.post_checked(path, &form_ref)?;
        if body.trim().is_empty() {
            break;
        }
        let (page_items, next) =
            match parse(&body).map_err(|e| crate::conntest::with_response_detail(e, 200, &body))? {
                Page::ApiError { code, text } => {
                    return Err(conntest::scrub_secret(
                        &format!("Qualys API error {code}: {text}"),
                        c.password,
                    ))
                }
                Page::Items { items, next } => (items, next),
            };
        let last_id = page_items.last().and_then(|h| id_of(h).parse::<u64>().ok());
        items.extend(page_items);
        (c.progress)(&format!(
            "{what}: page {page}, {} hosts so far",
            items.len()
        ));
        let Some(next) = next else {
            break;
        };
        if items.len() >= MAX_HOSTS {
            truncated = Some(format!("host cap of {MAX_HOSTS} reached"));
            break;
        }
        let from_url = if next.is_empty() {
            None
        } else {
            check_next_url(&next, &c.settings.url)?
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
    items.truncate(MAX_HOSTS);
    Ok(Pulled {
        items,
        truncated,
        dropped_non_running: 0,
    })
}

/// Detections for a tag selection, enriched from the Knowledge Base and,
/// with `scores`, from Host List.
pub fn pull(
    c: &mut Client,
    tags: &[String],
    tag_match: &str,
    opts: &super::engine::Opts,
    limit: u32,
    scores: bool,
) -> Result<Pulled<Finding>, String> {
    let form = detection_form(tags, tag_match, &opts.sevs, opts.vtype, limit);
    let hosts = paginate(
        c,
        conntest::DETECTION_PATH,
        "Host List Detection",
        &form,
        parse_detection,
        |h: &DetHost| h.id.as_str(),
    )?;
    let all: Vec<Finding> = hosts
        .items
        .iter()
        .flat_map(|h| h.detections.iter().cloned())
        .collect();
    // Second guard behind arf_kernel_filter=1, before the KB lookup.
    let (mut findings, dropped_non_running) = super::exclude::drop_non_running(all);
    let mut qids: Vec<u64> = findings.iter().map(|f| f.qid).filter(|q| *q > 0).collect();
    qids.sort_unstable();
    qids.dedup();
    let mut kbmap: HashMap<u64, KbInfo> = HashMap::new();
    for (i, chunk) in qids.chunks(kb::MAX_QIDS).enumerate() {
        let ids = chunk
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let form = [
            ("action", "list"),
            ("details", "All"),
            ("ids", ids.as_str()),
        ];
        let body = c.post_checked(conntest::KB_PATH, &form)?;
        kbmap.extend(parse_kb(&body)?);
        (c.progress)(&format!(
            "KnowledgeBase: batch {}, {} of {} QIDs",
            i + 1,
            kbmap.len(),
            qids.len()
        ));
    }
    for f in &mut findings {
        if let Some(k) = kbmap.get(&f.qid) {
            f.title = k.title.clone();
            f.category = k.category.clone();
            f.solution = k.solution.clone();
            f.threat = k.threat.clone();
            f.pci = k.pci.clone();
            f.cves = k.cves.clone();
            f.vendor_refs = k.vendor_refs.clone();
            f.bugtraq = k.bugtraq.clone();
            f.cvss = k.cvss.clone();
            f.cvss3 = k.cvss3.clone();
        }
    }
    let mut truncated = hosts.truncated;
    if scores && !hosts.items.is_empty() {
        let ids: Vec<String> = hosts.items.iter().map(|h| h.id.clone()).collect();
        let mut by_id: HashMap<String, Scores> = HashMap::new();
        for chunk in ids.chunks(500) {
            let got = paginate(
                c,
                HOST_LIST_PATH,
                "Host List (scores)",
                &host_list_form(chunk, limit),
                parse_host_list,
                |s: &Scores| s.id.as_str(),
            )?;
            if truncated.is_none() {
                truncated = got.truncated;
            }
            by_id.extend(got.items.into_iter().map(|s| (s.id.clone(), s)));
        }
        for f in &mut findings {
            if let Some(s) = by_id.get(&f.host_id) {
                f.ars = s.ars.clone();
                f.acs = s.acs.clone();
                f.trurisk = s.trurisk.clone();
            }
        }
    }
    Ok(Pulled {
        items: findings,
        truncated,
        dropped_non_running,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::runbook::engine::{Opts, VulnType};
    use std::cell::RefCell;

    type SentForm = (String, Vec<(String, String)>);

    pub const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
    pub const PAGE1: &str = include_str!("../testdata/runbook_detection_page1_synthetic.xml");
    pub const PAGE2: &str = include_str!("../testdata/runbook_detection_page2_synthetic.xml");
    pub const KB: &str = include_str!("../testdata/runbook_kb_synthetic.xml");
    pub const HOSTLIST: &str = include_str!("../testdata/runbook_hostlist_synthetic.xml");

    pub fn settings(url: &str) -> Settings {
        Settings {
            profile: "default".into(),
            url: url.into(),
            username: Some("alice".into()),
            timeout_secs: 5,
            verify_tls: true,
            proxy: None,
        }
    }

    fn ok(body: &str) -> Reply {
        Reply {
            status: 200,
            body: body.into(),
            rate: RateHeaders::default(),
        }
    }

    /// Fixture server: detection pages by id_min, KB, host list.
    pub fn fixture_post(
        path: &str,
        _: &Settings,
        _: &str,
        _: &str,
        f: &[(&str, &str)],
    ) -> Result<Reply, TestError> {
        Ok(match path {
            p if p == conntest::DETECTION_PATH => {
                if f.iter().any(|(k, _)| *k == "id_min") {
                    ok(PAGE2)
                } else {
                    ok(PAGE1)
                }
            }
            p if p == conntest::KB_PATH => ok(KB),
            _ => ok(HOSTLIST),
        })
    }

    #[test]
    fn detection_form_is_exact() {
        let form = detection_form(
            &["SITE-A".into()],
            "any",
            &[5, 4, 3],
            VulnType::Confirmed,
            1000,
        );
        let s: Vec<String> = form.iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(
            s.join("&"),
            "action=list&output_format=XML&status=Active,New,Re-Opened&severities=3,4,5&show_igs=0&include_vuln_type=confirmed&filter_superseded_qids=1&arf_kernel_filter=1&show_tags=1&show_results=1&show_qds=1&show_qds_factors=1&show_reopened_info=1&show_asset_id=1&truncation_limit=1000&use_tags=1&tag_set_by=name&tag_include_selector=any&tag_set_include=SITE-A"
        );
        let form = detection_form(
            &["Web-Tier".into(), "SITE-B".into()],
            "all",
            &[5],
            VulnType::Both,
            50,
        );
        assert!(!form.iter().any(|(k, _)| *k == "include_vuln_type"));
        assert!(form.contains(&("severities", "5".into())));
        assert!(form.contains(&("tag_include_selector", "all".into())));
        assert!(form.contains(&("tag_set_include", "Web-Tier,SITE-B".into())));
        assert!(form.contains(&("arf_kernel_filter", "1".into())));
        assert!(form.contains(&("filter_superseded_qids", "1".into())));
        assert_eq!(
            host_list_form(&["1".into(), "2".into()], 1000),
            vec![
                ("action", "list".into()),
                ("ids", "1,2".into()),
                ("show_trurisk", "1".into()),
                ("details", "Basic".into()),
                ("truncation_limit", "1000".into()),
            ]
        );
    }

    #[test]
    fn parsers_read_the_extra_fields() {
        let Page::Items { items, next } = parse_detection(PAGE1).unwrap() else {
            panic!()
        };
        assert!(next.unwrap().contains("id_min="));
        let h = &items[0];
        assert_eq!(h.dns, "host01.example.test");
        assert!(h.tags.contains(&"SITE-A".to_string()));
        assert!(!h.asset_id.is_empty());
        let d = h.detections.iter().find(|d| d.qid == 900002).unwrap();
        assert!(d.results.contains("Example Runtime 6.0.1"));
        assert!(!d.qds.is_empty());
        let kb = parse_kb(KB).unwrap();
        let k = &kb[&900001];
        assert!(!k.cves.is_empty());
        assert!(!k.vendor_refs.is_empty());
        assert!(!k.cvss3.is_empty());
        let Page::Items { items, .. } = parse_host_list(HOSTLIST).unwrap() else {
            panic!()
        };
        assert!(items
            .iter()
            .all(|s| !s.trurisk.is_empty() && !s.ars.is_empty() && !s.acs.is_empty()));
    }

    #[test]
    fn pull_pages_with_id_min_and_enriches() {
        let sent: RefCell<Vec<SentForm>> = RefCell::new(Vec::new());
        let post = |p: &str, s: &Settings, u: &str, pw: &str, f: &[(&str, &str)]| {
            sent.borrow_mut().push((
                p.to_string(),
                f.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ));
            fixture_post(p, s, u, pw, f)
        };
        let sleep = |_: Duration| panic!("no sleep expected");
        let st = settings("https://qualysapi.example.test");
        let mut lines = Vec::new();
        let mut progress = |l: &str| lines.push(l.to_string());
        let mut c = Client {
            post: &post,
            sleep: &sleep,
            settings: &st,
            username: "alice",
            password: PW,
            verbose: false,
            progress: &mut progress,
        };
        let got = pull(
            &mut c,
            &["Web-Tier".into()],
            "any",
            &Opts::default(),
            1000,
            true,
        )
        .unwrap();
        assert!(got.truncated.is_none());
        let sent = sent.into_inner();
        let paths: Vec<&str> = sent.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                conntest::DETECTION_PATH,
                conntest::DETECTION_PATH,
                conntest::KB_PATH,
                HOST_LIST_PATH
            ]
        );
        assert!(sent[1].1.iter().any(|(k, v)| k == "id_min" && v == "1005"));
        assert!(got.items.iter().all(|f| !f.title.is_empty()));
        assert!(got.items.iter().all(|f| !f.trurisk.is_empty()));
        assert!(lines.iter().any(|l| l.contains("page 2")));
    }

    #[test]
    fn rate_limit_waits_then_retries_once() {
        let calls = RefCell::new(0);
        let waits: RefCell<Vec<u64>> = RefCell::new(Vec::new());
        let post = |p: &str, s: &Settings, u: &str, pw: &str, f: &[(&str, &str)]| {
            *calls.borrow_mut() += 1;
            if *calls.borrow() == 1 {
                return Ok(Reply {
                    status: 429,
                    body: String::new(),
                    rate: RateHeaders {
                        to_wait_sec: Some(7),
                        remaining: Some("0".into()),
                        concurrency_running: Some("2".into()),
                    },
                });
            }
            fixture_post(p, s, u, pw, f)
        };
        let sleep = |d: Duration| waits.borrow_mut().push(d.as_secs());
        let st = settings("https://qualysapi.example.test");
        let mut progress = |_: &str| {};
        let mut c = Client {
            post: &post,
            sleep: &sleep,
            settings: &st,
            username: "alice",
            password: PW,
            verbose: true,
            progress: &mut progress,
        };
        let body = c
            .post_checked(conntest::KB_PATH, &[("action", "list")])
            .unwrap();
        assert!(body.contains("VULN_LIST"));
        assert_eq!(*waits.borrow(), vec![7]);
        assert_eq!(*calls.borrow(), 2);
    }

    #[test]
    fn rate_limit_twice_fails_with_the_existing_message_and_caps_the_wait() {
        let waits: RefCell<Vec<u64>> = RefCell::new(Vec::new());
        let post = |_: &str, _: &Settings, _: &str, _: &str, _: &[(&str, &str)]| {
            Ok(Reply {
                status: 429,
                body: String::new(),
                rate: RateHeaders {
                    to_wait_sec: Some(9999),
                    ..Default::default()
                },
            })
        };
        let sleep = |d: Duration| waits.borrow_mut().push(d.as_secs());
        let st = settings("https://qualysapi.example.test");
        let mut progress = |_: &str| {};
        let mut c = Client {
            post: &post,
            sleep: &sleep,
            settings: &st,
            username: "alice",
            password: PW,
            verbose: false,
            progress: &mut progress,
        };
        let e = c
            .post_checked(conntest::KB_PATH, &[("action", "list")])
            .unwrap_err();
        assert!(e.contains("429"), "{e}");
        assert_eq!(*waits.borrow(), vec![MAX_WAIT_SECS]);
        assert_eq!(wait_secs(&RateHeaders::default()), 30);
    }

    #[test]
    fn next_url_on_another_host_is_refused() {
        let page = PAGE1.replace(
            "https://qualysapi.example.test",
            "https://elsewhere.example.test",
        );
        let post = move |p: &str, _: &Settings, _: &str, _: &str, _: &[(&str, &str)]| {
            Ok(if p == conntest::DETECTION_PATH {
                ok(&page)
            } else {
                ok(KB)
            })
        };
        let sleep = |_: Duration| {};
        let st = settings("https://qualysapi.example.test");
        let mut progress = |_: &str| {};
        let mut c = Client {
            post: &post,
            sleep: &sleep,
            settings: &st,
            username: "alice",
            password: PW,
            verbose: false,
            progress: &mut progress,
        };
        let e = pull(
            &mut c,
            &["Web-Tier".into()],
            "any",
            &Opts::default(),
            1000,
            false,
        )
        .unwrap_err();
        assert!(e.contains("refusing"), "{e}");
    }

    #[test]
    fn rate_headers_are_read_from_a_real_response() {
        let (base, _rx) = conntest::mock::serve_headers(vec![(
            429,
            vec![
                ("X-RateLimit-ToWait-Sec".into(), "3".into()),
                ("X-RateLimit-Remaining".into(), "0".into()),
                ("X-Concurrency-Limit-Running".into(), "1".into()),
            ],
            String::new(),
        )]);
        let st = settings(&base);
        let r = live_poster(conntest::KB_PATH, &st, "alice", PW, &[("action", "list")]).unwrap();
        assert_eq!(r.status, 429);
        assert_eq!(r.rate.to_wait_sec, Some(3));
        assert_eq!(r.rate.remaining.as_deref(), Some("0"));
        assert_eq!(r.rate.concurrency_running.as_deref(), Some("1"));
    }
}
