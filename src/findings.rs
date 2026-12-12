//! `qualys findings`: open vulnerability findings for a host or asset tag.
//!
//! By default this lists every open detection (all severities). Pass
//! `--patchable` to keep only KnowledgeBase records with PATCHABLE 1, or
//! `--sev` to narrow severities. The GUI host lookup defaults to severity
//! 3 to 5 and does not apply the patchable filter.
//!
//! This is a list, not a deployment. It does not call the Qualys Patch
//! Management (PM / TruRisk Eliminate) gateway. Neither Host List Detection
//! nor the KnowledgeBase exposes a reboot-required field, so this command
//! does not infer one from `SOLUTION` or any other text.
//!
//! 1. POST {url}/api/2.0/fo/asset/host/vm/detection/ with action=list,
//!    status=New,Active,Re-Opened, output_format=XML, and either ips (IPv4),
//!    ipv6 (IPv6, only when no tag is set), or the same tag parameters as
//!    `qualys hosts --tag`. Optional `severities` when `--sev` is set. A
//!    hostname is not a detection parameter. It is matched afterwards
//!    against DNS, DNS_DATA/HOSTNAME, DNS_DATA/FQDN and NetBIOS.
//! 2. POST {url}/api/2.0/fo/knowledge_base/vuln/ with action=list,
//!    details=All, ids=<QIDs from those detections>. With `--patchable`,
//!    also send is_patchable=1 and keep only PATCHABLE 1. QIDs are sent in
//!    batches of [`kb::MAX_QIDS`].
//!
//! `is_patchable` is documented on the current Qualys KnowledgeBase Download
//! API. Host List Detection host filters (`ips`, `ipv6`, `severities`) are
//! documented on the current Host List Detection API. Tests use SYNTHETIC
//! fixtures only.

use crate::config::Settings;
use crate::conntest::scrub_secret;
use crate::hosts::{self, Detection, Host};
use crate::jsonout;
use crate::kb::{self, Ctx, Vuln};
use crate::trend;
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const OPEN_STATUS: &str = hosts::DEFAULT_STATUS;

/// Severities the GUI uses when looking up a host or tag findings list.
pub const GUI_DEFAULT_SEV: &[u8] = &[5, 4, 3];

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    /// One IP address or hostname. Empty means no host filter.
    pub host: Option<String>,
    pub tags: Vec<String>,
    /// `any` or `all` when `tags` is non-empty.
    pub tag_match: Option<String>,
    /// Severities 1 to 5, comma separated. None means every severity.
    pub sev: Option<String>,
    /// Keep only KnowledgeBase records with PATCHABLE 1.
    pub patchable: bool,
    pub limit: Option<u32>,
    pub verbose: bool,
    pub json: bool,
    pub output: Option<PathBuf>,
}

/// A single host the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostFilter {
    Ip { raw: String, addr: IpAddr },
    Name(String),
}

impl HostFilter {
    pub fn label(&self) -> &str {
        match self {
            HostFilter::Ip { raw, .. } => raw,
            HostFilter::Name(name) => name,
        }
    }

    fn is_ipv6(&self) -> bool {
        matches!(
            self,
            HostFilter::Ip {
                addr: IpAddr::V6(_),
                ..
            }
        )
    }
}

/// Validated filters. No network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub host: Option<HostFilter>,
    pub tags: Vec<String>,
    pub tag_match: String,
    /// Highest first when set. None means every severity.
    pub severities: Option<Vec<u8>>,
    pub patchable: bool,
    pub limit: u32,
}

/// Parse `--sev` for findings. None means no severity filter.
pub fn parse_sev_filter(s: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    match s {
        None => Ok(None),
        Some(raw) => Ok(Some(trend::parse_sev(Some(raw))?)),
    }
}

pub fn parse_host(raw: &str) -> Result<HostFilter, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty --host: give an IP address or a hostname".into());
    }
    if s.contains([',', ' ', '\t']) || s.chars().any(|c| c.is_control()) {
        return Err(format!(
            "invalid host '{s}': give one IP address or one hostname"
        ));
    }
    if let Ok(addr) = s.parse::<IpAddr>() {
        return Ok(HostFilter::Ip {
            raw: s.to_string(),
            addr,
        });
    }
    if valid_hostname(s) {
        return Ok(HostFilter::Name(s.to_string()));
    }
    Err(format!(
        "invalid host '{s}': use an IPv4 address, an IPv6 address, or a hostname"
    ))
}

fn valid_hostname(s: &str) -> bool {
    if s.len() > 253 || s.starts_with(['.', '-']) || s.ends_with(['.', '-']) || s.contains("..") {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

pub fn prepare(args: &Args) -> Result<Prepared, String> {
    if args.tags.is_empty() && args.tag_match.is_some() {
        return Err("--tag-match needs at least one --tag".into());
    }
    let host = args.host.as_deref().map(parse_host).transpose()?;
    let tags = if args.tags.is_empty() {
        Vec::new()
    } else {
        hosts::parse_tag_names(&args.tags)?
    };
    if host.is_none() && tags.is_empty() {
        return Err(
            "one of --host/--ip <HOST> or --tag <NAME[,NAME...]> is required".into(),
        );
    }
    let tag_match = if tags.is_empty() {
        "any".into()
    } else {
        hosts::parse_tag_match(args.tag_match.as_deref())?
    };
    let limit = hosts::parse_limit(args.limit)?;
    let severities = parse_sev_filter(args.sev.as_deref())?;
    Ok(Prepared {
        host,
        tags,
        tag_match,
        severities,
        patchable: args.patchable,
        limit,
    })
}

/// Case-insensitive match of a DNS name, FQDN, short hostname or NetBIOS.
pub fn name_hit(candidate: &str, query: &str) -> bool {
    let c = candidate.trim().to_ascii_lowercase();
    let q = query.trim().to_ascii_lowercase();
    if c.is_empty() || q.is_empty() {
        return false;
    }
    if c == q {
        return true;
    }
    // "web01" matches "web01.example.invalid". A query that already has a
    // dot must match the whole name.
    if !q.contains('.') {
        if let Some((short, _)) = c.split_once('.') {
            if short == q {
                return true;
            }
        }
    }
    false
}

fn ip_eq(candidate: &str, want: IpAddr) -> bool {
    candidate
        .trim()
        .parse::<IpAddr>()
        .is_ok_and(|got| got == want)
}

pub fn host_matches(h: &Host, filter: &HostFilter) -> bool {
    match filter {
        HostFilter::Ip { addr, .. } => ip_eq(&h.ip, *addr),
        HostFilter::Name(name) => [
            h.dns.as_str(),
            h.fqdn.as_str(),
            h.hostname.as_str(),
            h.netbios.as_str(),
        ]
        .into_iter()
        .any(|n| name_hit(n, name)),
    }
}

fn is_open(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "new" | "active" | "re-opened"
    )
}

pub fn display_name(h: &Host) -> String {
    let n = hosts::name_of(h);
    if !n.is_empty() {
        return n.to_string();
    }
    if !h.fqdn.is_empty() {
        return h.fqdn.clone();
    }
    if !h.hostname.is_empty() {
        return h.hostname.clone();
    }
    h.ip.clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub qid: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub status: String,
    pub cves: Vec<kb::Cve>,
    pub solution: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFindings {
    pub id: String,
    pub ip: String,
    pub dns: String,
    pub netbios: String,
    pub hostname: String,
    pub fqdn: String,
    pub name: String,
    pub os: String,
    pub findings: Vec<Finding>,
}

/// One row of the screen table and of the GUI export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatRow {
    pub host_name: String,
    pub host_ip: String,
    pub host_id: String,
    pub finding: Finding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub host: Option<String>,
    pub tags: Vec<String>,
    pub tag_match: Option<String>,
    pub status: String,
    /// Empty when every severity was requested.
    pub severities: Vec<u8>,
    pub patchable: bool,
    pub truncated: Option<String>,
    pub note: Option<String>,
    pub hosts: Vec<HostFindings>,
}

impl Report {
    pub fn rows(&self) -> Vec<FlatRow> {
        self.hosts
            .iter()
            .flat_map(|h| {
                h.findings.iter().map(|f| FlatRow {
                    host_name: h.name.clone(),
                    host_ip: h.ip.clone(),
                    host_id: h.id.clone(),
                    finding: f.clone(),
                })
            })
            .collect()
    }

    pub fn finding_count(&self) -> usize {
        self.hosts.iter().map(|h| h.findings.len()).sum()
    }
}

fn detection_form(prepared: &Prepared) -> Vec<(&'static str, String)> {
    let mut form = hosts::detection_form(&[], OPEN_STATUS, prepared.limit);
    if let Some(sevs) = &prepared.severities {
        form.insert(
            0,
            (
                "severities",
                sevs.iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        );
    }
    match &prepared.host {
        Some(HostFilter::Ip {
            addr: IpAddr::V4(v4),
            ..
        }) => form.push(("ips", v4.to_string())),
        // The detection API rejects other target filters when ipv6 is set,
        // so a tag search is filtered locally instead.
        Some(HostFilter::Ip {
            addr: IpAddr::V6(v6),
            ..
        }) if prepared.tags.is_empty() => form.push(("ipv6", v6.to_string())),
        _ => {}
    }
    if !prepared.tags.is_empty() {
        hosts::apply_tags(&mut form, &prepared.tags, &prepared.tag_match);
    }
    form
}

fn open_qids(hosts: &[Host]) -> Vec<u64> {
    let mut qids = Vec::new();
    for h in hosts {
        for d in &h.detections {
            if !is_open(&d.status) {
                continue;
            }
            if let Ok(n) = d.qid.parse::<u64>() {
                if n > 0 && !qids.contains(&n) {
                    qids.push(n);
                }
            }
        }
    }
    qids.sort_unstable();
    qids
}

/// KnowledgeBase records for the given QIDs. When `patchable` is true, send
/// `is_patchable=1` and keep only PATCHABLE 1. Empty batches are no records.
pub fn lookup_vulns(
    fetch: &kb::Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    qids: &[u64],
    patchable: bool,
) -> Result<Vec<Vuln>, String> {
    let mut all = Vec::new();
    for chunk in qids.chunks(kb::MAX_QIDS) {
        let ids = chunk
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let body = if patchable {
            let form = [
                ("action", "list"),
                ("details", "All"),
                ("ids", ids.as_str()),
                ("is_patchable", "1"),
            ];
            kb::post_checked(fetch, settings, username, password, &form)?
        } else {
            let form = [("action", "list"), ("details", "All"), ("ids", ids.as_str())];
            kb::post_checked(fetch, settings, username, password, &form)?
        };
        if body.trim().is_empty() {
            continue;
        }
        let vulns = kb::parse_vulns(&body, password)?;
        if patchable {
            all.extend(vulns.into_iter().filter(|v| v.patchable.trim() == "1"));
        } else {
            all.extend(vulns);
        }
    }
    Ok(all)
}

fn severity_of(v: &Vuln, d: &Detection) -> String {
    if !v.severity.trim().is_empty() {
        v.severity.trim().to_string()
    } else {
        d.severity.trim().to_string()
    }
}

fn severity_allowed(sev: &str, filter: Option<&[u8]>) -> bool {
    let Some(want) = filter else {
        return true;
    };
    let Ok(n) = sev.trim().parse::<u8>() else {
        return false;
    };
    want.contains(&n)
}

/// Join open detections to KnowledgeBase records. Host order and detection
/// order are kept. A QID is listed once per host. `severities` None means
/// every level; otherwise only those levels (after KB/detection severity).
pub fn join(hosts: &[Host], vulns: &[Vuln], severities: Option<&[u8]>) -> Vec<HostFindings> {
    let by_qid: HashMap<&str, &Vuln> = vulns.iter().map(|v| (v.qid.as_str(), v)).collect();
    let mut out = Vec::new();
    for h in hosts {
        let mut seen = Vec::new();
        let mut findings = Vec::new();
        for d in &h.detections {
            if !is_open(&d.status) || seen.iter().any(|q: &String| q == &d.qid) {
                continue;
            }
            let Some(v) = by_qid.get(d.qid.as_str()) else {
                continue;
            };
            let severity = severity_of(v, d);
            if !severity_allowed(&severity, severities) {
                continue;
            }
            seen.push(d.qid.clone());
            findings.push(Finding {
                qid: d.qid.clone(),
                title: kb::plain_text(&v.title),
                description: kb::plain_text(&v.diagnosis),
                severity,
                status: d.status.clone(),
                cves: v.cves.clone(),
                solution: kb::plain_text(&v.solution),
            });
        }
        if findings.is_empty() {
            continue;
        }
        out.push(HostFindings {
            id: h.id.clone(),
            ip: h.ip.clone(),
            dns: h.dns.clone(),
            netbios: h.netbios.clone(),
            hostname: h.hostname.clone(),
            fqdn: h.fqdn.clone(),
            name: display_name(h),
            os: h.os.clone(),
            findings,
        });
    }
    out
}

fn findings_label(patchable: bool) -> &'static str {
    if patchable {
        "open patchable finding"
    } else {
        "open finding"
    }
}

fn target_phrase(prepared: &Prepared) -> String {
    match (&prepared.host, prepared.tags.is_empty()) {
        (Some(h), true) => format!("host {}", h.label()),
        (None, false) => format!("tag {} ({})", prepared.tags.join(","), prepared.tag_match),
        (Some(h), false) => format!(
            "host {} with tag {} ({})",
            h.label(),
            prepared.tags.join(","),
            prepared.tag_match
        ),
        (None, true) => "the request".into(),
    }
}

pub fn fetch_report(
    det_fetch: &kb::Fetcher,
    kb_fetch: &kb::Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    prepared: &Prepared,
) -> Result<Report, String> {
    let form = detection_form(prepared);
    let hosts::Collected {
        hosts,
        truncated,
        empty,
        ..
    } = hosts::collect(det_fetch, settings, username, password, &form, None)?;
    let host_label = prepared
        .host
        .as_ref()
        .map(HostFilter::label)
        .map(str::to_string);
    let tag_match = if prepared.tags.is_empty() {
        None
    } else {
        Some(prepared.tag_match.clone())
    };
    let base = Report {
        host: host_label,
        tags: prepared.tags.clone(),
        tag_match,
        status: OPEN_STATUS.into(),
        severities: prepared.severities.clone().unwrap_or_default(),
        patchable: prepared.patchable,
        truncated,
        note: None,
        hosts: Vec::new(),
    };
    if empty {
        return Ok(Report {
            note: Some(
                "No detections returned: the API answered with an empty body (HTTP 200 or 204)."
                    .into(),
            ),
            ..base
        });
    }
    let matched: Vec<Host> = match &prepared.host {
        Some(filter) => hosts
            .into_iter()
            .filter(|h| host_matches(h, filter))
            .collect(),
        None => hosts,
    };
    if matched.is_empty() {
        let note = match &prepared.host {
            Some(h) if base.truncated.is_some() && !h.is_ipv6() => format!(
                "No host matched {}. The detection list was truncated, so the host may be past the cap. Narrow with --tag.",
                h.label()
            ),
            Some(h) => format!("No host matched {}.", h.label()),
            None => format!(
                "No hosts found for tag {} ({}).",
                prepared.tags.join(","),
                prepared.tag_match
            ),
        };
        return Ok(Report {
            note: Some(note),
            ..base
        });
    }
    let qids = open_qids(&matched);
    let vulns = lookup_vulns(
        kb_fetch,
        settings,
        username,
        password,
        &qids,
        prepared.patchable,
    )?;
    let joined = join(
        &matched,
        &vulns,
        prepared.severities.as_deref(),
    );
    if joined.is_empty() {
        let kind = if prepared.patchable {
            "open patchable findings"
        } else {
            "open findings"
        };
        return Ok(Report {
            note: Some(format!("No {kind} for {}.", target_phrase(prepared))),
            ..base
        });
    }
    Ok(Report {
        hosts: joined,
        ..base
    })
}

fn cve_list(cves: &[kb::Cve]) -> String {
    cves.iter()
        .map(|c| c.id.as_str())
        .filter(|id| !id.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

fn severity_text(sev: &str) -> String {
    let name = kb::severity_name(sev);
    if name.is_empty() {
        sev.to_string()
    } else {
        format!("{sev} {name}")
    }
}

pub fn render(report: &Report) -> String {
    let mut s = String::new();
    if report.hosts.is_empty() {
        if let Some(note) = &report.note {
            s.push_str(note);
            s.push('\n');
        }
        if let Some(t) = &report.truncated {
            s.push_str(&format!(
                "TRUNCATED: {t}; more hosts exist. Narrow with --tag or --host.\n"
            ));
        }
        return s;
    }
    for (i, h) in report.hosts.iter().enumerate() {
        if i > 0 {
            s.push('\n');
        }
        let line = |s: &mut String, k: &str, v: &str| s.push_str(&format!("{k:<15}{v}\n"));
        line(&mut s, "Host:", &h.name);
        line(&mut s, "IP:", &h.ip);
        line(&mut s, "OS:", &h.os);
        line(&mut s, "Host ID:", &h.id);
        for f in &h.findings {
            s.push('\n');
            line(&mut s, "QID:", &f.qid);
            line(&mut s, "Title:", &f.title);
            line(&mut s, "Severity:", &severity_text(&f.severity));
            line(&mut s, "Status:", &f.status);
            line(&mut s, "CVEs:", &cve_list(&f.cves));
            line(&mut s, "Description:", &f.description);
            line(&mut s, "Solution:", &f.solution);
        }
    }
    s.push('\n');
    let label = findings_label(report.patchable);
    let n = report.finding_count();
    let plural = if n == 1 { "" } else { "s" };
    s.push_str(&format!(
        "{} host(s), {} {label}{plural}.\n",
        report.hosts.len(),
        n
    ));
    if let Some(t) = &report.truncated {
        s.push_str(&format!(
            "TRUNCATED: {t}; more hosts exist. Narrow with --tag or --host.\n"
        ));
    }
    s
}

#[derive(Serialize)]
struct CveJson<'a> {
    id: &'a str,
    url: &'a str,
}

#[derive(Serialize)]
struct FindingJson<'a> {
    qid: &'a str,
    title: &'a str,
    description: &'a str,
    severity: &'a str,
    severity_label: &'static str,
    status: &'a str,
    cves: Vec<CveJson<'a>>,
    solution: &'a str,
}

#[derive(Serialize)]
struct HostJson<'a> {
    id: &'a str,
    ip: &'a str,
    dns: &'a str,
    netbios: &'a str,
    hostname: &'a str,
    fqdn: &'a str,
    name: &'a str,
    os: &'a str,
    findings: Vec<FindingJson<'a>>,
}

#[derive(Serialize)]
struct ReportJson<'a> {
    host: Option<&'a str>,
    tags: &'a [String],
    tag_match: Option<&'a str>,
    status: &'a str,
    severities: &'a [u8],
    patchable: bool,
    truncated: Option<&'a str>,
    note: Option<&'a str>,
    hosts: Vec<HostJson<'a>>,
}

fn write_report_json(
    out: &mut dyn Write,
    path: Option<&Path>,
    report: &Report,
    password: &str,
) -> Result<(), String> {
    let doc = ReportJson {
        host: report.host.as_deref(),
        tags: &report.tags,
        tag_match: report.tag_match.as_deref(),
        status: &report.status,
        severities: &report.severities,
        patchable: report.patchable,
        truncated: report.truncated.as_deref(),
        note: report.note.as_deref(),
        hosts: report
            .hosts
            .iter()
            .map(|h| HostJson {
                id: &h.id,
                ip: &h.ip,
                dns: &h.dns,
                netbios: &h.netbios,
                hostname: &h.hostname,
                fqdn: &h.fqdn,
                name: &h.name,
                os: &h.os,
                findings: h
                    .findings
                    .iter()
                    .map(|f| FindingJson {
                        qid: &f.qid,
                        title: &f.title,
                        description: &f.description,
                        severity: &f.severity,
                        severity_label: kb::severity_name(&f.severity),
                        status: &f.status,
                        cves: f
                            .cves
                            .iter()
                            .map(|c| CveJson {
                                id: &c.id,
                                url: &c.url,
                            })
                            .collect(),
                        solution: &f.solution,
                    })
                    .collect(),
            })
            .collect(),
    };
    jsonout::write_json_to(out, path, &doc, password)
}

pub fn run(args: &Args, ctx: &mut Ctx, kb_fetch: &kb::Fetcher) -> Result<(), String> {
    let prepared = prepare(args)?;
    let (settings, username, password) = kb::credentials(
        args.profile.as_deref(),
        &ctx.config_path,
        ctx.env,
        ctx.store,
    )?;
    crate::conntest::set_verbose(args.verbose);
    let report = fetch_report(
        ctx.fetch, kb_fetch, &settings, &username, &password, &prepared,
    )?;
    if args.json {
        return write_report_json(ctx.out, args.output.as_deref(), &report, &password);
    }
    let text = scrub_secret(&render(&report), &password);
    ctx.out
        .write_all(text.as_bytes())
        .map_err(|e| format!("output error: {e}"))?;
    Ok(())
}

pub fn export_stem(host: Option<&str>, tags: &[String]) -> String {
    let mut parts = Vec::new();
    if let Some(h) = host {
        parts.push(hosts::file_token(h));
    }
    if !tags.is_empty() {
        parts.push("tag".into());
        for t in tags {
            parts.push(hosts::file_token(t));
        }
    }
    if parts.is_empty() {
        "findings".into()
    } else {
        format!("findings-{}", parts.join("-"))
    }
}

pub fn export_named(
    dir: &Path,
    stem: &str,
    rows: &[FlatRow],
    ext: &str,
) -> Result<PathBuf, String> {
    let data = if ext == "json" {
        export_json(rows)
    } else {
        export_csv(rows)
    };
    hosts::write_fresh(dir, stem, ext, data.as_bytes())
}

fn export_csv(rows: &[FlatRow]) -> String {
    let mut out =
        "HOST,IP,HOST_ID,QID,TITLE,DESCRIPTION,SEVERITY,STATUS,CVES,SOLUTION\r\n".to_string();
    for r in rows {
        let cves = cve_list(&r.finding.cves);
        let cells = [
            r.host_name.as_str(),
            r.host_ip.as_str(),
            r.host_id.as_str(),
            r.finding.qid.as_str(),
            r.finding.title.as_str(),
            r.finding.description.as_str(),
            r.finding.severity.as_str(),
            r.finding.status.as_str(),
            cves.as_str(),
            r.finding.solution.as_str(),
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| hosts::csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

fn export_json(rows: &[FlatRow]) -> String {
    let value: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "HOST": r.host_name,
                "IP": r.host_ip,
                "HOST_ID": r.host_id,
                "QID": r.finding.qid,
                "TITLE": r.finding.title,
                "DESCRIPTION": r.finding.description,
                "SEVERITY": r.finding.severity,
                "STATUS": r.finding.status,
                "CVES": cve_list(&r.finding.cves),
                "SOLUTION": r.finding.solution,
            })
        })
        .collect();
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, ConfigFile, ProfileFile};
    use crate::conntest::{self, mock, TestError, DETECTION_PATH};
    use crate::kb::Fetcher;
    use crate::secrets::fake::MemStore;

    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
    const DET: &str = include_str!("testdata/findings_detection_synthetic.xml");
    const KB: &str = include_str!("testdata/kb_vuln_list_synthetic.xml");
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

    fn go(args: &Args, det: &Fetcher, kb: &Fetcher) -> Out {
        let (_d, path, store) = setup();
        let env = |_: &str| None;
        let mut buf = Vec::new();
        let result = {
            let mut ctx = Ctx {
                config_path: path,
                env: &env,
                store: &store,
                fetch: det,
                out: &mut buf,
            };
            run(args, &mut ctx, kb)
        };
        let stdout = String::from_utf8(buf).unwrap();
        assert!(!stdout.contains(PW), "{stdout}");
        if let Err(e) = &result {
            assert!(!e.contains(PW), "{e}");
        }
        Out { result, stdout }
    }

    #[test]
    fn host_filter_parses_ip_and_name() {
        assert!(matches!(
            parse_host("192.0.2.10").unwrap(),
            HostFilter::Ip {
                addr: IpAddr::V4(_),
                ..
            }
        ));
        assert!(matches!(
            parse_host("2001:db8::10").unwrap(),
            HostFilter::Ip {
                addr: IpAddr::V6(_),
                ..
            }
        ));
        assert_eq!(
            parse_host(" host-a.example.invalid ").unwrap(),
            HostFilter::Name("host-a.example.invalid".into())
        );
        assert_eq!(
            parse_host("HOSTA").unwrap(),
            HostFilter::Name("HOSTA".into())
        );
        for bad in [
            "",
            " ",
            "192.0.2.10,192.0.2.11",
            "not a host",
            "bad host!",
            "-x.example",
        ] {
            assert!(parse_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn name_hit_is_case_insensitive_and_allows_a_short_label() {
        assert!(name_hit("Host-A.Example.Invalid", "host-a.example.invalid"));
        assert!(name_hit("host-a.example.invalid", "host-a"));
        assert!(name_hit("HOSTA", "hosta"));
        assert!(!name_hit("host-a.example.invalid", "example"));
        assert!(!name_hit("host-a-other.example.invalid", "host-a"));
        assert!(!name_hit("", "host-a"));
    }

    #[test]
    fn bad_input_makes_no_request() {
        let det = |_: &Settings,
                   _: &str,
                   _: &str,
                   _: &[(&str, &str)]|
         -> Result<(u16, String), TestError> { panic!("must not be called") };
        let err = go(
            &Args {
                host: Some("bad host".into()),
                ..Default::default()
            },
            &det,
            &det,
        )
        .result
        .unwrap_err();
        assert!(err.contains("invalid host"), "{err}");
        let err = go(&Args::default(), &det, &det).result.unwrap_err();
        assert!(err.contains("one of --host"), "{err}");
    }

    #[test]
    fn ip_request_lists_all_open_vulns_by_default() {
        let det = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.contains(&("action", "list")));
            assert!(f.contains(&("status", "New,Active,Re-Opened")));
            assert!(f.contains(&("output_format", "XML")));
            assert!(f.contains(&("ips", "192.0.2.10")));
            assert!(!f.iter().any(|(k, _)| *k == "qids" || *k == "ipv6"));
            assert!(!f.iter().any(|(k, _)| *k == "severities"));
            assert!(!f.iter().any(|(k, _)| k.contains("patch") || *k == "reboot"));
            Ok((200, DET.to_string()))
        };
        let kb_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.contains(&("action", "list")));
            assert!(f.contains(&("details", "All")));
            assert!(!f.iter().any(|(k, _)| *k == "is_patchable"));
            let ids = f.iter().find(|(k, _)| *k == "ids").unwrap().1;
            assert!(ids.split(',').any(|id| id == "900001"), "{ids}");
            assert!(ids.split(',').any(|id| id == "900002"), "{ids}");
            // Fixed, and the other host's QID, are not asked for.
            assert!(!ids.split(',').any(|id| id == "900003"), "{ids}");
            assert!(!ids.split(',').any(|id| id == "900099"), "{ids}");
            Ok((200, KB.to_string()))
        };
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        let s = out.stdout;
        assert!(s.contains("Host:          host-a.example.invalid"), "{s}");
        assert!(s.contains("IP:            192.0.2.10"), "{s}");
        assert!(s.contains("QID:           900001"), "{s}");
        assert!(
            s.contains("Title:         Synthetic Example Remote Code Execution"),
            "{s}"
        );
        assert!(s.contains("Severity:      4 Critical"), "{s}");
        assert!(s.contains("Status:        Active"), "{s}");
        assert!(
            s.contains("CVEs:          CVE-2099-0001, CVE-2099-0002"),
            "{s}"
        );
        assert!(
            s.contains("Description:   Synthetic diagnosis text."),
            "{s}"
        );
        assert!(s.contains("Solution:      Synthetic solution text."), "{s}");
        // 900002 is open and present in the KB fixture (not patchable-gated).
        assert!(s.contains("QID:           900002"), "{s}");
        assert!(s.contains("1 host(s), 2 open findings."), "{s}");
        assert!(!s.contains("900003"), "{s}");
        assert!(!s.contains("192.0.2.11"), "{s}");
        assert!(!s.contains("Restart required"), "{s}");
    }

    #[test]
    fn patchable_flag_keeps_only_patchable_kb_records() {
        let det = |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, DET.to_string()));
        let kb_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.contains(&("is_patchable", "1")));
            Ok((200, KB.to_string()))
        };
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                patchable: true,
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        let s = out.stdout;
        assert!(s.contains("QID:           900001"), "{s}");
        assert!(s.contains("1 host(s), 1 open patchable finding."), "{s}");
        assert!(!s.contains("900002"), "{s}");
    }

    #[test]
    fn sev_filter_is_sent_and_applied() {
        let det = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.contains(&("severities", "5,4,3")));
            assert!(f.contains(&("ips", "192.0.2.10")));
            Ok((200, DET.to_string()))
        };
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, KB.to_string()));
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                sev: Some("3,4,5".into()),
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        let s = out.stdout;
        // 900001 is severity 4; 900002 is severity 2 and is dropped by --sev.
        assert!(s.contains("QID:           900001"), "{s}");
        assert!(!s.contains("900002"), "{s}");
        assert!(s.contains("1 host(s), 1 open finding."), "{s}");
    }

    #[test]
    fn hostname_is_local_and_tag_is_sent_to_detection() {
        let det = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(!f
                .iter()
                .any(|(k, _)| *k == "ips" || *k == "ipv6" || *k == "qids"));
            assert!(f.contains(&("use_tags", "1")));
            assert!(f.contains(&("tag_set_by", "name")));
            assert!(f.contains(&("tag_include_selector", "all")));
            assert!(f.contains(&("tag_set_include", "SDC,Web")));
            assert!(f.contains(&("status", "New,Active,Re-Opened")));
            Ok((200, DET.to_string()))
        };
        let kb_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(!f.iter().any(|(k, _)| *k == "is_patchable"));
            Ok((200, KB.to_string()))
        };
        let out = go(
            &Args {
                host: Some("host-a".into()),
                tags: vec!["SDC,Web".into()],
                tag_match: Some("all".into()),
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        assert!(out.stdout.contains("host-a.example.invalid"));
        assert!(!out.stdout.contains("192.0.2.11"));
    }

    #[test]
    fn netbios_and_fqdn_match() {
        let det = |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, DET.to_string()));
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, KB.to_string()));
        for host in ["HOSTA", "host-a.example.invalid"] {
            let out = go(
                &Args {
                    host: Some(host.into()),
                    ..Default::default()
                },
                &det,
                &kb_fetch,
            );
            out.result.unwrap();
            assert!(out.stdout.contains("192.0.2.10"), "{host}: {}", out.stdout);
            assert!(!out.stdout.contains("192.0.2.11"), "{host}");
        }
    }

    #[test]
    fn solution_text_is_not_a_reboot_filter() {
        let det_xml = r#"<?xml version="1.0"?>
<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST>
<ID>1</ID><IP>192.0.2.10</IP><DNS>host-a.example.invalid</DNS>
<DETECTION_LIST><DETECTION>
<QID>900010</QID><STATUS>Active</STATUS><SEVERITY>3</SEVERITY>
</DETECTION></DETECTION_LIST>
</HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#;
        let kb_xml = r#"<?xml version="1.0"?>
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST><VULN>
<QID>900010</QID><TITLE>Synthetic Patchable Finding</TITLE>
<SEVERITY_LEVEL>3</SEVERITY_LEVEL><PATCHABLE>1</PATCHABLE>
<DIAGNOSIS>Synthetic description.</DIAGNOSIS>
<SOLUTION>Restart the host after the package update.</SOLUTION>
</VULN></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;
        let det = |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, det_xml.into()));
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, kb_xml.into()));
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        assert!(
            out.stdout.contains("QID:           900010"),
            "{}",
            out.stdout
        );
        assert!(
            out.stdout
                .contains("Restart the host after the package update."),
            "{}",
            out.stdout
        );
    }

    #[test]
    fn patchable_flag_zero_is_dropped_even_if_the_body_includes_it() {
        let det_xml = r#"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST>
<ID>1</ID><IP>192.0.2.10</IP><DNS>host-a.example.invalid</DNS>
<DETECTION_LIST>
<DETECTION><QID>1</QID><STATUS>New</STATUS><SEVERITY>5</SEVERITY></DETECTION>
<DETECTION><QID>2</QID><STATUS>Active</STATUS><SEVERITY>4</SEVERITY></DETECTION>
</DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#;
        let kb_xml = r#"<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST>
<VULN><QID>1</QID><TITLE>Keep</TITLE><SEVERITY_LEVEL>5</SEVERITY_LEVEL><PATCHABLE>1</PATCHABLE><SOLUTION>Apply the package.</SOLUTION></VULN>
<VULN><QID>2</QID><TITLE>Drop</TITLE><SEVERITY_LEVEL>4</SEVERITY_LEVEL><PATCHABLE>0</PATCHABLE><SOLUTION>No.</SOLUTION></VULN>
</VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;
        let det = |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, det_xml.into()));
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, kb_xml.into()));
        let out = go(
            &Args {
                tags: vec!["SDC".into()],
                patchable: true,
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        assert!(out.stdout.contains("QID:           1\n"), "{}", out.stdout);
        assert!(!out.stdout.contains("QID:           2"), "{}", out.stdout);
        assert!(out.stdout.contains("5 Urgent"), "{}", out.stdout);
    }

    #[test]
    fn kb_lookups_are_batched_at_the_qid_cap() {
        let mut det_xml = String::from(
            "<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1</ID><IP>192.0.2.10</IP><DNS>h.example.invalid</DNS><DETECTION_LIST>",
        );
        for q in 1..=(kb::MAX_QIDS as u64 + 1) {
            det_xml.push_str(&format!(
                "<DETECTION><QID>{q}</QID><STATUS>Active</STATUS><SEVERITY>2</SEVERITY></DETECTION>"
            ));
        }
        det_xml.push_str(
            "</DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>",
        );
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let det =
            move |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, det_xml.clone()));
        let kb_fetch = move |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(!f.iter().any(|(k, _)| *k == "is_patchable"));
            let ids = f.iter().find(|(k, _)| *k == "ids").unwrap().1.to_string();
            seen.lock().unwrap().push(ids);
            Ok((
                200,
                "<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>".into(),
            ))
        };
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        assert!(
            out.stdout.contains("No open findings"),
            "{}",
            out.stdout
        );
        let got = calls.lock().unwrap().clone();
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].split(',').count(), kb::MAX_QIDS);
        assert_eq!(got[1], (kb::MAX_QIDS as u64 + 1).to_string());
    }

    #[test]
    fn json_document_scrubs_the_password_and_matches_the_schema() {
        let det_xml = r#"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST>
<ID>1</ID><IP>192.0.2.10</IP><DNS>host-a.example.invalid</DNS>
<DETECTION_LIST><DETECTION><QID>900010</QID><STATUS>Re-Opened</STATUS><SEVERITY>3</SEVERITY></DETECTION></DETECTION_LIST>
</HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#
            .to_string();
        let kb_xml = format!(
            r#"<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST><VULN>
<QID>900010</QID><TITLE>Synthetic {PW}</TITLE><SEVERITY_LEVEL>3</SEVERITY_LEVEL>
<PATCHABLE>1</PATCHABLE><DIAGNOSIS>Desc</DIAGNOSIS><SOLUTION>Fix {PW}</SOLUTION>
<CVE_LIST><CVE><ID>CVE-2099-0010</ID><URL>https://example.invalid/c</URL></CVE></CVE_LIST>
</VULN></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#
        );
        let det =
            move |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, det_xml.clone()));
        let kb_fetch =
            move |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, kb_xml.clone()));
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                tags: vec!["SDC".into()],
                json: true,
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        assert!(!out.stdout.contains(PW));
        assert!(out.stdout.contains("[redacted]"));
        let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        crate::jsonschema::check_named("findings", &v).unwrap();
        assert_eq!(v["host"], "192.0.2.10");
        assert_eq!(v["tags"][0], "SDC");
        assert_eq!(v["tag_match"], "any");
        assert_eq!(v["status"], "New,Active,Re-Opened");
        assert_eq!(v["patchable"], false);
        assert!(v["severities"].as_array().unwrap().is_empty());
        assert_eq!(v["hosts"][0]["findings"][0]["qid"], "900010");
        assert_eq!(v["hosts"][0]["findings"][0]["severity_label"], "Serious");
        assert_eq!(v["hosts"][0]["findings"][0]["status"], "Re-Opened");
        assert_eq!(
            v["hosts"][0]["findings"][0]["cves"][0]["id"],
            "CVE-2099-0010"
        );
        assert!(v["truncated"].is_null());
    }

    #[test]
    fn requests_use_the_two_existing_endpoints() {
        let (base, rx) = mock::serve_seq(vec![(200, DET.into()), (200, KB.into())]);
        let det_base = base.clone();
        let kb_base = base;
        let det = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form_to(&det_base, DETECTION_PATH, s, u, p, f)
        };
        let kb_fetch = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form(&kb_base, s, u, p, f)
        };
        let out = go(
            &Args {
                host: Some("192.0.2.10".into()),
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        let first = rx.recv().unwrap();
        let second = rx.recv().unwrap();
        assert!(
            first.starts_with("POST /api/2.0/fo/asset/host/vm/detection/ HTTP/1.1"),
            "{first}"
        );
        assert!(first.contains("ips=192.0.2.10"), "{first}");
        assert!(first.contains("status=New%2CActive%2CRe-Opened"), "{first}");
        assert!(!first.contains("qids="), "{first}");
        assert!(!first.contains(PW), "{first}");
        assert!(
            second.starts_with("POST /api/2.0/fo/knowledge_base/vuln/ HTTP/1.1"),
            "{second}"
        );
        assert!(!second.contains("is_patchable="), "{second}");
        assert!(second.contains("details=All"), "{second}");
        assert!(!second.contains("/pm/"), "{second}");
        assert!(!second.contains(PW), "{second}");
    }

    #[test]
    fn ipv6_with_a_tag_is_filtered_locally() {
        let xml = r#"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>
<HOST><ID>1</ID><IP>2001:db8::10</IP><DNS>v6.example.invalid</DNS>
<DETECTION_LIST><DETECTION><QID>900001</QID><STATUS>Active</STATUS><SEVERITY>4</SEVERITY></DETECTION></DETECTION_LIST>
</HOST>
<HOST><ID>2</ID><IP>192.0.2.11</IP><DNS>other.example.invalid</DNS>
<DETECTION_LIST><DETECTION><QID>900001</QID><STATUS>Active</STATUS><SEVERITY>4</SEVERITY></DETECTION></DETECTION_LIST>
</HOST>
</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#;
        let det = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(!f.iter().any(|(k, _)| *k == "ipv6" || *k == "ips"));
            assert!(f.contains(&("use_tags", "1")));
            assert!(f.contains(&("tag_set_include", "SDC")));
            Ok((200, xml.into()))
        };
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, KB.to_string()));
        let out = go(
            &Args {
                host: Some("2001:db8::10".into()),
                tags: vec!["SDC".into()],
                ..Default::default()
            },
            &det,
            &kb_fetch,
        );
        out.result.unwrap();
        assert!(out.stdout.contains("2001:db8::10"), "{}", out.stdout);
        assert!(!out.stdout.contains("192.0.2.11"), "{}", out.stdout);
    }

    #[test]
    fn dns_data_hostname_is_parsed_for_the_match() {
        let hosts::Parsed::Page { hosts, .. } = hosts::parse(DET).unwrap() else {
            panic!("fixture");
        };
        assert_eq!(hosts[0].hostname, "host-a");
        assert_eq!(hosts[0].fqdn, "host-a.example.invalid");
        assert!(host_matches(&hosts[0], &parse_host("host-a").unwrap()));
    }
}
