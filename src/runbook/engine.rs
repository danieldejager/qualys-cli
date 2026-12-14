//! The rules-driven pipeline: open set, de-duplication, classification,
//! OS group, ring, OT gate, reboot and phase. Pure functions over the
//! internal model, built from the API pull.

use super::conf::{Reboot, RunbookConfig, PROPOSED};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// One detection, from either source.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Finding {
    pub host_id: String,
    pub ip: String,
    pub dns: String,
    pub netbios: String,
    pub os: String,
    pub tracking: String,
    pub tags: Vec<String>,
    pub qid: u64,
    pub title: String,
    pub vuln_status: String,
    /// confirmed, potential or ig.
    pub vtype: String,
    pub severity: u8,
    pub port: String,
    pub protocol: String,
    pub fqdn: String,
    pub ssl: String,
    pub first_detected: String,
    pub last_detected: String,
    pub times_detected: String,
    pub last_fixed: String,
    pub cves: Vec<String>,
    pub vendor_refs: Vec<String>,
    pub bugtraq: Vec<String>,
    pub cvss: String,
    pub cvss3: String,
    pub threat: String,
    pub solution: String,
    pub results: String,
    pub pci: String,
    pub category: String,
    pub qds: String,
    pub qds_factors: Vec<(String, String)>,
    pub ars: String,
    pub acs: String,
    pub trurisk: String,
    /// AFFECT_RUNNING_KERNEL: Some(true) running kernel, Some(false)
    /// non-running kernel, None not kernel related or not reported.
    pub running_kernel: Option<bool>,
}

impl Finding {
    /// DNS, else NetBIOS, else IP.
    pub fn host_key(&self) -> String {
        [&self.dns, &self.netbios, &self.ip]
            .into_iter()
            .find(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VulnType {
    Confirmed,
    Potential,
    /// Confirmed and potential (--type both; "all" is accepted as an alias).
    Both,
}

impl VulnType {
    pub fn parse(s: Option<&str>) -> Result<VulnType, String> {
        match s
            .unwrap_or("confirmed")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "confirmed" => Ok(VulnType::Confirmed),
            "potential" => Ok(VulnType::Potential),
            "both" | "all" => Ok(VulnType::Both),
            o => Err(format!(
                "invalid --type '{o}': use confirmed, potential or both"
            )),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            VulnType::Confirmed => "confirmed",
            VulnType::Potential => "potential",
            VulnType::Both => "both",
        }
    }
    fn keeps(self, vtype: &str) -> bool {
        let v = vtype.to_ascii_lowercase();
        match self {
            VulnType::Confirmed => v == "confirmed" || v.is_empty(),
            VulnType::Potential => v == "potential",
            VulnType::Both => v != "ig",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Opts {
    /// Severities in scope, highest first. Only 3 to 5 are allowed.
    pub sevs: Vec<u8>,
    pub include_reopened: bool,
    pub vtype: VulnType,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            sevs: vec![5, 4, 3],
            include_reopened: false,
            vtype: VulnType::Confirmed,
        }
    }
}

/// Parse --sev: a comma list and/or ranges of 3, 4 and 5 (default 3-5).
/// Severity 1 and 2 are out of scope and rejected.
pub fn parse_sev(s: Option<&str>) -> Result<Vec<u8>, String> {
    let s = s.unwrap_or("3-5");
    let mut set = BTreeSet::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match p.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (p, p),
        };
        let (Ok(a), Ok(b)) = (a.parse::<u8>(), b.parse::<u8>()) else {
            return Err(format!(
                "invalid --sev value '{p}': use 3, 4 or 5 (for example 3-5 or 4,5)"
            ));
        };
        if a > b || !(3..=5).contains(&a) || !(3..=5).contains(&b) {
            return Err(format!(
                "invalid --sev value '{p}': the runbook covers severity 3 to 5 only"
            ));
        }
        set.extend(a..=b);
    }
    if set.is_empty() {
        return Err("empty --sev: use 3, 4 or 5 (default 3-5)".into());
    }
    Ok(set.into_iter().rev().collect())
}

#[derive(Debug, Clone, PartialEq)]
pub struct EolHit {
    pub product: String,
    pub decision: String,
    pub target: String,
    pub control: String,
}

/// One classified host-action (one finding on one server).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub f: Finding,
    pub host: String,
    pub sev_label: String,
    pub family: String,
    pub owner: String,
    pub method: String,
    pub category: String,
    pub reboot: String,
    pub flagged: bool,
    pub reason: String,
    pub notes: String,
    pub os_group: String,
    pub ring: String,
    pub ring_proposed: bool,
    pub ot: bool,
    pub phase: String,
    pub eol: Option<EolHit>,
}

#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub rows: Vec<Row>,
    /// Re-Opened detections, always listed. In `rows` too when included.
    pub reopened: Vec<Finding>,
    pub reopened_included: bool,
    pub duplicates: usize,
    pub source_rows: usize,
    pub dropped_severity: usize,
    pub dropped_type: usize,
    pub dropped_fixed: usize,
}

pub const UNCATALOGUED: &str = "Uncatalogued - Needs Review";
pub const NO_RULE: &str = "No rule matched";
pub const M_STANDARD: &str = "Standard OS patching";
pub const M_SCRIPT: &str = "Script / config required";
pub const M_APP: &str = "Standard, app-managed";
pub const M_EOL: &str = "EOL Runbook";
pub const M_NO_PATCH: &str = "No vendor patch";
pub const M_OT: &str = "OT change governance";
pub const C_REGISTRY: &str = "Registry / Hardening Configuration";
pub const C_BROWSERS: &str = "Browsers, Agents and Third-Party Apps";
pub const C_ZERO_DAY: &str = "Zero-Day (No Vendor Patch)";
pub const C_EOL: &str = "EOL / Obsolete Software";
pub const C_OTHER: &str = "Other / Needs Review";
pub const APP_TEAM: &str = "Application Team";
pub const INFRA_TEAM: &str = "Infrastructure Team";

struct Class {
    family: String,
    owner: String,
    method: String,
    category: String,
    phase_override: Option<String>,
    reboot: Reboot,
    flagged: bool,
    reason: String,
    notes: String,
    eol: Option<(EolHit, String)>,
}

fn rule_matches(r: &super::conf::Rule, f: &Finding) -> bool {
    (r.qids.is_empty() || r.qids.contains(&f.qid))
        && r.title_re.as_ref().is_none_or(|re| re.is_match(&f.title))
        && r.results_re
            .as_ref()
            .is_none_or(|re| re.is_match(&f.results))
}

fn from_rule(r: &super::conf::Rule) -> Class {
    Class {
        family: r.family.clone(),
        owner: r.owner.clone(),
        method: r.method.clone(),
        category: r.category.clone(),
        phase_override: r.phase_override.clone(),
        reboot: r.reboot.clone(),
        flagged: r.flag,
        reason: r.reason.clone(),
        notes: r.notes.clone(),
        eol: None,
    }
}

/// The product named in an EOL title: text after the colon, minus " Detected".
pub fn eol_product(title: &str) -> String {
    let after = title
        .split_once(':')
        .map(|(_, r)| r)
        .unwrap_or(title)
        .trim();
    after
        .strip_suffix(" Detected")
        .unwrap_or(after)
        .trim()
        .to_string()
}

fn classify(f: &Finding, cfg: &RunbookConfig) -> Class {
    // qid_list overrides first, then the EOL branch, then rules by priority.
    let mut c = if let Some(r) = cfg
        .rules
        .iter()
        .find(|r| !r.qids.is_empty() && rule_matches(r, f))
    {
        from_rule(r)
    } else if !cfg.programme.eol_prefix.is_empty() && f.title.starts_with(&cfg.programme.eol_prefix)
    {
        let product = eol_product(&f.title);
        match cfg.eol.iter().find(|e| e.product_re.is_match(&product)) {
            Some(e) => Class {
                family: product.clone(),
                owner: e.owner.clone(),
                method: M_EOL.into(),
                category: C_EOL.into(),
                phase_override: None,
                reboot: Reboot::Confirm,
                flagged: e.flag,
                reason: if e.flag {
                    "EOL decision not confirmed".into()
                } else {
                    String::new()
                },
                notes: String::new(),
                eol: Some((
                    EolHit {
                        product: product.clone(),
                        decision: e.decision.clone(),
                        target: e.target.clone(),
                        control: e.control.clone(),
                    },
                    String::new(),
                )),
            },
            None => Class {
                family: product.clone(),
                owner: INFRA_TEAM.into(),
                method: M_EOL.into(),
                category: C_EOL.into(),
                phase_override: None,
                reboot: Reboot::Confirm,
                flagged: true,
                reason: "No EOL rule matched".into(),
                notes: String::new(),
                eol: Some((
                    EolHit {
                        product,
                        decision: PROPOSED.into(),
                        target: PROPOSED.into(),
                        control: PROPOSED.into(),
                    },
                    String::new(),
                )),
            },
        }
    } else if let Some(r) = cfg.rules.iter().find(|r| rule_matches(r, f)) {
        from_rule(r)
    } else {
        Class {
            family: UNCATALOGUED.into(),
            owner: INFRA_TEAM.into(),
            method: M_SCRIPT.into(),
            category: C_OTHER.into(),
            phase_override: None,
            reboot: Reboot::Confirm,
            flagged: true,
            reason: NO_RULE.into(),
            notes: String::new(),
            eol: None,
        }
    };
    let solution = crate::kb::plain_text(&f.solution);
    let by_regex = cfg
        .zero_day_re
        .as_ref()
        .is_some_and(|re| re.is_match(&solution));
    let by_rti = f
        .qds_factors
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("RTI") && v.contains("No_Patch"));
    if by_regex || by_rti {
        c.method = M_NO_PATCH.into();
        c.category = C_ZERO_DAY.into();
    }
    c
}

pub fn os_group(os: &str, cfg: &RunbookConfig) -> String {
    cfg.commands
        .iter()
        .find(|g| g.matcher.is_match(os))
        .map(|g| g.name.clone())
        .unwrap_or_else(|| {
            os.split_whitespace()
                .next()
                .map(str::to_string)
                .unwrap_or_else(|| "Unknown".into())
        })
}

/// Ring from hosts.toml, else proposed from hostname tokens.
pub fn ring(key: &str, cfg: &RunbookConfig) -> (String, bool) {
    if let Some(r) = cfg
        .hosts
        .info(key)
        .map(|i| i.ring.clone())
        .filter(|r| !r.is_empty())
    {
        return (r, false);
    }
    // Only the short host name: domains such as example.test must not count.
    let short = if key.parse::<std::net::IpAddr>().is_ok() {
        ""
    } else {
        key.split('.').next().unwrap_or("")
    };
    let low = short.to_ascii_lowercase();
    let tokens: Vec<&str> = low.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let has = |t: &str| tokens.contains(&t);
    let r = if has("dev") {
        "Dev"
    } else if ["uat", "tst", "test", "stg"].iter().any(|t| has(t)) {
        "UAT"
    } else {
        "Prod"
    };
    (r.into(), true)
}

fn is_linux(group: &str) -> bool {
    group.eq_ignore_ascii_case("linux")
}

/// Phase precedence: first match wins, so each host-action lands in one phase.
/// Application Team items are decided before any infrastructure phase, so
/// an app-owned finding on Windows or Linux never lands in P1 to P4, P7 or
/// P8. Only the formal track (FT) is shared. A rule's phase_override wins,
/// but rules load rejects an Application Team rule whose override is not P5,
/// P6 or FT, so the override cannot break this either.
pub fn phase_for(r: &Row, phase_override: Option<&str>) -> String {
    if let Some(p) = phase_override {
        return p.to_string();
    }
    let m = r.method.as_str();
    let p = if r.ot || [M_EOL, M_NO_PATCH, M_OT].contains(&m) {
        "FT"
    } else if r.owner == APP_TEAM {
        if m == M_STANDARD || m == M_APP {
            "P5"
        } else {
            "P6"
        }
    } else if r.category == C_REGISTRY {
        "P7"
    } else if r.os_group.eq_ignore_ascii_case("windows") && m == M_STANDARD {
        "P1"
    } else if r.category == C_BROWSERS && m == M_SCRIPT {
        "P2"
    } else if is_linux(&r.os_group) && (r.ring == "Dev" || r.ring == "UAT") {
        "P3"
    } else if is_linux(&r.os_group) {
        "P4"
    } else if m == M_APP {
        "P5"
    } else if m == M_SCRIPT {
        "P8"
    } else {
        "FT"
    };
    p.into()
}

fn is_open(status: &str) -> bool {
    status.eq_ignore_ascii_case("active") || status.eq_ignore_ascii_case("new")
}

fn is_reopened(status: &str) -> bool {
    status.eq_ignore_ascii_case("re-opened") || status.eq_ignore_ascii_case("reopened")
}

pub fn build(findings: Vec<Finding>, cfg: &RunbookConfig, opts: &Opts) -> Outcome {
    let mut out = Outcome {
        reopened_included: opts.include_reopened,
        ..Default::default()
    };
    let mut seen: HashSet<(String, u64)> = HashSet::new();
    let mut seen_reopened: HashSet<(String, u64)> = HashSet::new();
    for f in findings {
        out.source_rows += 1;
        if !opts.sevs.contains(&f.severity) {
            out.dropped_severity += 1;
            continue;
        }
        if !opts.vtype.keeps(&f.vtype) {
            out.dropped_type += 1;
            continue;
        }
        let key = (f.host_key(), f.qid);
        let open = if is_open(&f.vuln_status) {
            true
        } else if is_reopened(&f.vuln_status) {
            if seen_reopened.insert(key.clone()) {
                out.reopened.push(f.clone());
            } else {
                out.duplicates += 1;
                continue;
            }
            opts.include_reopened
        } else {
            out.dropped_fixed += 1;
            false
        };
        if !open {
            continue;
        }
        if !seen.insert(key) {
            out.duplicates += 1;
            continue;
        }
        out.rows.push(classify_row(f, cfg));
    }
    out
}

pub fn classify_row(f: Finding, cfg: &RunbookConfig) -> Row {
    let c = classify(&f, cfg);
    let host = f.host_key();
    let group = os_group(&f.os, cfg);
    let (ring, ring_proposed) = ring(&host, cfg);
    let ot = cfg.hosts.is_ot(&host, &f.ip);
    let mut reboot = c.reboot.as_str().to_string();
    if f.title.to_ascii_lowercase().contains("kernel") && is_linux(&group) {
        reboot = "yes".into();
    }
    let mut row = Row {
        sev_label: cfg.programme.severity_label(f.severity),
        host,
        family: c.family,
        owner: c.owner,
        method: c.method,
        category: c.category,
        reboot,
        flagged: c.flagged,
        reason: c.reason,
        notes: c.notes,
        os_group: group,
        ring,
        ring_proposed,
        ot,
        phase: String::new(),
        eol: c.eol.map(|(e, _)| e),
        f,
    };
    row.phase = phase_for(&row, c.phase_override.as_deref());
    row
}

// ---------------------------------------------------------------- aggregates

/// Per QID view used by the Master Run Sheet, team tabs and pivot.
#[derive(Debug, Clone)]
pub struct QidAgg {
    pub qid: u64,
    pub title: String,
    pub owner: String,
    pub method: String,
    pub family: String,
    pub severity: u8,
    pub sev_label: String,
    pub cves: Vec<String>,
    pub vendor_refs: Vec<String>,
    pub phases: Vec<String>,
    pub hosts: Vec<usize>,
    pub ot_hosts: Vec<String>,
    pub solution: String,
    pub reboot: String,
    pub flagged: bool,
    pub reason: String,
}

fn owner_rank(o: &str) -> u8 {
    match o {
        APP_TEAM => 0,
        INFRA_TEAM => 1,
        _ => 2,
    }
}

/// Group rows by QID. Owner, method and family come from the first host
/// row; phases list every phase the QID's host-actions landed in.
pub fn per_qid(rows: &[Row], subset: impl Fn(&Row) -> bool) -> Vec<QidAgg> {
    let mut map: BTreeMap<u64, QidAgg> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate().filter(|(_, r)| subset(r)) {
        let a = map.entry(r.f.qid).or_insert_with(|| QidAgg {
            qid: r.f.qid,
            title: r.f.title.clone(),
            owner: r.owner.clone(),
            method: r.method.clone(),
            family: r.family.clone(),
            severity: r.f.severity,
            sev_label: r.sev_label.clone(),
            cves: r.f.cves.clone(),
            vendor_refs: r.f.vendor_refs.clone(),
            phases: Vec::new(),
            hosts: Vec::new(),
            ot_hosts: Vec::new(),
            solution: r.f.solution.clone(),
            reboot: r.reboot.clone(),
            flagged: r.flagged,
            reason: r.reason.clone(),
        });
        if r.f.severity > a.severity {
            a.severity = r.f.severity;
            a.sev_label = r.sev_label.clone();
        }
        if r.reboot == "yes" {
            a.reboot = "yes".into();
        }
        if !a.phases.contains(&r.phase) {
            a.phases.push(r.phase.clone());
        }
        if r.ot && !a.ot_hosts.contains(&r.host) {
            a.ot_hosts.push(r.host.clone());
        }
        a.hosts.push(i);
    }
    let mut v: Vec<QidAgg> = map.into_values().collect();
    v.sort_by(|a, b| {
        owner_rank(&a.owner)
            .cmp(&owner_rank(&b.owner))
            .then(b.severity.cmp(&a.severity))
            .then(b.hosts.len().cmp(&a.hosts.len()))
            .then(a.qid.cmp(&b.qid))
    });
    v
}

/// (key, distinct QIDs, host-actions), sorted by host-actions descending
/// then key.
pub fn count_by<K: Ord + Clone>(rows: &[Row], key: impl Fn(&Row) -> K) -> Vec<(K, usize, usize)> {
    let mut m: BTreeMap<K, (BTreeSet<u64>, usize)> = BTreeMap::new();
    for r in rows {
        let e = m.entry(key(r)).or_default();
        e.0.insert(r.f.qid);
        e.1 += 1;
    }
    let mut v: Vec<(K, usize, usize)> = m.into_iter().map(|(k, (q, n))| (k, q.len(), n)).collect();
    v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    v
}

pub fn distinct_qids(rows: &[Row]) -> usize {
    rows.iter().map(|r| r.f.qid).collect::<BTreeSet<_>>().len()
}

pub fn distinct_hosts(rows: &[Row]) -> Vec<String> {
    let mut v: Vec<String> = rows
        .iter()
        .map(|r| r.host.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runbook::conf::{self, builtin};

    fn f(qid: u64, title: &str) -> Finding {
        Finding {
            host_id: "1".into(),
            ip: "192.0.2.11".into(),
            dns: "host01.example.test".into(),
            os: "Windows Server 2019".into(),
            qid,
            title: title.into(),
            vuln_status: "Active".into(),
            vtype: "confirmed".into(),
            severity: 4,
            ..Default::default()
        }
    }

    #[test]
    fn severity_filter_is_three_to_five_only() {
        assert_eq!(parse_sev(None).unwrap(), vec![5, 4, 3]);
        assert_eq!(parse_sev(Some("4,5")).unwrap(), vec![5, 4]);
        assert_eq!(parse_sev(Some("3-4")).unwrap(), vec![4, 3]);
        assert_eq!(parse_sev(Some("5,5")).unwrap(), vec![5]);
        for bad in ["1", "2,3", "1-5", "6", "x", "", "5-3"] {
            assert!(parse_sev(Some(bad)).is_err(), "{bad}");
        }
        let cfg = builtin();
        let mut low = f(900015, "Low");
        low.severity = 2;
        let out = build(
            vec![low, f(900001, "Example Runtime 8 update")],
            &cfg,
            &Opts::default(),
        );
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.dropped_severity, 1);
    }

    #[test]
    fn classification_order() {
        let cfg = builtin();
        let opts = Opts::default();
        let row = |x: Finding| build(vec![x], &cfg, &opts).rows.remove(0);
        // qid_list override beats everything and sets the phase.
        let r = row(f(900009, "Example Server OS RCE"));
        assert_eq!(
            (r.family.as_str(), r.phase.as_str()),
            ("Emergency OOB fix", "P0")
        );
        // results_regex: Example Runtime 6 evidence picks the P6 rule.
        let mut x = f(900002, "Example Runtime Security Update");
        x.results = "Example Runtime 6.0.1 found".into();
        let r = row(x);
        assert_eq!(r.family, "Example Runtime 6 advisory");
        assert_eq!(r.phase, "P6");
        // Without the evidence, the next rule by priority.
        let r = row(f(900001, "Example Runtime Security Update"));
        assert_eq!(r.family, "Example Runtime 8");
        // App-owned, so never the infrastructure Windows phase.
        assert_eq!(r.phase, "P5");
        // EOL branch with owner from eol.toml.
        let r = row(f(
            900004,
            "EOL/Obsolete Software: Example Database 2014 Detected",
        ));
        assert_eq!(r.owner, APP_TEAM);
        assert_eq!(r.method, M_EOL);
        assert_eq!(r.eol.as_ref().unwrap().product, "Example Database 2014");
        assert_eq!(r.eol.as_ref().unwrap().decision, "Upgrade");
        assert_eq!(r.phase, "FT");
        let r = row(f(
            900003,
            "EOL/Obsolete Software: Example Runtime 6 Detected",
        ));
        assert_eq!(r.owner, INFRA_TEAM);
        assert!(r.flagged);
        // Default.
        let r = row(f(900008, "Something nobody wrote a rule for"));
        assert_eq!(r.family, UNCATALOGUED);
        assert!(r.flagged);
        assert_eq!(r.reason, NO_RULE);
        assert_eq!(r.phase, "P8");
    }

    #[test]
    fn zero_day_by_regex_and_by_rti() {
        let cfg = builtin();
        let opts = Opts::default();
        let mut x = f(900010, "ExampleTool RCE");
        x.solution = "<P>No patches or fixes have been made available at this time.</P>".into();
        let r = build(vec![x], &cfg, &opts).rows.remove(0);
        assert_eq!(
            (r.method.as_str(), r.category.as_str()),
            (M_NO_PATCH, C_ZERO_DAY)
        );
        assert_eq!(r.phase, "FT");
        let mut x = f(900010, "ExampleTool RCE");
        x.qds_factors = vec![("RTI".into(), "Remote_Code_Execution,No_Patch".into())];
        let r = build(vec![x], &cfg, &opts).rows.remove(0);
        assert_eq!(r.method, M_NO_PATCH);
    }

    #[test]
    fn kernel_sets_reboot_on_linux_and_rings() {
        let cfg = builtin();
        let mut x = f(900007, "Example Linux Security Update for kernel");
        x.os = "Example Linux 9".into();
        x.dns = "host04-dev.example.test".into();
        let r = build(vec![x.clone()], &cfg, &Opts::default())
            .rows
            .remove(0);
        assert_eq!(r.reboot, "yes");
        assert_eq!(r.os_group, "Linux");
        assert_eq!((r.ring.as_str(), r.ring_proposed), ("Dev", true));
        assert_eq!(r.phase, "P3");
        x.title = "Example Linux Security Update for openssl".into();
        x.dns = "host09.example.test".into();
        let r = build(vec![x], &cfg, &Opts::default()).rows.remove(0);
        assert_eq!(r.reboot, "confirm");
        assert_eq!(r.phase, "P4");
        assert_eq!(ring("host01.example.test", &cfg), ("UAT".into(), false));
        assert_eq!(ring("app-stg-01", &cfg), ("UAT".into(), true));
        assert_eq!(
            ring("host09.test.example.test", &cfg),
            ("Prod".into(), true)
        );
        assert_eq!(ring("192.0.2.40", &cfg), ("Prod".into(), true));
    }

    #[test]
    fn reopened_duplicates_and_fixed() {
        let cfg = builtin();
        let mut re = f(900011, "ExampleBrowser info");
        re.vuln_status = "Re-Opened".into();
        let mut fixed = f(900005, "ExampleBrowser update");
        fixed.vuln_status = "Fixed".into();
        let a = f(900005, "ExampleBrowser update");
        let input = vec![a.clone(), a, re, fixed];
        let out = build(input.clone(), &cfg, &Opts::default());
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.duplicates, 1);
        assert_eq!(out.reopened.len(), 1);
        assert_eq!(out.dropped_fixed, 1);
        let out = build(
            input,
            &cfg,
            &Opts {
                include_reopened: true,
                ..Default::default()
            },
        );
        assert_eq!(out.rows.len(), 2);
        assert_eq!(out.reopened.len(), 1);
    }

    #[test]
    fn ot_gate_and_phase_scopes_sum() {
        let cfg = builtin();
        let mut x = f(900005, "ExampleBrowser update");
        x.dns = "host06.example.test".into();
        let r = build(vec![x], &cfg, &Opts::default()).rows.remove(0);
        assert!(r.ot);
        assert_eq!(r.phase, "FT");
        let rows: Vec<Row> = (0..20)
            .map(|i| classify_row(f(900000 + i, &format!("T{i}")), &cfg))
            .collect();
        let total: usize = count_by(&rows, |r| r.phase.clone())
            .iter()
            .map(|x| x.2)
            .sum();
        assert_eq!(total, rows.len());
    }

    #[test]
    fn rule_changes_only_touch_affected_rows() {
        let mut cfg = builtin();
        let a = f(900005, "ExampleBrowser update");
        let b = f(900001, "Example Runtime 8 update");
        let before = build(vec![a.clone(), b.clone()], &cfg, &Opts::default());
        let t = "priority,title_regex,results_regex,qid_list,product_family,ownership,deployment_method,summary_category,phase_override,reboot,flag_for_review,review_reason,notes\n0,,,900005,One-off,Infrastructure Team,Script / config required,Other / Needs Review,P8,no,no,,\n";
        let mut extra = conf::parse_rules(t, "x").unwrap();
        extra.extend(cfg.rules.clone());
        cfg.rules = extra;
        let after = build(vec![a, b], &cfg, &Opts::default());
        assert_eq!(after.rows[0].family, "One-off");
        assert_eq!(after.rows[1], before.rows[1]);
        assert_eq!(after.rows.len(), before.rows.len());
    }
    /// Classify one title on a Windows or Linux host with the built-in pack.
    fn route(qid: u64, title: &str, os: &str) -> Row {
        let cfg = builtin();
        let mut x = f(qid, title);
        x.os = os.into();
        // Not listed in hosts.toml, so not OT and the ring is Prod.
        x.dns = format!("host{qid}.example.test");
        classify_row(x, &cfg)
    }

    const WIN: &str = "Windows Server 2022";
    const LNX: &str = "Example Linux 9";

    #[test]
    fn starter_pack_routes_each_application_family() {
        // (title, family, method, phase)
        let table: [(&str, &str, &str, &str); 18] = [
            (
                "Microsoft .NET Framework Security Update for March 2026",
                "Microsoft .NET Framework",
                M_APP,
                "P5",
            ),
            (
                "Microsoft .NET Core Security Update",
                ".NET and ASP.NET runtimes",
                M_APP,
                "P5",
            ),
            (
                "Microsoft ASP.NET Core Denial of Service Vulnerability",
                ".NET and ASP.NET runtimes",
                M_APP,
                "P5",
            ),
            (
                "Entity Framework Core Remote Code Execution Vulnerability",
                ".NET and ASP.NET runtimes",
                M_APP,
                "P5",
            ),
            (
                "Oracle Java SE Critical Patch Update January 2026",
                "Java runtimes",
                M_APP,
                "P5",
            ),
            (
                "Eclipse Temurin OpenJDK Multiple Vulnerabilities",
                "Java runtimes",
                M_APP,
                "P5",
            ),
            (
                "Amazon Corretto Multiple Vulnerabilities",
                "Java runtimes",
                M_APP,
                "P5",
            ),
            (
                "Azul Zulu Multiple Vulnerabilities",
                "Java runtimes",
                M_APP,
                "P5",
            ),
            (
                "Apache Tomcat Multiple Vulnerabilities",
                "Apache Tomcat",
                M_APP,
                "P5",
            ),
            ("Node.js Multiple Vulnerabilities", "Node.js", M_APP, "P5"),
            (
                "Python Multiple Vulnerabilities",
                "Scripting runtimes",
                M_APP,
                "P5",
            ),
            (
                "PHP Multiple Vulnerabilities",
                "Scripting runtimes",
                M_APP,
                "P5",
            ),
            (
                "Apache Log4j Remote Code Execution Vulnerability",
                "Application frameworks and libraries",
                M_SCRIPT,
                "P6",
            ),
            (
                "Spring Framework Remote Code Execution Vulnerability",
                "Application frameworks and libraries",
                M_SCRIPT,
                "P6",
            ),
            (
                "Microsoft Silverlight Remote Code Execution Vulnerability",
                "Microsoft Silverlight",
                M_SCRIPT,
                "P6",
            ),
            (
                "Microsoft ODBC Driver for SQL Server Remote Code Execution Vulnerability",
                "Database client drivers",
                M_APP,
                "P5",
            ),
            (
                "Microsoft OLE DB Driver for SQL Server Remote Code Execution Vulnerability",
                "Database client drivers",
                M_APP,
                "P5",
            ),
            (
                "Microsoft.Data.SqlClient Information Disclosure Vulnerability",
                "Database client drivers",
                M_APP,
                "P5",
            ),
        ];
        for (i, (title, family, method, phase)) in table.iter().enumerate() {
            for os in [WIN, LNX] {
                let r = route(900200 + i as u64, title, os);
                assert_eq!(
                    (
                        r.family.as_str(),
                        r.owner.as_str(),
                        r.method.as_str(),
                        r.phase.as_str()
                    ),
                    (*family, APP_TEAM, *method, *phase),
                    "{title} on {os}"
                );
                assert_ne!(r.method, M_STANDARD, "{title}");
            }
        }
        let r = route(900250, "Microsoft .NET Framework Security Update", WIN);
        assert!(r.notes.contains("Windows Update") && r.notes.contains("app-owned"));
    }

    #[test]
    fn starter_pack_infrastructure_carve_outs() {
        // (title, os, family, phase)
        let table: [(&str, &str, &str, &str); 9] = [
            (
                "Microsoft Windows Security Update for March 2026",
                WIN,
                "Microsoft Windows",
                "P1",
            ),
            (
                "Microsoft Internet Information Services Remote Code Execution Vulnerability",
                WIN,
                "Microsoft IIS and HTTP stack",
                "P1",
            ),
            (
                "HTTP/2 Protocol Denial of Service Vulnerability",
                WIN,
                "Microsoft IIS and HTTP stack",
                "P1",
            ),
            (
                "Red Hat Update for java-17-openjdk (RHSA-2026:0001)",
                LNX,
                "Linux distribution packages",
                "P4",
            ),
            (
                "Ubuntu Security Notification for Python 3 Vulnerabilities (USN-0001-1)",
                LNX,
                "Linux distribution packages",
                "P4",
            ),
            (
                "Red Hat Update for kernel (RHSA-2026:0002)",
                LNX,
                "Linux distribution packages",
                "P4",
            ),
            (
                "Google Chrome Prior to 130.0 Multiple Vulnerabilities",
                WIN,
                "Desktop third-party apps",
                "P2",
            ),
            (
                "Adobe Acrobat Reader Security Update (APSB26-01)",
                WIN,
                "Desktop third-party apps",
                "P2",
            ),
            (
                "VMware Tools Security Update",
                WIN,
                "Hypervisor guest tools",
                "P2",
            ),
        ];
        for (i, (title, os, family, phase)) in table.iter().enumerate() {
            let r = route(900300 + i as u64, title, os);
            assert_eq!(
                (r.family.as_str(), r.owner.as_str(), r.phase.as_str()),
                (*family, INFRA_TEAM, *phase),
                "{title}"
            );
        }
        let r = route(900309, "Red Hat Update for kernel (RHSA-2026:0002)", LNX);
        assert_eq!(r.reboot, "yes");
        let r = route(900311, "Unquoted Service Path Privilege Escalation", WIN);
        assert_eq!((r.category.as_str(), r.phase.as_str()), (C_REGISTRY, "P7"));
        let r = route(
            900312,
            "Google Chrome Prior to 130.0 Multiple Vulnerabilities",
            WIN,
        );
        assert_eq!(r.category, C_BROWSERS);
        // Service permission findings named after Windows stay hardening work,
        // not the Windows cumulative update (rule 40, P1).
        let r = route(900313, "Windows Service Weak Permissions", WIN);
        assert_eq!(
            (r.family.as_str(), r.category.as_str(), r.phase.as_str()),
            ("Service Hardening", C_REGISTRY, "P7")
        );
        let r = route(
            900314,
            "SLES Security Update for openssl (SUSE-SU-2026:0001-1)",
            LNX,
        );
        assert_eq!(
            (r.family.as_str(), r.phase.as_str()),
            ("Linux distribution packages", "P4")
        );
    }

    #[test]
    fn starter_pack_desktop_apps_and_sql_server_split() {
        // (title, family, owner, phase)
        let table = [
            (
                "Microsoft Office Security Update for March 2026",
                "Desktop third-party apps",
                INFRA_TEAM,
                "P2",
            ),
            (
                "Microsoft 365 Apps Remote Code Execution Vulnerability",
                "Desktop third-party apps",
                INFRA_TEAM,
                "P2",
            ),
            (
                "LibreOffice Multiple Vulnerabilities",
                "Desktop third-party apps",
                INFRA_TEAM,
                "P2",
            ),
            (
                "Microsoft Visual C++ Redistributable Remote Code Execution Vulnerability",
                "Desktop third-party apps",
                INFRA_TEAM,
                "P2",
            ),
            // Drivers: rule 27 has the lower priority number, so it wins.
            (
                "Microsoft SQL Server ODBC Driver Remote Code Execution Vulnerability",
                "Database client drivers",
                APP_TEAM,
                "P5",
            ),
            (
                "Microsoft SQL Server OLE DB Driver Security Update",
                "Database client drivers",
                APP_TEAM,
                "P5",
            ),
            (
                "Microsoft SQL Server Native Client Remote Code Execution Vulnerability",
                "Database client drivers",
                APP_TEAM,
                "P5",
            ),
            // The admin tool (rule 28) is desktop software for infrastructure.
            (
                "Microsoft SQL Server Management Studio Information Disclosure",
                "SQL Server Management Studio",
                INFRA_TEAM,
                "P2",
            ),
            // The engine and its services (rule 29) are app-owned and flagged.
            (
                "Microsoft SQL Server Remote Code Execution Vulnerability",
                "Microsoft SQL Server",
                APP_TEAM,
                "P5",
            ),
            (
                "Microsoft SQL Server Reporting Services Spoofing Vulnerability",
                "Microsoft SQL Server",
                APP_TEAM,
                "P5",
            ),
        ];
        for (i, (title, family, owner, phase)) in table.iter().enumerate() {
            let r = route(900500 + i as u64, title, WIN);
            assert_eq!(
                (r.family.as_str(), r.owner.as_str(), r.phase.as_str()),
                (*family, *owner, *phase),
                "{title}"
            );
            // Only the database engine rule asks for review.
            assert_eq!(r.flagged, *family == "Microsoft SQL Server", "{title}");
            if r.flagged {
                assert_eq!(r.category, "Database Engines");
                assert_eq!(r.method, M_APP);
                assert!(r.reason.contains("database owner and maintenance window"));
            }
        }
        // An EOL SQL Server engine is still caught by eol.toml, not rule 29.
        let r = route(
            900520,
            "EOL/Obsolete Software: Microsoft SQL Server 2014 Detected",
            WIN,
        );
        assert_eq!(
            (r.owner.as_str(), r.method.as_str(), r.phase.as_str()),
            (APP_TEAM, M_EOL, "FT")
        );
    }

    #[test]
    fn starter_pack_eol_titles_route_through_eol_toml() {
        let eol = |p: &str| format!("EOL/Obsolete Software: {p} Detected");
        // (product, owner, flagged)
        let table: [(&str, &str, bool); 9] = [
            ("Microsoft .NET Framework 4.5.2", APP_TEAM, true),
            ("Microsoft ASP.NET Core 2.1", APP_TEAM, true),
            ("Oracle Java SE 7", APP_TEAM, true),
            ("Apache Tomcat 8.5", APP_TEAM, true),
            ("Microsoft Silverlight 5", APP_TEAM, true),
            ("Microsoft XML Core Services 4", APP_TEAM, true),
            ("Microsoft SQL Server 2014", APP_TEAM, true),
            ("Microsoft Windows Server 2012 R2", INFRA_TEAM, false),
            ("Adobe Flash Player", INFRA_TEAM, false),
        ];
        for (i, (p, owner, flagged)) in table.iter().enumerate() {
            let r = route(900400 + i as u64, &eol(p), WIN);
            assert_eq!(
                (
                    r.owner.as_str(),
                    r.method.as_str(),
                    r.phase.as_str(),
                    r.flagged
                ),
                (*owner, M_EOL, "FT", *flagged),
                "{p}"
            );
            assert_eq!(r.eol.as_ref().unwrap().decision, PROPOSED, "{p}");
        }
        // Not caught by the .NET Framework rule in rules.csv: only eol.toml.
        let r = route(900420, &eol("Microsoft .NET Framework 4.5.2"), WIN);
        assert_eq!(
            (r.family.as_str(), r.category.as_str()),
            ("Microsoft .NET Framework 4.5.2", C_EOL)
        );
        // JavaScript is not Java: the catch-all, flagged, on infrastructure.
        let r = route(900421, &eol("Example JavaScript Library 1"), WIN);
        assert_eq!((r.owner.as_str(), r.flagged), (INFRA_TEAM, true));
    }

    #[test]
    fn starter_pack_ordering() {
        // Priority: the distribution rule (12) wins over Java (21).
        let r = route(
            900500,
            "Red Hat Update for java-11-openjdk (RHSA-2026:0003)",
            LNX,
        );
        assert_eq!(r.owner, INFRA_TEAM);
        // .NET Framework (19) wins over the broader Microsoft .NET rule (20).
        let r = route(
            900501,
            "Microsoft .NET Framework Remote Code Execution",
            WIN,
        );
        assert_eq!(r.family, "Microsoft .NET Framework");
        // A qid_list rule wins over every title rule.
        let r = route(900009, "Oracle Java SE Critical Patch Update", WIN);
        assert_eq!(
            (r.family.as_str(), r.phase.as_str()),
            ("Emergency OOB fix", "P0")
        );
        // JavaScript is not matched by the Java rule.
        let r = route(
            900502,
            "Example JavaScript Library Cross-Site Scripting",
            WIN,
        );
        assert_eq!(r.family, UNCATALOGUED);
        let r = route(900503, "Example Java Library Deserialisation", WIN);
        assert_eq!(r.family, "Java runtimes");
    }

    #[test]
    fn app_owned_findings_never_land_in_an_infrastructure_phase() {
        let mut cfg = builtin();
        let t = "priority,title_regex,results_regex,qid_list,product_family,ownership,deployment_method,summary_category,phase_override,reboot,flag_for_review,review_reason,notes\n0,Example App Patch,,,Example App,Application Team,Standard OS patching,Example App,,confirm,no,,\n0,Example App Script,,,Example App,Application Team,Script / config required,Example App,,confirm,no,,\n0,Example App Other,,,Example App,Application Team,Manual,Example App,,confirm,no,,\n";
        cfg.rules.extend(conf::parse_rules(t, "x").unwrap());
        cfg.rules.sort_by_key(|r| r.priority);
        let mut x = f(900601, "Example App Patch");
        x.os = WIN.into();
        assert_eq!(classify_row(x.clone(), &cfg).phase, "P5");
        x.os = LNX.into();
        assert_eq!(classify_row(x, &cfg).phase, "P5", "never P3 or P4");
        assert_eq!(
            classify_row(f(900602, "Example App Script"), &cfg).phase,
            "P6"
        );
        assert_eq!(
            classify_row(f(900603, "Example App Other"), &cfg).phase,
            "P6"
        );
        // EOL stays on the formal track for the Application Team.
        let r = classify_row(
            f(900604, "EOL/Obsolete Software: Oracle Java SE 7 Detected"),
            &cfg,
        );
        assert_eq!((r.owner.as_str(), r.phase.as_str()), (APP_TEAM, "FT"));
    }
}
