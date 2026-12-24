//! Match AusCert bulletins to Qualys hosts and detections.
//!
//! Bulletins have CVEs and no host. Matching uses the existing Knowledge
//! Base and Host List Detection calls.

use super::db::Bulletin;
use super::policy::Policy;
use super::sla::{self, Verdict};
use crate::config::Settings;
use crate::findings;
use crate::hosts::{self, Detection, Host};
use crate::kb::{self, Vuln};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const STATUS_ALL: &str = "New,Active,Re-Opened,Fixed";

#[derive(Debug, Clone)]
pub struct MatchRow {
    pub alert_kind: String,
    pub alert_id: String,
    pub alert_title: String,
    pub match_kind: String,
    pub host_name: String,
    pub host_ip: String,
    pub host_id: String,
    pub qid: String,
    pub title: String,
    pub qualys_severity: String,
    pub status: String,
    pub patchable: String,
    pub cves: String,
    pub first_found: String,
    pub last_fixed: String,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct SlaRow {
    pub host_name: String,
    pub host_ip: String,
    pub host_id: String,
    pub qid: String,
    pub title: String,
    pub qualys_severity: String,
    pub patchable: String,
    pub status: String,
    pub first_found: String,
    pub last_fixed: String,
    pub cves: String,
    pub alerts: String,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Default)]
pub struct CompareResult {
    pub rows: Vec<MatchRow>,
    pub sla_rows: Vec<SlaRow>,
    pub notes: Vec<String>,
    pub truncated: Option<String>,
}

pub struct CompareJob<'a> {
    pub det_fetch: &'a kb::Fetcher,
    pub kb_fetch: &'a kb::Fetcher,
    pub settings: &'a Settings,
    pub username: &'a str,
    pub password: &'a str,
    pub bulletins: &'a [Bulletin],
    pub tags: &'a [String],
    pub tag_match: &'a str,
    pub limit: u32,
    pub policy: &'a Policy,
    pub as_of_unix: i64,
    pub as_of_text: &'a str,
    pub db_path: &'a std::path::Path,
    pub refresh: bool,
    pub saved_at: &'a str,
}

pub fn run_compare(job: &CompareJob<'_>) -> Result<CompareResult, String> {
    let det_fetch = job.det_fetch;
    let kb_fetch = job.kb_fetch;
    let settings = job.settings;
    let username = job.username;
    let password = job.password;
    let bulletins = job.bulletins;
    let tags = job.tags;
    let tag_match = job.tag_match;
    let limit = job.limit;
    let policy = job.policy;
    let as_of_unix = job.as_of_unix;
    let as_of_text = job.as_of_text;
    let mut notes = Vec::new();
    let mut cves = BTreeSet::new();
    for b in bulletins {
        for c in &b.cve_names {
            match kb::parse_cve(c) {
                Ok(id) => {
                    cves.insert(id);
                }
                Err(_) => notes.push(format!(
                    "bulletin {} has an unusable CVE '{}'",
                    b.bulletin_id, c
                )),
            }
        }
    }

    let (store, mut cache) = super::kbcache::open_cache(job.db_path)?;
    let mut cve_qids: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut all_qids: Vec<u64> = Vec::new();
    for cve in &cves {
        let (entry, _) = super::kbcache::resolve_cve(
            &mut cache,
            &store,
            kb_fetch,
            &super::kbcache::ResolveJob {
                db_path: job.db_path,
                settings,
                username,
                password,
                cve,
                refresh: job.refresh,
                saved_at: job.saved_at,
            },
        )?;
        let mut mine = Vec::new();
        for q in &entry.qids {
            if let Ok(n) = q.qid.parse::<u64>() {
                if n > 0 && !mine.contains(&n) {
                    mine.push(n);
                }
            }
        }
        if mine.is_empty() {
            notes.push(format!("no QID in the Knowledge Base matches {cve}"));
        }
        for n in &mine {
            if !all_qids.contains(n) {
                all_qids.push(*n);
            }
        }
        cve_qids.insert(cve.clone(), mine);
    }

    let mut hosts_by_qid: Vec<Host> = Vec::new();
    let mut truncated = None;
    for chunk in all_qids.chunks(kb::MAX_QIDS) {
        let mut form = hosts::detection_form(chunk, STATUS_ALL, limit);
        hosts::apply_tags(&mut form, tags, tag_match);
        let got = hosts::collect(det_fetch, settings, username, password, &form, None)?;
        if truncated.is_none() {
            truncated = got.truncated;
        }
        merge_hosts(&mut hosts_by_qid, got.hosts);
    }

    let mut qid_nums: Vec<u64> = hosts_by_qid
        .iter()
        .flat_map(|h| h.detections.iter())
        .filter_map(|d| d.qid.parse().ok())
        .collect();
    qid_nums.sort_unstable();
    qid_nums.dedup();
    let vulns = findings::lookup_vulns(kb_fetch, settings, username, password, &qid_nums, false)?;
    let kb_by_qid: HashMap<String, Vuln> = vulns.into_iter().map(|v| (v.qid.clone(), v)).collect();

    let mut rows = Vec::new();
    for b in bulletins {
        rows.extend(match_bulletin(b, &cve_qids, &hosts_by_qid, &kb_by_qid));
    }

    let sla_rows = sla_from_matches(
        &rows,
        &hosts_by_qid,
        &kb_by_qid,
        policy,
        as_of_unix,
        as_of_text,
    );
    Ok(CompareResult {
        rows,
        sla_rows,
        notes,
        truncated,
    })
}

fn merge_hosts(into: &mut Vec<Host>, extra: Vec<Host>) {
    for h in extra {
        if let Some(existing) = into.iter_mut().find(|e| e.id == h.id && !h.id.is_empty()) {
            for d in h.detections {
                if !existing.detections.iter().any(|x| x.qid == d.qid) {
                    existing.detections.push(d);
                }
            }
        } else if let Some(existing) = into.iter_mut().find(|e| e.ip == h.ip && !h.ip.is_empty()) {
            for d in h.detections {
                if !existing.detections.iter().any(|x| x.qid == d.qid) {
                    existing.detections.push(d);
                }
            }
        } else {
            into.push(h);
        }
    }
}

fn kb_cves(v: Option<&Vuln>) -> Vec<String> {
    v.map(|v| {
        v.cves
            .iter()
            .map(|c| c.id.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn overlap(alert: &[String], kb: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for c in alert {
        if let Ok(id) = kb::parse_cve(c) {
            if kb.iter().any(|k| k == &id) && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out
}

fn qid_set_for(cves: &[String], cve_qids: &BTreeMap<String, Vec<u64>>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for c in cves {
        if let Ok(id) = kb::parse_cve(c) {
            if let Some(qids) = cve_qids.get(&id) {
                for q in qids {
                    set.insert(q.to_string());
                }
            }
        }
    }
    set
}

fn match_bulletin(
    b: &Bulletin,
    cve_qids: &BTreeMap<String, Vec<u64>>,
    hosts: &[Host],
    kb: &HashMap<String, Vuln>,
) -> Vec<MatchRow> {
    if b.cve_names.is_empty() {
        return vec![unmatched(
            "bulletin",
            &b.bulletin_id,
            &b.title,
            "bulletin has no CVE names",
        )];
    }
    let qids = qid_set_for(&b.cve_names, cve_qids);
    if qids.is_empty() {
        return vec![unmatched(
            "bulletin",
            &b.bulletin_id,
            &b.title,
            "no Knowledge Base QID for the bulletin CVEs",
        )];
    }
    let mut rows = Vec::new();
    for h in hosts {
        for d in &h.detections {
            if !qids.contains(&d.qid) {
                continue;
            }
            let vuln = kb.get(&d.qid);
            let shared = overlap(&b.cve_names, &kb_cves(vuln));
            if shared.is_empty() && vuln.is_some() {
                continue;
            }
            rows.push(hit_row(
                AlertBits {
                    kind: "bulletin",
                    id: &b.bulletin_id,
                    title: &b.title,
                    match_kind: "cve",
                },
                h,
                d,
                vuln,
                &shared,
            ));
        }
    }
    if rows.is_empty() {
        rows.push(unmatched(
            "bulletin",
            &b.bulletin_id,
            &b.title,
            "no Qualys detection for the bulletin CVEs",
        ));
    }
    rows
}

fn unmatched(kind: &str, id: &str, title: &str, note: &str) -> MatchRow {
    MatchRow {
        alert_kind: kind.into(),
        alert_id: id.into(),
        alert_title: title.into(),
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
        note: note.into(),
    }
}

struct AlertBits<'a> {
    kind: &'a str,
    id: &'a str,
    title: &'a str,
    match_kind: &'a str,
}

fn hit_row(
    alert: AlertBits<'_>,
    h: &Host,
    d: &Detection,
    vuln: Option<&Vuln>,
    shared: &[String],
) -> MatchRow {
    let severity = detection_severity(d, vuln);
    MatchRow {
        alert_kind: alert.kind.into(),
        alert_id: alert.id.into(),
        alert_title: alert.title.into(),
        match_kind: alert.match_kind.into(),
        host_name: findings::display_name(h),
        host_ip: h.ip.clone(),
        host_id: h.id.clone(),
        qid: d.qid.clone(),
        title: vuln.map(|v| v.title.clone()).unwrap_or_default(),
        qualys_severity: severity,
        status: d.status.clone(),
        patchable: vuln.map(|v| v.patchable.clone()).unwrap_or_default(),
        cves: if shared.is_empty() {
            kb_cves(vuln).join(", ")
        } else {
            shared.join(", ")
        },
        first_found: d.first_found.clone(),
        last_fixed: d.last_fixed.clone(),
        note: String::new(),
    }
}

fn detection_severity(d: &Detection, vuln: Option<&Vuln>) -> String {
    if !d.severity.trim().is_empty() {
        d.severity.trim().to_string()
    } else {
        vuln.map(|v| v.severity.trim().to_string())
            .unwrap_or_default()
    }
}

fn sla_from_matches(
    rows: &[MatchRow],
    hosts: &[Host],
    kb: &HashMap<String, Vuln>,
    policy: &Policy,
    as_of_unix: i64,
    as_of_text: &str,
) -> Vec<SlaRow> {
    let mut keys: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for r in rows {
        if r.qid.is_empty() || r.host_id.is_empty() && r.host_ip.is_empty() {
            continue;
        }
        if r.match_kind == "unmatched" || r.match_kind == "host" {
            continue;
        }
        let host_key = if !r.host_id.is_empty() {
            r.host_id.clone()
        } else {
            r.host_ip.clone()
        };
        let alert = format!("{}:{}", r.alert_kind, r.alert_id);
        keys.entry((host_key, r.qid.clone()))
            .or_default()
            .push(alert);
    }
    let mut out = Vec::new();
    for ((host_key, qid), mut alerts) in keys {
        alerts.sort();
        alerts.dedup();
        let Some(h) = hosts.iter().find(|h| h.id == host_key || h.ip == host_key) else {
            continue;
        };
        let Some(d) = h.detections.iter().find(|d| d.qid == qid) else {
            continue;
        };
        let vuln = kb.get(&qid);
        let cves = kb_cves(vuln);
        let severity = detection_severity(d, vuln);
        let patchable = vuln.map(|v| v.patchable.clone()).unwrap_or_default();
        let verdict = sla::evaluate(
            &sla::FindingClock {
                severity: &severity,
                patchable: &patchable,
                status: &d.status,
                first_found: &d.first_found,
                last_fixed: &d.last_fixed,
                qid: &qid,
                cves: &cves,
            },
            policy,
            as_of_unix,
            as_of_text,
        );
        out.push(SlaRow {
            host_name: findings::display_name(h),
            host_ip: h.ip.clone(),
            host_id: h.id.clone(),
            qid,
            title: vuln.map(|v| v.title.clone()).unwrap_or_default(),
            qualys_severity: severity,
            patchable,
            status: d.status.clone(),
            first_found: d.first_found.clone(),
            last_fixed: d.last_fixed.clone(),
            cves: cves.join(", "),
            alerts: alerts.join(", "),
            verdict,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::Detection;

    fn host() -> Host {
        Host {
            id: "1001".into(),
            ip: "192.0.2.10".into(),
            dns: "host01.example.test".into(),
            detections: vec![Detection {
                qid: "900001".into(),
                severity: "4".into(),
                status: "Active".into(),
                first_found: "2026-12-01T00:00:00Z".into(),
                ..Detection::default()
            }],
            ..Host::default()
        }
    }

    #[test]
    fn bulletin_matches_cve_qid_on_host() {
        let b = Bulletin {
            bulletin_id: "ESB-2099.0001".into(),
            title: "Synthetic".into(),
            cve_names: vec!["CVE-2099-0001".into()],
            ..Bulletin::default()
        };
        let mut cve_qids = BTreeMap::new();
        cve_qids.insert("CVE-2099-0001".into(), vec![900001]);
        let mut kb = HashMap::new();
        kb.insert(
            "900001".into(),
            Vuln {
                qid: "900001".into(),
                severity: "4".into(),
                title: "Synthetic QID".into(),
                patchable: "1".into(),
                cves: vec![kb::Cve {
                    id: "CVE-2099-0001".into(),
                    url: String::new(),
                }],
                ..Vuln::default()
            },
        );
        let rows = match_bulletin(&b, &cve_qids, &[host()], &kb);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].match_kind, "cve");
        assert_eq!(rows[0].qid, "900001");
        assert_eq!(rows[0].host_ip, "192.0.2.10");
    }
}
