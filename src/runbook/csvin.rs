//! Offline mode: read a Qualys CSV export into the same internal model as
//! the API path.
//!
//! Metadata lines before the column header (the first row with IP, DNS and
//! QID) are not findings; request parameters echoed there
//! (echo_request=1) and an Affect Running Kernel column are kept as
//! evidence for the exclusions in [super::exclude]. Multi-line quoted cells are handled by
//! the csv crate. The bytes are read as UTF-8, else as Windows-1252.

use super::engine::Finding;
use super::exclude::{self, CsvEvidence};

/// A parsed export: findings in file order and the exclusion evidence.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub evidence: CsvEvidence,
}

pub const REQUIRED: [&str; 8] = [
    "IP",
    "DNS",
    "OS",
    "QID",
    "Title",
    "Severity",
    "Vuln Status",
    "First Detected",
];

/// Decode as UTF-8 (with or without BOM), else Windows-1252.
pub fn decode(bytes: &[u8]) -> String {
    let b = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::WINDOWS_1252.decode(b).0.into_owned(),
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split([',', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

fn vtype(s: &str) -> String {
    match s.trim().to_ascii_lowercase().as_str() {
        "vuln" | "confirmed" => "confirmed".into(),
        "practice" | "potential" => "potential".into(),
        "ig" | "info" => "ig".into(),
        other => other.to_string(),
    }
}

/// Parse report text.
pub fn parse(text: &str) -> Result<Report, String> {
    let mut rd = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut header: Option<Vec<String>> = None;
    let mut out = Vec::new();
    let mut evidence = CsvEvidence::default();
    let mut kernel_col: Option<usize> = None;
    for rec in rd.records() {
        let rec = rec.map_err(|e| format!("could not read the CSV: {e}"))?;
        let Some(h) = &header else {
            let cells: Vec<String> = rec.iter().map(|c| c.trim().to_string()).collect();
            if ["IP", "DNS", "QID"]
                .iter()
                .all(|k| cells.iter().any(|c| c == k))
            {
                let missing: Vec<&str> = REQUIRED
                    .iter()
                    .copied()
                    .filter(|r| !cells.iter().any(|c| c == r))
                    .collect();
                if !missing.is_empty() {
                    return Err(format!(
                        "the CSV is missing required columns: {}",
                        missing.join(", ")
                    ));
                }
                kernel_col = cells.iter().position(|c| exclude::is_kernel_column(c));
                evidence.kernel_column = kernel_col.is_some();
                header = Some(cells);
            } else {
                evidence.params.extend(exclude::params_from_row(&cells));
            }
            continue;
        };
        if rec.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let get = |name: &str| -> String {
            h.iter()
                .position(|c| c == name)
                .and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let first = |names: &[&str]| -> String {
            names
                .iter()
                .map(|n| get(n))
                .find(|v| !v.is_empty())
                .unwrap_or_default()
        };
        let line = rec.position().map(|p| p.line()).unwrap_or(0);
        let qid: u64 = get("QID")
            .parse()
            .map_err(|_| format!("CSV line {line}: invalid QID '{}'", get("QID")))?;
        let severity: u8 = get("Severity")
            .parse()
            .map_err(|_| format!("CSV line {line}: invalid Severity '{}'", get("Severity")))?;
        let qds_factors = Vec::new();
        let running_kernel = match kernel_col {
            Some(i) => exclude::parse_flag(rec.get(i).unwrap_or(""))
                .map_err(|e| format!("CSV line {line}: {e}"))?,
            None => None,
        };
        out.push(Finding {
            host_id: first(&["Host ID", "QG HostID"]),
            ip: get("IP"),
            dns: get("DNS"),
            netbios: get("NetBIOS"),
            os: get("OS"),
            tracking: get("Tracking Method"),
            tags: split_list(&get("Associated Tags")),
            qid,
            title: get("Title"),
            vuln_status: get("Vuln Status"),
            vtype: vtype(&get("Type")),
            severity,
            port: get("Port"),
            protocol: get("Protocol"),
            fqdn: get("FQDN"),
            ssl: get("SSL"),
            first_detected: get("First Detected"),
            last_detected: get("Last Detected"),
            times_detected: get("Times Detected"),
            last_fixed: get("Date Last Fixed"),
            cves: split_list(&get("CVE ID")),
            vendor_refs: split_list(&get("Vendor Reference")),
            bugtraq: split_list(&get("Bugtraq ID")),
            cvss: first(&["CVSS Base", "CVSS"]),
            cvss3: first(&["CVSS3.1 Base", "CVSS3.1", "CVSS3 Base", "CVSS3"]),
            threat: get("Threat"),
            solution: get("Solution"),
            results: get("Results"),
            pci: get("PCI Vuln"),
            category: get("Category"),
            qds: get("QDS"),
            qds_factors,
            ars: get("ARS"),
            acs: get("ACS"),
            trurisk: first(&["TruRisk Score", "TruRisk"]),
            running_kernel,
        });
    }
    if header.is_none() {
        return Err("no column header found: expected a row with IP, DNS and QID".into());
    }
    Ok(Report {
        findings: out,
        evidence,
    })
}

/// Read a report file.
pub fn load(path: &std::path::Path) -> Result<Report, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&decode(&bytes)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Keep findings whose Associated Tags match the selection (exact, case
/// sensitive). Empty `tags` keeps everything.
pub fn filter_tags(findings: Vec<Finding>, tags: &[String], match_all: bool) -> Vec<Finding> {
    if tags.is_empty() {
        return findings;
    }
    findings
        .into_iter()
        .filter(|f| {
            if match_all {
                tags.iter().all(|t| f.tags.contains(t))
            } else {
                tags.iter().any(|t| f.tags.contains(t))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const CSV: &str = include_str!("../../examples/runbook/scan_report_synthetic.csv");

    #[test]
    fn reads_the_synthetic_report() {
        let rep = parse(CSV).unwrap();
        assert!(exclude::plan_csv(&rep.evidence).is_ok());
        let f = rep.findings;
        let k = |q: u64| f.iter().find(|x| x.qid == q).unwrap().running_kernel;
        assert_eq!(k(900007), Some(true));
        assert_eq!(k(900016), Some(false));
        assert_eq!(k(900001), None);
        assert!(f.len() > 10);
        let r = f.iter().find(|x| x.qid == 900002).unwrap();
        assert_eq!(r.dns, "host01.example.test");
        assert!(r.results.contains('\n'), "multi-line cell kept");
        assert!(r.tags.contains(&"SITE-A".to_string()));
        assert_eq!(r.vtype, "confirmed");
        assert!(!r.cves.is_empty());
    }

    #[test]
    fn metadata_lines_and_missing_columns() {
        let t = "\"Scan Results\",\"x\"\n\"Report\"\nIP,DNS,QID,Title\n192.0.2.1,host01.example.test,900001,T\n";
        let e = parse(t).unwrap_err();
        assert!(
            e.contains("OS") && e.contains("Severity") && e.contains("First Detected"),
            "{e}"
        );
        assert!(parse("a,b\n1,2\n")
            .unwrap_err()
            .contains("no column header"));
        let t = "IP,DNS,OS,QID,Title,Severity,Vuln Status,First Detected\n192.0.2.1,h,Windows,x,T,4,Active,2026-01-01\n";
        assert!(parse(t).unwrap_err().contains("line 2"));
    }

    #[test]
    fn echoed_parameters_and_the_kernel_column_are_evidence() {
        let head = "IP,DNS,OS,QID,Title,Severity,Vuln Status,First Detected";
        let t = format!("\"filter_superseded_qids\",\"1\"\n\"arf_kernel_filter=1\"\n{head}\n");
        let r = parse(&t).unwrap();
        assert!(!r.evidence.kernel_column);
        assert_eq!(
            exclude::plan_csv(&r.evidence).unwrap().kernel,
            exclude::KernelSignal::Source
        );
        // Without the echo the same rows are refused.
        assert!(exclude::plan_csv(&parse(&format!("{head}\n")).unwrap().evidence).is_err());
        let t = format!(
            "{head},AFFECT_RUNNING_KERNEL\n192.0.2.1,h,Linux,900001,T,4,Active,2026-01-01,maybe\n"
        );
        assert!(parse(&t).unwrap_err().contains("line 2"));
    }

    #[test]
    fn windows_1252_fallback() {
        let mut b = b"IP,DNS,OS,QID,Title,Severity,Vuln Status,First Detected\n192.0.2.1,host01.example.test,Windows,900001,Caf".to_vec();
        b.push(0xE9);
        b.extend_from_slice(b" title,4,Active,2026-01-01\n");
        let f = parse(&decode(&b)).unwrap().findings;
        assert_eq!(f[0].title, "Caf\u{e9} title");
        let bom = [b"\xEF\xBB\xBF".as_slice(), b"IP,DNS".as_slice()].concat();
        assert_eq!(decode(&bom), "IP,DNS");
    }

    #[test]
    fn tag_filter_is_exact_and_case_sensitive() {
        let mk = |tags: &[&str]| Finding {
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        };
        let v = vec![
            mk(&["SITE-A", "Web-Tier"]),
            mk(&["SITE-B"]),
            mk(&["site-a"]),
        ];
        assert_eq!(filter_tags(v.clone(), &["SITE-A".into()], false).len(), 1);
        assert_eq!(
            filter_tags(v.clone(), &["SITE-A".into(), "SITE-B".into()], false).len(),
            2
        );
        assert_eq!(
            filter_tags(v.clone(), &["SITE-A".into(), "Web-Tier".into()], true).len(),
            1
        );
        assert_eq!(filter_tags(v, &[], false).len(), 3);
    }
}
