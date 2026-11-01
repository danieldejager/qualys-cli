//! CSV export of the affected hosts table. RFC 4180 quoting plus OWASP CSV
//! injection guidance: a cell starting with = + - @ tab or carriage return
//! gets a leading apostrophe so spreadsheets treat it as text.

use crate::hosts::{name_of, Host};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Most numeric suffixes tried before giving up (qid-N-hosts-999.csv).
const MAX_SUFFIX: u32 = 999;

pub const HEADER: [&str; 6] = ["IP", "HOSTNAME", "OS", "LAST_DETECTED", "STATUS", "HOST_ID"];

/// Escape one cell.
pub fn cell(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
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

fn row(cells: &[&str]) -> String {
    let mut line = cells.iter().map(|c| cell(c)).collect::<Vec<_>>().join(",");
    line.push_str("\r\n");
    line
}

/// The CSV text for the hosts of `qid` (detection fields for that QID).
pub fn to_csv(qid: &str, hosts: &[Host]) -> String {
    let mut out = row(&HEADER);
    for h in hosts {
        let d = h.detections.iter().find(|d| d.qid == qid);
        out.push_str(&row(&[
            &h.ip,
            name_of(h),
            &h.os,
            d.map(|d| d.last_found.as_str()).unwrap_or(""),
            d.map(|d| d.status.as_str()).unwrap_or(""),
            &h.id,
        ]));
    }
    out
}

/// Write the CSV into `dir` as qid-<QID>-hosts.csv, never overwriting: if
/// the name exists, qid-<QID>-hosts-1.csv, -2 and so on. The file is created
/// with create_new, so a file appearing in between is never clobbered.
pub fn export(dir: &Path, qid: &str, hosts: &[Host]) -> Result<PathBuf, String> {
    if qid.is_empty() || !qid.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid QID '{qid}' for a file name"));
    }
    let data = to_csv(qid, hosts);
    for n in 0..=MAX_SUFFIX {
        let name = if n == 0 {
            format!("qid-{qid}-hosts.csv")
        } else {
            format!("qid-{qid}-hosts-{n}.csv")
        };
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(data.as_bytes())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err(format!(
        "too many existing qid-{qid}-hosts files in {}",
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::Detection;

    #[test]
    fn escaping() {
        assert_eq!(cell("plain"), "plain");
        assert_eq!(cell("a,b"), "\"a,b\"");
        assert_eq!(cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(cell("two\nlines"), "\"two\nlines\"");
        assert_eq!(cell("cr\rhere"), "\"cr\rhere\"");
        assert_eq!(cell(""), "");
    }

    #[test]
    fn formula_injection_is_neutralised() {
        assert_eq!(cell("=1+1"), "\"'=1+1\"");
        assert_eq!(cell("+SUM(A1)"), "\"'+SUM(A1)\"");
        assert_eq!(cell("-2"), "\"'-2\"");
        assert_eq!(cell("@cmd"), "\"'@cmd\"");
        assert_eq!(cell("\tx"), "\"'\tx\"");
        assert_eq!(
            cell("=HYPERLINK(\"x\",\"y\")"),
            "\"'=HYPERLINK(\"\"x\"\",\"\"y\"\")\""
        );
        // Not at the start: left alone.
        assert_eq!(cell("a=b"), "a=b");
    }

    fn hosts() -> Vec<Host> {
        vec![Host {
            id: "1001".into(),
            ip: "192.0.2.10".into(),
            os: "Synthetic, OS".into(),
            dns: "=evil.example.invalid".into(),
            detections: vec![Detection {
                qid: "900001".into(),
                status: "Active".into(),
                last_found: "2026-01-02T00:00:00Z".into(),
                ..Default::default()
            }],
            ..Default::default()
        }]
    }

    #[test]
    fn csv_rows() {
        let s = to_csv("900001", &hosts());
        assert_eq!(
            s,
            "IP,HOSTNAME,OS,LAST_DETECTED,STATUS,HOST_ID\r\n\
             192.0.2.10,\"'=evil.example.invalid\",\"Synthetic, OS\",2026-01-02T00:00:00Z,Active,1001\r\n"
        );
    }

    #[test]
    fn export_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let p0 = export(dir.path(), "900001", &hosts()).unwrap();
        assert_eq!(p0.file_name().unwrap(), "qid-900001-hosts.csv");
        std::fs::write(&p0, "keep me").unwrap();
        let p1 = export(dir.path(), "900001", &hosts()).unwrap();
        assert_eq!(p1.file_name().unwrap(), "qid-900001-hosts-1.csv");
        let p2 = export(dir.path(), "900001", &[]).unwrap();
        assert_eq!(p2.file_name().unwrap(), "qid-900001-hosts-2.csv");
        assert_eq!(std::fs::read_to_string(&p0).unwrap(), "keep me");
        assert!(std::fs::read_to_string(&p1).unwrap().contains("192.0.2.10"));
        assert!(export(dir.path(), "../x", &[]).is_err());
    }
}
