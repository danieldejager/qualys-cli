//! Analyst-managed SLA days and the severity 5 outside-policy list.
//!
//! No organisation day counts are hard-coded. Missing files mean the days
//! are unset and the outside-policy list is empty.

use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

pub const EXAMPLE_SLA: &str = "\
# Remediation SLA days. Leave a value commented until the organisation sets it.
# The CLI does not invent day counts.
#
# severity_5_outside_policy_days = 0
# severity_5_patchable_days = 0
# severity_4_days = 0
# severity_3_days = 0
";

pub const EXAMPLE_OUTSIDE: &str = "\
# Severity 5 findings that Qualys marks patchable, but that sit outside
# the patching policy. Match a finding when its QID is listed, or when
# any of its CVEs is listed. A severity 5 finding that is not patchable
# uses severity_5_outside_policy_days even when it is not listed here.

qids = []
cves = []
";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub severity_5_outside_policy_days: Option<u32>,
    pub severity_5_patchable_days: Option<u32>,
    pub severity_4_days: Option<u32>,
    pub severity_3_days: Option<u32>,
    pub outside_qids: Vec<String>,
    pub outside_cves: Vec<String>,
    pub sla_path: PathBuf,
    pub outside_path: PathBuf,
    pub sla_present: bool,
    pub outside_present: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlaFile {
    severity_5_outside_policy_days: Option<u32>,
    severity_5_patchable_days: Option<u32>,
    severity_4_days: Option<u32>,
    severity_3_days: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutsideFile {
    #[serde(default)]
    qids: Vec<toml::Value>,
    #[serde(default)]
    cves: Vec<String>,
}

pub fn load(dir: &Path) -> Result<Policy, String> {
    let sla_path = dir.join(super::paths::SLA_FILE);
    let outside_path = dir.join(super::paths::OUTSIDE_FILE);
    let mut policy = Policy {
        sla_path: sla_path.clone(),
        outside_path: outside_path.clone(),
        ..Policy::default()
    };
    if sla_path.is_file() {
        policy.sla_present = true;
        let text =
            fs::read_to_string(&sla_path).map_err(|e| format!("{}: {e}", sla_path.display()))?;
        let file: SlaFile =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", sla_path.display()))?;
        policy.severity_5_outside_policy_days = check_days(
            file.severity_5_outside_policy_days,
            "severity_5_outside_policy_days",
        )?;
        policy.severity_5_patchable_days =
            check_days(file.severity_5_patchable_days, "severity_5_patchable_days")?;
        policy.severity_4_days = check_days(file.severity_4_days, "severity_4_days")?;
        policy.severity_3_days = check_days(file.severity_3_days, "severity_3_days")?;
    }
    if outside_path.is_file() {
        policy.outside_present = true;
        let text = fs::read_to_string(&outside_path)
            .map_err(|e| format!("{}: {e}", outside_path.display()))?;
        let file: OutsideFile =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", outside_path.display()))?;
        for q in file.qids {
            let s = match q {
                toml::Value::Integer(n) if n > 0 => n.to_string(),
                toml::Value::String(s) => s.trim().to_string(),
                other => return Err(format!("{}: invalid QID {other}", outside_path.display())),
            };
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s == "0" {
                return Err(format!("{}: invalid QID '{s}'", outside_path.display()));
            }
            if !policy.outside_qids.contains(&s) {
                policy.outside_qids.push(s);
            }
        }
        for c in file.cves {
            let id =
                crate::kb::parse_cve(&c).map_err(|e| format!("{}: {e}", outside_path.display()))?;
            if !policy.outside_cves.contains(&id) {
                policy.outside_cves.push(id);
            }
        }
    }
    Ok(policy)
}

fn check_days(v: Option<u32>, name: &str) -> Result<Option<u32>, String> {
    match v {
        None => Ok(None),
        Some(0) => Err(format!("{name} must be at least 1")),
        Some(n) if n > 3650 => Err(format!("{name} must be at most 3650")),
        Some(n) => Ok(Some(n)),
    }
}

pub fn is_outside(policy: &Policy, qid: &str, cves: &[String]) -> bool {
    if policy.outside_qids.iter().any(|q| q == qid) {
        return true;
    }
    cves.iter().any(|c| {
        let up = c.trim().to_ascii_uppercase();
        policy.outside_cves.iter().any(|o| o == &up)
    })
}

/// Write example policy files. Never overwrites unless `force` is set.
pub fn write_examples(dir: &Path, force: bool) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let sla = dir.join(super::paths::SLA_FILE);
    let outside = dir.join(super::paths::OUTSIDE_FILE);
    write_one(&sla, EXAMPLE_SLA, force)?;
    write_one(&outside, EXAMPLE_OUTSIDE, force)?;
    Ok((sla, outside))
}

fn write_one(path: &Path, text: &str, force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "{} already exists; pass --force to replace it",
            path.display()
        ));
    }
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_files_leave_days_unset() {
        let dir = tempfile::tempdir().unwrap();
        let p = load(dir.path()).unwrap();
        assert!(p.severity_5_outside_policy_days.is_none());
        assert!(p.severity_5_patchable_days.is_none());
        assert!(p.outside_qids.is_empty());
        assert!(!p.sla_present);
    }

    #[test]
    fn loads_days_and_outside_list() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sla.toml"),
            "severity_5_outside_policy_days = 14\nseverity_5_patchable_days = 7\nseverity_4_days = 21\nseverity_3_days = 30\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("outside-policy.toml"),
            "qids = [900001, \"900002\"]\ncves = [\"CVE-2099-0001\"]\n",
        )
        .unwrap();
        let p = load(dir.path()).unwrap();
        assert_eq!(p.severity_5_patchable_days, Some(7));
        assert!(is_outside(&p, "900001", &[]));
        assert!(is_outside(&p, "1", &["cve-2099-0001".into()]));
        assert!(!is_outside(&p, "900099", &["CVE-2099-0099".into()]));
    }

    #[test]
    fn example_files_have_no_day_counts() {
        assert!(!EXAMPLE_SLA.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains('=')
        }));
    }
}
