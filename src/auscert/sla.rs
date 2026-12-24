//! Remediation SLA for one Qualys detection on one asset.
//!
//! The clock starts at FIRST_FOUND_DATETIME. It ends at LAST_FIXED_DATETIME
//! when the detection is Fixed. Open findings are measured to the as-of time.
//! Severity 1 and 2 have no SLA. Severity 5 uses the analyst policy file.

use super::policy::{self, Policy};
use crate::trend;

pub const NO_SLA: &str = "No SLA set";
pub const DAYS_UNSET: &str = "SLA days not configured";
pub const WITHIN: &str = "within SLA";
pub const BREACHED: &str = "breached";
pub const NO_FIRST: &str = "No first found date";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub sla_class: String,
    pub sla_days: Option<u32>,
    pub elapsed_days: Option<i64>,
    pub clock_end: String,
    pub verdict: String,
    pub outside_policy: bool,
}

pub struct FindingClock<'a> {
    pub severity: &'a str,
    pub patchable: &'a str,
    pub status: &'a str,
    pub first_found: &'a str,
    pub last_fixed: &'a str,
    pub qid: &'a str,
    pub cves: &'a [String],
}

pub fn evaluate(
    finding: &FindingClock<'_>,
    policy: &Policy,
    as_of_unix: i64,
    as_of_text: &str,
) -> Verdict {
    let severity = finding.severity;
    let patchable = finding.patchable;
    let status = finding.status;
    let first_found = finding.first_found;
    let last_fixed = finding.last_fixed;
    let qid = finding.qid;
    let cves = finding.cves;
    let outside = policy::is_outside(policy, qid, cves);
    let sev = severity.trim();
    let (sla_class, sla_days) = class_and_days(sev, patchable, outside, policy);
    let Some(start) = trend::parse_datetime(first_found) else {
        return Verdict {
            sla_class,
            sla_days,
            elapsed_days: None,
            clock_end: String::new(),
            verdict: NO_FIRST.into(),
            outside_policy: outside,
        };
    };
    let fixed = status.trim().eq_ignore_ascii_case("Fixed");
    let (end, clock_end) = if fixed {
        match trend::parse_datetime(last_fixed) {
            Some(t) => (t, last_fixed.trim().to_string()),
            None => (as_of_unix, as_of_text.to_string()),
        }
    } else {
        (as_of_unix, as_of_text.to_string())
    };
    let elapsed = ((end - start).max(0)) / 86_400;
    let verdict = match (sla_days, sev) {
        (_, "1" | "2") => NO_SLA.to_string(),
        (None, _) if matches!(sev, "3" | "4" | "5") => DAYS_UNSET.to_string(),
        (Some(days), _) => {
            if elapsed <= i64::from(days) {
                WITHIN.to_string()
            } else {
                BREACHED.to_string()
            }
        }
        (None, _) => NO_SLA.to_string(),
    };
    Verdict {
        sla_class,
        sla_days,
        elapsed_days: Some(elapsed),
        clock_end,
        verdict,
        outside_policy: outside,
    }
}

fn class_and_days(
    sev: &str,
    patchable: &str,
    outside: bool,
    policy: &Policy,
) -> (String, Option<u32>) {
    match sev {
        "1" | "2" => (NO_SLA.into(), None),
        "3" => match policy.severity_3_days {
            Some(d) => ("severity 3".into(), Some(d)),
            None => (DAYS_UNSET.into(), None),
        },
        "4" => match policy.severity_4_days {
            Some(d) => ("severity 4".into(), Some(d)),
            None => (DAYS_UNSET.into(), None),
        },
        "5" if outside => match policy.severity_5_outside_policy_days {
            Some(d) => ("severity 5 listed outside policy".into(), Some(d)),
            None => (DAYS_UNSET.into(), None),
        },
        "5" if patchable.trim() == "1" => match policy.severity_5_patchable_days {
            Some(d) => ("severity 5 patchable".into(), Some(d)),
            None => (DAYS_UNSET.into(), None),
        },
        "5" => match policy.severity_5_outside_policy_days {
            Some(d) => ("severity 5 not patchable".into(), Some(d)),
            None => (DAYS_UNSET.into(), None),
        },
        _ => (NO_SLA.into(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auscert::policy::Policy;

    fn policy() -> Policy {
        Policy {
            severity_5_outside_policy_days: Some(14),
            severity_5_patchable_days: Some(7),
            severity_4_days: Some(21),
            severity_3_days: Some(30),
            outside_qids: vec!["900005".into()],
            ..Policy::default()
        }
    }

    #[test]
    fn open_and_fixed_clocks() {
        let p = policy();
        let as_of = trend::parse_datetime("2026-12-10T00:00:00Z").unwrap();
        let open = evaluate(
            &FindingClock {
                severity: "4",
                patchable: "1",
                status: "Active",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "",
                qid: "900001",
                cves: &[],
            },
            &p,
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(open.elapsed_days, Some(9));
        assert_eq!(open.verdict, WITHIN);
        let late = evaluate(
            &FindingClock {
                severity: "4",
                patchable: "1",
                status: "Active",
                first_found: "2026-11-01T00:00:00Z",
                last_fixed: "",
                qid: "900001",
                cves: &[],
            },
            &p,
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(late.verdict, BREACHED);
        let fixed = evaluate(
            &FindingClock {
                severity: "5",
                patchable: "1",
                status: "Fixed",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "2026-12-05T00:00:00Z",
                qid: "900001",
                cves: &[],
            },
            &p,
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(fixed.elapsed_days, Some(4));
        assert_eq!(fixed.verdict, WITHIN);
        assert_eq!(fixed.clock_end, "2026-12-05T00:00:00Z");
    }

    #[test]
    fn severity_rules() {
        let p = policy();
        let as_of = trend::parse_datetime("2026-12-10T00:00:00Z").unwrap();
        let low = evaluate(
            &FindingClock {
                severity: "2",
                patchable: "1",
                status: "Active",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "",
                qid: "900001",
                cves: &[],
            },
            &p,
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(low.verdict, NO_SLA);
        let outside = evaluate(
            &FindingClock {
                severity: "5",
                patchable: "0",
                status: "Active",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "",
                qid: "900005",
                cves: &[],
            },
            &p,
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(outside.sla_class, "severity 5 listed outside policy");
        assert_eq!(outside.sla_days, Some(14));
        let unpatchable = evaluate(
            &FindingClock {
                severity: "5",
                patchable: "0",
                status: "Active",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "",
                qid: "900001",
                cves: &[],
            },
            &p,
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(unpatchable.sla_class, "severity 5 not patchable");
        assert_eq!(unpatchable.sla_days, Some(14));
        let unset = evaluate(
            &FindingClock {
                severity: "5",
                patchable: "0",
                status: "Active",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "",
                qid: "900001",
                cves: &[],
            },
            &Policy::default(),
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(unset.verdict, DAYS_UNSET);
        let unset = evaluate(
            &FindingClock {
                severity: "3",
                patchable: "1",
                status: "Active",
                first_found: "2026-12-01T00:00:00Z",
                last_fixed: "",
                qid: "900001",
                cves: &[],
            },
            &Policy::default(),
            as_of,
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(unset.verdict, DAYS_UNSET);
    }
}
