//! Superseded QIDs and findings on non-running kernels never reach a
//! workbook. API mode asks Qualys to remove both at source; CSV mode must
//! prove each exclusion from the file itself, or the run stops (fail closed).
//!
//! Signals (Qualys documentation):
//! - Host List Detection API, filter_superseded_qids, arf_kernel_filter,
//!   AFFECT_RUNNING_KERNEL and echo_request (HEADER_CSV lists the request
//!   parameters in CSV output):
//!   https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm
//! - Supersession is decided per host ("superseded by another QID detected
//!   on the same host"), Cloud Platform 10.8 API release notes:
//!   https://cdn2.qualys.com/docs/release-notes/qualys-cloud-platform-10.8-api-release-notes.pdf
//!   and by walking a patch tree built from the host's detected QIDs:
//!   https://docs.qualys.com/en/vm/latest/search_lists/search_lists_exclude_superseded_patches.htm
//! - The KnowledgeBase API documents no supersession field, so superseded
//!   rows cannot be found afterwards from a QID:
//!   https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/kbase/knowledgebase.htm
//!
//! CSV rules:
//! - Superseded: the header above the column row must echo
//!   filter_superseded_qids=1. There is no per-row signal, so nothing is
//!   counted locally ("applied at source").
//! - Non-running kernel: an Affect Running Kernel column (0 = non-running,
//!   removed and counted; 1 = running, kept; empty = not kernel related,
//!   kept), else a header echo of arf_kernel_filter=1 or 3 (both return no
//!   non-running kernel findings).
//! - Anything else is an error and no workbook is saved. There is no
//!   override.

use super::engine::Finding;
use schemars::JsonSchema;
use serde::Serialize;

/// Where an exclusion was applied.
#[derive(Debug, Clone, Copy, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Applied {
    /// Qualys removed the rows before they reached this run; it does not
    /// report how many.
    AtSource,
    /// This run removed the rows it was given, and counted them.
    InThisRun,
}

/// One exclusion reason.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct Exclusion {
    pub applied: Applied,
    /// Rows removed by this run; null when applied at source only, because
    /// Qualys does not report the count.
    pub removed: Option<usize>,
    /// What proves the exclusion.
    pub evidence: String,
}

/// How superseded QIDs and non-running kernel findings were kept out of
/// one workbook, and how many this run removed.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct Exclusions {
    pub superseded: Exclusion,
    pub non_running_kernel: Exclusion,
}

impl Exclusion {
    /// Summary tab value and unit.
    pub fn cells(&self) -> (String, String) {
        match (self.applied, self.removed) {
            (Applied::InThisRun, Some(n)) => (n.to_string(), "findings removed".into()),
            _ => (
                "at source".into(),
                "removed by Qualys; count not reported".into(),
            ),
        }
    }
}

/// What a CSV header and columns say about the two exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CsvEvidence {
    /// Request parameters echoed above the column header (lower-case keys).
    pub params: Vec<(String, String)>,
    /// The file has an Affect Running Kernel column.
    pub kernel_column: bool,
}

impl CsvEvidence {
    fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// How the kernel exclusion is proven for a CSV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelSignal {
    Column,
    Source,
}

/// A CSV that passed the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvPlan {
    pub kernel: KernelSignal,
}

pub const FIX: &str = "Export from the Host List Detection API with output_format=CSV, echo_request=1, filter_superseded_qids=1 and arf_kernel_filter=4 (keeps the Affect Running Kernel column) or 1, or run without --from-csv to pull from the API";

/// Fail closed: decide both exclusions for a CSV or say what is missing.
pub fn plan_csv(ev: &CsvEvidence) -> Result<CsvPlan, String> {
    let mut missing = Vec::new();
    if ev.param("filter_superseded_qids") != Some("1") {
        missing.push(
            "superseded QIDs: the header does not echo filter_superseded_qids=1 (Qualys marks no superseded rows and the KnowledgeBase has no supersession field, so they cannot be removed afterwards)",
        );
    }
    let kernel = if ev.kernel_column {
        Some(KernelSignal::Column)
    } else if matches!(ev.param("arf_kernel_filter"), Some("1") | Some("3")) {
        Some(KernelSignal::Source)
    } else {
        missing.push(
            "non-running kernels: there is no Affect Running Kernel column and the header does not echo arf_kernel_filter=1 or 3",
        );
        None
    };
    match kernel {
        Some(kernel) if missing.is_empty() => Ok(CsvPlan { kernel }),
        _ => Err(format!(
            "the CSV cannot prove that excluded findings are left out, so no workbook was built. Missing: {}. {FIX}.",
            missing.join("; ")
        )),
    }
}

/// Drop rows marked as on a non-running kernel. Returns the rows kept and
/// the number removed.
fn drop_non_running(findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    let before = findings.len();
    let kept: Vec<Finding> = findings
        .into_iter()
        .filter(|f| f.running_kernel != Some(false))
        .collect();
    let n = before - kept.len();
    (kept, n)
}

/// Apply a CSV plan to rows that are already selected.
pub fn apply_csv(findings: Vec<Finding>, plan: &CsvPlan) -> (Vec<Finding>, Exclusions) {
    let superseded = Exclusion {
        applied: Applied::AtSource,
        removed: None,
        evidence: "CSV header echoes filter_superseded_qids=1".into(),
    };
    // A column wins: count what this run removes. With only the header
    // echo, Qualys already removed them.
    let (kept, non_running_kernel) = match plan.kernel {
        KernelSignal::Column => {
            let (kept, n) = drop_non_running(findings);
            (
                kept,
                Exclusion {
                    applied: Applied::InThisRun,
                    removed: Some(n),
                    evidence: "Affect Running Kernel column (0 removed)".into(),
                },
            )
        }
        KernelSignal::Source => {
            let (kept, _) = drop_non_running(findings);
            (
                kept,
                Exclusion {
                    applied: Applied::AtSource,
                    removed: None,
                    evidence: "CSV header echoes arf_kernel_filter=1 or 3".into(),
                },
            )
        }
    };
    (
        kept,
        Exclusions {
            superseded,
            non_running_kernel,
        },
    )
}

/// API mode: both filters are sent on every detection request. Any row
/// still marked AFFECT_RUNNING_KERNEL=0 is removed and counted.
pub fn apply_api(findings: Vec<Finding>) -> (Vec<Finding>, Exclusions) {
    let (kept, n) = drop_non_running(findings);
    let non_running_kernel = if n == 0 {
        Exclusion {
            applied: Applied::AtSource,
            removed: None,
            evidence: "arf_kernel_filter=1 sent on every detection request".into(),
        }
    } else {
        Exclusion {
            applied: Applied::InThisRun,
            removed: Some(n),
            evidence: "arf_kernel_filter=1 sent; rows still marked AFFECT_RUNNING_KERNEL=0 removed"
                .into(),
        }
    };
    (
        kept,
        Exclusions {
            superseded: Exclusion {
                applied: Applied::AtSource,
                removed: None,
                evidence: "filter_superseded_qids=1 sent on every detection request".into(),
            },
            non_running_kernel,
        },
    )
}

/// Parse an Affect Running Kernel cell: 1 running, 0 non-running, empty
/// not kernel related.
pub fn parse_flag(s: &str) -> Result<Option<bool>, String> {
    match s.trim() {
        "" => Ok(None),
        "1" => Ok(Some(true)),
        "0" => Ok(Some(false)),
        other => Err(format!(
            "Affect Running Kernel must be 0, 1 or empty, got '{other}'"
        )),
    }
}

/// Read request parameters from one metadata row: "name=value" cells
/// (also several joined with &), or a "name","value" pair.
pub fn params_from_row(cells: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    for cell in cells {
        for part in cell.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                if ident(&k) {
                    out.push((k, v.trim().to_string()));
                }
            }
        }
    }
    if cells.len() >= 2 && ident(cells[0].trim()) && !cells[0].contains('=') {
        out.push((
            cells[0].trim().to_ascii_lowercase(),
            cells[1].trim().to_string(),
        ));
    }
    out
}

/// True when a header cell names the Affect Running Kernel column
/// (AFFECT_RUNNING_KERNEL or Affect Running Kernel).
pub fn is_kernel_column(name: &str) -> bool {
    let n: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    n == "affectrunningkernel"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(params: &[(&str, &str)], col: bool) -> CsvEvidence {
        CsvEvidence {
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            kernel_column: col,
        }
    }

    fn row(qid: u64, k: Option<bool>) -> Finding {
        Finding {
            qid,
            running_kernel: k,
            ..Default::default()
        }
    }

    #[test]
    fn plan_needs_both_signals() {
        let e = plan_csv(&ev(&[], false)).unwrap_err();
        assert!(
            e.contains("filter_superseded_qids=1") && e.contains("Affect Running Kernel"),
            "{e}"
        );
        assert!(e.contains("run without --from-csv"), "{e}");
        let e = plan_csv(&ev(&[("filter_superseded_qids", "1")], false)).unwrap_err();
        assert!(
            !e.contains("superseded QIDs:") && e.contains("non-running kernels:"),
            "{e}"
        );
        let e = plan_csv(&ev(&[("arf_kernel_filter", "1")], true)).unwrap_err();
        assert!(
            e.contains("superseded QIDs:") && !e.contains("non-running kernels:"),
            "{e}"
        );
        // 0 (no filter), 2 (non-running only) and 4 (all) do not prove it.
        for v in ["0", "2", "4"] {
            assert!(plan_csv(&ev(
                &[("filter_superseded_qids", "1"), ("arf_kernel_filter", v)],
                false
            ))
            .is_err());
        }
        assert!(plan_csv(&ev(&[("filter_superseded_qids", "0")], true)).is_err());
        assert_eq!(
            plan_csv(&ev(
                &[("filter_superseded_qids", "1"), ("arf_kernel_filter", "3")],
                false
            ))
            .unwrap()
            .kernel,
            KernelSignal::Source
        );
        assert_eq!(
            plan_csv(&ev(&[("filter_superseded_qids", "1")], true))
                .unwrap()
                .kernel,
            KernelSignal::Column
        );
    }

    #[test]
    fn non_running_kernel_rows_are_removed_and_running_ones_kept() {
        let plan = CsvPlan {
            kernel: KernelSignal::Column,
        };
        let (kept, x) = apply_csv(
            vec![row(1, Some(true)), row(2, Some(false)), row(3, None)],
            &plan,
        );
        assert_eq!(kept.iter().map(|f| f.qid).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(x.non_running_kernel.removed, Some(1));
        assert_eq!(x.non_running_kernel.applied, Applied::InThisRun);
        assert_eq!(x.superseded.applied, Applied::AtSource);
        assert_eq!(x.superseded.removed, None);
        assert_eq!(x.superseded.cells().0, "at source");
        assert_eq!(x.non_running_kernel.cells().0, "1");
    }

    #[test]
    fn api_counts_only_what_it_removes() {
        let (kept, x) = apply_api(vec![row(1, Some(true)), row(2, None)]);
        assert_eq!(kept.len(), 2);
        assert_eq!(x.non_running_kernel.removed, None);
        let (kept, x) = apply_api(vec![row(1, Some(false)), row(2, None)]);
        assert_eq!(kept.len(), 1);
        assert_eq!(x.non_running_kernel.removed, Some(1));
    }

    #[test]
    fn params_and_flags_parse() {
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            params_from_row(&c(&["filter_superseded_qids", "1"])),
            [("filter_superseded_qids".to_string(), "1".to_string())]
        );
        let p = params_from_row(&c(&[
            "action=list&filter_superseded_qids=1&arf_kernel_filter=4",
        ]));
        assert!(p.contains(&("arf_kernel_filter".into(), "4".into())));
        assert!(params_from_row(&c(&["Scan Results", "12/01/2026"])).is_empty());
        assert!(is_kernel_column("AFFECT_RUNNING_KERNEL"));
        assert!(is_kernel_column("Affect Running Kernel"));
        assert!(!is_kernel_column("Results"));
        assert_eq!(parse_flag(" 0 "), Ok(Some(false)));
        assert_eq!(parse_flag(""), Ok(None));
        assert!(parse_flag("yes").is_err());
    }
}
