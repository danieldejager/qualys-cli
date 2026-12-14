//! Superseded QIDs and findings on non-running kernels never reach a
//! workbook. Every Host List Detection request sends
//! filter_superseded_qids=1 and arf_kernel_filter=1, so Qualys removes both
//! at source (see [super::api::detection_form]). As a second guard, any
//! detection that still comes back with AFFECT_RUNNING_KERNEL=0 is dropped
//! before the KnowledgeBase lookup and counted.
//!
//! Qualys documentation:
//! - Host List Detection API (filter_superseded_qids, arf_kernel_filter,
//!   AFFECT_RUNNING_KERNEL):
//!   https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm
//! - Supersession is decided per host ("superseded by another QID detected
//!   on the same host"), Cloud Platform 10.8 API release notes:
//!   https://cdn2.qualys.com/docs/release-notes/qualys-cloud-platform-10.8-api-release-notes.pdf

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
}

/// One exclusion reason.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct Exclusion {
    pub applied: Applied,
    /// Rows this run removed after the response arrived; null when there is
    /// no per-row signal to check (superseded QIDs).
    pub removed: Option<usize>,
    /// What keeps the rows out.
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
        match self.removed {
            Some(n) => (
                n.to_string(),
                "removed in this run; Qualys also filters at source (count not reported)".into(),
            ),
            None => (
                "at source".into(),
                "removed by Qualys; count not reported".into(),
            ),
        }
    }
}

/// Drop detections marked AFFECT_RUNNING_KERNEL=0. Returns the rows kept
/// and the number removed.
pub fn drop_non_running(findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    let before = findings.len();
    let kept: Vec<Finding> = findings
        .into_iter()
        .filter(|f| f.running_kernel != Some(false))
        .collect();
    let n = before - kept.len();
    (kept, n)
}

/// The exclusions for one API pull that dropped dropped_non_running rows.
pub fn for_api(dropped_non_running: usize) -> Exclusions {
    Exclusions {
        superseded: Exclusion {
            applied: Applied::AtSource,
            removed: None,
            evidence: "filter_superseded_qids=1 sent on every detection request".into(),
        },
        non_running_kernel: Exclusion {
            applied: Applied::AtSource,
            removed: Some(dropped_non_running),
            evidence: "arf_kernel_filter=1 sent on every detection request; rows still marked AFFECT_RUNNING_KERNEL=0 removed".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(qid: u64, k: Option<bool>) -> Finding {
        Finding {
            qid,
            running_kernel: k,
            ..Default::default()
        }
    }

    #[test]
    fn non_running_kernel_rows_are_dropped_and_running_ones_kept() {
        let (kept, n) =
            drop_non_running(vec![row(1, Some(true)), row(2, Some(false)), row(3, None)]);
        assert_eq!(kept.iter().map(|f| f.qid).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(n, 1);
        let x = for_api(n);
        assert_eq!(x.non_running_kernel.removed, Some(1));
        assert_eq!(x.non_running_kernel.cells().0, "1");
        assert_eq!(x.superseded.removed, None);
        assert_eq!(x.superseded.cells().0, "at source");
        assert_eq!(x.superseded.applied, Applied::AtSource);
    }
}
