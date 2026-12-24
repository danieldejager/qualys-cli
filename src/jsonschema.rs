//! JSON shapes the CLI prints. These types are the source of
//! `docs/cli/schema/`. A checker compares a real document with the schema
//! so a new field fails the tests until the schema (and the generated
//! file) is updated.

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ErrorDoc {
    pub error: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct CveDoc {
    pub id: String,
    pub url: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct KbVulnDoc {
    pub qid: String,
    pub title: String,
    pub severity: String,
    pub severity_label: String,
    pub vuln_type: String,
    pub category: String,
    pub published: String,
    pub modified: String,
    pub patchable: String,
    pub pci_flag: String,
    pub diagnosis: String,
    pub consequence: String,
    pub solution: String,
    pub cves: Vec<CveDoc>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct KbDoc {
    pub qids: Vec<KbVulnDoc>,
    pub not_found: Vec<String>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct DetectionDoc {
    pub qid: String,
    #[serde(rename = "type")]
    pub dtype: String,
    pub severity: String,
    pub severity_label: String,
    pub status: String,
    pub first_found: String,
    pub last_found: String,
    pub times_found: String,
    pub last_fixed: String,
    pub last_reopened: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct HostDoc {
    pub id: String,
    pub ip: String,
    pub tracking: String,
    pub os: String,
    pub dns: String,
    pub netbios: String,
    pub name: String,
    pub last_scan: String,
    pub detections: Vec<DetectionDoc>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct HostsDoc {
    pub qids: Vec<String>,
    pub status: String,
    pub truncated: Option<String>,
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_match: Option<String>,
    pub hosts: Vec<HostDoc>,
}

/// One row of `qualys hosts --export json` and the GUI JSON export.
#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct HostExportRow {
    #[serde(rename = "QID")]
    pub qid: String,
    #[serde(rename = "IP")]
    pub ip: String,
    #[serde(rename = "HOSTNAME")]
    pub hostname: String,
    #[serde(rename = "OS")]
    pub os: String,
    #[serde(rename = "LAST_DETECTED")]
    pub last_detected: String,
    #[serde(rename = "STATUS")]
    pub status: String,
    #[serde(rename = "HOST_ID")]
    pub host_id: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ShowDoc {
    pub profile: String,
    pub configured: bool,
    pub config_file: String,
    pub url: String,
    pub username: Option<String>,
    pub credential_stored: String,
    pub credential_store: Option<String>,
    pub credential_from_env: bool,
    pub timeout_secs: u64,
    pub verify_tls: bool,
    pub proxy: Option<String>,
    pub auth: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct WindowDoc {
    pub days: u32,
    pub start: String,
    pub end: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct WeekDoc {
    pub week_start: String,
    pub open: usize,
    pub new: usize,
    pub reopened: usize,
    pub fixed: usize,
    pub net: i64,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct StatsDoc {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub open_start: usize,
    pub open_end: usize,
    pub change: i64,
    pub growth_pct: Option<f64>,
    pub new: usize,
    pub reopened: usize,
    pub fixed: usize,
    pub not_patched: usize,
    pub open_in_window: usize,
    pub fix_rate_pct: Option<f64>,
    pub avg_days_to_fix: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weeks: Option<Vec<WeekDoc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_points: Option<Vec<usize>>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct TrendDoc {
    pub window: WindowDoc,
    pub source: String,
    pub statuses: Vec<String>,
    pub severities: Vec<StatsDoc>,
    pub combined: StatsDoc,
    pub notes: Vec<String>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct UncheckedDoc {
    pub account: String,
    pub error: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct FindingCveDoc {
    pub id: String,
    pub url: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct FindingItemDoc {
    pub qid: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub severity_label: String,
    pub status: String,
    pub cves: Vec<FindingCveDoc>,
    pub solution: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct FindingHostDoc {
    pub id: String,
    pub ip: String,
    pub dns: String,
    pub netbios: String,
    pub hostname: String,
    pub fqdn: String,
    pub name: String,
    pub os: String,
    pub findings: Vec<FindingItemDoc>,
}

/// `qualys findings --json`.
#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct FindingsDoc {
    pub host: Option<String>,
    pub tags: Vec<String>,
    pub tag_match: Option<String>,
    pub status: String,
    /// Empty when every severity was requested.
    pub severities: Vec<u8>,
    pub patchable: bool,
    pub truncated: Option<String>,
    pub note: Option<String>,
    pub hosts: Vec<FindingHostDoc>,
}

/// One row of the GUI findings export (`findings-*.json`).
#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct FindingsExportRow {
    #[serde(rename = "HOST")]
    pub host: String,
    #[serde(rename = "IP")]
    pub ip: String,
    #[serde(rename = "HOST_ID")]
    pub host_id: String,
    #[serde(rename = "QID")]
    pub qid: String,
    #[serde(rename = "TITLE")]
    pub title: String,
    #[serde(rename = "DESCRIPTION")]
    pub description: String,
    #[serde(rename = "SEVERITY")]
    pub severity: String,
    #[serde(rename = "STATUS")]
    pub status: String,
    #[serde(rename = "CVES")]
    pub cves: String,
    #[serde(rename = "SOLUTION")]
    pub solution: String,
}

/// `qualys uninstall --json` and `qualys logout --json`.
#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct RemoveDoc {
    pub command: String,
    pub outcome: String,
    pub dry_run: bool,
    pub credentials: Vec<String>,
    pub unchecked: Vec<UncheckedDoc>,
    pub directories: Vec<String>,
    pub files: Vec<String>,
    pub removed_credentials: Vec<String>,
    pub removed_paths: Vec<String>,
    pub failures: Vec<String>,
    pub note: Option<String>,
    pub binary_hint: Option<String>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertFreshDoc {
    pub interval_seconds: u64,
    pub last_success_at: Option<String>,
    pub bulletins_stale: bool,
    pub last_fetch_failed: bool,
    pub last_error: Option<String>,
    pub fetched: bool,
    pub fetch_note: Option<String>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertStatusDoc {
    pub command: String,
    pub database: String,
    pub bulletins: i64,
    pub freshness: AuscertFreshDoc,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertConfigureDoc {
    pub command: String,
    pub interval: String,
    pub interval_seconds: u64,
    pub database: String,
    pub config_file: String,
    pub rss_url: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertListRowDoc {
    pub bulletin_id: String,
    pub published_at: String,
    pub title: String,
    pub cvss_max: Option<f64>,
    pub cve_count: usize,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertListDoc {
    pub command: String,
    pub database: String,
    pub bulletins: Vec<AuscertListRowDoc>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertShowDoc {
    pub command: String,
    pub bulletin_id: String,
    pub title: String,
    pub published_at: String,
    pub link: String,
    pub product: String,
    pub publisher: String,
    pub operating_system: String,
    pub resolution: String,
    pub cvss_max: Option<f64>,
    pub cves: Vec<String>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertInitDoc {
    pub command: String,
    pub sla_file: String,
    pub outside_policy_file: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertCompareRowDoc {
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
    pub patchable: String,
    pub status: String,
    pub cves: String,
    pub first_found: String,
    pub last_fixed: String,
    pub note: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertCompareDoc {
    pub command: String,
    pub database: String,
    pub selected_bulletins: Vec<String>,
    pub freshness: AuscertFreshDoc,
    pub notes: Vec<String>,
    pub truncated: Option<String>,
    pub export_path: Option<String>,
    pub rows: Vec<AuscertCompareRowDoc>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertSlaRowDoc {
    pub host_name: String,
    pub host_ip: String,
    pub host_id: String,
    pub qid: String,
    pub title: String,
    pub qualys_severity: String,
    pub patchable: String,
    pub outside_policy: bool,
    pub status: String,
    pub first_found: String,
    pub last_fixed: String,
    pub clock_end: String,
    pub elapsed_days: Option<i64>,
    pub sla_class: String,
    pub sla_days: Option<u32>,
    pub verdict: String,
    pub alerts: String,
    pub cves: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertPolicyDoc {
    pub sla_file: String,
    pub outside_policy_file: String,
    pub severity_5_outside_policy_days: Option<u32>,
    pub severity_5_patchable_days: Option<u32>,
    pub severity_4_days: Option<u32>,
    pub severity_3_days: Option<u32>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct AuscertSlaDoc {
    pub command: String,
    pub database: String,
    pub selected_bulletins: Vec<String>,
    pub as_of: String,
    pub freshness: AuscertFreshDoc,
    pub policy: AuscertPolicyDoc,
    pub notes: Vec<String>,
    pub truncated: Option<String>,
    pub export_path: Option<String>,
    pub rows: Vec<AuscertSlaRowDoc>,
}

pub fn schemas() -> Vec<(&'static str, Value)> {
    vec![
        ("error", schema::<ErrorDoc>()),
        ("kb", schema::<KbDoc>()),
        ("hosts", schema::<HostsDoc>()),
        ("host-export", schema::<HostExportRow>()),
        ("findings", schema::<FindingsDoc>()),
        ("findings-export", schema::<FindingsExportRow>()),
        ("configure-show", schema::<ShowDoc>()),
        ("hosts-status", schema::<TrendDoc>()),
        ("uninstall", schema::<RemoveDoc>()),
        ("runbook", schema::<crate::runbook::RunbookDoc>()),
        ("auscert-status", schema::<AuscertStatusDoc>()),
        ("auscert-configure", schema::<AuscertConfigureDoc>()),
        ("auscert-list", schema::<AuscertListDoc>()),
        ("auscert-show", schema::<AuscertShowDoc>()),
        ("auscert-compare", schema::<AuscertCompareDoc>()),
        ("auscert-sla", schema::<AuscertSlaDoc>()),
        ("auscert-init-policy", schema::<AuscertInitDoc>()),
    ]
}

fn schema<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).expect("schema encodes")
}

/// Fail when `value` has a key the schema does not name, or lacks a required key.
#[cfg(test)]
pub fn check_named(name: &str, value: &Value) -> Result<(), String> {
    let schema = schemas()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
        .ok_or_else(|| format!("no schema {name}"))?;
    check_against(&schema, &schema, value, "$")
}

#[cfg(test)]
fn check_against(root: &Value, schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    let schema = resolve(root, schema);
    if value.is_null() {
        let types = type_names(schema);
        if types.iter().any(|t| t == "null") || schema.get("anyOf").is_some() {
            return Ok(());
        }
        return Err(format!("{path} is null"));
    }
    if let Some(any) = schema.get("anyOf").and_then(Value::as_array) {
        for branch in any {
            if check_against(root, branch, value, path).is_ok() {
                return Ok(());
            }
        }
        return Err(format!("{path} matched no anyOf branch"));
    }
    if let Some(arr) = value.as_array() {
        let item = schema.get("items").cloned().unwrap_or(Value::Null);
        for (i, el) in arr.iter().enumerate() {
            check_against(root, &item, el, &format!("{path}[{i}]"))?;
        }
        return Ok(());
    }
    if let Some(obj) = value.as_object() {
        let props = schema
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for key in obj.keys() {
            if !props.contains_key(key) {
                return Err(format!("{path}.{key} is not in the schema"));
            }
        }
        if let Some(req) = schema.get("required").and_then(Value::as_array) {
            for name in req.iter().filter_map(Value::as_str) {
                if !obj.contains_key(name) {
                    return Err(format!("{path}.{name} is required"));
                }
            }
        }
        for (key, child) in obj {
            check_against(root, &props[key], child, &format!("{path}.{key}"))?;
        }
        return Ok(());
    }
    Ok(())
}

#[cfg(test)]
fn resolve<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
    let Some(r) = schema.get("$ref").and_then(Value::as_str) else {
        return schema;
    };
    let name = r.rsplit('/').next().unwrap_or(r);
    root.get("definitions")
        .and_then(|d| d.get(name))
        .unwrap_or(schema)
}

#[cfg(test)]
fn type_names(schema: &Value) -> Vec<String> {
    match schema.get("type") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}
