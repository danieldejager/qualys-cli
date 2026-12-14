//! Local runbook configuration. Nothing customer specific lives in the
//! repository: every rule, command, registry block, OT host, person, palette
//! and document reference is read from local files.
//!
//! - `sites.toml` sits beside `config.toml`. It lists site tag names.
//! - The rule files sit in `<config dir>/runbook/` (or `--rules-dir`):
//!   rules.csv, eol.toml, commands.toml, registry.toml, programme.toml and
//!   hosts.toml.
//!
//! A missing rule file falls back to the generic synthetic example shipped in
//! `examples/runbook/`, and the Summary tab names every default applied.

use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const PROPOSED: &str = "PROPOSED - owner to confirm";
pub const NO_COMMAND: &str = "NO VERIFIED COMMAND - owner to confirm";

pub const SITES_FILE: &str = "sites.toml";
pub const RULES_DIR: &str = "runbook";

/// The synthetic examples, also used as built-in defaults.
pub const EXAMPLES: [(&str, &str); 7] = [
    (
        "sites.toml",
        include_str!("../../examples/runbook/sites.toml"),
    ),
    (
        "rules.csv",
        include_str!("../../examples/runbook/rules.csv"),
    ),
    ("eol.toml", include_str!("../../examples/runbook/eol.toml")),
    (
        "commands.toml",
        include_str!("../../examples/runbook/commands.toml"),
    ),
    (
        "registry.toml",
        include_str!("../../examples/runbook/registry.toml"),
    ),
    (
        "programme.toml",
        include_str!("../../examples/runbook/programme.toml"),
    ),
    (
        "hosts.toml",
        include_str!("../../examples/runbook/hosts.toml"),
    ),
];

pub const STAGES: [&str; 7] = [
    "pre-check",
    "backup",
    "apply",
    "reboot",
    "verify",
    "rescan",
    "rollback",
];
pub const STATUSES: [&str; 3] = ["VERIFIED-VENDOR-DOC", "STANDARD-OS", "SITE-VERIFY"];

fn example(name: &str) -> &'static str {
    EXAMPLES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, t)| *t)
        .unwrap_or("")
}

// ---------------------------------------------------------------- sites

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SitesFile {
    #[serde(default)]
    site: Vec<Site>,
}

/// One site. The code is the Qualys asset tag name, passed straight through.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub tag: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
}

/// Validate one site or tag name: not empty, no comma, no control character,
/// and not the reserved word `all`.
pub fn check_tag_name(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("empty site or tag name".into());
    }
    if n.contains(',') || n.chars().any(char::is_control) {
        return Err(format!("invalid site or tag name '{n}'"));
    }
    if n.eq_ignore_ascii_case("all") {
        return Err("'all' is reserved: it means every configured site".into());
    }
    Ok(())
}

pub fn parse_sites(text: &str, label: &str) -> Result<Vec<Site>, String> {
    let f: SitesFile = toml::from_str(text).map_err(|e| format!("{label}: {e}"))?;
    let mut out: Vec<Site> = Vec::new();
    for mut s in f.site {
        s.tag = s.tag.trim().to_string();
        check_tag_name(&s.tag).map_err(|e| format!("{label}: {e}"))?;
        if out.iter().any(|o| o.tag == s.tag) {
            return Err(format!("{label}: site '{}' is listed twice", s.tag));
        }
        out.push(s);
    }
    Ok(out)
}

/// Sites from `sites.toml` beside the config file. A missing file is an
/// empty list (sites are optional; --tag always works).
pub fn load_sites(config_dir: &Path) -> Result<Vec<Site>, String> {
    let path = config_dir.join(SITES_FILE);
    match std::fs::read_to_string(&path) {
        Ok(t) => parse_sites(&t, &path.display().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

// ---------------------------------------------------------------- rules

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reboot {
    Yes,
    No,
    Confirm,
}

impl Reboot {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reboot::Yes => "yes",
            Reboot::No => "no",
            Reboot::Confirm => "confirm",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub priority: i64,
    pub title_re: Option<Regex>,
    pub results_re: Option<Regex>,
    pub qids: Vec<u64>,
    pub family: String,
    pub owner: String,
    pub method: String,
    pub category: String,
    pub phase_override: Option<String>,
    pub reboot: Reboot,
    pub flag: bool,
    pub reason: String,
    pub notes: String,
    pub line: u64,
}

const RULE_COLUMNS: [&str; 13] = [
    "priority",
    "title_regex",
    "results_regex",
    "qid_list",
    "product_family",
    "ownership",
    "deployment_method",
    "summary_category",
    "phase_override",
    "reboot",
    "flag_for_review",
    "review_reason",
    "notes",
];

fn yes(v: &str) -> bool {
    crate::config::parse_bool(v).unwrap_or(false)
}

/// Parse rules.csv. Rows are returned sorted by priority (stable).
pub fn parse_rules(text: &str, label: &str) -> Result<Vec<Rule>, String> {
    let mut rd = csv::ReaderBuilder::new()
        .has_headers(true)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes());
    let headers = rd
        .headers()
        .map_err(|e| format!("{label}: {e}"))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut idx = BTreeMap::new();
    for col in RULE_COLUMNS {
        let i = headers
            .iter()
            .position(|h| h == col)
            .ok_or_else(|| format!("{label} line 1: missing column {col}"))?;
        idx.insert(col, i);
    }
    let mut out = Vec::new();
    for rec in rd.records() {
        let rec = rec.map_err(|e| format!("{label}: {e}"))?;
        let line = rec.position().map(|p| p.line()).unwrap_or(0);
        let at = |c: &str| rec.get(idx[c]).unwrap_or("").trim().to_string();
        let err = |m: String| format!("{label} line {line}: {m}");
        if rec.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let priority: i64 = at("priority")
            .parse()
            .map_err(|_| err(format!("invalid priority '{}'", at("priority"))))?;
        let re = |s: String, ci: bool| -> Result<Option<Regex>, String> {
            if s.is_empty() {
                return Ok(None);
            }
            let pat = if ci { format!("(?i){s}") } else { s.clone() };
            Regex::new(&pat)
                .map(Some)
                .map_err(|e| err(format!("invalid regex '{s}': {e}")))
        };
        let mut qids = Vec::new();
        for q in at("qid_list")
            .split(',')
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            qids.push(
                q.parse::<u64>()
                    .map_err(|_| err(format!("invalid QID '{q}' in qid_list")))?,
            );
        }
        let reboot = match at("reboot").to_ascii_lowercase().as_str() {
            "yes" => Reboot::Yes,
            "no" => Reboot::No,
            "" | "confirm" => Reboot::Confirm,
            o => return Err(err(format!("invalid reboot '{o}': use yes, no or confirm"))),
        };
        let title_re = re(at("title_regex"), true)?;
        let results_re = re(at("results_regex"), false)?;
        if title_re.is_none() && results_re.is_none() && qids.is_empty() {
            return Err(err(
                "a rule needs title_regex, results_regex or qid_list".into()
            ));
        }
        let phase = at("phase_override");
        out.push(Rule {
            priority,
            title_re,
            results_re,
            qids,
            family: at("product_family"),
            owner: at("ownership"),
            method: at("deployment_method"),
            category: at("summary_category"),
            phase_override: (!phase.is_empty()).then_some(phase),
            reboot,
            flag: yes(&at("flag_for_review")),
            reason: at("review_reason"),
            notes: at("notes"),
            line,
        });
    }
    out.sort_by_key(|r| r.priority);
    Ok(out)
}

// ---------------------------------------------------------------- eol

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EolFile {
    #[serde(default)]
    eol: Vec<EolRaw>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EolRaw {
    product_regex: String,
    owner: String,
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    compensating_control: Option<String>,
    #[serde(default)]
    flag_for_review: bool,
}

#[derive(Debug, Clone)]
pub struct EolRule {
    pub product_re: Regex,
    pub owner: String,
    pub decision: String,
    pub target: String,
    pub control: String,
    pub flag: bool,
}

pub fn parse_eol(text: &str, label: &str) -> Result<Vec<EolRule>, String> {
    let f: EolFile = toml::from_str(text).map_err(|e| format!("{label}: {e}"))?;
    f.eol
        .into_iter()
        .map(|e| {
            Ok(EolRule {
                product_re: Regex::new(&format!("(?i)^(?:{})$", e.product_regex)).map_err(|x| {
                    format!("{label}: invalid product_regex '{}': {x}", e.product_regex)
                })?,
                owner: e.owner,
                decision: e.decision.unwrap_or_else(|| PROPOSED.into()),
                target: e.target.unwrap_or_else(|| PROPOSED.into()),
                control: e.compensating_control.unwrap_or_else(|| PROPOSED.into()),
                flag: e.flag_for_review,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- commands

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandsFile {
    #[serde(default)]
    os: BTreeMap<String, OsRaw>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsRaw {
    #[serde(rename = "match")]
    matcher: String,
    #[serde(default)]
    priority: i64,
    #[serde(default)]
    approach: String,
    #[serde(default)]
    steps: Vec<Step>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub stage: String,
    pub action: String,
    pub command: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct OsGroup {
    pub name: String,
    pub matcher: Regex,
    pub approach: String,
    /// Sorted by the fixed stage order.
    pub steps: Vec<Step>,
}

pub fn parse_commands(text: &str, label: &str) -> Result<Vec<OsGroup>, String> {
    let f: CommandsFile = toml::from_str(text).map_err(|e| format!("{label}: {e}"))?;
    let mut groups: Vec<(i64, OsGroup)> = Vec::new();
    for (name, raw) in f.os {
        let matcher = Regex::new(&format!("(?i){}", raw.matcher))
            .map_err(|e| format!("{label}: [os.{name}] invalid match: {e}"))?;
        let mut steps = raw.steps;
        for s in &steps {
            if !STAGES.contains(&s.stage.as_str()) {
                return Err(format!(
                    "{label}: [os.{name}] unknown stage '{}': use {}",
                    s.stage,
                    STAGES.join(", ")
                ));
            }
            if !STATUSES.contains(&s.status.as_str()) {
                return Err(format!(
                    "{label}: [os.{name}] unknown status '{}': use {}",
                    s.status,
                    STATUSES.join(", ")
                ));
            }
        }
        steps.sort_by_key(|s| STAGES.iter().position(|x| *x == s.stage));
        groups.push((
            raw.priority,
            OsGroup {
                name,
                matcher,
                approach: raw.approach,
                steps,
            },
        ));
    }
    groups.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.name.cmp(&b.1.name)));
    Ok(groups.into_iter().map(|(_, g)| g).collect())
}

// ---------------------------------------------------------------- registry

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    #[serde(default)]
    block: Vec<BlockRaw>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct BlockRaw {
    qids: Vec<u64>,
    title: String,
    current: String,
    target: String,
    path: String,
    value: String,
    #[serde(rename = "type")]
    kind: String,
    check: String,
    backup: String,
    audit: String,
    apply: String,
    verify: String,
    rollback: String,
    caution: String,
    results_extract: String,
    status: String,
}

#[derive(Debug, Clone)]
pub struct RegBlock {
    pub qids: Vec<u64>,
    pub title: String,
    pub current: String,
    pub target: String,
    pub path: String,
    pub value: String,
    pub kind: String,
    pub check: String,
    pub backup: String,
    pub audit: String,
    pub apply: String,
    pub verify: String,
    pub rollback: String,
    pub caution: String,
    pub extract: Option<Regex>,
    pub status: String,
}

pub fn parse_registry(text: &str, label: &str) -> Result<Vec<RegBlock>, String> {
    let f: RegistryFile = toml::from_str(text).map_err(|e| format!("{label}: {e}"))?;
    f.block
        .into_iter()
        .map(|b| {
            if b.qids.is_empty() || b.title.is_empty() {
                return Err(format!("{label}: every [[block]] needs qids and title"));
            }
            if !STATUSES.contains(&b.status.as_str()) {
                return Err(format!(
                    "{label}: block '{}' has unknown status '{}'",
                    b.title, b.status
                ));
            }
            let extract = if b.results_extract.is_empty() {
                None
            } else {
                let re = Regex::new(&b.results_extract).map_err(|e| {
                    format!("{label}: block '{}' invalid results_extract: {e}", b.title)
                })?;
                if !re.capture_names().any(|n| n == Some("path")) {
                    return Err(format!(
                        "{label}: block '{}' results_extract needs a named group 'path'",
                        b.title
                    ));
                }
                Some(re)
            };
            Ok(RegBlock {
                qids: b.qids,
                title: b.title,
                current: b.current,
                target: b.target,
                path: b.path,
                value: b.value,
                kind: b.kind,
                check: b.check,
                backup: b.backup,
                audit: b.audit,
                apply: b.apply,
                verify: b.verify,
                rollback: b.rollback,
                caution: b.caution,
                extract,
                status: b.status,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- programme

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Palette {
    pub title: String,
    pub header: String,
    pub subtitle_text: String,
    pub callout: String,
    pub stripe: String,
    pub command_fill: String,
    pub command_text: String,
    pub sev5: String,
    pub sev4: String,
    pub sev3: String,
}

impl Default for Palette {
    fn default() -> Self {
        Palette {
            title: "1F3864".into(),
            header: "2E5496".into(),
            subtitle_text: "D9E2F3".into(),
            callout: "FFF2CC".into(),
            stripe: "F2F2F2".into(),
            command_fill: "1E1E1E".into(),
            command_text: "00FF66".into(),
            sev5: "C00000".into(),
            sev4: "ED7D31".into(),
            sev3: "FFC000".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Fonts {
    pub body: String,
    pub heading1: String,
    pub heading2: String,
    pub command: String,
}

impl Default for Fonts {
    fn default() -> Self {
        Fonts {
            body: "Arial".into(),
            heading1: "Arial".into(),
            heading2: "Arial".into(),
            command: "Consolas".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Phase {
    pub id: String,
    pub label: String,
    pub order: i64,
    pub automatable: bool,
    pub owner_tool: String,
    pub validation: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Role {
    pub role: String,
    pub name: String,
    pub confirmed: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Lifecycle {
    #[serde(rename = "match")]
    pub matcher: String,
    pub end: String,
    pub note: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FamilyNotes {
    pub method: String,
    pub impact: String,
    pub validation: String,
    pub coordination: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Programme {
    pub doc_ref: String,
    pub footer_left: String,
    pub eol_prefix: String,
    pub zero_day_regex: String,
    pub severity_labels: BTreeMap<String, String>,
    pub palette: Palette,
    pub fonts: Fonts,
    pub phase: Vec<Phase>,
    pub role: Vec<Role>,
    pub lifecycle: Vec<Lifecycle>,
    pub family: BTreeMap<String, FamilyNotes>,
}

impl Default for Programme {
    fn default() -> Self {
        Programme {
            doc_ref: String::new(),
            footer_left: String::new(),
            eol_prefix: "EOL/Obsolete Software".into(),
            zero_day_regex: String::new(),
            severity_labels: BTreeMap::new(),
            palette: Palette::default(),
            fonts: Fonts::default(),
            phase: Vec::new(),
            role: Vec::new(),
            lifecycle: Vec::new(),
            family: BTreeMap::new(),
        }
    }
}

/// Phase ids the precedence rules can produce; programme.toml must define them.
pub const PHASE_IDS: [&str; 10] = ["P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "FT"];

pub fn parse_programme(text: &str, label: &str) -> Result<Programme, String> {
    let mut p: Programme = toml::from_str(text).map_err(|e| format!("{label}: {e}"))?;
    for id in PHASE_IDS {
        if !p.phase.iter().any(|ph| ph.id == id) {
            return Err(format!("{label}: missing [[phase]] with id = \"{id}\""));
        }
    }
    for c in [
        &p.palette.title,
        &p.palette.header,
        &p.palette.subtitle_text,
        &p.palette.callout,
        &p.palette.stripe,
        &p.palette.command_fill,
        &p.palette.command_text,
        &p.palette.sev5,
        &p.palette.sev4,
        &p.palette.sev3,
    ] {
        if parse_colour(c).is_none() {
            return Err(format!("{label}: invalid colour '{c}': use six hex digits"));
        }
    }
    if !p.zero_day_regex.is_empty() {
        Regex::new(&p.zero_day_regex)
            .map_err(|e| format!("{label}: invalid zero_day_regex: {e}"))?;
    }
    p.phase.sort_by_key(|ph| ph.order);
    Ok(p)
}

pub fn parse_colour(s: &str) -> Option<u32> {
    let s = s.trim().trim_start_matches('#');
    (s.len() == 6)
        .then(|| u32::from_str_radix(s, 16).ok())
        .flatten()
}

impl Programme {
    pub fn severity_label(&self, sev: u8) -> String {
        self.severity_labels
            .get(&sev.to_string())
            .cloned()
            .unwrap_or_else(|| crate::kb::severity_name(&sev.to_string()).to_string())
    }
    pub fn phase(&self, id: &str) -> Option<&Phase> {
        self.phase.iter().find(|p| p.id == id)
    }
}

// ---------------------------------------------------------------- hosts

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HostInfo {
    pub ring: String,
    pub role: String,
    pub internet_facing: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Hosts {
    pub ot_hosts: Vec<String>,
    pub host: BTreeMap<String, HostInfo>,
}

pub fn parse_hosts(text: &str, label: &str) -> Result<Hosts, String> {
    toml::from_str(text).map_err(|e| format!("{label}: {e}"))
}

impl Hosts {
    pub fn is_ot(&self, key: &str, ip: &str) -> bool {
        self.ot_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(key) || (!ip.is_empty() && h == ip))
    }
    pub fn info(&self, key: &str) -> Option<&HostInfo> {
        self.host
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }
}

// ---------------------------------------------------------------- all

#[derive(Debug, Clone)]
pub struct RunbookConfig {
    pub rules_dir: PathBuf,
    pub sites: Vec<Site>,
    pub rules: Vec<Rule>,
    pub eol: Vec<EolRule>,
    pub commands: Vec<OsGroup>,
    pub registry: Vec<RegBlock>,
    pub programme: Programme,
    pub hosts: Hosts,
    pub zero_day_re: Option<Regex>,
    /// Rule files that were missing, so the built-in example was used.
    pub defaults_used: Vec<String>,
}

fn read_or_default(
    dir: &Path,
    name: &str,
    used: &mut Vec<String>,
) -> Result<(String, String), String> {
    let path = dir.join(name);
    match std::fs::read_to_string(&path) {
        Ok(t) => Ok((t, path.display().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            used.push(name.to_string());
            Ok((example(name).to_string(), format!("built-in {name}")))
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Phase overrides an Application Team rule may use. Every other phase is an
/// infrastructure phase (or the P0 emergency phase) and is rejected.
pub const APP_OVERRIDES: [&str; 3] = ["P5", "P6", "FT"];

/// Every phase_override must be a [[phase]] id, and an Application Team rule
/// may only override to P5, P6 or FT so app items never land in an
/// infrastructure phase.
fn check_overrides(rules: &[Rule], programme: &Programme) -> Result<(), String> {
    for r in rules {
        let Some(p) = &r.phase_override else {
            continue;
        };
        if programme.phase(p).is_none() {
            return Err(format!(
                "rules.csv line {}: phase_override '{p}' is not a [[phase]] id in programme.toml",
                r.line
            ));
        }
        if r.owner == crate::runbook::engine::APP_TEAM && !APP_OVERRIDES.contains(&p.as_str()) {
            return Err(format!(
                "rules.csv line {} (priority {}, family '{}'): phase_override '{p}' is an infrastructure phase, but the rule is owned by the {}. Use P5, P6 or FT, or change the owner",
                r.line, r.priority, r.family, r.owner
            ));
        }
    }
    Ok(())
}

/// Directory of the rule files for this config file.
pub fn default_rules_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|d| d.join(RULES_DIR))
        .unwrap_or_else(|| PathBuf::from(RULES_DIR))
}

/// Load every local file. `config_dir` holds sites.toml; `rules_dir` the rest.
pub fn load(config_dir: &Path, rules_dir: &Path) -> Result<RunbookConfig, String> {
    let mut used = Vec::new();
    let sites = load_sites(config_dir)?;
    let (t, l) = read_or_default(rules_dir, "rules.csv", &mut used)?;
    let rules = parse_rules(&t, &l)?;
    let (t, l) = read_or_default(rules_dir, "eol.toml", &mut used)?;
    let eol = parse_eol(&t, &l)?;
    let (t, l) = read_or_default(rules_dir, "commands.toml", &mut used)?;
    let commands = parse_commands(&t, &l)?;
    let (t, l) = read_or_default(rules_dir, "registry.toml", &mut used)?;
    let registry = parse_registry(&t, &l)?;
    let (t, l) = read_or_default(rules_dir, "programme.toml", &mut used)?;
    let programme = parse_programme(&t, &l)?;
    let (t, l) = read_or_default(rules_dir, "hosts.toml", &mut used)?;
    let hosts = parse_hosts(&t, &l)?;
    check_overrides(&rules, &programme)?;
    let zero_day_re = if programme.zero_day_regex.is_empty() {
        None
    } else {
        Regex::new(&format!("(?i){}", programme.zero_day_regex)).ok()
    };
    Ok(RunbookConfig {
        rules_dir: rules_dir.to_path_buf(),
        sites,
        rules,
        eol,
        commands,
        registry,
        programme,
        hosts,
        zero_day_re,
        defaults_used: used,
    })
}

/// The built-in examples, parsed, for tests.
#[cfg(test)]
pub fn builtin() -> RunbookConfig {
    // A folder that never exists, so every file falls back to the example.
    let dir = PathBuf::from("target-runbook-builtin-examples-not-on-disk");
    let mut cfg = load(&dir.join("none"), &dir.join("none")).expect("built-in examples parse");
    cfg.sites = parse_sites(example("sites.toml"), "built-in sites.toml").expect("sites");
    cfg
}

/// `--init-rules`: copy the synthetic examples into the local directories.
/// Existing files are kept unless `force`. Returns the files written.
pub fn init_rules(
    config_dir: &Path,
    rules_dir: &Path,
    force: bool,
) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::new();
    for (name, text) in EXAMPLES {
        let dir = if name == SITES_FILE {
            config_dir
        } else {
            rules_dir
        };
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join(name);
        if path.exists() && !force {
            continue;
        }
        write_private(&path, text)?;
        written.push(path);
    }
    Ok(written)
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_example_parses() {
        let cfg = builtin();
        assert_eq!(cfg.sites.len(), 2);
        assert_eq!(cfg.sites[0].tag, "SITE-A");
        assert_eq!(cfg.sites[0].team.as_deref(), Some("Infrastructure Team"));
        assert_eq!(cfg.sites[1].owner, None);
        assert_eq!(cfg.rules.len(), 24);
        assert_eq!(cfg.eol.len(), 10);
        assert_eq!(cfg.commands[0].name, "Windows");
        assert_eq!(cfg.commands[1].name, "Linux");
        assert_eq!(cfg.registry.len(), 2);
        assert_eq!(cfg.programme.phase.len(), 10);
        assert_eq!(cfg.programme.phase[0].id, "P0");
        assert_eq!(cfg.programme.severity_label(5), "Urgent");
        assert!(cfg.hosts.is_ot("HOST06.example.test", ""));
        assert_eq!(cfg.defaults_used.len(), 6);
    }

    #[test]
    fn rules_sorted_and_validated() {
        let t = "priority,title_regex,results_regex,qid_list,product_family,ownership,deployment_method,summary_category,phase_override,reboot,flag_for_review,review_reason,notes\n\
                 5,B,,,FB,O,M,C,,no,no,,\n1,A,,900001,FA,O,M,C,,yes,yes,why,\n";
        let r = parse_rules(t, "rules.csv").unwrap();
        assert_eq!(r[0].family, "FA");
        assert_eq!(r[0].qids, vec![900001]);
        assert_eq!(r[0].reboot, Reboot::Yes);
        assert!(r[0].flag);
        let bad = t.replace("5,B", "x,B");
        let e = parse_rules(&bad, "rules.csv").unwrap_err();
        assert!(e.contains("rules.csv line 2"), "{e}");
        let bad = t.replace(",no,no,,\n1", ",maybe,no,,\n1");
        assert!(parse_rules(&bad, "rules.csv")
            .unwrap_err()
            .contains("invalid reboot"));
        let bad = t.replace("5,B,", "5,(,");
        assert!(parse_rules(&bad, "rules.csv")
            .unwrap_err()
            .contains("invalid regex"));
        let e = parse_rules("priority,title_regex\n1,A\n", "rules.csv").unwrap_err();
        assert!(e.contains("missing column"), "{e}");
        let e = parse_rules(&t.replace("5,B,", "5,,"), "r").unwrap_err();
        assert!(e.contains("needs title_regex"), "{e}");
    }

    #[test]
    fn sites_validation() {
        assert!(parse_sites("[[site]]\ntag = \"SITE-A\"\n", "s").is_ok());
        assert!(parse_sites("[[site]]\ntag = \"\"\n", "s")
            .unwrap_err()
            .contains("empty"));
        assert!(parse_sites("[[site]]\ntag = \"a,b\"\n", "s").is_err());
        assert!(parse_sites("[[site]]\ntag = \"ALL\"\n", "s")
            .unwrap_err()
            .contains("reserved"));
        let dup = "[[site]]\ntag = \"SITE-A\"\n[[site]]\ntag = \"SITE-A\"\n";
        assert!(parse_sites(dup, "s").unwrap_err().contains("twice"));
        let e = parse_sites("[[site]]\ntag = \"SITE-A\"\nips = []\n", "sites.toml").unwrap_err();
        assert!(e.contains("sites.toml"), "{e}");
        assert!(parse_sites("", "s").unwrap().is_empty());
    }

    #[test]
    fn malformed_files_name_the_file_and_line() {
        let e = parse_programme("doc_ref = \n", "programme.toml").unwrap_err();
        assert!(e.contains("programme.toml") && e.contains("line 1"), "{e}");
        let e = parse_programme("", "programme.toml").unwrap_err();
        assert!(e.contains("missing [[phase]]"), "{e}");
        let e = parse_commands(
            "[os.X]\nmatch = \"X\"\n[[os.X.steps]]\nstage = \"deploy\"\naction = \"a\"\ncommand = \"c\"\nstatus = \"STANDARD-OS\"\n",
            "commands.toml",
        )
        .unwrap_err();
        assert!(e.contains("unknown stage"), "{e}");
        let e = parse_registry(
            "[[block]]\nqids = [1]\ntitle = \"t\"\nstatus = \"STANDARD-OS\"\nresults_extract = \"(x)\"\n",
            "registry.toml",
        )
        .unwrap_err();
        assert!(e.contains("named group 'path'"), "{e}");
        assert!(parse_eol(
            "[[eol]]\nproduct_regex = \"(\"\nowner = \"o\"\n",
            "eol.toml"
        )
        .is_err());
    }

    #[test]
    fn phase_override_must_be_a_programme_phase() {
        let programme = builtin().programme;
        let head = "priority,title_regex,results_regex,qid_list,product_family,ownership,deployment_method,summary_category,phase_override,reboot,flag_for_review,review_reason,notes\n";
        for owner in ["Infrastructure Team", "Application Team"] {
            let t = format!(
                "{head}30,Example Product,,,Example Product,{owner},Manual,Example,P9,no,no,,\n"
            );
            let rules = parse_rules(&t, "rules.csv").unwrap();
            let e = check_overrides(&rules, &programme).unwrap_err();
            assert_eq!(
                e,
                "rules.csv line 2: phase_override 'P9' is not a [[phase]] id in programme.toml"
            );
        }
    }

    #[test]
    fn application_team_overrides_are_limited_to_p5_p6_and_ft() {
        let programme = builtin().programme;
        let head = "priority,title_regex,results_regex,qid_list,product_family,ownership,deployment_method,summary_category,phase_override,reboot,flag_for_review,review_reason,notes\n";
        let rule = |owner: &str, p: &str| {
            let t = format!(
                "{head}20,Example App,,,Example App,{owner},Manual,Example App,{p},confirm,no,,\n"
            );
            parse_rules(&t, "rules.csv").unwrap()
        };
        for p in ["P0", "P1", "P2", "P3", "P4", "P7", "P8"] {
            let e = check_overrides(&rule("Application Team", p), &programme).unwrap_err();
            assert!(
                e.contains("line 2")
                    && e.contains("priority 20")
                    && e.contains("Example App")
                    && e.contains(&format!("'{p}'")),
                "{e}"
            );
            // The same override is fine on an infrastructure rule.
            check_overrides(&rule("Infrastructure Team", p), &programme).unwrap();
        }
        for p in APP_OVERRIDES {
            check_overrides(&rule("Application Team", p), &programme).unwrap();
        }
        // Rejected at load too, from a local rules.csv.
        let d = tempfile::tempdir().unwrap();
        let rules = d.path().join(RULES_DIR);
        std::fs::create_dir_all(&rules).unwrap();
        let t = format!("{head}20,Example App,,,Example App,Application Team,Manual,Example App,P1,confirm,no,,\n");
        std::fs::write(rules.join("rules.csv"), t).unwrap();
        let e = load(d.path(), &rules).unwrap_err();
        assert!(e.contains("Application Team") && e.contains("'P1'"), "{e}");
    }

    #[test]
    fn local_files_override_defaults_and_init_writes_private_copies() {
        let d = tempfile::tempdir().unwrap();
        let rules = d.path().join(RULES_DIR);
        let cfg = load(d.path(), &rules).unwrap();
        assert_eq!(cfg.defaults_used.len(), 6);
        assert!(cfg.sites.is_empty());
        let w = init_rules(d.path(), &rules, false).unwrap();
        assert_eq!(w.len(), 7);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(rules.join("rules.csv"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
        assert!(init_rules(d.path(), &rules, false).unwrap().is_empty());
        let cfg = load(d.path(), &rules).unwrap();
        assert!(cfg.defaults_used.is_empty());
        assert_eq!(cfg.sites.len(), 2);
        std::fs::write(rules.join("rules.csv"), "priority\n").unwrap();
        assert!(load(d.path(), &rules)
            .unwrap_err()
            .contains("missing column"));
    }
}
