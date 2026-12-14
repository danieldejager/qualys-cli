//! `qualys runbook`: build an Excel patch remediation programme workbook.
//!
//! Hosts are selected by asset tag (`--tag`), by site (`--site`, where a site
//! code is exactly the Qualys asset tag name) or read offline from a Qualys
//! CSV export (`--from-csv`). Every finding is classified by local
//! rule files (see [conf]), then the workbook is built (see [sheet]), checked
//! (see [qa]) and written (see [xlsx]). Only severity 3 to 5 is in scope.
//! Superseded QIDs and findings on non-running kernels never reach a
//! workbook: the API path filters them at source, and a CSV must prove both
//! exclusions or the run stops before anything is built (see [exclude]).

pub mod api;
pub mod conf;
pub mod csvin;
pub mod engine;
pub mod exclude;
pub mod qa;
pub mod sheet;
pub mod xlsx;

use crate::config::Settings;
use crate::secrets::SecretStore;
use engine::{Opts, VulnType};
use schemars::JsonSchema;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What to build workbooks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Ad hoc tags, one workbook.
    Tags {
        names: Vec<String>,
        match_mode: String,
    },
    /// One configured or named site: its code is the tag name.
    Site(String),
}

impl Selection {
    pub fn tags(&self) -> (Vec<String>, String) {
        match self {
            Selection::Tags { names, match_mode } => (names.clone(), match_mode.clone()),
            Selection::Site(code) => (vec![code.clone()], "any".into()),
        }
    }
    pub fn label(&self) -> String {
        match self {
            Selection::Tags { names, .. } => names.join("+"),
            Selection::Site(code) => code.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Api,
    Csv(PathBuf),
}

/// One validated run: the CLI and the TUI both build this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub profile: Option<String>,
    pub source: Source,
    /// Empty with a CSV source means every row in the file.
    pub selections: Vec<Selection>,
    pub sevs: Vec<u8>,
    pub include_reopened: bool,
    pub vtype: VulnType,
    pub scores: bool,
    pub doc_ref: Option<String>,
    pub limit: u32,
    pub xlsx: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub force: bool,
    pub allow_qa_fail: bool,
    pub rules_dir: Option<PathBuf>,
    pub verbose: bool,
    /// YYYY-MM-DD. None means today (UTC).
    pub date: Option<String>,
}

impl Default for Job {
    fn default() -> Self {
        Job {
            profile: None,
            source: Source::Api,
            selections: Vec::new(),
            sevs: vec![5, 4, 3],
            include_reopened: false,
            vtype: VulnType::Confirmed,
            scores: false,
            doc_ref: None,
            limit: crate::hosts::DEFAULT_LIMIT,
            xlsx: None,
            out_dir: PathBuf::from("."),
            force: false,
            allow_qa_fail: false,
            rules_dir: None,
            verbose: false,
            date: None,
        }
    }
}

/// Raw CLI arguments.
#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    pub tags: Vec<String>,
    pub sites: Vec<String>,
    pub from_csv: Option<PathBuf>,
    pub tag_match: Option<String>,
    pub sev: Option<String>,
    pub include_reopened: bool,
    pub vtype: Option<String>,
    pub scores: bool,
    pub rules_dir: Option<PathBuf>,
    pub doc_ref: Option<String>,
    pub xlsx: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub force: bool,
    pub allow_qa_fail: bool,
    pub limit: Option<u32>,
    pub list_sites: bool,
    pub init_rules: bool,
    pub verbose: bool,
    pub json: bool,
    pub output: Option<PathBuf>,
}

/// Turn CLI arguments into a job. Usage errors come back as Err (exit 2).
pub fn plan(a: &Args, sites: &[conf::Site]) -> Result<Job, String> {
    if !a.tags.is_empty() && !a.sites.is_empty() {
        return Err("use --tag or --site, not both".into());
    }
    if a.tags.is_empty() && a.sites.is_empty() && a.from_csv.is_none() {
        return Err(
            "one of --tag <NAME>, --site <CODE|all> or --from-csv <FILE> is required".into(),
        );
    }
    if a.tag_match.is_some() && a.tags.is_empty() {
        return Err("--tag-match needs at least one --tag".into());
    }
    let mut selections = Vec::new();
    if !a.tags.is_empty() {
        let names = crate::hosts::parse_tag_names(&a.tags)?;
        for n in &names {
            conf::check_tag_name(n)?;
        }
        let match_mode = crate::hosts::parse_tag_match(a.tag_match.as_deref())?;
        selections.push(Selection::Tags { names, match_mode });
    }
    for raw in &a.sites {
        for code in raw.split(',').map(str::trim) {
            if code.eq_ignore_ascii_case("all") {
                if sites.is_empty() {
                    return Err("--site all: no sites in sites.toml (run qualys runbook --init-rules for an example)".into());
                }
                for s in sites {
                    let sel = Selection::Site(s.tag.clone());
                    if !selections.contains(&sel) {
                        selections.push(sel);
                    }
                }
            } else {
                conf::check_tag_name(code)?;
                let sel = Selection::Site(code.to_string());
                if !selections.contains(&sel) {
                    selections.push(sel);
                }
            }
        }
    }
    if a.xlsx.is_some() && selections.len() > 1 {
        return Err("--xlsx names one file; with several sites use --out-dir".into());
    }
    Ok(Job {
        profile: a.profile.clone(),
        source: a.from_csv.clone().map(Source::Csv).unwrap_or(Source::Api),
        selections,
        sevs: engine::parse_sev(a.sev.as_deref())?,
        include_reopened: a.include_reopened,
        vtype: VulnType::parse(a.vtype.as_deref())?,
        scores: a.scores,
        doc_ref: a.doc_ref.clone(),
        limit: crate::hosts::parse_limit(a.limit)?,
        xlsx: a.xlsx.clone(),
        out_dir: a.out_dir.clone().unwrap_or_else(|| PathBuf::from(".")),
        force: a.force,
        allow_qa_fail: a.allow_qa_fail,
        rules_dir: a.rules_dir.clone(),
        verbose: a.verbose,
        date: None,
    })
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, m, d) = civil(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Run summary for --json, one entry per workbook.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[schemars(deny_unknown_fields)]
pub struct RunbookDoc {
    pub command: String,
    pub source: String,
    pub workbooks: Vec<WorkbookDoc>,
    /// Selections (sites or tags) that could not be built when several were
    /// requested. The others are still saved; the exit code is 1.
    pub failures: Vec<Failure>,
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct Failure {
    pub selector: String,
    pub error: String,
}

/// With several selections, one failure is recorded and the run goes on.
/// With one selection the error ends the run as before.
fn record_failure(
    many: bool,
    label: &str,
    e: String,
    failures: &mut Vec<Failure>,
    progress: &mut dyn FnMut(&str),
) -> Result<(), String> {
    if !many {
        return Err(e);
    }
    progress(&format!("Failed: {label}: {e}"));
    failures.push(Failure {
        selector: label.to_string(),
        error: e,
    });
    Ok(())
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[schemars(deny_unknown_fields)]
pub struct WorkbookDoc {
    pub selector: String,
    /// The file written, or null when QA failed and nothing was saved.
    pub output: Option<String>,
    pub headline: Headline,
    pub severities: Vec<CountRow>,
    pub owner_method: Vec<OwnerMethodRow>,
    pub categories: Vec<CountRow>,
    pub phases: Vec<CountRow>,
    pub qa: Vec<qa::Check>,
    pub notes: Vec<String>,
    pub truncated: Option<String>,
    // Described on the type: a doc comment here would wrap the reference.
    pub exclusions: exclude::Exclusions,
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct Headline {
    pub servers: usize,
    pub qids: usize,
    pub host_actions: usize,
    pub flagged: usize,
    pub ot_servers: usize,
    pub reopened: usize,
    pub reopened_included: bool,
    pub duplicates: usize,
    pub source_rows: usize,
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct CountRow {
    pub name: String,
    pub qids: usize,
    pub host_actions: usize,
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq)]
#[schemars(deny_unknown_fields)]
pub struct OwnerMethodRow {
    pub owner: String,
    pub method: String,
    pub qids: usize,
    pub host_actions: usize,
}

fn counts(v: Vec<(String, usize, usize)>) -> Vec<CountRow> {
    v.into_iter()
        .map(|(name, qids, host_actions)| CountRow {
            name,
            qids,
            host_actions,
        })
        .collect()
}

/// Headline and tables for one outcome (also the expected-numbers fixture).
pub fn summarise(
    out: &engine::Outcome,
    cfg: &conf::RunbookConfig,
    exclusions: exclude::Exclusions,
) -> WorkbookDoc {
    let rows = &out.rows;
    let mut severities = counts(engine::count_by(rows, |r| {
        format!(
            "{} {}",
            r.f.severity,
            cfg.programme.severity_label(r.f.severity)
        )
    }));
    severities.sort_by(|a, b| b.name.cmp(&a.name));
    let order = |id: &str| cfg.programme.phase(id).map(|p| p.order).unwrap_or(99);
    let mut phases = counts(engine::count_by(rows, |r| r.phase.clone()));
    phases.sort_by_key(|p| order(&p.name));
    WorkbookDoc {
        selector: String::new(),
        output: None,
        headline: Headline {
            servers: engine::distinct_hosts(rows).len(),
            qids: engine::distinct_qids(rows),
            host_actions: rows.len(),
            flagged: rows.iter().filter(|r| r.flagged).count(),
            ot_servers: rows
                .iter()
                .filter(|r| r.ot)
                .map(|r| r.host.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            reopened: out.reopened.len(),
            reopened_included: out.reopened_included,
            duplicates: out.duplicates,
            source_rows: out.source_rows,
        },
        severities,
        owner_method: engine::count_by(rows, |r| (r.owner.clone(), r.method.clone()))
            .into_iter()
            .map(|((owner, method), qids, host_actions)| OwnerMethodRow {
                owner,
                method,
                qids,
                host_actions,
            })
            .collect(),
        categories: counts(engine::count_by(rows, |r| r.category.clone())),
        phases,
        qa: Vec::new(),
        notes: Vec::new(),
        truncated: None,
        exclusions,
    }
}

/// Outside world for [execute].
pub struct Env<'a> {
    pub config_path: PathBuf,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub store: &'a dyn SecretStore,
    pub post: &'a api::Poster<'a>,
    pub sleep: &'a dyn Fn(Duration),
}

/// One built workbook, before it is written.
pub struct Built {
    pub doc: WorkbookDoc,
    pub bytes: Vec<u8>,
    pub qa_failed: bool,
    pub stem: String,
}

fn token(s: &str) -> String {
    crate::hosts::file_token(s)
}

fn doc_ref_for(job: &Job, cfg: &conf::RunbookConfig, label: &str) -> String {
    if let Some(d) = &job.doc_ref {
        return d.clone();
    }
    let t = cfg.programme.doc_ref.replace("<SITE>", label);
    if t.contains('<') || t.is_empty() {
        "runbook".into()
    } else {
        t
    }
}

/// Build one workbook from findings that are already selected.
#[allow(clippy::too_many_arguments)]
pub fn build_one(
    findings: Vec<engine::Finding>,
    job: &Job,
    cfg: &conf::RunbookConfig,
    label: &str,
    source_text: &str,
    site: Option<conf::Site>,
    mut notes: Vec<String>,
    exclusions: exclude::Exclusions,
    truncated: Option<String>,
) -> Result<Built, String> {
    let opts = Opts {
        sevs: job.sevs.clone(),
        include_reopened: job.include_reopened,
        vtype: job.vtype,
    };
    let out = engine::build(findings, cfg, &opts);
    let date = job.date.clone().unwrap_or_else(today);
    let doc_ref = doc_ref_for(job, cfg, label);
    if !cfg.defaults_used.is_empty() {
        notes.push(format!(
            "Built-in example rules used for missing local files: {}. Run qualys runbook --init-rules and edit them.",
            cfg.defaults_used.join(", ")
        ));
    }
    if let Some(t) = &truncated {
        notes.push(format!("Data truncated: {t}."));
    }
    let meta = sheet::Meta {
        source: source_text.to_string(),
        date: date.clone(),
        doc_ref: doc_ref.clone(),
        site,
        scores: job.scores,
        notes: notes.clone(),
        exclusions: Some(exclusions.clone()),
    };
    let mut sheets = sheet::build(&out, cfg, &meta);
    let checks = qa::run(&out, &sheets, cfg, truncated.as_deref());
    sheet::append_qa(&mut sheets[0], &checks);
    let qa_failed = checks.iter().any(|c| !c.passed);
    let bytes = xlsx::render(&sheets, &cfg.programme)?;
    let mut doc = summarise(&out, cfg, exclusions);
    doc.selector = label.to_string();
    doc.qa = checks;
    doc.notes = notes;
    doc.truncated = truncated;
    let (d, l) = (token(&doc_ref), token(label));
    let day = date.replace('-', "");
    // Skip the label when the document reference already carries it.
    let stem = if d.contains(&l) {
        format!("{d}-{day}")
    } else {
        format!("{d}-{l}-{day}")
    };
    Ok(Built {
        doc,
        bytes,
        qa_failed,
        stem,
    })
}

/// Save without overwriting unless --force. Returns the path written.
pub fn save(job: &Job, built: &Built) -> Result<PathBuf, String> {
    let (dir, stem) = match &job.xlsx {
        Some(p) => (
            p.parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".")),
            p.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| built.stem.clone()),
        ),
        None => (job.out_dir.clone(), built.stem.clone()),
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if job.force {
        let path = dir.join(format!("{stem}.xlsx"));
        std::fs::write(&path, &built.bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(path);
    }
    crate::hosts::write_fresh(&dir, &stem, "xlsx", &built.bytes)
}

/// Result of [execute].
pub struct Executed {
    pub doc: RunbookDoc,
    pub qa_failed: bool,
    pub password: String,
}

/// Pull (or read), build, check and save every workbook in the job.
/// `progress` receives one line per page and per workbook.
pub fn execute(job: &Job, env: &Env, progress: &mut dyn FnMut(&str)) -> Result<Executed, String> {
    let config_dir = env
        .config_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let rules_dir = job
        .rules_dir
        .clone()
        .unwrap_or_else(|| conf::default_rules_dir(&env.config_path));
    let cfg = conf::load(&config_dir, &rules_dir)?;
    let many = job.selections.len() > 1;
    let mut failures: Vec<Failure> = Vec::new();
    let site_of = |code: &str| cfg.sites.iter().find(|s| s.tag == code).cloned();
    let mut docs = Vec::new();
    let mut qa_failed = false;
    let mut password = String::new();
    let opts = Opts {
        sevs: job.sevs.clone(),
        include_reopened: job.include_reopened,
        vtype: job.vtype,
    };
    let mut builds: Vec<Built> = Vec::new();
    match &job.source {
        Source::Csv(path) => {
            let report = csvin::load(path)?;
            // Fail closed before anything is built: no override, and
            // --allow-qa-fail does not apply.
            let csv_plan = exclude::plan_csv(&report.evidence)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let all = report.findings;
            let file = path
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            let sels: Vec<Option<&Selection>> = if job.selections.is_empty() {
                vec![None]
            } else {
                job.selections.iter().map(Some).collect()
            };
            for sel in sels {
                let (findings, label, site) = match sel {
                    None => (all.clone(), "csv".to_string(), None),
                    Some(s) => {
                        let (tags, m) = s.tags();
                        let site = match s {
                            Selection::Site(c) => site_of(c),
                            _ => None,
                        };
                        (
                            csvin::filter_tags(all.clone(), &tags, m == "all"),
                            s.label(),
                            site,
                        )
                    }
                };
                let (findings, exclusions) = exclude::apply_csv(findings, &csv_plan);
                progress(&format!("Building workbook for {label} from {file}"));
                let src = format!("CSV {file}");
                match build_one(
                    findings,
                    job,
                    &cfg,
                    &label,
                    &src,
                    site,
                    Vec::new(),
                    exclusions,
                    None,
                ) {
                    Ok(b) => builds.push(b),
                    Err(e) => record_failure(many, &label, e, &mut failures, progress)?,
                }
            }
        }
        Source::Api => {
            let (settings, username, pw): (Settings, String, String) = crate::kb::credentials(
                job.profile.as_deref(),
                &env.config_path,
                env.env,
                env.store,
            )?;
            password = pw.clone();
            for (i, sel) in job.selections.iter().enumerate() {
                let (tags, m) = sel.tags();
                let label = sel.label();
                progress(&format!("Pulling detections for {label}"));
                let pulled = {
                    let mut c = api::Client {
                        post: env.post,
                        sleep: env.sleep,
                        settings: &settings,
                        username: &username,
                        password: &pw,
                        verbose: job.verbose,
                        progress: &mut *progress,
                    };
                    api::pull(&mut c, &tags, &m, &opts, job.limit, job.scores)
                };
                let pulled = match pulled {
                    Ok(p) => p,
                    Err(e) if api::is_auth_error(&e) => {
                        // Stop at once: retrying the other selections with the
                        // same credentials could lock the account.
                        record_failure(many, &label, e, &mut failures, progress)?;
                        for rest in &job.selections[i + 1..] {
                            failures.push(Failure {
                                selector: rest.label(),
                                error: "not attempted: run stopped after an authentication failure"
                                    .into(),
                            });
                        }
                        break;
                    }
                    Err(e) => {
                        record_failure(many, &label, e, &mut failures, progress)?;
                        continue;
                    }
                };
                let site = match sel {
                    Selection::Site(c) => site_of(c),
                    _ => None,
                };
                let src = format!("Qualys API, tags {} ({m})", tags.join(", "));
                if let Some(t) = &pulled.truncated {
                    progress(&format!("warning: {label}: data truncated: {t}"));
                }
                let (items, exclusions) = exclude::apply_api(pulled.items);
                match build_one(
                    items,
                    job,
                    &cfg,
                    &label,
                    &src,
                    site,
                    Vec::new(),
                    exclusions,
                    pulled.truncated,
                ) {
                    Ok(b) => builds.push(b),
                    Err(e) => record_failure(many, &label, e, &mut failures, progress)?,
                }
            }
        }
    }
    for mut b in builds {
        if b.qa_failed {
            qa_failed = true;
        }
        if !b.qa_failed || job.allow_qa_fail {
            match save(job, &b) {
                Ok(p) => {
                    progress(&format!("Wrote {}", p.display()));
                    b.doc.output = Some(p.display().to_string());
                }
                Err(e) => {
                    let label = b.doc.selector.clone();
                    record_failure(many, &label, e, &mut failures, progress)?;
                    continue;
                }
            }
        } else {
            progress(&format!(
                "QA failed for {}: workbook not saved",
                b.doc.selector
            ));
        }
        docs.push(b.doc);
    }
    Ok(Executed {
        doc: RunbookDoc {
            command: "runbook".into(),
            source: match &job.source {
                Source::Api => "api".into(),
                Source::Csv(p) => format!("csv:{}", p.display()),
            },
            workbooks: docs,
            failures,
        },
        qa_failed,
        password,
    })
}

/// Outcome of [run] for the exit code.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Ok,
    QaFailed,
    /// At least one site or tag selection could not be built.
    Failed,
}

/// CLI entry. Usage errors are prefixed "usage: " so the caller exits 2.
pub fn run(a: &Args, env: &Env, out: &mut dyn std::io::Write) -> Result<Exit, String> {
    let w = |e: std::io::Error| format!("output error: {e}");
    let config_dir = env
        .config_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if a.init_rules {
        let rules_dir = a
            .rules_dir
            .clone()
            .unwrap_or_else(|| conf::default_rules_dir(&env.config_path));
        let written = conf::init_rules(&config_dir, &rules_dir, a.force)?;
        if written.is_empty() {
            writeln!(
                out,
                "All example files already exist in {} (use --force to replace them).",
                rules_dir.display()
            )
            .map_err(w)?;
        }
        for p in written {
            writeln!(out, "Wrote {}", p.display()).map_err(w)?;
        }
        return Ok(Exit::Ok);
    }
    let sites = conf::load_sites(&config_dir)?;
    if a.list_sites {
        if a.json {
            let codes: Vec<&str> = sites.iter().map(|s| s.tag.as_str()).collect();
            crate::jsonout::write_json_to(out, a.output.as_deref(), &codes, "")?;
        } else if sites.is_empty() {
            writeln!(
                out,
                "No sites configured in {}.",
                config_dir.join(conf::SITES_FILE).display()
            )
            .map_err(w)?;
        } else {
            for s in &sites {
                writeln!(out, "{}", s.tag).map_err(w)?;
            }
        }
        return Ok(Exit::Ok);
    }
    let job = plan(a, &sites).map_err(|e| format!("usage: {e}"))?;
    crate::conntest::set_verbose(a.verbose);
    let quiet = a.json;
    let mut progress = |l: &str| {
        if !quiet || a.output.is_some() {
            eprintln!("{l}");
        }
    };
    let ex = execute(&job, env, &mut progress)?;
    if a.json {
        crate::jsonout::write_json_to(out, a.output.as_deref(), &ex.doc, &ex.password)?;
    } else {
        for d in &ex.doc.workbooks {
            let h = &d.headline;
            writeln!(
                out,
                "{}: {} host-actions, {} QIDs on {} servers; {} flagged for review; {} Re-Opened ({})",
                d.selector,
                h.host_actions,
                h.qids,
                h.servers,
                h.flagged,
                h.reopened,
                if h.reopened_included { "included" } else { "excluded" }
            )
            .map_err(w)?;
            for c in d.qa.iter().filter(|c| !c.passed) {
                writeln!(out, "  QA {} failed: {}: {}", c.id, c.name, c.detail).map_err(w)?;
            }
            match &d.output {
                Some(p) => writeln!(out, "  Workbook: {p}").map_err(w)?,
                None => writeln!(
                    out,
                    "  Workbook not saved (QA failed; use --allow-qa-fail to save anyway)"
                )
                .map_err(w)?,
            }
        }
    }
    if !a.json {
        for f in &ex.doc.failures {
            writeln!(out, "{}: failed: {}", f.selector, f.error).map_err(w)?;
        }
    }
    Ok(if !ex.doc.failures.is_empty() {
        Exit::Failed
    } else if ex.qa_failed {
        Exit::QaFailed
    } else {
        Exit::Ok
    })
}

#[cfg(test)]
mod tests;
