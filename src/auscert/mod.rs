//! `qualys auscert`: read the das-hound database, compare AusCert alerts
//! with Qualys assets, and report remediation SLA.
//!
//! das-hound owns scheduled fetching and the SQLite database. This command
//! opens that database read-only. When the data is stale or the collector
//! is not running, it asks the installed `das-hound fetch` to collect once.

mod compare;
mod db;
mod fresh;
mod paths;
mod policy;
mod sla;

use crate::hosts;
use crate::jsonout;
use crate::kb::{self};
use crate::trend;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Common {
    pub database: Option<PathBuf>,
    pub policy_dir: Option<PathBuf>,
    pub no_fetch: bool,
    pub profile: Option<String>,
    pub verbose: bool,
    pub json: bool,
    pub output: Option<PathBuf>,
    pub export: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CompareArgs {
    pub common: Common,
    pub source: Option<String>,
    pub tags: Vec<String>,
    pub tag_match: Option<String>,
    pub limit: Option<u32>,
    pub as_of: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct InitArgs {
    pub policy_dir: Option<PathBuf>,
    pub force: bool,
    pub json: bool,
    pub output: Option<PathBuf>,
}

pub struct AuscertCtx<'a> {
    pub config_path: PathBuf,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub store: &'a dyn crate::secrets::SecretStore,
    pub det_fetch: &'a kb::Fetcher,
    pub kb_fetch: &'a kb::Fetcher,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    pub now_unix: i64,
    /// Injected fetch for tests. None uses the installed das-hound binary.
    pub fetch_once: Option<&'a FetchOnce>,
}

/// One-shot das-hound fetch used by tests and, when unset, the installed binary.
pub type FetchOnce = dyn Fn(&Path) -> Result<String, String>;

pub fn parse_source(s: Option<&str>) -> Result<String, String> {
    match s.unwrap_or("all").trim().to_ascii_lowercase().as_str() {
        "all" => Ok("all".into()),
        "bulletins" => Ok("bulletins".into()),
        "msins" => Ok("msins".into()),
        other => Err(format!(
            "invalid --source '{other}': use all, bulletins or msins"
        )),
    }
}

pub fn parse_as_of(s: Option<&str>, now: i64) -> Result<(i64, String), String> {
    match s {
        None => Ok((now, format_unix(now))),
        Some(raw) => {
            let t = trend::parse_datetime(raw).ok_or_else(|| {
                format!("invalid --as-of '{raw}': use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ")
            })?;
            Ok((t, raw.trim().to_string()))
        }
    }
}

fn format_unix(t: i64) -> String {
    // Reuse a stable UTC stamp without adding a date crate.
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn run_status(args: &Common, ctx: &mut AuscertCtx) -> Result<(), String> {
    let (db_path, report, db) = ensure_ready(args, ctx)?;
    let bulletins = db.bulletin_count()?;
    let msins = db.msin_count()?;
    if args.json {
        let doc = StatusDoc {
            command: "auscert status".into(),
            database: db_path.display().to_string(),
            bulletins,
            msins,
            freshness: FreshDoc::from(&report),
        };
        return jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "");
    }
    writeln!(ctx.out, "database: {}", db_path.display()).map_err(werr)?;
    writeln!(ctx.out, "bulletins: {bulletins}").map_err(werr)?;
    writeln!(ctx.out, "msins: {msins}").map_err(werr)?;
    write_freshness_text(ctx.out, &report)?;
    Ok(())
}

pub fn run_compare(args: &CompareArgs, ctx: &mut AuscertCtx, sla_only: bool) -> Result<(), String> {
    let source = parse_source(args.source.as_deref())?;
    if !args.tags.is_empty() {
        hosts::parse_tag_names(&args.tags)?;
        hosts::parse_tag_match(args.tag_match.as_deref())?;
    } else if args.tag_match.is_some() {
        return Err("--tag-match needs at least one --tag".into());
    }
    if let Some(fmt) = args.common.export.as_deref() {
        let f = fmt.to_ascii_lowercase();
        if f != "csv" && f != "json" {
            return Err(format!("invalid --export '{fmt}': use csv or json"));
        }
    }
    let limit = hosts::parse_limit(args.limit)?;
    let (as_of_unix, as_of_text) = parse_as_of(args.as_of.as_deref(), ctx.now_unix)?;
    let tag_match = hosts::parse_tag_match(args.tag_match.as_deref())?;
    let tags = if args.tags.is_empty() {
        Vec::new()
    } else {
        hosts::parse_tag_names(&args.tags)?
    };

    let (db_path, freshness, db) = ensure_ready(&args.common, ctx)?;
    let bulletins = if source == "msins" {
        Vec::new()
    } else {
        db.bulletins()?
    };
    let msins = if source == "bulletins" || !freshness.msins_collected() {
        Vec::new()
    } else {
        db.msins()?
    };
    drop(db);

    let policy_dir = paths::resolve_policy_dir(args.common.policy_dir.as_deref(), &ctx.config_path);
    let policy = policy::load(&policy_dir)?;

    let (settings, username, password) = kb::credentials(
        args.common.profile.as_deref(),
        &ctx.config_path,
        ctx.env,
        ctx.store,
    )?;
    crate::conntest::set_verbose(args.common.verbose);

    let mut result = compare::run_compare(&compare::CompareJob {
        det_fetch: ctx.det_fetch,
        kb_fetch: ctx.kb_fetch,
        settings: &settings,
        username: &username,
        password: &password,
        bulletins: &bulletins,
        msins: &msins,
        source: &source,
        tags: &tags,
        tag_match: &tag_match,
        limit,
        policy: &policy,
        as_of_unix,
        as_of_text: &as_of_text,
    })?;
    if source != "bulletins" {
        if let Some(w) = freshness.warning.clone() {
            if !result.notes.iter().any(|n| n == &w) {
                result.notes.insert(0, w);
            }
        } else if !freshness.msins_collected() {
            result.notes.insert(
                0,
                "MSINs were not collected. Compare and SLA cover bulletins only.".into(),
            );
        }
    }

    let export_path = maybe_export(args.common.export.as_deref(), sla_only, &result)?;

    if args.common.json {
        if sla_only {
            let doc = sla_doc(
                &db_path,
                &freshness,
                &source,
                &as_of_text,
                &policy,
                &result,
                export_path.as_deref(),
            );
            return jsonout::write_json_to(ctx.out, args.common.output.as_deref(), &doc, &password);
        }
        let doc = compare_doc(
            &db_path,
            &freshness,
            &source,
            &result,
            export_path.as_deref(),
        );
        return jsonout::write_json_to(ctx.out, args.common.output.as_deref(), &doc, &password);
    }

    if sla_only {
        write_sla_text(ctx.out, &freshness, &as_of_text, &policy, &result)?;
    } else {
        write_compare_text(ctx.out, &freshness, &result)?;
    }
    if let Some(p) = export_path {
        writeln!(ctx.out, "exported: {}", p.display()).map_err(werr)?;
    }
    Ok(())
}

pub fn run_init(args: &InitArgs, ctx: &mut AuscertCtx) -> Result<(), String> {
    let dir = paths::resolve_policy_dir(args.policy_dir.as_deref(), &ctx.config_path);
    let (sla, outside) = policy::write_examples(&dir, args.force)?;
    if args.json {
        let doc = InitDoc {
            command: "auscert init-policy".into(),
            sla_file: sla.display().to_string(),
            outside_policy_file: outside.display().to_string(),
        };
        return jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "");
    }
    writeln!(ctx.out, "wrote {}", sla.display()).map_err(werr)?;
    writeln!(ctx.out, "wrote {}", outside.display()).map_err(werr)?;
    writeln!(
        ctx.out,
        "Edit sla.toml and set the day counts. List severity 5 QIDs or CVEs that sit outside the patching policy in outside-policy.toml."
    )
    .map_err(werr)?;
    Ok(())
}

fn ensure_ready(
    args: &Common,
    ctx: &mut AuscertCtx,
) -> Result<(PathBuf, fresh::FreshnessReport, db::Db), String> {
    let db_path = paths::resolve_database(args.database.as_deref(), ctx.env);
    let missing = !db_path.is_file();
    let mut report = if missing {
        None
    } else {
        let db = db::Db::open_readonly(&db_path)?;
        Some(fresh::assess(&db, &db_path, ctx.now_unix)?)
    };

    let need = missing || report.as_ref().is_some_and(fresh::needs_fetch);
    if need && !args.no_fetch {
        let outcome = do_fetch(ctx, &db_path)?;
        let fetch_note = Some(outcome.note.clone());
        if !args.json {
            writeln!(
                ctx.err,
                "das-hound data was stale or the collector was not running; fetched once. {}",
                outcome.note
            )
            .map_err(werr)?;
        }
        if !db_path.is_file() {
            return Err(format!(
                "das-hound fetch finished but the database is still missing at {}",
                db_path.display()
            ));
        }
        let db = db::Db::open_readonly(&db_path)?;
        let mut after = fresh::assess(&db, &db_path, ctx.now_unix)?;
        after.fetched = true;
        after.fetch_note = fetch_note;
        if after.warning.is_none() {
            after.warning = outcome.warning.clone();
        }
        if after.bulletins_failed || after.bulletins_stale {
            let detail = after
                .bulletins_error
                .clone()
                .unwrap_or_else(|| "bulletin data is still stale".into());
            return Err(format!(
                "das-hound fetch ran but bulletins are not current ({detail}). Stale data is not shown as current."
            ));
        }
        emit_warning(args, ctx, after.warning.as_deref())?;
        return Ok((db_path, after, db));
    }

    if missing {
        return Err(stale_message(true, None, args.no_fetch));
    }
    let report = report.take().unwrap();
    if report.bulletins_failed || report.bulletins_stale || !report.service_considered_running {
        return Err(stale_message(false, Some(&report), args.no_fetch));
    }
    // Current bulletins can still be reported when only MSINs failed or were skipped.
    emit_warning(args, ctx, report.warning.as_deref())?;
    let db = db::Db::open_readonly(&db_path)?;
    Ok((db_path, report, db))
}

fn emit_warning(args: &Common, ctx: &mut AuscertCtx, warning: Option<&str>) -> Result<(), String> {
    let Some(text) = warning else {
        return Ok(());
    };
    if !args.json {
        writeln!(ctx.err, "warning: {text}").map_err(werr)?;
    }
    Ok(())
}

fn do_fetch(ctx: &AuscertCtx, db_path: &Path) -> Result<fresh::FetchOutcome, String> {
    if let Some(f) = ctx.fetch_once {
        return match f(db_path) {
            Ok(note) => Ok(fresh::FetchOutcome {
                note: fresh::redact(&note),
                warning: None,
            }),
            Err(e) => Err(format!(
                "das-hound fetch failed: {}. Stale data is not shown as current.",
                fresh::redact(&e)
            )),
        };
    }
    let bin = fresh::find_das_hound(ctx.env)?;
    fresh::run_fetch(&bin, db_path).map_err(|e| format!("{e}. Stale data is not shown as current."))
}

fn stale_message(missing: bool, report: Option<&fresh::FreshnessReport>, no_fetch: bool) -> String {
    if missing {
        return "das-hound database is missing and --no-fetch was set".into();
    }
    let r = report.unwrap();
    let mut why = Vec::new();
    if !r.service_considered_running {
        why.push("collector is not running");
    }
    if r.bulletins_failed {
        why.push("latest bulletin fetch failed");
    } else if r.bulletins_stale {
        why.push("bulletin fetch is older than the interval");
    }
    let skip = if no_fetch {
        " and --no-fetch was set"
    } else {
        ""
    };
    format!(
        "das-hound data is not current ({}){skip}. Stale data is not shown as current.",
        why.join("; ")
    )
}

fn write_freshness_text(out: &mut dyn Write, r: &fresh::FreshnessReport) -> Result<(), String> {
    writeln!(out, "interval_seconds: {}", r.interval_seconds).map_err(werr)?;
    writeln!(
        out,
        "last_success_bulletins: {}",
        r.last_success_bulletins.as_deref().unwrap_or("never")
    )
    .map_err(werr)?;
    writeln!(
        out,
        "last_success_msins: {}",
        r.last_success_msins.as_deref().unwrap_or("never")
    )
    .map_err(werr)?;
    writeln!(out, "service_running: {}", r.service_considered_running).map_err(werr)?;
    writeln!(out, "fetched: {}", r.fetched).map_err(werr)?;
    if let Some(w) = &r.warning {
        writeln!(out, "warning: {w}").map_err(werr)?;
    } else if r.msins_skipped {
        writeln!(
            out,
            "msins: last fetch was skipped (no AusCert API key, or MSINs not collected)"
        )
        .map_err(werr)?;
    } else if r.msins_failed {
        writeln!(
            out,
            "msins: last fetch failed: {}",
            r.msins_error.as_deref().unwrap_or("unknown error")
        )
        .map_err(werr)?;
    }
    Ok(())
}

fn write_compare_text(
    out: &mut dyn Write,
    freshness: &fresh::FreshnessReport,
    result: &compare::CompareResult,
) -> Result<(), String> {
    writeln!(out, "database: {}", freshness.database).map_err(werr)?;
    writeln!(
        out,
        "collector running: {}",
        freshness.service_considered_running
    )
    .map_err(werr)?;
    for n in &result.notes {
        writeln!(out, "note: {n}").map_err(werr)?;
    }
    if result.rows.is_empty() {
        writeln!(out, "No AusCert alerts in the database.").map_err(werr)?;
    }
    for (i, r) in result.rows.iter().enumerate() {
        if i > 0 {
            writeln!(out).map_err(werr)?;
        }
        writeln!(out, "Alert:         {} {}", r.alert_kind, r.alert_id).map_err(werr)?;
        writeln!(out, "Title:         {}", r.alert_title).map_err(werr)?;
        if !r.alert_severity.is_empty() {
            writeln!(out, "Alert severity: {}", r.alert_severity).map_err(werr)?;
        }
        writeln!(out, "Match:         {}", r.match_kind).map_err(werr)?;
        if !r.host_ip.is_empty() || !r.host_name.is_empty() {
            writeln!(out, "Host:          {}", r.host_name).map_err(werr)?;
            writeln!(out, "IP:            {}", r.host_ip).map_err(werr)?;
            writeln!(out, "Host ID:       {}", r.host_id).map_err(werr)?;
        }
        if !r.qid.is_empty() {
            writeln!(out, "QID:           {}", r.qid).map_err(werr)?;
            writeln!(out, "Finding:       {}", r.title).map_err(werr)?;
            writeln!(out, "Qualys severity: {}", r.qualys_severity).map_err(werr)?;
            writeln!(out, "Patchable:     {}", patchable_text(&r.patchable)).map_err(werr)?;
            writeln!(out, "Status:        {}", r.status).map_err(werr)?;
            writeln!(out, "CVEs:          {}", r.cves).map_err(werr)?;
            writeln!(out, "First found:   {}", r.first_found).map_err(werr)?;
        }
        if !r.note.is_empty() {
            writeln!(out, "Note:          {}", r.note).map_err(werr)?;
        }
    }
    writeln!(out).map_err(werr)?;
    writeln!(out, "{} comparison row(s).", result.rows.len()).map_err(werr)?;
    if let Some(t) = &result.truncated {
        writeln!(out, "TRUNCATED: {t}; more hosts exist. Narrow with --tag.").map_err(werr)?;
    }
    Ok(())
}

fn write_sla_text(
    out: &mut dyn Write,
    freshness: &fresh::FreshnessReport,
    as_of: &str,
    policy: &policy::Policy,
    result: &compare::CompareResult,
) -> Result<(), String> {
    writeln!(out, "database: {}", freshness.database).map_err(werr)?;
    writeln!(out, "as of: {as_of}").map_err(werr)?;
    writeln!(
        out,
        "SLA file: {} ({})",
        policy.sla_path.display(),
        if policy.sla_present {
            "loaded"
        } else {
            "missing, days unset"
        }
    )
    .map_err(werr)?;
    writeln!(
        out,
        "Outside policy file: {} ({})",
        policy.outside_path.display(),
        if policy.outside_present {
            "loaded"
        } else {
            "missing, none marked"
        }
    )
    .map_err(werr)?;
    if result.sla_rows.is_empty() {
        writeln!(
            out,
            "No matched Qualys detections to score. Host-only MSIN matches are listed by compare, not by sla."
        )
        .map_err(werr)?;
    }
    for (i, r) in result.sla_rows.iter().enumerate() {
        if i > 0 {
            writeln!(out).map_err(werr)?;
        }
        writeln!(out, "Host:          {}", r.host_name).map_err(werr)?;
        writeln!(out, "IP:            {}", r.host_ip).map_err(werr)?;
        writeln!(out, "Host ID:       {}", r.host_id).map_err(werr)?;
        writeln!(out, "QID:           {}", r.qid).map_err(werr)?;
        writeln!(out, "Title:         {}", r.title).map_err(werr)?;
        writeln!(out, "Qualys severity: {}", r.qualys_severity).map_err(werr)?;
        writeln!(out, "Patchable:     {}", patchable_text(&r.patchable)).map_err(werr)?;
        writeln!(
            out,
            "Outside policy: {}",
            if r.verdict.outside_policy {
                "yes"
            } else {
                "no"
            }
        )
        .map_err(werr)?;
        writeln!(out, "Status:        {}", r.status).map_err(werr)?;
        writeln!(out, "First found:   {}", r.first_found).map_err(werr)?;
        writeln!(out, "Last fixed:    {}", r.last_fixed).map_err(werr)?;
        writeln!(out, "Clock end:     {}", r.verdict.clock_end).map_err(werr)?;
        writeln!(
            out,
            "Elapsed days:  {}",
            r.verdict
                .elapsed_days
                .map(|d| d.to_string())
                .unwrap_or_else(|| "".into())
        )
        .map_err(werr)?;
        writeln!(out, "SLA class:     {}", r.verdict.sla_class).map_err(werr)?;
        writeln!(
            out,
            "SLA days:      {}",
            r.verdict
                .sla_days
                .map(|d| d.to_string())
                .unwrap_or_else(|| "unset".into())
        )
        .map_err(werr)?;
        writeln!(out, "Verdict:       {}", r.verdict.verdict).map_err(werr)?;
        writeln!(out, "Alerts:        {}", r.alerts).map_err(werr)?;
        writeln!(out, "CVEs:          {}", r.cves).map_err(werr)?;
    }
    writeln!(out).map_err(werr)?;
    writeln!(out, "{} SLA row(s).", result.sla_rows.len()).map_err(werr)?;
    Ok(())
}

fn patchable_text(v: &str) -> &str {
    match v.trim() {
        "1" => "yes",
        "0" => "no",
        other => other,
    }
}

fn maybe_export(
    format: Option<&str>,
    sla_only: bool,
    result: &compare::CompareResult,
) -> Result<Option<PathBuf>, String> {
    let Some(format) = format else {
        return Ok(None);
    };
    let format = format.to_ascii_lowercase();
    let dir = std::env::current_dir().map_err(|e| format!("output error: {e}"))?;
    let (stem, data) = if sla_only {
        ("auscert-sla", sla_csv_or_json(&format, result))
    } else {
        ("auscert-compare", compare_csv_or_json(&format, result))
    };
    hosts::write_fresh(&dir, stem, &format, data.as_bytes()).map(Some)
}

fn compare_csv_or_json(format: &str, result: &compare::CompareResult) -> String {
    if format == "json" {
        let rows: Vec<CompareRowDoc> = result.rows.iter().map(CompareRowDoc::from).collect();
        return serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into());
    }
    let mut out = String::from(
        "ALERT_KIND,ALERT_ID,ALERT_TITLE,ALERT_SEVERITY,MATCH,HOST,IP,HOST_ID,QID,TITLE,QUALYS_SEVERITY,PATCHABLE,STATUS,CVES,FIRST_FOUND,LAST_FIXED,NOTE\r\n",
    );
    for r in &result.rows {
        let cells = [
            r.alert_kind.as_str(),
            r.alert_id.as_str(),
            r.alert_title.as_str(),
            r.alert_severity.as_str(),
            r.match_kind.as_str(),
            r.host_name.as_str(),
            r.host_ip.as_str(),
            r.host_id.as_str(),
            r.qid.as_str(),
            r.title.as_str(),
            r.qualys_severity.as_str(),
            r.patchable.as_str(),
            r.status.as_str(),
            r.cves.as_str(),
            r.first_found.as_str(),
            r.last_fixed.as_str(),
            r.note.as_str(),
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| hosts::csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

fn sla_csv_or_json(format: &str, result: &compare::CompareResult) -> String {
    if format == "json" {
        let rows: Vec<SlaRowDoc> = result.sla_rows.iter().map(SlaRowDoc::from).collect();
        return serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into());
    }
    let mut out = String::from(
        "HOST,IP,HOST_ID,QID,TITLE,QUALYS_SEVERITY,PATCHABLE,OUTSIDE_POLICY,STATUS,FIRST_FOUND,LAST_FIXED,CLOCK_END,ELAPSED_DAYS,SLA_CLASS,SLA_DAYS,VERDICT,ALERTS,CVES\r\n",
    );
    for r in &result.sla_rows {
        let outside = if r.verdict.outside_policy {
            "yes"
        } else {
            "no"
        };
        let elapsed = r
            .verdict
            .elapsed_days
            .map(|d| d.to_string())
            .unwrap_or_default();
        let days = r
            .verdict
            .sla_days
            .map(|d| d.to_string())
            .unwrap_or_default();
        let cells = [
            r.host_name.as_str(),
            r.host_ip.as_str(),
            r.host_id.as_str(),
            r.qid.as_str(),
            r.title.as_str(),
            r.qualys_severity.as_str(),
            r.patchable.as_str(),
            outside,
            r.status.as_str(),
            r.first_found.as_str(),
            r.last_fixed.as_str(),
            r.verdict.clock_end.as_str(),
            elapsed.as_str(),
            r.verdict.sla_class.as_str(),
            days.as_str(),
            r.verdict.verdict.as_str(),
            r.alerts.as_str(),
            r.cves.as_str(),
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| hosts::csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

fn werr(e: std::io::Error) -> String {
    format!("output error: {e}")
}

// JSON documents. Field names are the schema.

#[derive(Serialize)]
struct FreshDoc {
    interval_seconds: u64,
    last_success_bulletins: Option<String>,
    last_success_msins: Option<String>,
    service_running: bool,
    service_pid: Option<u32>,
    heartbeat_unix: Option<i64>,
    bulletins_stale: bool,
    msins_stale: bool,
    msins_skipped: bool,
    msins_failed: bool,
    msins_error: Option<String>,
    bulletins_failed: bool,
    fetched: bool,
    fetch_note: Option<String>,
    warning: Option<String>,
}

impl From<&fresh::FreshnessReport> for FreshDoc {
    fn from(r: &fresh::FreshnessReport) -> Self {
        Self {
            interval_seconds: r.interval_seconds,
            last_success_bulletins: r.last_success_bulletins.clone(),
            last_success_msins: r.last_success_msins.clone(),
            service_running: r.service_considered_running,
            service_pid: r.service_pid,
            heartbeat_unix: r.heartbeat_unix,
            bulletins_stale: r.bulletins_stale,
            msins_stale: r.msins_stale,
            msins_skipped: r.msins_skipped,
            msins_failed: r.msins_failed,
            msins_error: r.msins_error.clone(),
            bulletins_failed: r.bulletins_failed,
            fetched: r.fetched,
            fetch_note: r.fetch_note.clone(),
            warning: r.warning.clone(),
        }
    }
}

#[derive(Serialize)]
struct StatusDoc {
    command: String,
    database: String,
    bulletins: i64,
    msins: i64,
    freshness: FreshDoc,
}

#[derive(Serialize)]
struct InitDoc {
    command: String,
    sla_file: String,
    outside_policy_file: String,
}

#[derive(Serialize)]
struct CompareRowDoc {
    alert_kind: String,
    alert_id: String,
    alert_title: String,
    alert_severity: String,
    match_kind: String,
    host_name: String,
    host_ip: String,
    host_id: String,
    qid: String,
    title: String,
    qualys_severity: String,
    patchable: String,
    status: String,
    cves: String,
    first_found: String,
    last_fixed: String,
    note: String,
}

impl From<&compare::MatchRow> for CompareRowDoc {
    fn from(r: &compare::MatchRow) -> Self {
        Self {
            alert_kind: r.alert_kind.clone(),
            alert_id: r.alert_id.clone(),
            alert_title: r.alert_title.clone(),
            alert_severity: r.alert_severity.clone(),
            match_kind: r.match_kind.clone(),
            host_name: r.host_name.clone(),
            host_ip: r.host_ip.clone(),
            host_id: r.host_id.clone(),
            qid: r.qid.clone(),
            title: r.title.clone(),
            qualys_severity: r.qualys_severity.clone(),
            patchable: r.patchable.clone(),
            status: r.status.clone(),
            cves: r.cves.clone(),
            first_found: r.first_found.clone(),
            last_fixed: r.last_fixed.clone(),
            note: r.note.clone(),
        }
    }
}

#[derive(Serialize)]
struct CompareDoc {
    command: String,
    database: String,
    source: String,
    freshness: FreshDoc,
    notes: Vec<String>,
    truncated: Option<String>,
    export_path: Option<String>,
    rows: Vec<CompareRowDoc>,
}

fn compare_doc(
    db: &Path,
    freshness: &fresh::FreshnessReport,
    source: &str,
    result: &compare::CompareResult,
    export_path: Option<&Path>,
) -> CompareDoc {
    CompareDoc {
        command: "auscert compare".into(),
        database: db.display().to_string(),
        source: source.into(),
        freshness: FreshDoc::from(freshness),
        notes: result.notes.clone(),
        truncated: result.truncated.clone(),
        export_path: export_path.map(|p| p.display().to_string()),
        rows: result.rows.iter().map(CompareRowDoc::from).collect(),
    }
}

#[derive(Serialize)]
struct SlaRowDoc {
    host_name: String,
    host_ip: String,
    host_id: String,
    qid: String,
    title: String,
    qualys_severity: String,
    patchable: String,
    outside_policy: bool,
    status: String,
    first_found: String,
    last_fixed: String,
    clock_end: String,
    elapsed_days: Option<i64>,
    sla_class: String,
    sla_days: Option<u32>,
    verdict: String,
    alerts: String,
    cves: String,
}

impl From<&compare::SlaRow> for SlaRowDoc {
    fn from(r: &compare::SlaRow) -> Self {
        Self {
            host_name: r.host_name.clone(),
            host_ip: r.host_ip.clone(),
            host_id: r.host_id.clone(),
            qid: r.qid.clone(),
            title: r.title.clone(),
            qualys_severity: r.qualys_severity.clone(),
            patchable: r.patchable.clone(),
            outside_policy: r.verdict.outside_policy,
            status: r.status.clone(),
            first_found: r.first_found.clone(),
            last_fixed: r.last_fixed.clone(),
            clock_end: r.verdict.clock_end.clone(),
            elapsed_days: r.verdict.elapsed_days,
            sla_class: r.verdict.sla_class.clone(),
            sla_days: r.verdict.sla_days,
            verdict: r.verdict.verdict.clone(),
            alerts: r.alerts.clone(),
            cves: r.cves.clone(),
        }
    }
}

#[derive(Serialize)]
struct PolicyDoc {
    sla_file: String,
    outside_policy_file: String,
    severity_5_outside_policy_days: Option<u32>,
    severity_5_patchable_days: Option<u32>,
    severity_4_days: Option<u32>,
    severity_3_days: Option<u32>,
}

#[derive(Serialize)]
struct SlaDoc {
    command: String,
    database: String,
    source: String,
    as_of: String,
    freshness: FreshDoc,
    policy: PolicyDoc,
    notes: Vec<String>,
    truncated: Option<String>,
    export_path: Option<String>,
    rows: Vec<SlaRowDoc>,
}

fn sla_doc(
    db: &Path,
    freshness: &fresh::FreshnessReport,
    source: &str,
    as_of: &str,
    policy: &policy::Policy,
    result: &compare::CompareResult,
    export_path: Option<&Path>,
) -> SlaDoc {
    SlaDoc {
        command: "auscert sla".into(),
        database: db.display().to_string(),
        source: source.into(),
        as_of: as_of.into(),
        freshness: FreshDoc::from(freshness),
        policy: PolicyDoc {
            sla_file: policy.sla_path.display().to_string(),
            outside_policy_file: policy.outside_path.display().to_string(),
            severity_5_outside_policy_days: policy.severity_5_outside_policy_days,
            severity_5_patchable_days: policy.severity_5_patchable_days,
            severity_4_days: policy.severity_4_days,
            severity_3_days: policy.severity_3_days,
        },
        notes: result.notes.clone(),
        truncated: result.truncated.clone(),
        export_path: export_path.map(|p| p.display().to_string()),
        rows: result.sla_rows.iter().map(SlaRowDoc::from).collect(),
    }
}

#[cfg(test)]
mod tests;
