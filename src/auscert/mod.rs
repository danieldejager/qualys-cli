//! `qualys auscert`: collect AusCert bulletins, compare them with Qualys
//! assets, and report remediation SLA.
//!
//! qualys-cli downloads the public bulletin RSS feed and keeps its own
//! SQLite store. When status, compare or sla runs and the store is stale,
//! the CLI fetches once. A failed fetch does not present stale data as
//! current.

mod agent;
mod compare;
mod dates;
mod db;
mod fresh;
pub(crate) mod kbcache;
mod paths;
mod policy;
mod rss;
mod schedule;
mod sla;

use crate::hosts;
use crate::jsonout;
use crate::kb;
use crate::trend;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    pub tags: Vec<String>,
    pub tag_match: Option<String>,
    pub limit: Option<u32>,
    pub as_of: Option<String>,
    /// AusCert bulletin IDs. Empty means every stored bulletin.
    pub bulletins: Vec<String>,
    /// Ignore the CVE cache and look the selected CVEs up again.
    pub refresh: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ListArgs {
    pub database: Option<PathBuf>,
    pub json: bool,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct ShowArgs {
    pub database: Option<PathBuf>,
    pub id: String,
    pub json: bool,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct InitArgs {
    pub policy_dir: Option<PathBuf>,
    pub force: bool,
    pub json: bool,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigureArgs {
    pub interval: Option<String>,
    pub json: bool,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct AgentArgs {
    pub database: Option<PathBuf>,
    pub once: bool,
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
    /// Injected RSS body for tests. None downloads the public feed.
    pub rss_fetch: Option<&'a RssFetch>,
}

/// Downloads or supplies one RSS body. Tests inject a fixture.
pub type RssFetch = dyn Fn(&str) -> Result<String, String>;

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

pub fn run_configure(args: &ConfigureArgs, ctx: &mut AuscertCtx) -> Result<(), String> {
    let path = paths::schedule_path(&ctx.config_path, ctx.env);
    let mut sched = schedule::load(&path)?;
    if let Some(raw) = args.interval.as_deref() {
        let seconds = schedule::parse_interval(raw)?;
        sched.interval = schedule::format_interval(seconds);
        schedule::save(&path, &sched)?;
    }
    let seconds = sched.interval_seconds()?;
    let db = paths::default_database_path(&ctx.config_path, ctx.env);
    if args.json {
        let doc = ConfigureDoc {
            command: "auscert configure".into(),
            interval: sched.interval.clone(),
            interval_seconds: seconds,
            database: db.display().to_string(),
            config_file: path.display().to_string(),
            rss_url: paths::rss_url(ctx.env),
        };
        return jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "");
    }
    writeln!(ctx.out, "interval: {}", sched.interval).map_err(werr)?;
    writeln!(ctx.out, "interval_seconds: {seconds}").map_err(werr)?;
    writeln!(ctx.out, "database: {}", db.display()).map_err(werr)?;
    writeln!(ctx.out, "config: {}", path.display()).map_err(werr)?;
    writeln!(ctx.out, "rss_url: {}", paths::rss_url(ctx.env)).map_err(werr)?;
    Ok(())
}

pub fn run_fetch_cmd(database: Option<&Path>, ctx: &mut AuscertCtx) -> Result<(), String> {
    let db_path = paths::resolve_database(database, &ctx.config_path, ctx.env);
    let note = fetch_and_store(ctx, &db_path)?;
    writeln!(ctx.out, "{note}").map_err(werr)?;
    Ok(())
}

pub fn run_agent(args: &AgentArgs, ctx: &mut AuscertCtx) -> Result<(), String> {
    let db_path = paths::resolve_database(args.database.as_deref(), &ctx.config_path, ctx.env);
    let sched = schedule::load(&paths::schedule_path(&ctx.config_path, ctx.env))?;
    let interval = sched.interval_seconds()?;
    if args.once {
        let note = fetch_and_store(ctx, &db_path)?;
        writeln!(ctx.out, "{note}").map_err(werr)?;
        return Ok(());
    }
    let rss_fetch = ctx.rss_fetch;
    let env_rss = paths::rss_url(ctx.env);
    let mut fetch = || {
        let body_fetch = |url: &str| match rss_fetch {
            Some(f) => f(url),
            None => rss::fetch_rss(url),
        };
        store_rss(&db_path, &env_rss, &body_fetch, trend::now_unix())
    };
    let mut sleep = |d: Duration| std::thread::sleep(d);
    let stop = || false;
    let mut log = |s: &str| {
        let _ = writeln!(std::io::stderr(), "{s}");
    };
    let mut hooks = agent::AgentHooks {
        interval_secs: interval,
        once: false,
        fetch: &mut fetch,
        sleep: &mut sleep,
        stop: &stop,
        log: &mut log,
    };
    agent::run_loop(&mut hooks)
}

fn open_store_only(
    database: Option<&Path>,
    ctx: &AuscertCtx,
) -> Result<(PathBuf, db::Store), String> {
    let db_path = paths::resolve_database(database, &ctx.config_path, ctx.env);
    if !db_path.is_file() {
        return Err(format!(
            "bulletin store not found at {}. Run qualys auscert fetch first.",
            db_path.display()
        ));
    }
    let store = db::Store::open(&db_path)?;
    Ok((db_path, store))
}

fn select_bulletins(
    bulletins: Vec<db::Bulletin>,
    ids: &[String],
) -> Result<Vec<db::Bulletin>, String> {
    let mut missing = Vec::new();
    let mut out = Vec::new();
    for id in ids {
        match bulletins.iter().find(|b| dates::id_eq(&b.bulletin_id, id)) {
            Some(b) => out.push(b.clone()),
            None => missing.push(id.clone()),
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "unknown bulletin ID {}",
            missing
                .iter()
                .map(|id| format!("'{id}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(out)
}

pub fn run_list(args: &ListArgs, ctx: &mut AuscertCtx) -> Result<(), String> {
    let (db_path, store) = open_store_only(args.database.as_deref(), ctx)?;
    let mut bulletins = store.bulletins()?;
    dates::sort_newest_first(&mut bulletins);
    if args.json {
        let doc = ListDoc {
            command: "auscert list".into(),
            database: db_path.display().to_string(),
            bulletins: bulletins.iter().map(ListRowDoc::from).collect(),
        };
        return jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "");
    }
    if bulletins.is_empty() {
        writeln!(ctx.out, "No bulletins in the store.").map_err(werr)?;
        return Ok(());
    }
    writeln!(
        ctx.out,
        "{:<16} {:<32} {:>6} {:>5}  TITLE",
        "BULLETIN", "PUBLISHED", "CVSS", "CVES"
    )
    .map_err(werr)?;
    for b in &bulletins {
        let cvss = b
            .cvss_max
            .map(|n| format!("{n:.1}"))
            .unwrap_or_else(|| "".into());
        let published = if b.published_at.is_empty() {
            "(no date)"
        } else {
            b.published_at.as_str()
        };
        writeln!(
            ctx.out,
            "{:<16} {:<32} {:>6} {:>5}  {}",
            b.bulletin_id,
            published,
            cvss,
            b.cve_names.len(),
            b.title
        )
        .map_err(werr)?;
    }
    writeln!(ctx.out, "{} bulletin(s).", bulletins.len()).map_err(werr)?;
    Ok(())
}

pub fn run_show(args: &ShowArgs, ctx: &mut AuscertCtx) -> Result<(), String> {
    let id = args.id.trim();
    if id.is_empty() {
        return Err("give an AusCert bulletin ID".into());
    }
    let (_db_path, store) = open_store_only(args.database.as_deref(), ctx)?;
    let Some(b) = store.bulletin_by_id(id)? else {
        return Err(format!("unknown bulletin ID '{id}'"));
    };
    if args.json {
        let doc = ShowDoc::from(&b);
        return jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "");
    }
    writeln!(ctx.out, "Bulletin:   {}", b.bulletin_id).map_err(werr)?;
    writeln!(ctx.out, "Title:      {}", b.title).map_err(werr)?;
    writeln!(ctx.out, "Published:  {}", b.published_at).map_err(werr)?;
    writeln!(ctx.out, "Link:       {}", b.link).map_err(werr)?;
    writeln!(ctx.out, "Product:    {}", b.product).map_err(werr)?;
    writeln!(ctx.out, "Publisher:  {}", b.publisher).map_err(werr)?;
    writeln!(ctx.out, "OS:         {}", b.operating_system).map_err(werr)?;
    writeln!(ctx.out, "Resolution: {}", b.resolution).map_err(werr)?;
    writeln!(
        ctx.out,
        "CVSS:       {}",
        b.cvss_max
            .map(|n| n.to_string())
            .unwrap_or_else(|| "".into())
    )
    .map_err(werr)?;
    if b.cve_names.is_empty() {
        writeln!(ctx.out, "CVEs:").map_err(werr)?;
    } else {
        writeln!(ctx.out, "CVEs:       {}", b.cve_names.join(", ")).map_err(werr)?;
    }
    Ok(())
}

pub fn run_status(args: &Common, ctx: &mut AuscertCtx) -> Result<(), String> {
    let (db_path, report, store) = ensure_ready(args, ctx)?;
    let bulletins = store.bulletin_count()?;
    if args.json {
        let doc = StatusDoc {
            command: "auscert status".into(),
            database: db_path.display().to_string(),
            bulletins,
            freshness: FreshDoc::from(&report),
        };
        return jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "");
    }
    writeln!(ctx.out, "database: {}", db_path.display()).map_err(werr)?;
    writeln!(ctx.out, "bulletins: {bulletins}").map_err(werr)?;
    write_freshness_text(ctx.out, &report)?;
    Ok(())
}

pub fn run_compare(args: &CompareArgs, ctx: &mut AuscertCtx, sla_only: bool) -> Result<(), String> {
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

    let (db_path, freshness, store) = ensure_ready(&args.common, ctx)?;
    let mut bulletins = store.bulletins()?;
    drop(store);
    let selected = dates::parse_bulletin_ids(&args.bulletins)?;
    if !selected.is_empty() {
        bulletins = select_bulletins(bulletins, &selected)?;
    }

    let policy_dir =
        paths::resolve_policy_dir(args.common.policy_dir.as_deref(), &ctx.config_path, ctx.env);
    let policy = policy::load(&policy_dir)?;

    let (settings, username, password) = kb::credentials(
        args.common.profile.as_deref(),
        &ctx.config_path,
        ctx.env,
        ctx.store,
    )?;
    crate::conntest::set_verbose(args.common.verbose);

    let result = compare::run_compare(&compare::CompareJob {
        det_fetch: ctx.det_fetch,
        kb_fetch: ctx.kb_fetch,
        settings: &settings,
        username: &username,
        password: &password,
        bulletins: &bulletins,
        tags: &tags,
        tag_match: &tag_match,
        limit,
        policy: &policy,
        as_of_unix,
        as_of_text: &as_of_text,
        db_path: &db_path,
        refresh: args.refresh,
        saved_at: &format_unix(ctx.now_unix),
    })?;

    let export_path = maybe_export(args.common.export.as_deref(), sla_only, &result)?;

    if args.common.json {
        if sla_only {
            let doc = sla_doc(
                &db_path,
                &freshness,
                &selected,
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
            &selected,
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
    let dir = paths::resolve_policy_dir(args.policy_dir.as_deref(), &ctx.config_path, ctx.env);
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
        "Edit sla.toml and set the day counts. List patchable severity 5 QIDs or CVEs that sit outside the patching policy in outside-policy.toml."
    )
    .map_err(werr)?;
    Ok(())
}

fn ensure_ready(
    args: &Common,
    ctx: &mut AuscertCtx,
) -> Result<(PathBuf, fresh::FreshnessReport, db::Store), String> {
    let db_path = paths::resolve_database(args.database.as_deref(), &ctx.config_path, ctx.env);
    let interval =
        schedule::load(&paths::schedule_path(&ctx.config_path, ctx.env))?.interval_seconds()?;
    let store = db::Store::open(&db_path)?;
    let mut report = fresh::assess(&store, &db_path, interval, ctx.now_unix)?;
    drop(store);
    if fresh::needs_fetch(&report) {
        if args.no_fetch {
            return Err(
                "bulletin data is not current and --no-fetch was set. Stale data is not shown as current."
                    .into(),
            );
        }
        let note = fetch_and_store(ctx, &db_path)
            .map_err(|e| format!("{e}. Stale data is not shown as current."))?;
        if !args.json {
            writeln!(
                ctx.err,
                "bulletin data was stale or never fetched; fetched once. {note}"
            )
            .map_err(werr)?;
        }
        let store = db::Store::open(&db_path)?;
        let mut after = fresh::assess(&store, &db_path, interval, ctx.now_unix)?;
        after.fetched = true;
        after.fetch_note = Some(note);
        if after.bulletins_stale {
            let detail = after
                .last_error
                .clone()
                .unwrap_or_else(|| "bulletin data is still stale".into());
            return Err(format!(
                "fetch ran but bulletins are not current ({detail}). Stale data is not shown as current."
            ));
        }
        return Ok((db_path, after, store));
    }
    report.fetched = false;
    let store = db::Store::open(&db_path)?;
    Ok((db_path, report, store))
}

fn fetch_and_store(ctx: &AuscertCtx, db_path: &Path) -> Result<String, String> {
    let url = paths::rss_url(ctx.env);
    let body_fetch = |u: &str| match ctx.rss_fetch {
        Some(f) => f(u),
        None => rss::fetch_rss(u),
    };
    store_rss(db_path, &url, &body_fetch, ctx.now_unix)
}

fn store_rss(
    db_path: &Path,
    url: &str,
    fetch: &dyn Fn(&str) -> Result<String, String>,
    now_unix: i64,
) -> Result<String, String> {
    let started = format_unix(now_unix);
    let store = db::Store::open(db_path)?;
    let result = store_items(&store, url, fetch, &started);
    let finished = format_unix(now_unix);
    match result {
        Ok(n) => {
            store.record_fetch(&started, &finished, true, None, n)?;
            Ok(format!("stored {n} bulletin(s) from the RSS feed"))
        }
        Err(e) => {
            let _ = store.record_fetch(&started, &finished, false, Some(&e), 0);
            Err(e)
        }
    }
}

fn store_items(
    store: &db::Store,
    url: &str,
    fetch: &dyn Fn(&str) -> Result<String, String>,
    started: &str,
) -> Result<i64, String> {
    let body = fetch(url)?;
    let items = rss::parse_rss(&body)?;
    let mut n = 0i64;
    for item in &items {
        let bulletin = rss::item_to_bulletin(item)?;
        store.upsert_bulletin(&bulletin, started)?;
        n += 1;
    }
    Ok(n)
}

fn write_freshness_text(out: &mut dyn Write, r: &fresh::FreshnessReport) -> Result<(), String> {
    writeln!(out, "interval_seconds: {}", r.interval_seconds).map_err(werr)?;
    writeln!(
        out,
        "last_success_at: {}",
        r.last_success_at.as_deref().unwrap_or("never")
    )
    .map_err(werr)?;
    writeln!(out, "stale: {}", r.bulletins_stale).map_err(werr)?;
    writeln!(out, "fetched: {}", r.fetched).map_err(werr)?;
    Ok(())
}

fn write_compare_text(
    out: &mut dyn Write,
    freshness: &fresh::FreshnessReport,
    result: &compare::CompareResult,
) -> Result<(), String> {
    writeln!(out, "database: {}", freshness.database).map_err(werr)?;
    for n in &result.notes {
        writeln!(out, "note: {n}").map_err(werr)?;
    }
    if result.rows.is_empty() {
        writeln!(out, "No AusCert bulletins in the store.").map_err(werr)?;
    }
    for (i, r) in result.rows.iter().enumerate() {
        if i > 0 {
            writeln!(out).map_err(werr)?;
        }
        writeln!(out, "Bulletin:      {}", r.alert_id).map_err(werr)?;
        writeln!(out, "Title:         {}", r.alert_title).map_err(werr)?;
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
        writeln!(out, "No matched Qualys detections to score.").map_err(werr)?;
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
                .unwrap_or_default()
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
        "BULLETIN,TITLE,MATCH,HOST,IP,HOST_ID,QID,FINDING,QUALYS_SEVERITY,PATCHABLE,STATUS,CVES,FIRST_FOUND,LAST_FIXED,NOTE\r\n",
    );
    for r in &result.rows {
        let cells = [
            r.alert_id.as_str(),
            r.alert_title.as_str(),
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

#[derive(Serialize)]
struct FreshDoc {
    interval_seconds: u64,
    last_success_at: Option<String>,
    bulletins_stale: bool,
    last_fetch_failed: bool,
    last_error: Option<String>,
    fetched: bool,
    fetch_note: Option<String>,
}

impl From<&fresh::FreshnessReport> for FreshDoc {
    fn from(r: &fresh::FreshnessReport) -> Self {
        Self {
            interval_seconds: r.interval_seconds,
            last_success_at: r.last_success_at.clone(),
            bulletins_stale: r.bulletins_stale,
            last_fetch_failed: r.last_fetch_failed,
            last_error: r.last_error.clone(),
            fetched: r.fetched,
            fetch_note: r.fetch_note.clone(),
        }
    }
}

#[derive(Serialize)]
struct StatusDoc {
    command: String,
    database: String,
    bulletins: i64,
    freshness: FreshDoc,
}

#[derive(Serialize)]
struct ConfigureDoc {
    command: String,
    interval: String,
    interval_seconds: u64,
    database: String,
    config_file: String,
    rss_url: String,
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
struct ListRowDoc {
    bulletin_id: String,
    published_at: String,
    title: String,
    cvss_max: Option<f64>,
    cve_count: usize,
}

impl From<&db::Bulletin> for ListRowDoc {
    fn from(b: &db::Bulletin) -> Self {
        Self {
            bulletin_id: b.bulletin_id.clone(),
            published_at: b.published_at.clone(),
            title: b.title.clone(),
            cvss_max: b.cvss_max,
            cve_count: b.cve_names.len(),
        }
    }
}

#[derive(Serialize)]
struct ListDoc {
    command: String,
    database: String,
    bulletins: Vec<ListRowDoc>,
}

#[derive(Serialize)]
struct ShowDoc {
    command: String,
    bulletin_id: String,
    title: String,
    published_at: String,
    link: String,
    product: String,
    publisher: String,
    operating_system: String,
    resolution: String,
    cvss_max: Option<f64>,
    cves: Vec<String>,
}

impl From<&db::Bulletin> for ShowDoc {
    fn from(b: &db::Bulletin) -> Self {
        Self {
            command: "auscert show".into(),
            bulletin_id: b.bulletin_id.clone(),
            title: b.title.clone(),
            published_at: b.published_at.clone(),
            link: b.link.clone(),
            product: b.product.clone(),
            publisher: b.publisher.clone(),
            operating_system: b.operating_system.clone(),
            resolution: b.resolution.clone(),
            cvss_max: b.cvss_max,
            cves: b.cve_names.clone(),
        }
    }
}

#[derive(Serialize)]
struct CompareDoc {
    command: String,
    database: String,
    selected_bulletins: Vec<String>,
    freshness: FreshDoc,
    notes: Vec<String>,
    truncated: Option<String>,
    export_path: Option<String>,
    rows: Vec<CompareRowDoc>,
}

fn compare_doc(
    db: &Path,
    freshness: &fresh::FreshnessReport,
    selected: &[String],
    result: &compare::CompareResult,
    export_path: Option<&Path>,
) -> CompareDoc {
    CompareDoc {
        command: "auscert compare".into(),
        database: db.display().to_string(),
        selected_bulletins: selected.to_vec(),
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
    selected_bulletins: Vec<String>,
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
    selected: &[String],
    as_of: &str,
    policy: &policy::Policy,
    result: &compare::CompareResult,
    export_path: Option<&Path>,
) -> SlaDoc {
    SlaDoc {
        command: "auscert sla".into(),
        database: db.display().to_string(),
        selected_bulletins: selected.to_vec(),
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

/// Bulletin fields the GUI list shows. Same columns as `qualys auscert list`.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedBulletin {
    pub bulletin_id: String,
    pub published_at: String,
    pub title: String,
    pub cvss_max: Option<f64>,
    pub cve_names: Vec<String>,
}

impl From<db::Bulletin> for ListedBulletin {
    fn from(b: db::Bulletin) -> Self {
        Self {
            bulletin_id: b.bulletin_id,
            published_at: b.published_at,
            title: b.title,
            cvss_max: b.cvss_max,
            cve_names: b.cve_names,
        }
    }
}

/// Read the local bulletin store only. Does not fetch the RSS feed and does
/// not call Qualys. Newest parsed published time first.
pub fn gui_database_path() -> Result<PathBuf, String> {
    let config_path = crate::config::default_config_path()?;
    let env = |k: &str| std::env::var(k).ok();
    Ok(paths::resolve_database(None, &config_path, &env))
}

pub fn cache_saved_at() -> String {
    format_unix(crate::trend::now_unix())
}

pub fn list_stored_bulletins() -> Result<Vec<ListedBulletin>, String> {
    let db_path = gui_database_path()?;
    list_stored_bulletins_at(&db_path)
}

pub fn list_stored_bulletins_at(db_path: &Path) -> Result<Vec<ListedBulletin>, String> {
    if !db_path.is_file() {
        return Err(format!(
            "No bulletin store at {}. Run qualys auscert fetch.",
            db_path.display()
        ));
    }
    let store = db::Store::open(db_path)?;
    let mut rows = store.bulletins()?;
    if rows.is_empty() {
        return Err("The bulletin store is empty. Run qualys auscert fetch.".into());
    }
    dates::sort_newest_first(&mut rows);
    Ok(rows.into_iter().map(ListedBulletin::from).collect())
}

/// Test helper: store one RSS body without going through the CLI.
#[cfg(test)]
pub fn store_rss_for_test(db_path: &Path, body: &str, now_unix: i64) -> Result<String, String> {
    let fetch = |_url: &str| Ok(body.to_string());
    store_rss(db_path, paths::DEFAULT_RSS_URL, &fetch, now_unix)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod gui_list_tests {
    use super::*;

    const FEED: &str = r#"<?xml version="1.0"?>
<rss version="2.0"><channel>
<item>
  <title>ESB-2099.0001 Older bulletin</title>
  <link>https://example.invalid/bulletins/ESB-2099.0001/</link>
  <guid>https://example.invalid/bulletins/ESB-2099.0001/</guid>
  <pubDate>Tue, 01 Dec 2026 00:00:00 +0000</pubDate>
  <description>CVE Names: CVE-2099-0001
</description>
</item>
<item>
  <title>ESB-2099.0002 Newer bulletin</title>
  <link>https://example.invalid/bulletins/ESB-2099.0002/</link>
  <guid>https://example.invalid/bulletins/ESB-2099.0002/</guid>
  <pubDate>Wed, 23 Dec 2026 00:31:08 +0000</pubDate>
  <description>CVE Names: CVE-2099-0002
</description>
</item>
</channel></rss>"#;

    #[test]
    fn list_loads_from_store_without_fetching() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulletins.db");
        let missing = list_stored_bulletins_at(&db).unwrap_err();
        assert!(missing.contains("qualys auscert fetch"), "{missing}");
        assert!(!db.exists());
        let now = crate::trend::parse_datetime("2026-12-23T12:00:00Z").unwrap();
        store_rss_for_test(&db, FEED, now).unwrap();
        let rows = list_stored_bulletins_at(&db).unwrap();
        let ids: Vec<_> = rows.iter().map(|b| b.bulletin_id.as_str()).collect();
        assert_eq!(ids, ["ESB-2099.0002", "ESB-2099.0001"]);
        assert_eq!(rows[0].cve_names, ["CVE-2099-0002"]);
    }
}
