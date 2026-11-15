//! `qualys hosts --status [--sev 4,5] [--days 90] [--trend] [--json]`:
//! open, new, re-opened and fixed detection counts per severity over the
//! last N days, reconstructed from Host List Detection.
//!
//! Data: one Host List Detection query (same endpoint, auth and safe paging
//! as `qualys hosts`) with `severities=<list>` and all four statuses
//! requested explicitly (New, Active, Re-Opened, Fixed). Per detection the
//! FIRST_FOUND, LAST_FOUND, LAST_FIXED and LAST_REOPENED datetimes, STATUS,
//! QID and SEVERITY are used. When a detection carries no SEVERITY, the QID
//! is looked up once in the Knowledge Base (cached for the run).
//!
//! Qualys keeps only the latest state per detection, so every weekly value
//! is a reconstruction from those four datetimes, not a stored history.
//!
//! The computation ([`compute`]) and rendering ([`render_text`],
//! [`render_json`]) are pure and unit tested; [`run`] does the I/O.

use crate::config::Settings;
use crate::conntest::scrub_secret;
use crate::hosts::{self, Host};
use crate::kb::{self, Ctx};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};

pub const DEFAULT_SEV: &str = "4,5";
pub const DEFAULT_DAYS: u32 = 90;
pub const MAX_DAYS: u32 = 3650;
pub const ALL_STATUSES: &str = "New,Active,Re-Opened,Fixed";
const DAY: i64 = 86_400;
const WEEK: i64 = 7 * DAY;

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    pub sev: Option<String>,
    pub days: Option<u32>,
    pub trend: bool,
    pub json: bool,
    /// When set with json, write the document here instead of stdout.
    pub output: Option<std::path::PathBuf>,
    pub limit: Option<u32>,
    pub ips: Option<String>,
    pub ids: Option<String>,
    /// Asset tags, same Host List Detection parameters as `qualys hosts --tag`.
    pub tags: Vec<String>,
    pub tag_match: Option<String>,
}

// ---------------------------------------------------------------- input

/// Parse --sev: comma separated 1 to 5, deduplicated, returned highest first.
pub fn parse_sev(s: Option<&str>) -> Result<Vec<u8>, String> {
    let s = s.unwrap_or(DEFAULT_SEV);
    let mut set = BTreeSet::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match p.parse::<u8>() {
            Ok(n @ 1..=5) => {
                set.insert(n);
            }
            _ => {
                return Err(format!(
                    "invalid --sev value '{p}': use 1 to 5, comma separated"
                ))
            }
        }
    }
    if set.is_empty() {
        return Err("empty --sev: use 1 to 5, comma separated (default 4,5)".into());
    }
    Ok(set.into_iter().rev().collect())
}

pub fn parse_days(d: Option<u32>) -> Result<u32, String> {
    match d {
        None => Ok(DEFAULT_DAYS),
        Some(n) if (1..=MAX_DAYS).contains(&n) => Ok(n),
        Some(n) => Err(format!("invalid --days {n}: use 1 to {MAX_DAYS}")),
    }
}

pub fn label(sev: u8) -> &'static str {
    let name = kb::severity_name(&sev.to_string());
    if name.is_empty() {
        "Unknown"
    } else {
        name
    }
}

// ---------------------------------------------------------------- dates

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse a Qualys datetime such as `2026-08-03T10:00:00Z`, also accepting a
/// space instead of `T`, no `Z`, or a bare date. Blank or invalid is None.
pub fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let mut secs = 0;
    if b.len() >= 19 && (b[10] == b'T' || b[10] == b' ') {
        let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
        if hh > 23 || mm > 59 || ss > 60 {
            return None;
        }
        secs = hh * 3600 + mm * 60 + ss;
    } else if b.len() != 10 {
        return None;
    }
    Some(days_from_civil(y, m, d) * DAY + secs)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `3 Aug 2026` (UTC date).
pub fn fmt_date(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(DAY));
    format!("{d} {} {y}", MONTHS[(m - 1) as usize])
}

/// `2026-08-03` (UTC date).
pub fn iso_date(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

// ---------------------------------------------------------------- model

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    New,
    Active,
    Reopened,
    Fixed,
}

impl Status {
    pub fn parse(s: &str) -> Option<Status> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new" => Some(Status::New),
            "active" => Some(Status::Active),
            "re-opened" | "reopened" => Some(Status::Reopened),
            "fixed" => Some(Status::Fixed),
            _ => None,
        }
    }
    fn is_open(self) -> bool {
        self != Status::Fixed
    }
}

/// One detection, reduced to what the trend needs. Times are unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Det {
    pub sev: u8,
    pub status: Status,
    pub first: i64,
    pub fixed: Option<i64>,
    pub reopened: Option<i64>,
}

impl Det {
    /// Was the detection open at time `t`? Open from FIRST_FOUND until it is
    /// fixed; a re-open after the last fix puts it back open from
    /// LAST_REOPENED. Only the latest fix and re-open are known.
    pub fn open_at(&self, t: i64) -> bool {
        if t < self.first {
            return false;
        }
        match (self.status, self.fixed, self.reopened) {
            (Status::Fixed, Some(f), _) => t < f,
            (Status::Fixed, None, _) => false,
            (_, Some(f), Some(r)) if f < r => t < f || t >= r,
            _ => true,
        }
    }
}

/// Turn parsed hosts into [`Det`]s. Severity comes from the detection, else
/// from `kb_sev` (QID to severity). Returns the detections and the number
/// skipped because a status, FIRST_FOUND or severity was unusable.
pub fn to_dets(hosts: &[Host], kb_sev: &HashMap<String, u8>) -> (Vec<Det>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for d in hosts.iter().flat_map(|h| h.detections.iter()) {
        let sev = d
            .severity
            .trim()
            .parse::<u8>()
            .ok()
            .or_else(|| kb_sev.get(d.qid.trim()).copied())
            .filter(|s| (1..=5).contains(s));
        let status = Status::parse(&d.status);
        let first = parse_datetime(&d.first_found);
        let (Some(sev), Some(status), Some(first)) = (sev, status, first) else {
            skipped += 1;
            continue;
        };
        let mut fixed = parse_datetime(&d.last_fixed);
        if status == Status::Fixed && fixed.is_none() {
            // Fixed without LAST_FIXED: last seen is the best estimate.
            fixed = parse_datetime(&d.last_found);
        }
        out.push(Det {
            sev,
            status,
            first,
            fixed,
            reopened: parse_datetime(&d.last_reopened),
        });
    }
    (out, skipped)
}

/// QIDs whose detections carry no usable severity (need a KB lookup).
pub fn qids_without_severity(hosts: &[Host]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for d in hosts.iter().flat_map(|h| h.detections.iter()) {
        let ok = d
            .severity
            .trim()
            .parse::<u8>()
            .is_ok_and(|s| (1..=5).contains(&s));
        if !ok && !d.qid.trim().is_empty() {
            set.insert(d.qid.trim().to_string());
        }
    }
    set.into_iter().collect()
}

// ---------------------------------------------------------------- compute

#[derive(Debug, Clone, PartialEq)]
pub struct Week {
    pub start: i64,
    pub open: usize,
    pub new: usize,
    pub reopened: usize,
    pub fixed: usize,
    pub net: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    /// Severity, or 0 for the combined column.
    pub sev: u8,
    pub open_start: usize,
    pub open_end: usize,
    pub new: usize,
    pub reopened: usize,
    pub fixed: usize,
    pub not_patched: usize,
    pub open_in_window: usize,
    pub avg_days_to_fix: Option<f64>,
    pub weeks: Vec<Week>,
    /// Open count at window start, each week boundary and window end.
    pub points: Vec<usize>,
}

impl Stats {
    pub fn change(&self) -> i64 {
        self.open_end as i64 - self.open_start as i64
    }
    /// (end - start) / start * 100; None when start is 0.
    pub fn growth(&self) -> Option<f64> {
        growth(self.open_start, self.open_end)
    }
    /// fixed / open at any point in the window * 100.
    pub fn fix_rate(&self) -> Option<f64> {
        (self.open_in_window > 0).then(|| self.fixed as f64 * 100.0 / self.open_in_window as f64)
    }
}

pub fn growth(start: usize, end: usize) -> Option<f64> {
    (start > 0).then(|| (end as f64 - start as f64) * 100.0 / start as f64)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub days: u32,
    pub start: i64,
    pub end: i64,
    pub sevs: Vec<Stats>,
    pub combined: Stats,
    pub notes: Vec<String>,
}

fn in_closed(t: Option<i64>, a: i64, b: i64) -> bool {
    t.is_some_and(|t| t >= a && t <= b)
}

/// Week bucket bounds: [start, start+7d), ..., last one closed at `end`.
pub fn week_bounds(start: i64, end: i64) -> Vec<(i64, i64)> {
    let mut v = Vec::new();
    let mut s = start;
    while s < end {
        let e = (s + WEEK).min(end);
        v.push((s, e));
        s = e;
    }
    v
}

fn stats_for(dets: &[&Det], sev: u8, start: i64, end: i64) -> Stats {
    let bounds = week_bounds(start, end);
    let open_at = |t: i64| dets.iter().filter(|d| d.open_at(t)).count();
    let mut weeks = Vec::new();
    let mut points = vec![open_at(start)];
    for (i, &(bs, be)) in bounds.iter().enumerate() {
        let last = i + 1 == bounds.len();
        let inb = |t: Option<i64>| t.is_some_and(|t| t >= bs && (t < be || (last && t <= be)));
        let o0 = open_at(bs);
        let o1 = open_at(be);
        points.push(o1);
        weeks.push(Week {
            start: bs,
            open: o1,
            new: dets.iter().filter(|d| inb(Some(d.first))).count(),
            reopened: dets.iter().filter(|d| inb(d.reopened)).count(),
            fixed: dets
                .iter()
                .filter(|d| d.status == Status::Fixed && inb(d.fixed))
                .count(),
            net: o1 as i64 - o0 as i64,
        });
    }
    let fixed: Vec<&&Det> = dets
        .iter()
        .filter(|d| d.status == Status::Fixed && in_closed(d.fixed, start, end))
        .collect();
    let open_in_window: Vec<&&Det> = dets
        .iter()
        .filter(|d| {
            d.open_at(start)
                || in_closed(Some(d.first), start, end)
                || in_closed(d.reopened, start, end)
        })
        .collect();
    let avg_days_to_fix = (!fixed.is_empty()).then(|| {
        fixed
            .iter()
            .map(|d| (d.fixed.unwrap_or(d.first) - d.first) as f64 / DAY as f64)
            .sum::<f64>()
            / fixed.len() as f64
    });
    Stats {
        sev,
        open_start: points[0],
        open_end: *points.last().unwrap_or(&0),
        new: dets
            .iter()
            .filter(|d| in_closed(Some(d.first), start, end))
            .count(),
        reopened: dets
            .iter()
            .filter(|d| in_closed(d.reopened, start, end))
            .count(),
        fixed: fixed.len(),
        not_patched: open_in_window.iter().filter(|d| d.status.is_open()).count(),
        open_in_window: open_in_window.len(),
        avg_days_to_fix,
        weeks,
        points,
    }
}

/// Retention check: fixes exist but none in the first quarter of the window
/// and the earliest LAST_FIXED is well after the window start.
fn retention_note(dets: &[&Det], start: i64, end: i64) -> Option<String> {
    let fixes: Vec<i64> = dets
        .iter()
        .filter(|d| d.status == Status::Fixed)
        .filter_map(|d| d.fixed)
        .filter(|&f| f <= end)
        .collect();
    let earliest = *fixes.iter().min()?;
    let quarter = start + (end - start) / 4;
    let in_window = fixes.iter().filter(|&&f| f >= start).count();
    if earliest > quarter && in_window >= 4 {
        Some(format!(
            "Warning: the earliest LAST_FIXED is {} ({} days after the window start) and no fixes fall in the first quarter of the window; fixed history may be cut by Qualys retention, so early weeks may under-count fixes.",
            fmt_date(earliest),
            (earliest - start) / DAY
        ))
    } else {
        None
    }
}

pub const RECONSTRUCTION_NOTE: &str = "Note: Qualys keeps only the latest state per detection (one FIRST_FOUND, LAST_FIXED and LAST_REOPENED), so weekly values are a reconstruction, not a stored history.";

/// Pure computation over `dets` for window [now - days, now].
pub fn compute(dets: &[Det], sevs: &[u8], now: i64, days: u32) -> Report {
    let start = now - days as i64 * DAY;
    let wanted: Vec<&Det> = dets.iter().filter(|d| sevs.contains(&d.sev)).collect();
    let stats = sevs
        .iter()
        .map(|&s| {
            let mine: Vec<&Det> = wanted.iter().copied().filter(|d| d.sev == s).collect();
            stats_for(&mine, s, start, now)
        })
        .collect();
    let combined = stats_for(&wanted, 0, start, now);
    let mut notes = vec![RECONSTRUCTION_NOTE.to_string()];
    if let Some(n) = retention_note(&wanted, start, now) {
        notes.push(n);
    }
    Report {
        days,
        start,
        end: now,
        sevs: stats,
        combined,
        notes,
    }
}

// ---------------------------------------------------------------- render

fn sev_list_words(sevs: &[u8]) -> String {
    let v: Vec<String> = sevs.iter().rev().map(u8::to_string).collect();
    match v.len() {
        0 => String::new(),
        1 => v[0].clone(),
        n => format!("{} and {}", v[..n - 1].join(", "), v[n - 1]),
    }
}

fn signed(n: i64) -> String {
    if n > 0 {
        format!("+{n}")
    } else {
        n.to_string()
    }
}

fn pct(p: Option<f64>, sign: bool) -> String {
    match p {
        None => "n/a".into(),
        Some(p) if sign && p > 0.0 => format!("+{p:.1}%"),
        Some(p) => format!("{p:.1}%"),
    }
}

/// Unicode sparkline, scaled from the lowest to the highest value.
pub fn sparkline(points: &[usize]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let (Some(&lo), Some(&hi)) = (points.iter().min(), points.iter().max()) else {
        return String::new();
    };
    points
        .iter()
        .map(|&p| {
            if hi == lo {
                BARS[3]
            } else {
                BARS[(p - lo) * 7 / (hi - lo)]
            }
        })
        .collect()
}

pub fn render_text(r: &Report, trend: bool) -> String {
    let mut s = String::new();
    let sevs: Vec<u8> = r.sevs.iter().map(|x| x.sev).collect();
    s.push_str(&format!(
        "Severity {} trend, last {} days ({} to {})\n",
        sev_list_words(&sevs),
        r.days,
        fmt_date(r.start),
        fmt_date(r.end)
    ));
    s.push_str("Source: Host List Detection, statuses New, Active, Re-Opened, Fixed\n\n");
    if trend {
        for st in &r.sevs {
            s.push_str(&format!("SEVERITY {} ({})\n", st.sev, label(st.sev)));
            s.push_str(&format!(
                "{:<13}{:>7}{:>6}{:>12}{:>8}{:>6}\n",
                "Week starting", "Open", "New", "Re-opened", "Fixed", "Net"
            ));
            for w in &st.weeks {
                s.push_str(&format!(
                    "{:<13}{:>7}{:>6}{:>12}{:>8}{:>6}\n",
                    fmt_date(w.start),
                    w.open,
                    w.new,
                    w.reopened,
                    w.fixed,
                    signed(w.net)
                ));
            }
            s.push_str(&format!(
                "At start {} -> at end {}   ({}, growth {})\n",
                st.open_start,
                st.open_end,
                signed(st.change()),
                pct(st.growth(), true)
            ));
            s.push_str(&format!("Trend  {}\n\n", sparkline(&st.points)));
        }
    }
    s.push_str(&format!("SUMMARY ({} days)\n", r.days));
    let mut cols: Vec<&Stats> = r.sevs.iter().collect();
    cols.push(&r.combined);
    let mut header = format!("{:<19}", "");
    for c in &cols {
        if c.sev == 0 {
            header.push_str(&format!("{:>12}", "Combined"));
        } else {
            header.push_str(&format!("{:>10}", format!("Sev {}", c.sev)));
        }
    }
    s.push_str(header.trim_end());
    s.push('\n');
    let row = |s: &mut String, name: &str, f: &dyn Fn(&Stats) -> String| {
        let mut line = format!("{name:<19}");
        for c in &cols {
            let w = if c.sev == 0 { 12 } else { 10 };
            line.push_str(&format!("{:>w$}", f(c)));
        }
        s.push_str(&line);
        s.push('\n');
    };
    row(&mut s, "New", &|c| c.new.to_string());
    row(&mut s, "Re-opened", &|c| c.reopened.to_string());
    row(&mut s, "Fixed (patched)", &|c| c.fixed.to_string());
    row(&mut s, "Still not patched", &|c| c.not_patched.to_string());
    row(&mut s, "Fix rate", &|c| pct(c.fix_rate(), false));
    row(&mut s, "Avg days to fix", &|c| match c.avg_days_to_fix {
        Some(d) => format!("{d:.1}"),
        None => "n/a".into(),
    });
    row(&mut s, "Growth %", &|c| pct(c.growth(), true));
    s.push('\n');
    for n in &r.notes {
        s.push_str(n);
        s.push('\n');
    }
    s
}

fn one_dp(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite())
        .map(|x| (x * 10.0).round() / 10.0)
}

#[derive(Serialize)]
struct WindowJson {
    days: u32,
    start: String,
    end: String,
}

#[derive(Serialize)]
struct WeekJson {
    week_start: String,
    open: usize,
    new: usize,
    reopened: usize,
    fixed: usize,
    net: i64,
}

#[derive(Serialize)]
struct StatsJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'static str>,
    open_start: usize,
    open_end: usize,
    change: i64,
    growth_pct: Option<f64>,
    new: usize,
    reopened: usize,
    fixed: usize,
    not_patched: usize,
    open_in_window: usize,
    fix_rate_pct: Option<f64>,
    avg_days_to_fix: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    weeks: Option<Vec<WeekJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    open_points: Option<Vec<usize>>,
}

fn stats_json(st: &Stats, trend: bool) -> StatsJson {
    let (severity, label) = if st.sev > 0 {
        (Some(st.sev), Some(label(st.sev)))
    } else {
        (None, None)
    };
    StatsJson {
        severity,
        label,
        open_start: st.open_start,
        open_end: st.open_end,
        change: st.change(),
        growth_pct: one_dp(st.growth()),
        new: st.new,
        reopened: st.reopened,
        fixed: st.fixed,
        not_patched: st.not_patched,
        open_in_window: st.open_in_window,
        fix_rate_pct: one_dp(st.fix_rate()),
        avg_days_to_fix: one_dp(st.avg_days_to_fix),
        weeks: trend.then(|| {
            st.weeks
                .iter()
                .map(|w| WeekJson {
                    week_start: iso_date(w.start),
                    open: w.open,
                    new: w.new,
                    reopened: w.reopened,
                    fixed: w.fixed,
                    net: w.net,
                })
                .collect()
        }),
        open_points: trend.then(|| st.points.clone()),
    }
}

#[derive(Serialize)]
struct TrendJson {
    window: WindowJson,
    source: &'static str,
    statuses: [&'static str; 4],
    severities: Vec<StatsJson>,
    combined: StatsJson,
    notes: Vec<String>,
}

pub fn render_json(r: &Report, trend: bool) -> String {
    let doc = TrendJson {
        window: WindowJson {
            days: r.days,
            start: iso_date(r.start),
            end: iso_date(r.end),
        },
        source: "Host List Detection",
        statuses: ["New", "Active", "Re-Opened", "Fixed"],
        severities: r.sevs.iter().map(|s| stats_json(s, trend)).collect(),
        combined: stats_json(&r.combined, false),
        notes: r.notes.clone(),
    };
    let mut text = serde_json::to_string(&doc).expect("trend JSON");
    text.push('\n');
    text
}

// ---------------------------------------------------------------- I/O

/// Form for the trend query: all four statuses, the severities, paging limit.
pub fn trend_form(sevs: &[u8], limit: u32) -> Vec<(&'static str, String)> {
    let mut s: Vec<u8> = sevs.to_vec();
    s.sort_unstable();
    let list: Vec<String> = s.iter().map(u8::to_string).collect();
    vec![
        ("action", "list".into()),
        ("severities", list.join(",")),
        ("status", ALL_STATUSES.into()),
        ("show_reopened_info", "1".into()),
        // Results text is large and unused; leaving it out shrinks pages.
        ("show_results", "0".into()),
        ("output_format", "XML".into()),
        ("truncation_limit", limit.to_string()),
    ]
}

/// KB severity per QID, at most [`kb::MAX_QIDS`] per request; cached in `cache`.
pub fn kb_severities(
    kb_fetch: &kb::Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
    qids: &[String],
    cache: &mut HashMap<String, u8>,
) -> Result<(), String> {
    let todo: Vec<&String> = qids.iter().filter(|q| !cache.contains_key(*q)).collect();
    for chunk in todo.chunks(kb::MAX_QIDS) {
        let ids: Vec<&str> = chunk.iter().map(|s| s.as_str()).collect();
        let ids = ids.join(",");
        let form = [
            ("action", "list"),
            ("details", "Basic"),
            ("ids", ids.as_str()),
        ];
        let body = kb::post_checked(kb_fetch, settings, username, password, &form)?;
        for v in kb::parse_vulns(&body, password)? {
            if let Ok(s) = v.severity.trim().parse::<u8>() {
                cache.insert(v.qid.trim().to_string(), s);
            }
        }
    }
    Ok(())
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn run(args: &Args, ctx: &mut Ctx, kb_fetch: &kb::Fetcher, now: i64) -> Result<(), String> {
    // Validate before anything else, so bad input never causes a request.
    let sevs = parse_sev(args.sev.as_deref())?;
    let days = parse_days(args.days)?;
    let limit = hosts::parse_limit(args.limit)?;
    hosts::check_list("ips", &args.ips, |c| {
        c.is_ascii_hexdigit() || ".:,-/ ".contains(c)
    })?;
    hosts::check_list("ids", &args.ids, |c| {
        c.is_ascii_digit() || ",- ".contains(c)
    })?;
    let (settings, username, password) = kb::credentials(
        args.profile.as_deref(),
        &ctx.config_path,
        ctx.env,
        ctx.store,
    )?;
    let mut form = trend_form(&sevs, limit);
    if let Some(ips) = &args.ips {
        form.push(("ips", ips.clone()));
    }
    if let Some(ids) = &args.ids {
        form.push(("ids", ids.clone()));
    }
    let tags = hosts::parse_tag_names(&args.tags)?;
    if tags.is_empty() && args.tag_match.is_some() {
        return Err("--tag-match needs at least one --tag".into());
    }
    if !tags.is_empty() {
        let mode = hosts::parse_tag_match(args.tag_match.as_deref())?;
        hosts::apply_tags(&mut form, &tags, &mode);
    }
    let got = hosts::collect(ctx.fetch, &settings, &username, &password, &form, None)?;
    if got.empty {
        if args.json {
            let mut report = compute(&[], &sevs, now, days);
            report.notes.push(
                "No detections returned: the API answered with an empty body (HTTP 200 or 204)."
                    .into(),
            );
            let text = scrub_secret(&render_json(&report, args.trend), &password);
            return crate::jsonout::write_text_to(ctx.out, args.output.as_deref(), &text);
        }
        let w = |e: std::io::Error| format!("output error: {e}");
        return ctx
            .out
            .write_all(
                b"No detections returned: the API answered with an empty body (HTTP 200 or 204).\n\
                  Rerun with --verbose to see the request, or narrow with --ips or --ids.\n",
            )
            .map_err(w);
    }
    let missing = qids_without_severity(&got.hosts);
    let mut cache = HashMap::new();
    if !missing.is_empty() {
        kb_severities(
            kb_fetch, &settings, &username, &password, &missing, &mut cache,
        )?;
    }
    let (dets, skipped) = to_dets(&got.hosts, &cache);
    let mut report = compute(&dets, &sevs, now, days);
    if skipped > 0 {
        report.notes.push(format!(
            "Note: {skipped} detection(s) skipped: missing or invalid STATUS, FIRST_FOUND_DATETIME or severity."
        ));
    }
    if let Some(t) = got.truncated {
        report.notes.push(format!(
            "Warning: TRUNCATED ({t}); figures cover only the hosts fetched. Narrow with --ips or --ids."
        ));
    }
    if args.json {
        let text = scrub_secret(&render_json(&report, args.trend), &password);
        return crate::jsonout::write_text_to(ctx.out, args.output.as_deref(), &text);
    }
    let text = scrub_secret(&render_text(&report, args.trend), &password);
    let w = |e: std::io::Error| format!("output error: {e}");
    ctx.out.write_all(text.as_bytes()).map_err(w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, ConfigFile, ProfileFile};
    use crate::conntest::{self, mock, DETECTION_PATH, KB_PATH};
    use crate::secrets::fake::MemStore;

    // All fixtures are SYNTHETIC: invented values only, element names unconfirmed.
    const FIXTURE: &str = include_str!("testdata/hosts_trend_synthetic.xml");
    const KB_FIXTURE: &str = include_str!("testdata/kb_vuln_list_synthetic.xml");
    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";

    fn t(s: &str) -> i64 {
        parse_datetime(s).unwrap()
    }
    fn now() -> i64 {
        t("2026-11-01T12:00:00Z")
    }
    fn start() -> i64 {
        now() - 90 * DAY
    }
    fn det(sev: u8, status: Status, first: i64, fixed: Option<i64>, re: Option<i64>) -> Det {
        Det {
            sev,
            status,
            first,
            fixed,
            reopened: re,
        }
    }

    #[test]
    fn dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(fmt_date(start()), "3 Aug 2026");
        assert_eq!(fmt_date(now()), "1 Nov 2026");
        assert_eq!(iso_date(t("2024-02-29T23:59:59Z")), "2024-02-29");
        assert_eq!(
            parse_datetime("2026-08-03 12:00:00"),
            parse_datetime("2026-08-03T12:00:00Z")
        );
        assert_eq!(
            parse_datetime("2026-08-03"),
            Some(t("2026-08-03T00:00:00Z"))
        );
        for bad in [
            "",
            "garbage",
            "2026-13-01T00:00:00Z",
            "2026-08-03T25:00:00Z",
            "2026/08/03",
        ] {
            assert_eq!(parse_datetime(bad), None, "{bad}");
        }
    }

    #[test]
    fn option_validation() {
        assert_eq!(parse_sev(None).unwrap(), vec![5, 4]);
        assert_eq!(parse_sev(Some("3, 5,3")).unwrap(), vec![5, 3]);
        assert!(parse_sev(Some("6"))
            .unwrap_err()
            .contains("invalid --sev value '6'"));
        assert!(parse_sev(Some("0")).is_err());
        assert!(parse_sev(Some(",")).unwrap_err().contains("empty --sev"));
        assert_eq!(parse_days(None).unwrap(), 90);
        assert_eq!(parse_days(Some(7)).unwrap(), 7);
        assert!(parse_days(Some(0)).is_err());
        assert!(parse_days(Some(MAX_DAYS + 1)).is_err());
    }

    #[test]
    fn open_at_handles_fix_and_reopen() {
        let s = start();
        // Fixed then re-opened and still open: closed in the gap only.
        let d = det(
            5,
            Status::Reopened,
            s - 30 * DAY,
            Some(s + 3 * DAY),
            Some(s + 20 * DAY),
        );
        assert!(!d.open_at(s - 31 * DAY));
        assert!(d.open_at(s));
        assert!(!d.open_at(s + 3 * DAY));
        assert!(!d.open_at(s + 10 * DAY));
        assert!(d.open_at(s + 20 * DAY));
        // Re-opened earlier, then fixed again: open until the latest fix.
        let d = det(4, Status::Fixed, s, Some(s + 50 * DAY), Some(s + 30 * DAY));
        assert!(d.open_at(s + 40 * DAY));
        assert!(!d.open_at(s + 50 * DAY));
        // Fixed with no date is never counted open.
        assert!(!det(4, Status::Fixed, s, None, None).open_at(s + DAY));
    }

    fn synthetic() -> Vec<Det> {
        let s = start();
        use Status::*;
        vec![
            // Severity 5: growth from 3 to 4 (+33.3%).
            det(5, Active, s - 10 * DAY, None, None), // a
            det(5, Fixed, s - 20 * DAY, Some(s + 10 * DAY), None), // b
            det(5, New, s + 8 * DAY, None, None),     // c
            det(
                5,
                Reopened,
                s - 30 * DAY,
                Some(s + 3 * DAY),
                Some(s + 20 * DAY),
            ), // d
            det(5, Fixed, s - 50 * DAY, Some(s - 5 * DAY), None), // e, before window
            det(5, Fixed, s + DAY, Some(s + 7 * DAY), None), // f, fixed on a week boundary
            det(5, New, s + 60 * DAY, None, None),    // c2
            // Severity 4: 2 to 1 (-50%).
            det(4, Active, s - 10 * DAY, None, None),
            det(4, Fixed, s - 10 * DAY, Some(s + 30 * DAY), None),
            // Severity 3: zero at start.
            det(3, New, s + 40 * DAY, None, None),
            // Severity 2 not requested.
            det(2, Active, s - DAY, None, None),
        ]
    }

    #[test]
    fn compute_counts_growth_and_weeks() {
        let r = compute(&synthetic(), &[5, 4, 3], now(), 90);
        assert_eq!(r.start, start());
        let s5 = &r.sevs[0];
        assert_eq!(s5.sev, 5);
        assert_eq!((s5.open_start, s5.open_end), (3, 4));
        assert_eq!(format!("{:.1}", s5.growth().unwrap()), "33.3");
        assert_eq!((s5.new, s5.reopened, s5.fixed), (3, 1, 2));
        assert_eq!((s5.open_in_window, s5.not_patched), (6, 4));
        assert_eq!(format!("{:.1}", s5.fix_rate().unwrap()), "33.3");
        assert_eq!(s5.avg_days_to_fix, Some(18.0));
        // 90 days = 12 full weeks plus one of 6 days.
        assert_eq!(s5.weeks.len(), 13);
        assert_eq!(s5.points.len(), 14);
        assert_eq!(s5.weeks[0].start, start());
        assert_eq!(s5.weeks[12].start, start() + 84 * DAY);
        let w0 = &s5.weeks[0];
        assert_eq!(
            (w0.open, w0.new, w0.reopened, w0.fixed, w0.net),
            (2, 1, 0, 0, -1)
        );
        // f fixed exactly at the boundary counts in the second week.
        let w1 = &s5.weeks[1];
        assert_eq!((w1.open, w1.new, w1.fixed, w1.net), (2, 1, 2, 0));
        let w2 = &s5.weeks[2];
        assert_eq!((w2.reopened, w2.open, w2.net), (1, 3, 1));
        let sum = |f: fn(&Week) -> usize| s5.weeks.iter().map(f).sum::<usize>();
        assert_eq!(sum(|w| w.new), s5.new);
        assert_eq!(sum(|w| w.fixed), s5.fixed);
        assert_eq!(s5.weeks.iter().map(|w| w.net).sum::<i64>(), s5.change());

        let s4 = &r.sevs[1];
        assert_eq!((s4.open_start, s4.open_end, s4.fixed), (2, 1, 1));
        assert_eq!(s4.growth(), Some(-50.0));
        assert_eq!(s4.avg_days_to_fix, Some(40.0));

        let s3 = &r.sevs[2];
        assert_eq!((s3.open_start, s3.open_end), (0, 1));
        assert_eq!(s3.growth(), None);
        assert_eq!(s3.avg_days_to_fix, None);

        let c = &r.combined;
        assert_eq!((c.open_start, c.open_end), (5, 6));
        assert_eq!(c.new, 4);
        assert_eq!(c.fixed, 3);
        assert_eq!(format!("{:.1}", c.growth().unwrap()), "20.0");

        let text = render_text(&r, true);
        assert!(text
            .starts_with("Severity 3, 4 and 5 trend, last 90 days (3 Aug 2026 to 1 Nov 2026)\n"));
        assert!(text.contains("SEVERITY 3 (Serious)"));
        assert!(text.contains("At start 3 -> at end 4   (+1, growth +33.3%)"));
        assert!(text.contains("At start 2 -> at end 1   (-1, growth -50.0%)"));
        assert!(text.contains("At start 0 -> at end 1   (+1, growth n/a)"));
        assert!(text.contains("Week starting   Open   New   Re-opened   Fixed   Net\n"));
        assert!(text.contains(RECONSTRUCTION_NOTE));
    }

    #[test]
    fn growth_and_sparkline() {
        assert_eq!(growth(0, 5), None);
        assert_eq!(growth(10, 5), Some(-50.0));
        assert_eq!(growth(4, 5), Some(25.0));
        assert_eq!(sparkline(&[1, 1, 1]), "▄▄▄");
        assert_eq!(sparkline(&[0, 7, 14]), "▁▄█");
        assert_eq!(sparkline(&[]), "");
    }

    #[test]
    fn summary_only_without_trend() {
        let r = compute(&synthetic(), &[5, 4], now(), 90);
        let text = render_text(&r, false);
        assert!(!text.contains("Week starting"));
        assert!(!text.contains("SEVERITY 5"));
        assert!(text.contains("SUMMARY (90 days)\n"));
        assert!(text.contains("Combined"));
        assert!(text.contains("Growth %"));
    }

    #[test]
    fn retention_warning() {
        let s = start();
        // Plenty of fixes, all in the last month, none early: suspicious.
        let late: Vec<Det> = (0..6)
            .map(|i| {
                det(
                    5,
                    Status::Fixed,
                    s - 100 * DAY,
                    Some(s + (70 + i) * DAY),
                    None,
                )
            })
            .collect();
        let r = compute(&late, &[5], now(), 90);
        assert!(
            r.notes.iter().any(|n| n.contains("retention")),
            "{:?}",
            r.notes
        );
        // Fixes spread across the window: no warning.
        let spread: Vec<Det> = (0..6)
            .map(|i| {
                det(
                    5,
                    Status::Fixed,
                    s - 100 * DAY,
                    Some(s + (i * 14 + 1) * DAY),
                    None,
                )
            })
            .collect();
        let r = compute(&spread, &[5], now(), 90);
        assert_eq!(r.notes, vec![RECONSTRUCTION_NOTE.to_string()]);
    }

    #[test]
    fn json_output() {
        let r = compute(&synthetic(), &[5, 4, 3], now(), 90);
        let j = render_json(&r, true);
        let parsed: serde_json::Value = serde_json::from_str(&j).unwrap();
        crate::jsonschema::check_named("hosts-status", &parsed).unwrap();
        assert!(j.starts_with(
            "{\"window\":{\"days\":90,\"start\":\"2026-08-03\",\"end\":\"2026-11-01\"}"
        ));
        assert!(j.contains("\"severity\":5,\"label\":\"Urgent\",\"open_start\":3,\"open_end\":4,\"change\":1,\"growth_pct\":33.3"));
        assert!(j.contains("\"severity\":3,\"label\":\"Serious\",\"open_start\":0,\"open_end\":1,\"change\":1,\"growth_pct\":null"));
        assert!(j.contains("\"weeks\":[{\"week_start\":\"2026-08-03\",\"open\":2,\"new\":1,\"reopened\":0,\"fixed\":0,\"net\":-1}"));
        assert_eq!(j.matches('{').count(), j.matches('}').count());
        assert_eq!(j.matches('[').count(), j.matches(']').count());
        let j = render_json(&r, false);
        let parsed: serde_json::Value = serde_json::from_str(&j).unwrap();
        crate::jsonschema::check_named("hosts-status", &parsed).unwrap();
        assert!(!j.contains("\"weeks\""));
    }

    #[test]
    fn parses_trend_fixture() {
        let hosts::Parsed::Page { hosts, next } = hosts::parse(FIXTURE).unwrap() else {
            panic!("not a page");
        };
        assert_eq!(next, None);
        assert_eq!(hosts.len(), 40);
        let all: Vec<&hosts::Detection> = hosts.iter().flat_map(|h| &h.detections).collect();
        assert_eq!(all.len(), 92);
        let reopened = all.iter().find(|d| d.status == "Re-Opened").unwrap();
        assert!(parse_datetime(&reopened.last_fixed).is_some());
        assert!(parse_datetime(&reopened.last_reopened).is_some());
        assert_eq!(qids_without_severity(&hosts), vec!["900001".to_string()]);
        // Without the KB answer the severity-less detection is skipped too.
        let (d, skipped) = to_dets(&hosts, &HashMap::new());
        assert_eq!((d.len(), skipped), (90, 2));
        let kb: HashMap<String, u8> = [("900001".to_string(), 4)].into();
        let (d, skipped) = to_dets(&hosts, &kb);
        assert_eq!((d.len(), skipped), (91, 1));
        assert!(d.iter().all(|x| x.sev == 4 || x.sev == 5));
    }

    fn fixture_report() -> Report {
        let hosts::Parsed::Page { hosts, .. } = hosts::parse(FIXTURE).unwrap() else {
            panic!("not a page");
        };
        let kb: HashMap<String, u8> = [("900001".to_string(), 4)].into();
        let (d, _) = to_dets(&hosts, &kb);
        compute(&d, &[5, 4], now(), 90)
    }

    /// Prints the real formatted output for the SYNTHETIC fixture. Run with
    /// `cargo test sample_output -- --nocapture` to see it.
    #[test]
    fn sample_output_from_fixture() {
        let r = fixture_report();
        let text = render_text(&r, true);
        println!("===== EXAMPLE DATA (synthetic fixture, not a real tenant) =====");
        print!("{text}");
        println!("===== end of example =====");
        assert!(text.contains("SEVERITY 5 (Urgent)"));
        assert!(text.contains("SEVERITY 4 (Critical)"));
        for st in &r.sevs {
            assert_eq!(st.weeks.iter().map(|w| w.net).sum::<i64>(), st.change());
            assert_eq!(st.weeks.iter().map(|w| w.fixed).sum::<usize>(), st.fixed);
        }
    }

    // ---------------------------------------------------- run, end to end

    fn setup() -> (tempfile::TempDir, std::path::PathBuf, MemStore) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = ConfigFile::default();
        cfg.profiles.insert(
            "default".into(),
            ProfileFile {
                url: Some("https://unused.invalid".into()),
                username: Some("alice".into()),
                timeout_secs: Some(5),
                ..Default::default()
            },
        );
        config::save(&path, &cfg).unwrap();
        let store = MemStore::default();
        store.map.borrow_mut().insert("default".into(), PW.into());
        (dir, path, store)
    }

    fn run_mock(
        a: &Args,
        replies: Vec<(u16, String)>,
    ) -> (Result<(), String>, String, Vec<String>) {
        let typed = replies
            .into_iter()
            .map(|(s, b)| (s, "text/xml".to_string(), b))
            .collect();
        run_mock_typed(a, typed)
    }

    fn run_mock_typed(
        a: &Args,
        replies: Vec<(u16, String, String)>,
    ) -> (Result<(), String>, String, Vec<String>) {
        let (_d, path, store) = setup();
        let n = replies.len();
        let (base, rx) = mock::serve_typed(replies);
        let b2 = base.clone();
        let det = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form_to(&base, DETECTION_PATH, s, u, p, f)
        };
        let kbf = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form_to(&b2, KB_PATH, s, u, p, f)
        };
        let env = |_: &str| None;
        let mut buf = Vec::new();
        let result = {
            let mut ctx = Ctx {
                config_path: path.clone(),
                env: &env,
                store: &store,
                fetch: &det,
                out: &mut buf,
            };
            run(a, &mut ctx, &kbf, now())
        };
        let reqs: Vec<String> = (0..n)
            .map_while(|_| rx.recv_timeout(std::time::Duration::from_millis(500)).ok())
            .collect();
        let out = String::from_utf8(buf).unwrap();
        assert!(!out.contains(PW));
        (result, out, reqs)
    }

    #[test]
    fn run_requests_all_statuses_then_kb_for_missing_severity() {
        let a = Args {
            trend: true,
            ..Default::default()
        };
        let (res, out, reqs) = run_mock(
            &a,
            vec![(200, FIXTURE.to_string()), (200, KB_FIXTURE.to_string())],
        );
        res.unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].starts_with("POST /api/2.0/fo/asset/host/vm/detection/ HTTP/1.1"));
        assert!(
            reqs[0].ends_with("\r\n\r\naction=list&severities=4%2C5&status=New%2CActive%2CRe-Opened%2CFixed&show_reopened_info=1&show_results=0&output_format=XML&truncation_limit=1000"),
            "{}",
            reqs[0]
        );
        assert!(reqs[1].starts_with("POST /api/2.0/fo/knowledge_base/vuln/ HTTP/1.1"));
        assert!(reqs[1].ends_with("\r\n\r\naction=list&details=Basic&ids=900001"));
        assert_eq!(out, {
            let mut r = fixture_report();
            r.notes
                .push("Note: 1 detection(s) skipped: missing or invalid STATUS, FIRST_FOUND_DATETIME or severity.".into());
            render_text(&r, true)
        });
    }

    #[test]
    fn tags_are_added_to_the_status_request() {
        let a = Args {
            tags: vec!["Web,DB".into()],
            tag_match: Some("all".into()),
            ..Default::default()
        };
        let (res, _, reqs) = run_mock(&a, vec![(200, String::new())]);
        res.unwrap();
        assert!(
            reqs[0].ends_with(
                "\r\n\r\naction=list&severities=4%2C5&status=New%2CActive%2CRe-Opened%2CFixed&show_reopened_info=1&show_results=0&output_format=XML&truncation_limit=1000&use_tags=1&tag_set_by=name&tag_include_selector=all&tag_set_include=Web%2CDB"
            ),
            "{}",
            reqs[0]
        );
    }

    #[test]
    fn empty_body_is_no_detections_not_a_crash() {
        for status in [200u16, 204] {
            let (res, out, reqs) = run_mock(&Args::default(), vec![(status, String::new())]);
            res.unwrap();
            assert_eq!(reqs.len(), 1);
            assert!(out.starts_with("No detections returned"), "{out}");
        }
    }

    #[test]
    fn simple_return_error_shows_code_and_text() {
        let body = include_str!("testdata/simple_return_error_synthetic.xml");
        // As a 200 page and as a 409 with the envelope.
        for status in [200u16, 409] {
            let (res, out, _) = run_mock(&Args::default(), vec![(status, body.to_string())]);
            let e = res.unwrap_err();
            assert!(e.contains("Qualys API error 1905"), "{status}: {e}");
            assert!(e.contains("invalid value"), "{e}");
            assert!(out.is_empty());
        }
    }

    #[test]
    fn html_page_is_described_only_when_verbose() {
        struct Quiet;
        impl Drop for Quiet {
            fn drop(&mut self) {
                conntest::set_verbose(false);
            }
        }
        let _quiet = Quiet;
        let body = format!("<html><body>Service unavailable {PW}</body></html>");
        conntest::set_verbose(false);
        let (res, _, _) = run_mock_typed(
            &Args::default(),
            vec![(200, "text/html".into(), body.clone())],
        );
        let e = res.unwrap_err();
        assert!(!e.contains("body starts"), "{e}");
        assert!(!e.contains("Service unavailable"), "{e}");
        assert!(!e.contains(PW), "{e}");
        conntest::set_verbose(true);
        for status in [200u16, 502] {
            let (res, _, _) = run_mock_typed(
                &Args::default(),
                vec![(status, "text/html".into(), body.clone())],
            );
            let e = res.unwrap_err();
            assert!(e.contains(&format!("HTTP {status}")), "{e}");
            assert!(e.contains("content type text/html"), "{e}");
            assert!(
                e.contains(&format!(
                    "body length {}",
                    body.len() - PW.len() + "[redacted]".len()
                )),
                "{e}"
            );
            assert!(e.contains("Service unavailable"), "{e}");
            assert!(!e.contains(PW), "{e}");
        }
    }

    #[test]
    fn empty_second_page_ends_paging() {
        let page1 = FIXTURE.replace(
            "</RESPONSE>",
            "<WARNING><CODE>1980</CODE><TEXT>more</TEXT><URL></URL></WARNING></RESPONSE>",
        );
        let (res, out, reqs) = run_mock(
            &Args::default(),
            vec![
                (200, page1),
                (200, String::new()),
                (200, KB_FIXTURE.to_string()),
            ],
        );
        res.unwrap();
        assert!(reqs.len() >= 2);
        assert!(out.contains("SUMMARY"), "{out}");
    }

    #[test]
    fn bad_input_makes_no_request() {
        for a in [
            Args {
                sev: Some("9".into()),
                ..Default::default()
            },
            Args {
                days: Some(0),
                ..Default::default()
            },
            Args {
                limit: Some(0),
                ..Default::default()
            },
            Args {
                ips: Some("x;y".into()),
                ..Default::default()
            },
        ] {
            let (res, out, reqs) = run_mock(&a, vec![(200, FIXTURE.to_string())]);
            assert!(res.is_err());
            assert!(out.is_empty());
            assert!(reqs.is_empty());
        }
    }

    #[test]
    fn json_mode_and_custom_sev() {
        let a = Args {
            json: true,
            sev: Some("5".into()),
            days: Some(30),
            ..Default::default()
        };
        let (res, out, reqs) = run_mock(
            &a,
            vec![(200, FIXTURE.to_string()), (200, KB_FIXTURE.to_string())],
        );
        res.unwrap();
        assert!(reqs[0].contains("severities=5&"));
        assert!(out.starts_with("{\"window\":{\"days\":30,"));
        assert!(out.contains("\"severity\":5,"));
        assert!(!out.contains("\"severity\":4,"));
    }
}
