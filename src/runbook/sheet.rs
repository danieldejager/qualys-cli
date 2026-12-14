//! In-memory workbook model and the tab builders. The model is checked by
//! the coded QA (qa.rs) before the writer (xlsx.rs) turns it into a file,
//! so QA sees exactly what is saved.

use super::conf::{RunbookConfig, Site, NO_COMMAND, PROPOSED};
use super::engine::{self, Outcome, QidAgg, Row, APP_TEAM};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum St {
    Title,
    Subtitle,
    Header,
    Body,
    Bold,
    Section,
    Callout,
    Sev(u8),
    Command,
    Italic,
    Parent,
    Total,
    Pct,
    TotalPct,
}

#[derive(Debug, Clone, PartialEq)]
pub enum V {
    S(String),
    N(f64),
    /// Formula text and the cached result.
    F(String, f64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    pub r: u32,
    pub c: u16,
    pub v: V,
    pub st: St,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sheet {
    pub name: String,
    pub widths: Vec<f64>,
    pub cells: Vec<Cell>,
    pub merges: Vec<(u32, u16, u32, u16)>,
    pub autofilter: Option<(u32, u16, u32, u16)>,
    /// Child rows at outline level 1, hidden.
    pub outline: Vec<u32>,
    pub tab_color: u32,
    pub freeze: Option<(u32, u16)>,
    pub landscape: bool,
    pub fit_width: bool,
    pub footer: String,
    pub next: u32,
    /// Run sheets only: the OS group the tab covers (the name may be cut).
    pub os_group: Option<String>,
}

/// Run facts shown on every tab.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub source: String,
    pub date: String,
    pub doc_ref: String,
    pub site: Option<Site>,
    pub scores: bool,
    pub notes: Vec<String>,
    /// Superseded and non-running kernel exclusions for the Summary tab.
    pub exclusions: Option<super::exclude::Exclusions>,
    /// QA warnings, shown as callouts at the top of the Summary.
    pub warnings: Vec<String>,
}

pub const HEADER_ROW: u32 = 3;
pub const L_SERVERS: &str = "Servers with open findings";
pub const L_QIDS: &str = "Distinct open vulnerabilities (QIDs)";
pub const L_ACTIONS: &str = "Open findings (host-actions)";
pub const L_EX_SUPERSEDED: &str = "Superseded QIDs excluded";
pub const L_EX_KERNEL: &str = "Non-running kernel findings excluded";
pub const T_SUMMARY: &str = "Summary";
pub const T_WORKFLOW: &str = "Patching Workflow";
pub const T_APP: &str = "Application Runbook";
pub const T_EOL: &str = "EOL Runbook";
pub const T_ZERO: &str = "Zero-Day Mitigations";
pub const T_REG: &str = "Registry Change Guide";
pub const T_MASTER: &str = "Master Run Sheet";
pub const T_PIVOT: &str = "Vuln-to-Host Pivot";
pub const T_INFRA: &str = "Infrastructure Team";
pub const T_APPTEAM: &str = "Application Team";
pub const RUNSHEET: &str = "RunSheet-";

const TAB_COLOURS: [u32; 12] = [
    0x1F3864, 0x2E75B6, 0x548235, 0xBF8F00, 0xC55A11, 0x7030A0, 0x00B0F0, 0xC00000, 0x375623,
    0x808080, 0x203864, 0x833C0B,
];

/// Tab colour for the sheet at this position: the fixed palette first, then
/// distinct mid-tone colours for any extra run sheets.
pub fn tab_colour(idx: usize) -> u32 {
    if let Some(c) = TAB_COLOURS.get(idx) {
        return *c;
    }
    let n = (idx - TAB_COLOURS.len()) as u32;
    let r = 0x40 + (n * 0x35) % 0x90;
    let g = 0x40 + (n * 0x5B) % 0x90;
    let b = 0x40 + (n * 0x77 + 0x20) % 0x90;
    (r << 16) | (g << 8) | b
}

/// Excel sheet names: at most 31 characters (counted in UTF-16 units, as
/// Excel does, so a character outside the BMP counts as two), none of
/// [ ] : * ? / \.
pub const MAX_TAB_CHARS: usize = 31;

/// A valid, unique sheet name. Cuts on character boundaries (never inside
/// a multibyte character) and adds "~2", "~3" when the cut name is taken.
pub fn tab_name(wanted: &str, used: &[String]) -> String {
    let clean: String = wanted
        .chars()
        .filter(|c| !"[]:*?/\\".contains(*c) && !c.is_control())
        .collect();
    let clean = if clean.trim().is_empty() {
        "Sheet".to_string()
    } else {
        clean
    };
    let cut = |s: &str, n: usize| {
        let mut used = 0;
        s.chars()
            .take_while(|c| {
                used += c.len_utf16();
                used <= n
            })
            .collect::<String>()
    };
    let taken = |n: &str| used.iter().any(|u| u.eq_ignore_ascii_case(n));
    let first = cut(&clean, MAX_TAB_CHARS);
    if !taken(&first) {
        return first;
    }
    (2..)
        .map(|i| {
            let suffix = format!("~{i}");
            format!("{}{suffix}", cut(&clean, MAX_TAB_CHARS - suffix.len()))
        })
        .find(|n| !taken(n))
        .unwrap_or(first)
}

/// No en or em dashes, and CRLF normalised.
pub fn clean(s: &str) -> String {
    s.replace(['\u{2013}', '\u{2014}'], "-")
        .replace("\r\n", "\n")
}

/// Formula-injection guard: a value starting with = + - @ tab or CR is
/// stored as text with a leading apostrophe, so no spreadsheet (or a CSV
/// re-save) treats it as a formula.
pub fn guard(s: &str) -> String {
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    }
}

pub fn col(c: u16) -> String {
    let mut n = c as u32 + 1;
    let mut s = String::new();
    while n > 0 {
        let r = (n - 1) % 26;
        s.insert(0, (b'A' + r as u8) as char);
        n = (n - 1) / 26;
    }
    s
}

impl Sheet {
    pub fn new(
        name: &str,
        widths: &[f64],
        idx: usize,
        meta: &Meta,
        title: &str,
        extra: &str,
    ) -> Sheet {
        let mut s = Sheet {
            name: name.to_string(),
            widths: widths.to_vec(),
            cells: Vec::new(),
            merges: Vec::new(),
            autofilter: None,
            outline: Vec::new(),
            tab_color: tab_colour(idx),
            freeze: Some((HEADER_ROW, 0)),
            landscape: true,
            fit_width: true,
            footer: String::new(),
            next: HEADER_ROW,
            os_group: None,
        };
        let last = s.last_col();
        s.merged(0, title, St::Title, 0, last);
        let mut sub = format!(
            "Source: {} | Data date: {} | Host-action = one finding on one server; percentages use host-actions",
            meta.source, meta.date
        );
        if !extra.is_empty() {
            sub = format!("{extra} | {sub}");
        }
        s.merged(1, &sub, St::Subtitle, 0, last);
        s
    }

    pub fn last_col(&self) -> u16 {
        self.widths.len().saturating_sub(1) as u16
    }

    pub fn put(&mut self, r: u32, c: u16, v: V, st: St) {
        let v = match v {
            V::S(t) => V::S(clean(&t)),
            o => o,
        };
        self.cells.push(Cell { r, c, v, st });
    }

    pub fn s(&mut self, r: u32, c: u16, t: &str, st: St) {
        self.put(r, c, V::S(t.to_string()), st);
    }

    pub fn n(&mut self, r: u32, c: u16, n: usize, st: St) {
        self.put(r, c, V::N(n as f64), st);
    }

    pub fn merged(&mut self, r: u32, t: &str, st: St, c1: u16, c2: u16) {
        self.s(r, c1, t, st);
        if c2 > c1 {
            self.merges.push((r, c1, r, c2));
        }
    }

    /// A row of text cells starting at column A; returns the row.
    pub fn row(&mut self, vals: &[&str], st: St) -> u32 {
        let r = self.next;
        for (i, v) in vals.iter().enumerate() {
            self.s(r, i as u16, v, st);
        }
        self.next += 1;
        r
    }

    pub fn header(&mut self, cols: &[&str]) -> u32 {
        self.row(cols, St::Header)
    }

    pub fn section(&mut self, t: &str) {
        if self.next > HEADER_ROW {
            self.next += 1;
        }
        let r = self.next;
        self.s(r, 0, t, St::Section);
        self.next += 1;
    }

    pub fn callout(&mut self, t: &str) {
        let r = self.next;
        let last = self.last_col();
        self.merged(r, t, St::Callout, 0, last);
        self.next += 1;
    }

    pub fn sentence(&mut self, t: &str) {
        let r = self.next;
        let last = self.last_col();
        self.merged(r, t, St::Body, 0, last);
        self.next += 1;
    }

    pub fn cell(&self, r: u32, c: u16) -> Option<&Cell> {
        self.cells.iter().find(|x| x.r == r && x.c == c)
    }

    pub fn text(&self, r: u32, c: u16) -> String {
        match self.cell(r, c).map(|x| &x.v) {
            Some(V::S(s)) => s.clone(),
            Some(V::N(n)) | Some(V::F(_, n)) => n.to_string(),
            None => String::new(),
        }
    }

    pub fn num(&self, r: u32, c: u16) -> Option<f64> {
        match self.cell(r, c).map(|x| &x.v) {
            Some(V::N(n)) | Some(V::F(_, n)) => Some(*n),
            _ => None,
        }
    }

    /// Row whose column A text equals the label.
    pub fn find_row(&self, label: &str) -> Option<u32> {
        self.cells
            .iter()
            .find(|x| x.c == 0 && x.v == V::S(label.to_string()))
            .map(|x| x.r)
    }

    /// % formulas for rows first..=last (count in column n, share in
    /// column p) and a Total row with SUM formulas. Returns the total row.
    fn pct_block(
        &mut self,
        first: u32,
        last: u32,
        n: u16,
        p: u16,
        total: usize,
        label_cols: (u16, u16),
    ) -> u32 {
        let t = self.next;
        let nc = col(n);
        let pc = col(p);
        for r in first..=last {
            let v = self.num(r, n).unwrap_or(0.0);
            let share = if total == 0 { 0.0 } else { v / total as f64 };
            self.put(
                r,
                p,
                V::F(format!("={nc}{}/{nc}{}{}", r + 1, '$', t + 1), share),
                St::Pct,
            );
        }
        self.merged(t, "Total", St::Total, label_cols.0, label_cols.1);
        self.put(
            t,
            n,
            V::F(
                format!("=SUM({nc}{}:{nc}{})", first + 1, last + 1),
                total as f64,
            ),
            St::Total,
        );
        let share_sum: f64 = (first..=last).filter_map(|r| self.num(r, p)).sum();
        self.put(
            t,
            p,
            V::F(
                format!("=SUM({pc}{}:{pc}{})", first + 1, last + 1),
                share_sum,
            ),
            St::TotalPct,
        );
        self.next += 1;
        t
    }
}

fn sorted_hosts(rows: &[Row], idx: &[usize]) -> Vec<String> {
    idx.iter()
        .map(|i| rows[*i].host.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn remediation(sol: &str) -> String {
    let lowered = sol
        .replace("<BR>", "\n")
        .replace("<br>", "\n")
        .replace("<P>", "\n")
        .replace("<p>", "\n");
    let first = lowered
        .split('\n')
        .map(crate::kb::plain_text)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    first.chars().take(300).collect()
}

fn yes_no_ot(a: &QidAgg) -> String {
    if a.ot_hosts.is_empty() {
        "No".into()
    } else {
        format!("Yes: {}", a.ot_hosts.join(", "))
    }
}

pub struct Builder<'a> {
    pub out: &'a Outcome,
    pub cfg: &'a RunbookConfig,
    pub meta: &'a Meta,
    pub master: Vec<QidAgg>,
    idx: usize,
    names: Vec<String>,
}

impl<'a> Builder<'a> {
    pub fn new(out: &'a Outcome, cfg: &'a RunbookConfig, meta: &'a Meta) -> Self {
        Builder {
            master: engine::per_qid(&out.rows, |_| true),
            out,
            cfg,
            meta,
            idx: 0,
            names: Vec::new(),
        }
    }

    fn sheet(&mut self, name: &str, widths: &[f64], title: &str, extra: &str) -> Sheet {
        let s = Sheet::new(name, widths, self.idx, self.meta, title, extra);
        self.idx += 1;
        self.names.push(name.to_string());
        s
    }

    fn used_names(&self) -> Vec<String> {
        self.names.clone()
    }

    fn rows(&self) -> &[Row] {
        &self.out.rows
    }

    pub fn build_all(mut self) -> Vec<Sheet> {
        let mut v = vec![self.summary()];
        if self.out.rows.is_empty() {
            return v;
        }
        v.push(self.workflow());
        let groups = engine::count_by(self.rows(), |r| r.os_group.clone());
        for (g, _, _) in groups {
            v.push(self.runsheet(&g));
        }
        v.push(self.app_runbook());
        v.push(self.eol());
        v.push(self.zero_day());
        v.push(self.registry());
        v.push(self.master_tab(T_MASTER, "Master Run Sheet", |_| true, true));
        v.push(self.pivot());
        v.push(self.master_tab(
            T_INFRA,
            "Infrastructure Team",
            |a| a.owner != APP_TEAM,
            false,
        ));
        v.push(self.master_tab(
            T_APPTEAM,
            "Application Team",
            |a| a.owner == APP_TEAM,
            false,
        ));
        v
    }

    fn summary(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let cfg = self.cfg;
        let mut widths = vec![44.0, 30.0, 16.0, 16.0, 18.0];
        if self.meta.scores {
            widths.extend([12.0, 12.0, 12.0]);
        }
        let mut s = self.sheet(
            T_SUMMARY,
            &widths,
            "Patch Remediation Programme: Summary",
            "",
        );
        let total = rows.len();
        s.section("1.1 Act today");
        for w in &self.meta.warnings {
            s.callout(w);
        }
        if rows.is_empty() {
            s.callout("No open findings");
        } else {
            s.callout(&format!("Act today: {PROPOSED}"));
        }
        s.section("1.2 Estate");
        let r = s.header(&["Measure", "Value", "Unit"]);
        s.merges.push((r, 2, r, 4));
        let mut estate: Vec<(String, usize, &str)> = vec![
            (
                L_SERVERS.into(),
                engine::distinct_hosts(&rows).len(),
                "servers",
            ),
            (L_QIDS.into(), engine::distinct_qids(&rows), "QIDs"),
            (L_ACTIONS.into(), total, "host-actions"),
        ];
        for sev in [5u8, 4, 3] {
            let n = rows.iter().filter(|r| r.f.severity == sev).count();
            if n > 0 {
                estate.push((
                    format!(
                        "Host-actions severity {sev} ({})",
                        cfg.programme.severity_label(sev)
                    ),
                    n,
                    "host-actions",
                ));
            }
        }
        let ot: BTreeSet<&str> = rows
            .iter()
            .filter(|r| r.ot)
            .map(|r| r.host.as_str())
            .collect();
        estate.push(("Confirmed OT/SIS servers".into(), ot.len(), "servers"));
        estate.push((
            "Flagged for review (host-actions)".into(),
            rows.iter().filter(|r| r.flagged).count(),
            "host-actions",
        ));
        let re_label = if self.out.reopened_included {
            "Re-Opened (included)"
        } else {
            "Re-Opened (excluded)"
        };
        estate.push((re_label.into(), self.out.reopened.len(), "findings"));
        estate.push(("Duplicate rows dropped".into(), self.out.duplicates, "rows"));
        estate.push(("Rows in source".into(), self.out.source_rows, "rows"));
        for (label, n, unit) in estate {
            let r = s.next;
            s.s(r, 0, &label, St::Body);
            s.n(r, 1, n, St::Body);
            s.merged(r, unit, St::Body, 2, 4);
            s.next += 1;
        }
        if let Some(x) = self.meta.exclusions.clone() {
            for (label, e) in [
                (L_EX_SUPERSEDED, &x.superseded),
                (L_EX_KERNEL, &x.non_running_kernel),
            ] {
                let r = s.next;
                let (value, unit) = e.cells();
                s.s(r, 0, label, St::Body);
                match e.removed {
                    Some(n) => s.n(r, 1, n, St::Body),
                    None => s.s(r, 1, &value, St::Body),
                }
                s.merged(r, &format!("{unit} ({})", e.evidence), St::Body, 2, 4);
                s.next += 1;
            }
        }
        if !rows.is_empty() {
            s.section("1.3 Ownership and method");
            s.header(&["Owner", "Method", "Distinct QIDs", "Host-actions", "%"]);
            let om = engine::count_by(&rows, |r| (r.owner.clone(), r.method.clone()));
            let first = s.next;
            for ((o, m), q, n) in &om {
                let r = s.next;
                s.s(r, 0, o, St::Body);
                s.s(r, 1, m, St::Body);
                s.n(r, 2, *q, St::Body);
                s.n(r, 3, *n, St::Body);
                s.next += 1;
            }
            s.pct_block(first, s.next - 1, 3, 4, total, (0, 2));

            s.section("1.4 Category");
            let r = s.header(&["Category", "", "Distinct QIDs", "Host-actions", "%"]);
            s.merges.push((r, 0, r, 1));
            let cats = engine::count_by(&rows, |r| r.category.clone());
            let first = s.next;
            for (c, q, n) in &cats {
                let r = s.next;
                s.merged(r, c, St::Body, 0, 1);
                s.n(r, 2, *q, St::Body);
                s.n(r, 3, *n, St::Body);
                s.next += 1;
            }
            s.pct_block(first, s.next - 1, 3, 4, total, (0, 2));

            s.section("1.5 Server view");
            let mut head = vec![
                "Server",
                "Role",
                "Ring",
                "Open findings",
                "Top severity count",
            ];
            if self.meta.scores {
                head.extend(["ARS", "ACS", "TruRisk"]);
            }
            s.header(&head);
            let per_host = engine::count_by(&rows, |r| r.host.clone());
            for (h, _, n) in per_host {
                let hr: Vec<&Row> = rows.iter().filter(|r| r.host == h).collect();
                let top = hr.iter().map(|r| r.f.severity).max().unwrap_or(0);
                let top_n = hr.iter().filter(|r| r.f.severity == top).count();
                let role = cfg
                    .hosts
                    .info(&h)
                    .map(|i| i.role.clone())
                    .unwrap_or_default();
                let ring = if hr[0].ring_proposed {
                    format!("{} (PROPOSED)", hr[0].ring)
                } else {
                    hr[0].ring.clone()
                };
                let r = s.next;
                s.s(r, 0, &h, St::Body);
                s.s(r, 1, &role, St::Body);
                s.s(r, 2, &ring, St::Body);
                s.n(r, 3, n, St::Body);
                s.s(
                    r,
                    4,
                    &format!("{}: {top_n}", cfg.programme.severity_label(top)),
                    St::Body,
                );
                if self.meta.scores {
                    s.s(r, 5, &hr[0].f.ars, St::Body);
                    s.s(r, 6, &hr[0].f.acs, St::Body);
                    s.s(r, 7, &hr[0].f.trurisk, St::Body);
                }
                s.next += 1;
            }
        }
        s.section("1.6 OT/SIS, Re-Opened and review");
        if ot.is_empty() {
            s.callout("OT/SIS: none confirmed in scope.");
        } else {
            s.callout(&format!(
                "OT/SIS: {} confirmed OT/SIS server(s) in scope ({}). Their findings follow OT change governance (phase FT).",
                ot.len(),
                ot.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
        s.sentence(&format!(
            "Re-Opened: {} finding(s), {}; listed on the Master Run Sheet under Re-Opened findings.",
            self.out.reopened.len(),
            if self.out.reopened_included { "included in the counts" } else { "excluded from the counts" }
        ));
        s.sentence(&format!(
            "Review: {} host-action(s) flagged; see Flagged for review on the Master Run Sheet.",
            rows.iter().filter(|r| r.flagged).count()
        ));
        s.section("1.7 Governance");
        s.header(&["Role", "Name"]);
        if let Some(site) = &self.meta.site {
            for (label, v) in [("Site owner", &site.owner), ("Site team", &site.team)] {
                if let Some(v) = v {
                    s.row(&[label, v], St::Body);
                }
            }
        }
        for role in &cfg.programme.role {
            if role.confirmed {
                s.row(&[&role.role, &role.name], St::Body);
            } else {
                let r = s.next;
                s.s(r, 0, &role.role, St::Body);
                s.s(r, 1, &format!("{} (unconfirmed)", role.name), St::Italic);
                s.next += 1;
            }
        }
        if !self.meta.notes.is_empty() {
            s.section("Notes");
            for n in &self.meta.notes {
                s.sentence(n);
            }
        }
        s
    }

    fn workflow(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let total = rows.len();
        let mut s = self.sheet(
            T_WORKFLOW,
            &[22.0, 22.0, 26.0, 52.0, 32.0, 13.0, 9.0],
            "Patching Workflow",
            "",
        );
        s.header(&[
            "Phase",
            "Target (PROPOSED)",
            "Owner and tool",
            "Action",
            "Validation gate",
            "Host-actions",
            "%",
        ]);
        let first = s.next;
        for ph in &self.cfg.programme.phase {
            let idx: Vec<usize> = (0..rows.len())
                .filter(|i| rows[*i].phase == ph.id)
                .collect();
            if idx.is_empty() {
                continue;
            }
            let qids: BTreeSet<u64> = idx.iter().map(|i| rows[*i].f.qid).collect();
            let hosts = sorted_hosts(&rows, &idx);
            let facts = format!("{} QIDs on {}", qids.len(), hosts.join(", "));
            let action = if ph.description.is_empty() {
                facts
            } else {
                format!("{} {facts}", ph.description)
            };
            let r = s.next;
            s.s(r, 0, &ph.label, St::Bold);
            s.s(r, 1, PROPOSED, St::Body);
            s.s(r, 2, &ph.owner_tool, St::Body);
            s.s(r, 3, &action, St::Body);
            s.s(r, 4, &ph.validation, St::Body);
            s.n(r, 5, idx.len(), St::Body);
            s.next += 1;
        }
        let t = s.pct_block(first, s.next - 1, 5, 6, total, (0, 2));
        s.s(
            t,
            3,
            "Check: equals open host-actions on Summary",
            St::Total,
        );
        let ot: BTreeSet<&str> = rows
            .iter()
            .filter(|r| r.ot)
            .map(|r| r.host.as_str())
            .collect();
        s.next += 1;
        if ot.is_empty() {
            s.callout("OT/SIS: none confirmed in scope.");
        } else {
            s.callout(&format!(
                "OT/SIS servers ({}) are held in FT under OT change governance and are not patched in the automated phases.",
                ot.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        s
    }

    fn runsheet(&mut self, group: &str) -> Sheet {
        let rows = self.out.rows.clone();
        let name = tab_name(&format!("{RUNSHEET}{group}"), &self.used_names());
        let mut s = self.sheet(
            &name,
            &[10.0, 54.0, 80.0, 20.0],
            &format!("Run Sheet: {group}"),
            "",
        );
        s.os_group = Some(group.to_string());
        let in_group: Vec<usize> = (0..rows.len())
            .filter(|i| rows[*i].os_group == group)
            .collect();
        let cfg_group = self.cfg.commands.iter().find(|g| g.name == group);
        s.section("A Approach");
        let approach = cfg_group
            .map(|g| g.approach.clone())
            .filter(|a| !a.is_empty());
        s.sentence(&format!(
            "{} Application-owned items are excluded here and listed in the Application Runbook.",
            approach.unwrap_or_else(|| format!("Approach: {PROPOSED}."))
        ));
        s.section("B Rings");
        s.header(&["Order", "Ring", "Servers", "Gate"]);
        let mut rings: Vec<(String, bool, Vec<String>)> = Vec::new();
        for i in &in_group {
            let r = &rows[*i];
            match rings.iter_mut().find(|x| x.0 == r.ring) {
                Some(x) => {
                    x.1 |= r.ring_proposed;
                    if !x.2.contains(&r.host) {
                        x.2.push(r.host.clone());
                    }
                }
                None => rings.push((r.ring.clone(), r.ring_proposed, vec![r.host.clone()])),
            }
        }
        let rank = |r: &str| match r {
            "Dev" => 0,
            "UAT" => 1,
            "Prod" => 2,
            _ => 3,
        };
        rings.sort_by(|a, b| rank(&a.0).cmp(&rank(&b.0)).then(a.0.cmp(&b.0)));
        for (i, (ring, proposed, mut hosts)) in rings.into_iter().enumerate() {
            hosts.sort();
            let label = if proposed {
                format!("{ring} (PROPOSED)")
            } else {
                ring
            };
            let r = s.next;
            s.n(r, 0, i + 1, St::Body);
            s.s(r, 1, &label, St::Body);
            s.s(r, 2, &hosts.join(", "), St::Body);
            s.s(r, 3, PROPOSED, St::Body);
            s.next += 1;
        }
        s.section("C Execution steps");
        s.header(&["Step", "Action", "Command", "Status"]);
        match cfg_group.filter(|g| !g.steps.is_empty()) {
            Some(g) => {
                for (i, st) in g.steps.iter().enumerate() {
                    let r = s.next;
                    s.n(r, 0, i + 1, St::Body);
                    s.s(r, 1, &format!("{}: {}", st.stage, st.action), St::Body);
                    s.s(r, 2, &st.command, St::Command);
                    s.s(r, 3, &st.status, St::Body);
                    s.next += 1;
                }
            }
            None => {
                let r = s.next;
                s.n(r, 0, 1, St::Body);
                s.s(r, 1, "All stages", St::Body);
                s.s(r, 2, NO_COMMAND, St::Command);
                s.s(r, 3, "SITE-VERIFY", St::Body);
                s.next += 1;
            }
        }
        let ot: BTreeSet<&str> = in_group
            .iter()
            .filter(|i| rows[**i].ot)
            .map(|i| rows[*i].host.as_str())
            .collect();
        if !ot.is_empty() {
            s.callout(&format!(
                "OT/SIS servers ({}): do not run these steps; follow OT change governance.",
                ot.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        s.section("D Advisory inventory");
        s.header(&["QID", "Advisory", "Severity and servers", "Reboot"]);
        let mut inv = engine::per_qid(&rows, |r| r.os_group == group && r.owner != APP_TEAM);
        inv.sort_by(|a, b| {
            (b.reboot == "yes")
                .cmp(&(a.reboot == "yes"))
                .then(b.severity.cmp(&a.severity))
                .then(b.hosts.len().cmp(&a.hosts.len()))
                .then(a.qid.cmp(&b.qid))
        });
        for a in inv {
            let hosts = sorted_hosts(&rows, &a.hosts);
            let r = s.next;
            s.s(r, 0, &a.qid.to_string(), St::Body);
            s.s(r, 1, &a.title, St::Body);
            s.s(
                r,
                2,
                &format!("{}: {}", a.sev_label, hosts.join(", ")),
                St::Body,
            );
            s.s(r, 3, &a.reboot, St::Body);
            s.next += 1;
        }
        s
    }

    fn app_runbook(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let mut s = self.sheet(
            T_APP,
            &[28.0, 40.0, 40.0, 28.0, 30.0, 34.0],
            "Application Runbook",
            "",
        );
        s.header(&[
            "Product family",
            "Scope",
            "Method",
            "Impact",
            "Validation",
            "Coordination",
        ]);
        let fams = engine::count_by(&rows, |r| {
            if r.owner == APP_TEAM {
                r.family.clone()
            } else {
                String::new()
            }
        });
        let mut any = false;
        let mut fams: Vec<_> = fams.into_iter().filter(|f| !f.0.is_empty()).collect();
        fams.sort_by(|a, b| a.0.cmp(&b.0));
        for (fam, q, n) in fams {
            any = true;
            let idx: Vec<usize> = (0..rows.len())
                .filter(|i| rows[*i].owner == APP_TEAM && rows[*i].family == fam)
                .collect();
            let hosts = sorted_hosts(&rows, &idx);
            let notes = self
                .cfg
                .programme
                .family
                .get(&fam)
                .cloned()
                .unwrap_or_default();
            let methods: BTreeSet<&str> = idx.iter().map(|i| rows[*i].method.as_str()).collect();
            let pick = |v: &str| {
                if v.is_empty() {
                    PROPOSED.to_string()
                } else {
                    v.to_string()
                }
            };
            let method = if notes.method.is_empty() {
                methods.into_iter().collect::<Vec<_>>().join(", ")
            } else {
                notes.method.clone()
            };
            let r = s.next;
            s.s(r, 0, &fam, St::Bold);
            s.s(
                r,
                1,
                &format!("{q} QIDs, {n} host-actions: {}", hosts.join(", ")),
                St::Body,
            );
            s.s(r, 2, &method, St::Body);
            s.s(r, 3, &pick(&notes.impact), St::Body);
            s.s(r, 4, &pick(&notes.validation), St::Body);
            s.s(r, 5, &pick(&notes.coordination), St::Body);
            s.next += 1;
        }
        if !any {
            s.sentence("No Application Team findings in scope.");
        }
        s
    }

    fn eol(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let mut s = self.sheet(
            T_EOL,
            &[30.0, 22.0, 18.0, 40.0, 38.0, 50.0, 12.0],
            "EOL Runbook",
            "",
        );
        s.header(&[
            "Product",
            "Servers",
            "Owner",
            "Decision (PROPOSED)",
            "Target",
            "Compensating control",
            "OT",
        ]);
        let products: Vec<String> = rows
            .iter()
            .filter_map(|r| r.eol.as_ref().map(|e| e.product.clone()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for p in &products {
            let idx: Vec<usize> = (0..rows.len())
                .filter(|i| rows[*i].eol.as_ref().is_some_and(|e| &e.product == p))
                .collect();
            let Some(e) = rows[idx[0]].eol.clone() else {
                continue;
            };
            let hosts = sorted_hosts(&rows, &idx);
            let ot = idx.iter().any(|i| rows[*i].ot);
            let r = s.next;
            s.s(r, 0, p, St::Bold);
            s.s(r, 1, &hosts.join(", "), St::Body);
            s.s(r, 2, &rows[idx[0]].owner, St::Body);
            s.s(r, 3, &e.decision, St::Body);
            s.s(r, 4, &e.target, St::Body);
            s.s(r, 5, &e.control, St::Body);
            s.s(r, 6, if ot { "Yes" } else { "No" }, St::Body);
            s.next += 1;
        }
        if products.is_empty() {
            s.sentence("No end-of-life software findings in scope.");
        }
        let oses: BTreeSet<String> = rows.iter().map(|r| r.f.os.to_ascii_lowercase()).collect();
        let hits: Vec<String> = self
            .cfg
            .programme
            .lifecycle
            .iter()
            .filter(|l| {
                !l.matcher.is_empty()
                    && oses
                        .iter()
                        .any(|o| o.contains(&l.matcher.to_ascii_lowercase()))
            })
            .map(|l| format!("{}: {} ({})", l.matcher, l.note, l.end))
            .collect();
        s.next += 1;
        if hits.is_empty() {
            s.callout("Lifecycle: no configured end-of-support dates match the in-scope operating systems.");
        } else {
            s.callout(&format!("Lifecycle: {}", hits.join("; ")));
        }
        s
    }

    fn zero_day(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let zd = engine::per_qid(&rows, |r| r.category == engine::C_ZERO_DAY);
        let extra = if zd.is_empty() {
            ""
        } else {
            "DRAFT - environment answers pending"
        };
        let mut s = self.sheet(T_ZERO, &[60.0, 60.0], "Zero-Day Mitigations", extra);
        if zd.is_empty() {
            s.section("Zero-day findings");
            s.sentence("No findings without a vendor patch are in scope.");
            return s;
        }
        for a in zd {
            s.section(&format!("QID {}: {}", a.qid, a.title));
            s.header(&["Affected server", "OS"]);
            let mut hs: Vec<&Row> = a.hosts.iter().map(|i| &rows[*i]).collect();
            hs.sort_by(|x, y| x.host.cmp(&y.host));
            for r in hs {
                s.row(&[&r.host, &r.f.os], St::Body);
            }
            s.header(&["Strategy", "Detail"]);
            for k in ["Reduce attack surface", "Harden", "Detect", "Track"] {
                s.row(&[k, PROPOSED], St::Body);
            }
            s.callout(&format!(
                "Environment questions: is the affected service reachable from untrusted networks, can it be disabled, and which compensating controls exist? {PROPOSED}"
            ));
        }
        s
    }

    fn registry(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let mut s = self.sheet(T_REG, &[18.0, 90.0, 30.0], "Registry Change Guide", "");
        let ot: BTreeSet<&str> = rows
            .iter()
            .filter(|r| r.ot)
            .map(|r| r.host.as_str())
            .collect();
        if ot.is_empty() {
            s.callout("OT/SIS: none confirmed in scope.");
        } else {
            s.callout(&format!(
                "OT/SIS servers ({}) are removed from every affected list below and follow OT change governance.",
                ot.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
        let mut any = false;
        for b in &self.cfg.registry {
            let idx: Vec<usize> = (0..rows.len())
                .filter(|i| b.qids.contains(&rows[*i].f.qid))
                .collect();
            if idx.is_empty() {
                continue;
            }
            any = true;
            let all = sorted_hosts(&rows, &idx);
            let excluded: Vec<String> = all
                .iter()
                .filter(|h| ot.contains(h.as_str()))
                .cloned()
                .collect();
            let affected: Vec<String> = all
                .iter()
                .filter(|h| !ot.contains(h.as_str()))
                .cloned()
                .collect();
            s.section(&b.title);
            s.header(&["Field", "Detail", "Status"]);
            s.row(&["Affected servers", &affected.join(", "), ""], St::Body);
            if !b.path.is_empty() {
                let setting = format!("{} | value {} | type {}", b.path, b.value, b.kind);
                s.row(&["Setting", &setting, ""], St::Body);
            }
            let fields: [(&str, &str, bool); 9] = [
                ("CURRENT", &b.current, false),
                ("TARGET", &b.target, false),
                ("Check", &b.check, true),
                ("Back up", &b.backup, true),
                ("Audit", &b.audit, true),
                ("Apply", &b.apply, true),
                ("Verify", &b.verify, false),
                ("Rollback", &b.rollback, true),
                ("Caution", &b.caution, false),
            ];
            for (label, val, is_cmd) in fields {
                let r = s.next;
                s.s(r, 0, label, St::Bold);
                let mut text = val.to_string();
                if label == "Caution" && !excluded.is_empty() {
                    text = format!("{text} OT/SIS servers excluded: {}.", excluded.join(", "))
                        .trim()
                        .to_string();
                }
                if is_cmd && !text.is_empty() {
                    s.s(r, 1, &text, St::Command);
                    s.s(r, 2, &b.status, St::Body);
                } else {
                    s.s(r, 1, &text, St::Body);
                    s.s(r, 2, "", St::Body);
                }
                s.next += 1;
            }
            if let Some(re) = &b.extract {
                for h in &affected {
                    let path = idx.iter().filter(|i| &rows[**i].host == h).find_map(|i| {
                        re.captures(&rows[*i].f.results)
                            .and_then(|c| c.name("path"))
                            .map(|m| m.as_str().trim().to_string())
                    });
                    let r = s.next;
                    s.s(r, 0, &format!("Apply on {h}"), St::Bold);
                    match path {
                        Some(p) if !b.apply.is_empty() => {
                            s.s(r, 1, &b.apply.replace("<path>", &p), St::Command);
                            s.s(r, 2, &b.status, St::Body);
                        }
                        _ => {
                            s.s(r, 1, NO_COMMAND, St::Command);
                            s.s(r, 2, "SITE-VERIFY", St::Body);
                        }
                    }
                    s.next += 1;
                }
            }
        }
        if !any {
            s.sentence("No configured registry or hardening block matches the in-scope QIDs.");
        }
        s
    }

    fn master_tab(
        &mut self,
        name: &str,
        title: &str,
        keep: impl Fn(&QidAgg) -> bool,
        extras: bool,
    ) -> Sheet {
        let rows = self.out.rows.clone();
        let list: Vec<QidAgg> = self.master.iter().filter(|a| keep(a)).cloned().collect();
        let n: usize = list.iter().map(|a| a.hosts.len()).sum();
        let extra = format!("{} QIDs, {n} host-actions", list.len());
        let mut s = self.sheet(
            name,
            &[
                9.0, 44.0, 16.0, 18.0, 28.0, 10.0, 6.0, 8.0, 18.0, 7.0, 22.0, 34.0, 22.0, 44.0,
            ],
            title,
            &extra,
        );
        let head = s.header(&MASTER_HEADERS);
        for a in &list {
            let r = s.next;
            s.s(r, 0, &a.qid.to_string(), St::Body);
            s.s(r, 1, &a.title, St::Body);
            s.s(r, 2, &a.owner, St::Body);
            s.s(r, 3, &a.method, St::Body);
            s.s(r, 4, &a.family, St::Body);
            s.s(r, 5, &a.sev_label, St::Sev(a.severity));
            s.n(r, 6, a.cves.len(), St::Body);
            s.n(r, 7, a.hosts.len(), St::Body);
            s.s(r, 8, &a.phases.join(", "), St::Body);
            s.s(r, 9, &yes_no_ot(a), St::Body);
            s.s(r, 10, &sorted_hosts(&rows, &a.hosts).join(", "), St::Body);
            s.s(r, 11, &a.cves.join(", "), St::Body);
            s.s(r, 12, &a.vendor_refs.join(", "), St::Body);
            s.s(r, 13, &remediation(&a.solution), St::Body);
            s.next += 1;
        }
        let last = s.next.saturating_sub(1).max(head);
        s.autofilter = Some((head, 0, last, 13));
        if extras {
            s.section("Flagged for review (not confirmed classifications)");
            s.header(&["QID", "Title", "Reason"]);
            let flagged: Vec<&QidAgg> = list.iter().filter(|a| a.flagged).collect();
            if flagged.is_empty() {
                s.row(&["", "None.", ""], St::Body);
            }
            for a in flagged {
                s.row(&[&a.qid.to_string(), &a.title, &a.reason], St::Body);
            }
            s.section("Re-Opened findings");
            s.header(&["Server", "QID", "Title", "First detected"]);
            if self.out.reopened.is_empty() {
                s.row(&["None in this export."], St::Body);
            }
            let mut re = self.out.reopened.clone();
            re.sort_by(|a, b| a.host_key().cmp(&b.host_key()).then(a.qid.cmp(&b.qid)));
            for f in &re {
                s.row(
                    &[
                        &f.host_key(),
                        &f.qid.to_string(),
                        &f.title,
                        &f.first_detected,
                    ],
                    St::Body,
                );
            }
        }
        s
    }

    fn pivot(&mut self) -> Sheet {
        let rows = self.out.rows.clone();
        let mut s = self.sheet(
            T_PIVOT,
            &[14.0, 66.0, 18.0, 26.0, 14.0, 12.0],
            "Vuln-to-Host Pivot",
            "",
        );
        s.header(&[
            "QID / Server",
            "Title / IP",
            "Servers / OS",
            "First detected",
            "OT gate",
            "Severity",
        ]);
        let mut list = self.master.clone();
        list.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.hosts.len().cmp(&a.hosts.len()))
                .then(a.qid.cmp(&b.qid))
        });
        for a in list {
            let r = s.next;
            s.s(r, 0, &a.qid.to_string(), St::Parent);
            s.s(r, 1, &a.title, St::Parent);
            s.n(r, 2, a.hosts.len(), St::Parent);
            s.s(r, 3, &a.family, St::Parent);
            s.s(r, 4, "", St::Parent);
            s.s(r, 5, &a.sev_label, St::Sev(a.severity));
            s.next += 1;
            let mut hs: Vec<&Row> = a.hosts.iter().map(|i| &rows[*i]).collect();
            hs.sort_by(|x, y| x.host.cmp(&y.host));
            for h in hs {
                let r = s.next;
                let os_short: String =
                    h.f.os
                        .split_whitespace()
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" ");
                s.s(r, 0, &h.host, St::Body);
                s.s(r, 1, &h.f.ip, St::Body);
                s.s(r, 2, &os_short, St::Body);
                s.s(r, 3, &h.f.first_detected, St::Body);
                s.s(r, 4, if h.ot { "Yes" } else { "No" }, St::Body);
                s.s(r, 5, &h.sev_label, St::Sev(h.f.severity));
                s.outline.push(r);
                s.next += 1;
            }
        }
        s
    }
}

pub const MASTER_HEADERS: [&str; 14] = [
    "QID",
    "Title",
    "Owner",
    "Method",
    "Family",
    "Severity",
    "CVEs",
    "Servers",
    "Phase",
    "OT gate",
    "Affected servers",
    "CVE IDs",
    "Vendor reference",
    "Remediation action",
];

/// Add the QA results to the Summary tab.
pub fn append_qa(s: &mut Sheet, results: &[super::qa::Check], warnings: &[String]) {
    s.section("QA checks");
    s.header(&["Check", "Result"]);
    for c in results {
        let res = if c.passed {
            "Pass".to_string()
        } else {
            format!("FAIL: {}", c.detail)
        };
        s.row(&[&format!("{}. {}", c.id, c.name), &res], St::Body);
    }
    if !warnings.is_empty() {
        s.section("QA warnings (do not block saving)");
        for w in warnings {
            s.sentence(w);
        }
    }
}

/// Footer text: left, centre (document reference), right page numbers.
pub fn footer(cfg: &RunbookConfig, doc_ref: &str) -> String {
    let esc = |t: &str| t.replace('&', "&&");
    format!(
        "&L{}&C{}&RPage &P of &N",
        esc(&cfg.programme.footer_left),
        esc(doc_ref)
    )
}

pub fn build(out: &Outcome, cfg: &RunbookConfig, meta: &Meta) -> Vec<Sheet> {
    let mut v = Builder::new(out, cfg, meta).build_all();
    let f = footer(cfg, &meta.doc_ref);
    for s in &mut v {
        s.footer = f.clone();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_colours_are_distinct() {
        let v: std::collections::HashSet<u32> = (0..40).map(tab_colour).collect();
        assert_eq!(v.len(), 40);
    }

    #[test]
    fn guard_and_clean() {
        for bad in ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"] {
            assert!(guard(bad).starts_with('\''), "{bad:?}");
        }
        assert_eq!(guard("safe"), "safe");
        assert_eq!(clean("a\u{2013}b\u{2014}c"), "a-b-c");
        assert_eq!(col(0), "A");
        assert_eq!(col(25), "Z");
        assert_eq!(col(26), "AA");
    }
}
