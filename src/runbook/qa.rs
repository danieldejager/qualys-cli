//! Coded QA, run on the workbook model before it is saved.

use super::conf::{RunbookConfig, NO_COMMAND, PROPOSED, STATUSES};
use super::engine::{self, Outcome, APP_TEAM};
use super::sheet::{self, Sheet, St, V};
use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Check {
    pub id: u8,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

fn check(id: u8, name: &str, problems: Vec<String>) -> Check {
    Check {
        id,
        name: name.to_string(),
        passed: problems.is_empty(),
        detail: problems.join("; "),
    }
}

fn find<'a>(sheets: &'a [Sheet], name: &str) -> Option<&'a Sheet> {
    sheets.iter().find(|s| s.name == name)
}

/// Data rows under the header row `head` until a blank column A.
fn table_rows(s: &Sheet, head: u32) -> Vec<u32> {
    let mut v = Vec::new();
    let mut r = head + 1;
    while s.cell(r, 0).is_some() && s.cell(r, 0).map(|c| c.st) != Some(St::Total) {
        if s.cell(r, 0).map(|c| c.st) == Some(St::Section) {
            break;
        }
        v.push(r);
        r += 1;
    }
    v
}

fn header_after(s: &Sheet, section: &str) -> Option<u32> {
    let r = s.find_row(section)?;
    (r + 1..s.next).find(|r| s.cell(*r, 0).map(|c| c.st) == Some(St::Header))
}

fn sum_col(s: &Sheet, rows: &[u32], c: u16) -> f64 {
    rows.iter().filter_map(|r| s.num(*r, c)).sum()
}

fn command_patterns(cfg: &RunbookConfig) -> Vec<Regex> {
    let mut texts: Vec<String> = Vec::new();
    for g in &cfg.commands {
        texts.extend(g.steps.iter().map(|s| s.command.clone()));
    }
    for b in &cfg.registry {
        texts.extend(
            [&b.check, &b.backup, &b.audit, &b.apply, &b.rollback]
                .iter()
                .map(|s| s.to_string()),
        );
    }
    texts.push(NO_COMMAND.into());
    texts
        .into_iter()
        .filter(|t| !t.is_empty())
        .filter_map(|t| {
            let t = sheet::clean(&t);
            let pat = regex::escape(&t).replace("<path>", ".+");
            Regex::new(&format!("^{pat}$")).ok()
        })
        .collect()
}

pub const NAMES: [&str; 15] = [
    "Summary host-actions equal open rows",
    "Distinct QIDs equal Master rows",
    "Category and owner x method totals",
    "Phase scopes sum to the total",
    "Run sheet inventories match OS groups",
    "Team tabs sum to the Master total",
    "Pivot children equal host-actions",
    "Severity cells match their labels",
    "No OT host in registry affected lists",
    "Every command is configured and has a status",
    "No unapproved placeholder text",
    "No en or em dashes",
    "Unconfirmed role names are italic",
    "Sheet settings",
    "Results complete (no page or host limit reached)",
];

/// Share of distinct QIDs that may match no rule before a warning.
pub const UNMATCHED_LIMIT: f64 = 0.25;

/// Warnings that do not fail QA but must be read before the workbook is
/// trusted: built-in example rules in use, an empty Application Team, and
/// many QIDs that matched no rule.
pub fn warnings(out: &Outcome, cfg: &RunbookConfig) -> Vec<String> {
    let mut v = Vec::new();
    let files = cfg.defaults_used.join(", ");
    if !cfg.defaults_used.is_empty() {
        v.push(format!(
            "WARNING: built-in example rules are in use for {files}. They are a generic starter pack, not rules for this estate. Run qualys runbook --init-rules, review the files locally and run again before relying on this workbook."
        ));
    }
    if out.rows.is_empty() {
        return v;
    }
    if !out.rows.iter().any(|r| r.owner == APP_TEAM) {
        let mut t =
            "Application Team has no findings: no rule assigned any QID to the Application Team."
                .to_string();
        if !cfg.defaults_used.is_empty() {
            t.push_str(&format!(
                " Missing local rule files (built-in examples used): {files}."
            ));
        }
        v.push(t);
    }
    let qids: std::collections::BTreeSet<u64> = out.rows.iter().map(|r| r.f.qid).collect();
    let unmatched: std::collections::BTreeSet<u64> = out
        .rows
        .iter()
        .filter(|r| r.reason == engine::NO_RULE)
        .map(|r| r.f.qid)
        .collect();
    let share = unmatched.len() as f64 / qids.len() as f64;
    if share > UNMATCHED_LIMIT {
        v.push(format!(
            "{} of {} distinct QIDs ({:.0}%) matched no rule and are listed as {}. Add rules for them in rules.csv.",
            unmatched.len(),
            qids.len(),
            share * 100.0,
            engine::UNCATALOGUED
        ));
    }
    v
}

/// Run every check. truncated is set when the pull stopped at the page or
/// host limit, so the workbook would be missing findings.
pub fn run(
    out: &Outcome,
    sheets: &[Sheet],
    cfg: &RunbookConfig,
    truncated: Option<&str>,
) -> Vec<Check> {
    let total = out.rows.len();
    let empty = total == 0;
    let mut v = Vec::new();
    let summary = find(sheets, sheet::T_SUMMARY);
    let value = |label: &str| summary.and_then(|s| s.find_row(label).and_then(|r| s.num(r, 1)));

    // 1
    let mut p = Vec::new();
    if value(sheet::L_ACTIONS) != Some(total as f64) {
        p.push(format!(
            "Summary shows {:?}, open rows {total}",
            value(sheet::L_ACTIONS)
        ));
    }
    v.push(check(1, NAMES[0], p));

    // 2
    let mut p = Vec::new();
    let master_rows = find(sheets, sheet::T_MASTER)
        .map(|m| table_rows(m, sheet::HEADER_ROW).len())
        .unwrap_or(0);
    if !empty && value(sheet::L_QIDS) != Some(master_rows as f64) {
        p.push(format!(
            "Summary {:?} vs Master {master_rows}",
            value(sheet::L_QIDS)
        ));
    }
    if value(sheet::L_QIDS) != Some(engine::distinct_qids(&out.rows) as f64) {
        p.push("Summary QIDs differ from the data".into());
    }
    v.push(check(2, NAMES[1], p));

    // 3
    let mut p = Vec::new();
    if let (Some(s), false) = (summary, empty) {
        for sec in ["1.3 Ownership and method", "1.4 Category"] {
            match header_after(s, sec) {
                Some(h) => {
                    let rows = table_rows(s, h);
                    let n = sum_col(s, &rows, 3);
                    let pct = sum_col(s, &rows, 4);
                    if n != total as f64 {
                        p.push(format!("{sec}: host-actions {n} vs {total}"));
                    }
                    if (pct * 100.0 - 100.0).abs() > 0.05 {
                        p.push(format!("{sec}: % sums to {:.2}", pct * 100.0));
                    }
                }
                None => p.push(format!("{sec} missing")),
            }
        }
    }
    v.push(check(3, NAMES[2], p));

    // 4
    let mut p = Vec::new();
    if let Some(w) = find(sheets, sheet::T_WORKFLOW) {
        let n = sum_col(w, &table_rows(w, sheet::HEADER_ROW), 5);
        if n != total as f64 {
            p.push(format!("phases {n} vs {total}"));
        }
    } else if !empty {
        p.push("Patching Workflow missing".into());
    }
    v.push(check(4, NAMES[3], p));

    // 5
    let mut p = Vec::new();
    for s in sheets.iter() {
        let Some(group) = s.os_group.as_deref() else {
            continue;
        };
        let want = out
            .rows
            .iter()
            .filter(|r| r.os_group == group && r.owner != APP_TEAM)
            .count();
        let got: usize = header_after(s, "D Advisory inventory")
            .map(|h| {
                table_rows(s, h)
                    .iter()
                    .map(|r| {
                        let t = s.text(*r, 2);
                        t.split_once(": ")
                            .map(|(_, h)| h.split(", ").filter(|x| !x.is_empty()).count())
                            .unwrap_or(0)
                    })
                    .sum()
            })
            .unwrap_or(0);
        if got != want {
            p.push(format!("{}: {got} vs {want}", s.name));
        }
    }
    v.push(check(5, NAMES[4], p));

    // 6
    let mut p = Vec::new();
    if !empty {
        let n = |name: &str| {
            find(sheets, name)
                .map(|s| sum_col(s, &table_rows(s, sheet::HEADER_ROW), 7))
                .unwrap_or(-1.0)
        };
        let m = n(sheet::T_MASTER);
        if n(sheet::T_INFRA) + n(sheet::T_APPTEAM) != m || m != total as f64 {
            p.push(format!(
                "Infrastructure {} + Application {} vs Master {m}",
                n(sheet::T_INFRA),
                n(sheet::T_APPTEAM)
            ));
        }
    }
    v.push(check(6, NAMES[5], p));

    // 7
    let mut p = Vec::new();
    if let Some(s) = find(sheets, sheet::T_PIVOT) {
        if s.outline.len() != total {
            p.push(format!("{} children vs {total}", s.outline.len()));
        }
    } else if !empty {
        p.push("pivot missing".into());
    }
    v.push(check(7, NAMES[6], p));

    // 8
    let mut p = Vec::new();
    for s in sheets {
        for c in &s.cells {
            if let St::Sev(n) = c.st {
                if c.v != V::S(cfg.programme.severity_label(n)) {
                    p.push(format!("{} {}{}", s.name, sheet::col(c.c), c.r + 1));
                }
            }
        }
    }
    v.push(check(8, NAMES[7], p));

    // 9
    let mut p = Vec::new();
    if let Some(s) = find(sheets, sheet::T_REG) {
        for c in s
            .cells
            .iter()
            .filter(|c| c.c == 0 && c.v == V::S("Affected servers".into()))
        {
            let list = s.text(c.r, 1);
            for h in list.split(", ") {
                let ot = out.rows.iter().any(|r| r.ot && r.host == h);
                if ot {
                    p.push(format!("{h} listed in row {}", c.r + 1));
                }
            }
        }
    }
    v.push(check(9, NAMES[8], p));

    // 10
    let mut p = Vec::new();
    let pats = command_patterns(cfg);
    for s in sheets {
        for c in s.cells.iter().filter(|c| c.st == St::Command) {
            let V::S(t) = &c.v else { continue };
            if !pats.iter().any(|re| re.is_match(t)) {
                p.push(format!(
                    "{} {}{} not from the command files",
                    s.name,
                    sheet::col(c.c),
                    c.r + 1
                ));
            }
            let status = (c.c + 1..=s.last_col())
                .map(|k| s.text(c.r, k))
                .find(|x| !x.is_empty())
                .unwrap_or_default();
            if !STATUSES.contains(&status.as_str()) {
                p.push(format!(
                    "{} {}{} has no status",
                    s.name,
                    sheet::col(c.c),
                    c.r + 1
                ));
            }
        }
    }
    v.push(check(10, NAMES[9], p));

    // 11
    let mut p = Vec::new();
    let bad = Regex::new(
        r"(?i)\b(TBD|TODO|FIXME|XXX|lorem ipsum|to be written)\b|PROPOSED -|NO VERIFIED COMMAND",
    )
    .unwrap();
    let angle = Regex::new(r"<[A-Za-z_][A-Za-z0-9_ ]*>").unwrap();
    for s in sheets {
        for c in &s.cells {
            let V::S(t) = &c.v else { continue };
            let stripped = t.replace(PROPOSED, "").replace(NO_COMMAND, "");
            if bad.is_match(&stripped) || (c.st != St::Command && angle.is_match(&stripped)) {
                p.push(format!("{} {}{}", s.name, sheet::col(c.c), c.r + 1));
            }
        }
    }
    v.push(check(11, NAMES[10], p));

    // 12
    let mut p = Vec::new();
    for s in sheets {
        for c in &s.cells {
            if let V::S(t) = &c.v {
                if t.contains(['\u{2013}', '\u{2014}']) {
                    p.push(format!("{} {}{}", s.name, sheet::col(c.c), c.r + 1));
                }
            }
        }
    }
    v.push(check(12, NAMES[11], p));

    // 13
    let mut p = Vec::new();
    if let Some(s) = summary {
        for role in cfg.programme.role.iter().filter(|r| !r.confirmed) {
            let want = format!("{} (unconfirmed)", role.name);
            let ok = s
                .cells
                .iter()
                .any(|c| c.v == V::S(want.clone()) && c.st == St::Italic);
            if !ok {
                p.push(role.role.clone());
            }
        }
    }
    v.push(check(13, NAMES[12], p));

    // 14
    let mut p = Vec::new();
    let mut colours = std::collections::BTreeSet::new();
    for s in sheets {
        if s.freeze != Some((sheet::HEADER_ROW, 0))
            || !s.landscape
            || !s.fit_width
            || s.footer.is_empty()
            || s.tab_color == 0
        {
            p.push(s.name.clone());
        }
        colours.insert(s.tab_color);
    }
    if colours.len() != sheets.len() {
        p.push("tab colours repeat".into());
    }
    v.push(check(14, NAMES[13], p));

    // 15
    let p = match truncated {
        Some(t) => vec![format!(
            "data truncated ({t}); narrow the selection or raise --limit and run again"
        )],
        None => Vec::new(),
    };
    v.push(check(15, NAMES[14], p));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runbook::conf::builtin;
    use crate::runbook::engine::{build, Finding, Opts};
    use crate::runbook::sheet::{build as build_sheets, Meta};

    fn sample() -> Outcome {
        let f = |qid: u64, host: &str, title: &str| Finding {
            dns: host.into(),
            ip: "192.0.2.20".into(),
            os: "Windows Server 2019".into(),
            qid,
            title: title.into(),
            vuln_status: "New".into(),
            vtype: "confirmed".into(),
            severity: 4,
            ..Default::default()
        };
        build(
            vec![
                f(900005, "host01.example.test", "ExampleBrowser update"),
                f(900005, "host02.example.test", "ExampleBrowser update"),
                f(900001, "host01.example.test", "Example Runtime 8 update"),
                f(900012, "host06.example.test", "Example Protocol Enabled"),
            ],
            &builtin(),
            &Opts::default(),
        )
    }

    #[test]
    fn checks_pass_on_a_clean_model_and_catch_tampering() {
        let cfg = builtin();
        let out = sample();
        let meta = Meta {
            source: "test".into(),
            date: "2026-01-01".into(),
            doc_ref: "RUNBOOK-TEST-001".into(),
            ..Default::default()
        };
        let mut sheets = build_sheets(&out, &cfg, &meta);
        let qa = run(&out, &sheets, &cfg, None);
        let failed: Vec<&Check> = qa.iter().filter(|c| !c.passed).collect();
        assert!(failed.is_empty(), "{failed:#?}");
        assert_eq!(qa.len(), 15);
        // Tamper: a severity cell with the wrong label, an invented command,
        // a dash and a lost freeze pane.
        let m = sheets
            .iter_mut()
            .find(|s| s.name == sheet::T_MASTER)
            .unwrap();
        let c = m
            .cells
            .iter_mut()
            .find(|c| matches!(c.st, St::Sev(_)))
            .unwrap();
        c.v = V::S("Wrong".into());
        m.freeze = None;
        m.cells.push(sheet::Cell {
            r: 90,
            c: 1,
            v: V::S("rm -rf /".into()),
            st: St::Command,
        });
        m.cells.push(sheet::Cell {
            r: 91,
            c: 1,
            v: V::S("a \u{2014} b TODO".into()),
            st: St::Body,
        });
        let qa = run(&out, &sheets, &cfg, None);
        let failed: Vec<u8> = qa.iter().filter(|c| !c.passed).map(|c| c.id).collect();
        assert_eq!(failed, vec![8, 10, 11, 12, 14]);
    }

    #[test]
    fn registry_never_lists_ot_hosts() {
        let cfg = builtin();
        let out = sample();
        let sheets = build_sheets(&out, &cfg, &Meta::default());
        let reg = sheets.iter().find(|s| s.name == sheet::T_REG).unwrap();
        let r = reg.find_row("Affected servers").unwrap();
        assert!(!reg.text(r, 1).contains("host06"));
        assert!(reg.cells.iter().any(|c| matches!(&c.v, V::S(t) if t.contains("OT/SIS servers excluded: host06.example.test"))));
    }
}
