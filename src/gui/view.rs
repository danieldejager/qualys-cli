//! Rendering for `qualys gui`: the DOS style screen from
//! docs/design/dos-screen-mockup.txt (blue background, white double-line
//! frame, cyan values, yellow bar on the selected row, key bar at the
//! bottom). Draws straight into the ratatui buffer so the frame characters
//! match the mockup exactly. Pure: state in, cells out.

use super::state::{App, Screen, StatusKind};
use crate::findings::FlatRow;
use crate::hosts::{name_of, Host};
use crate::kb::Vuln;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::Frame;

pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;

/// The search screen draws the picture only when it was requested and the
/// terminal is at least 72 columns and tall enough for the art plus the UI.
pub fn banner_fits(show_banner: bool, w: u16, h: u16) -> bool {
    let rows = crate::banner::parse(crate::banner::ART_70).len() as u16;
    show_banner && h >= rows + MIN_H && w >= 72
}

/// Colours, or a monochrome set with the same layout for NO_COLOR.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub base: Style,
    pub label: Style,
    pub value: Style,
    pub selected: Style,
    pub key: Style,
    pub error: Style,
    pub loading: Style,
}

impl Theme {
    pub fn color() -> Self {
        let base = Style::new().fg(Color::White).bg(Color::Blue);
        Theme {
            base,
            label: base.add_modifier(Modifier::BOLD),
            value: base.fg(Color::Cyan),
            selected: Style::new().fg(Color::Black).bg(Color::Yellow),
            key: base.fg(Color::Yellow).add_modifier(Modifier::BOLD),
            error: base.fg(Color::LightRed).add_modifier(Modifier::BOLD),
            loading: base.fg(Color::Yellow),
        }
    }

    pub fn mono() -> Self {
        let base = Style::new();
        Theme {
            base,
            label: base.add_modifier(Modifier::BOLD),
            value: base,
            selected: base.add_modifier(Modifier::REVERSED),
            key: base.add_modifier(Modifier::BOLD),
            error: base.add_modifier(Modifier::BOLD),
            loading: base,
        }
    }

    /// NO_COLOR set to any non-empty value means monochrome (no-color.org).
    pub fn from_env(no_color: Option<String>) -> Self {
        match no_color {
            Some(v) if !v.is_empty() => Theme::mono(),
            _ => Theme::color(),
        }
    }
}

/// "v1.1" from crate version 1.1.0 (major.minor).
pub fn short_version() -> String {
    let v = env!("CARGO_PKG_VERSION");
    let mut it = v.split('.');
    match (it.next(), it.next()) {
        (Some(a), Some(b)) => format!("v{a}.{b}"),
        _ => format!("v{v}"),
    }
}

/// Severity as "n/5 Name". Names are Qualys's own: Minimal, Medium, Serious,
/// Critical, Urgent. The same function feeds JSON via [`crate::kb::severity_name`].
pub fn severity_label(sev: &str) -> String {
    let name = crate::kb::severity_name(sev);
    if name.is_empty() {
        return if sev.trim().is_empty() {
            "unknown".into()
        } else {
            sev.trim().to_string()
        };
    }
    format!("{}/5 {name}", sev.trim())
}

fn severity_bar(sev: &str) -> String {
    let n = sev.trim().parse::<usize>().unwrap_or(0).min(5);
    format!("{}{}", "■".repeat(n), "□".repeat(5 - n))
}

/// 2026-01-02T03:04:05Z -> "2026-01-02 03:04" (UTC). Other text unchanged.
pub fn short_time(t: &str) -> String {
    let b = t.as_bytes();
    if b.len() >= 16 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' {
        format!("{} {}", &t[..10], &t[11..16])
    } else {
        t.to_string()
    }
}

fn yes_no(v: &str) -> &'static str {
    match v.trim() {
        "1" => "YES",
        "0" => "NO",
        _ => "-",
    }
}

/// Write `s` at (x, y), cut to `max` cells. Control chars become spaces so
/// response text can never move the cursor or change terminal state.
fn put(buf: &mut Buffer, x: u16, y: u16, s: &str, style: Style, max: u16) -> u16 {
    let mut cx = x;
    for ch in s.chars() {
        if cx >= x + max {
            break;
        }
        let ch = if ch.is_control() { ' ' } else { ch };
        let mut tmp = [0u8; 4];
        if let Some(cell) = buf.cell_mut((cx, y)) {
            cell.set_symbol(ch.encode_utf8(&mut tmp)).set_style(style);
        }
        cx += 1;
    }
    cx
}

fn fill(buf: &mut Buffer, x: u16, y: u16, w: u16, style: Style) {
    for cx in x..x + w {
        if let Some(cell) = buf.cell_mut((cx, y)) {
            cell.set_symbol(" ").set_style(style);
        }
    }
}

struct Canvas<'a> {
    buf: &'a mut Buffer,
    w: u16,
    t: Theme,
}

impl Canvas<'_> {
    fn hline(&mut self, y: u16, l: &str, m: &str, r: &str, joints: &[(u16, &str)]) {
        let s = self.t.base;
        put(self.buf, 0, y, l, s, 1);
        for x in 1..self.w - 1 {
            put(self.buf, x, y, m, s, 1);
        }
        for (x, j) in joints {
            put(self.buf, *x, y, j, s, 1);
        }
        put(self.buf, self.w - 1, y, r, s, 1);
    }

    fn sides(&mut self, y: u16) {
        put(self.buf, 0, y, "║", self.t.base, 1);
        put(self.buf, self.w - 1, y, "║", self.t.base, 1);
    }

    /// One labelled line inside the frame: " LABEL   : value".
    fn field(&mut self, y: u16, label: &str, value: &str) {
        self.sides(y);
        let x = put(self.buf, 2, y, &format!("{label:<9}: "), self.t.label, 11);
        put(self.buf, x, y, value, self.t.value, self.w - 1 - x);
    }

    fn text(&mut self, y: u16, s: &str, style: Style) {
        self.sides(y);
        put(self.buf, 2, y, s, style, self.w - 3);
    }
}

/// Column layout: widths, last column takes the rest. Returns the x of each
/// column start and the separator positions.
fn columns(w: u16, fixed: &[u16]) -> (Vec<(u16, u16)>, Vec<u16>) {
    let inner = w - 2;
    let n = fixed.len() as u16 + 1;
    let used: u16 = fixed.iter().sum::<u16>() + (n - 1);
    let mut cols = Vec::new();
    let mut seps = Vec::new();
    let mut x = 1;
    for f in fixed {
        cols.push((x, *f));
        seps.push(x + f);
        x += f + 1;
    }
    cols.push((x, inner.saturating_sub(used)));
    (cols, seps)
}

/// Cut `s` to `max` chars, ending in ~ when something was cut.
pub fn fit(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max == 0 {
        String::new()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('~');
        t
    }
}

struct Table<'a> {
    title: String,
    headers: &'a [&'a str],
    fixed: Vec<u16>,
    rows: Vec<Vec<String>>,
    sel: Option<usize>,
}

/// Draw rows 7..h-4: section title, header, rows with the selected one on
/// the highlight bar. Returns the number of visible data rows.
fn draw_table(c: &mut Canvas, h: u16, t: Table) -> usize {
    let (cols, seps) = columns(c.w, &t.fixed);
    let top: Vec<(u16, &str)> = seps.iter().map(|x| (*x, "┬")).collect();
    let mid: Vec<(u16, &str)> = seps.iter().map(|x| (*x, "┼")).collect();
    let bot: Vec<(u16, &str)> = seps.iter().map(|x| (*x, "╧")).collect();
    c.hline(7, "╠", "═", "╣", &[]);
    c.text(8, &t.title, c.t.label);
    c.hline(9, "╟", "─", "╢", &top);
    c.sides(10);
    for (i, (x, w)) in cols.iter().enumerate() {
        put(
            c.buf,
            x + 1,
            10,
            t.headers[i],
            c.t.label,
            w.saturating_sub(1),
        );
    }
    for s in &seps {
        put(c.buf, *s, 10, "│", c.t.base, 1);
    }
    c.hline(11, "╟", "─", "╢", &mid);
    let first = 12;
    let last = h - 5;
    let visible = (last - first + 1) as usize;
    let offset = match t.sel {
        Some(s) if s >= visible => s + 1 - visible,
        _ => 0,
    };
    for (i, y) in (first..=last).enumerate() {
        c.sides(y);
        let idx = offset + i;
        let selected = t.sel == Some(idx) && idx < t.rows.len();
        let style = if selected { c.t.selected } else { c.t.value };
        if selected {
            fill(c.buf, 1, y, c.w - 2, style);
        }
        if let Some(row) = t.rows.get(idx) {
            for (j, (x, w)) in cols.iter().enumerate() {
                let lead = if j == 0 && selected { "►" } else { " " };
                let v = row.get(j).map(String::as_str).unwrap_or("");
                // Keep one blank before the separator; mark cut text with ~.
                let cell = format!("{lead}{}", fit(v, w.saturating_sub(2) as usize));
                put(c.buf, *x, y, &cell, style, *w);
            }
        }
        let sep_style = if selected { c.t.selected } else { c.t.base };
        for s in &seps {
            put(c.buf, *s, y, "│", sep_style, 1);
        }
    }
    c.hline(h - 4, "╠", "═", "╣", &bot);
    visible
}

fn vuln_panel(c: &mut Canvas, v: &Vuln) {
    c.field(3, "QID", &v.qid);
    c.field(4, "TITLE", &v.title);
    let sev = format!(
        "{}  {:<14}  PATCHABLE: {}",
        severity_bar(&v.severity),
        severity_label(&v.severity),
        yes_no(&v.patchable)
    );
    c.field(5, "SEVERITY", &sev);
    let cves: Vec<&str> = v.cves.iter().map(|c| c.id.as_str()).collect();
    let room = (c.w - 14) as usize;
    let mut line = String::new();
    for (i, id) in cves.iter().enumerate() {
        let more = format!("  +{} more", cves.len() - i);
        let add = if line.is_empty() {
            id.to_string()
        } else {
            format!("  {id}")
        };
        let tail = if i + 1 < cves.len() { more.len() } else { 0 };
        if line.chars().count() + add.chars().count() + tail > room {
            line.push_str(&more);
            break;
        }
        line.push_str(&add);
    }
    if cves.is_empty() {
        line.push_str("none listed");
    }
    c.field(6, "CVE", &line);
}

fn host_count(app: &App) -> String {
    let n = app.hosts.len();
    match &app.truncated {
        Some(_) => format!("{n} of more than {n}, truncated"),
        None => format!("{n} of {n}"),
    }
}

fn wrap_lines(text: &str, width: usize) -> Vec<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.is_empty() {
        return vec!["(none)".into()];
    }
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in words {
        if cur.is_empty() {
            cur = fit(word, width);
            continue;
        }
        if cur.chars().count() + 1 + word.chars().count() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(cur);
            cur = fit(word, width);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn paint_lines(c: &mut Canvas, mut y: u16, end: u16, text: &str) -> u16 {
    let width = (c.w.saturating_sub(4)) as usize;
    for line in wrap_lines(text, width) {
        if y > end {
            break;
        }
        c.text(y, &line, c.t.value);
        y += 1;
    }
    y
}

fn cve_line(row: &FlatRow) -> String {
    let ids: Vec<&str> = row
        .finding
        .cves
        .iter()
        .map(|c| c.id.as_str())
        .filter(|id| !id.is_empty())
        .collect();
    if ids.is_empty() {
        "none listed".into()
    } else {
        ids.join("  ")
    }
}

/// Host, QID, title, severity, CVEs, then the solution and description.
fn draw_finding(c: &mut Canvas, h: u16, row: Option<&FlatRow>) {
    for y in 3..h.saturating_sub(4) {
        c.sides(y);
    }
    let Some(row) = row else {
        c.text(3, "No open finding selected.", c.t.base);
        c.hline(h - 4, "╠", "═", "╣", &[]);
        return;
    };
    let sev = format!(
        "{}  {}",
        severity_bar(&row.finding.severity),
        severity_label(&row.finding.severity)
    );
    c.field(3, "HOST", &row.host_name);
    c.field(
        4,
        "QID",
        &format!("{}    {}", row.finding.qid, row.finding.status),
    );
    c.field(5, "TITLE", &row.finding.title);
    c.field(6, "SEVERITY", &sev);
    c.field(7, "CVE", &cve_line(row));
    c.text(8, "SOLUTION", c.t.label);
    let mid = 8 + ((h.saturating_sub(14)) / 2).max(2);
    let next = paint_lines(c, 9, mid.saturating_sub(1), &row.finding.solution);
    let desc_at = next.max(mid);
    if desc_at < h - 5 {
        c.text(desc_at, "DESCRIPTION", c.t.label);
        paint_lines(c, desc_at + 1, h - 5, &row.finding.description);
    }
    c.hline(h - 4, "╠", "═", "╣", &[]);
}

/// Runbook form, rules folder note, then the latest progress lines.
fn draw_runbook(c: &mut Canvas, h: u16, f: &crate::gui::runbook::Form) {
    use crate::gui::runbook::FIELDS;
    let mut y = 3;
    for (i, field) in FIELDS.iter().enumerate() {
        c.sides(y);
        let focused = i == f.focus && !f.running;
        let marker = if focused { ">" } else { " " };
        let x = put(c.buf, 1, y, marker, c.t.key, 1);
        let x = put(
            c.buf,
            x + 1,
            y,
            &format!("{:<10}: ", field.label()),
            c.t.label,
            12,
        );
        let mut v = f.value(*field);
        if focused && field.is_text() {
            v.push('_');
        }
        let style = if focused { c.t.selected } else { c.t.value };
        put(
            c.buf,
            x,
            y,
            &fit(&v, (c.w - 2 - x) as usize),
            style,
            c.w - 2 - x,
        );
        y += 1;
    }
    let mut notes = vec![("Rules", f.setup.rules_dir.clone())];
    if !f.setup.defaults_used.is_empty() {
        notes.push((
            "WARNING",
            format!(
                "built-in examples for {}; review them (--init-rules)",
                f.setup.defaults_used.join(", ")
            ),
        ));
    }
    for (label, v) in notes {
        c.sides(y);
        let x = put(c.buf, 3, y, &format!("{label:<10}: "), c.t.label, 12);
        put(
            c.buf,
            x,
            y,
            &fit(&v, (c.w - 2 - x) as usize),
            c.t.base,
            c.w - 2 - x,
        );
        y += 1;
    }
    c.hline(y, "╟", "─", "╢", &[]);
    y += 1;
    let end = h - 4;
    let room = end.saturating_sub(y) as usize;
    let start = f.lines.len().saturating_sub(room);
    for line in &f.lines[start..] {
        let style = if line.starts_with("Failed") || line.starts_with("QA ") {
            c.t.error
        } else {
            c.t.value
        };
        c.text(y, &fit(line, (c.w - 4) as usize), style);
        y += 1;
    }
    while y < end {
        c.sides(y);
        y += 1;
    }
    c.hline(end, "╠", "═", "╣", &[]);
}

fn key_bar(screen: Screen, choosing_export: bool) -> &'static [(&'static str, &'static str)] {
    if choosing_export {
        return &[("C", "CSV"), ("J", "JSON"), ("ESC", "Cancel")];
    }
    match screen {
        Screen::Search => &[
            ("ENTER", "Search"),
            ("TAB", "Field"),
            ("ESC", "Back"),
            ("F2", "Runbook"),
            ("F3", "AusCert"),
            ("Q", "Quit"),
        ],
        Screen::Runbook => &[
            ("UP/DOWN", "Field"),
            ("LEFT/RIGHT", "Change"),
            ("ENTER", "Build"),
            ("ESC", "Back"),
        ],
        Screen::Pick => &[
            ("UP/DOWN", "Move"),
            ("ENTER", "Select QID"),
            ("ESC", "Back"),
            ("/", "Search"),
            ("Q", "Quit"),
        ],
        Screen::Detail => &[
            ("UP/DOWN", "Move"),
            ("ENTER", "Host detail"),
            ("E", "Export"),
            ("C", "Copy"),
            ("/", "Search"),
            ("Q", "Quit"),
        ],
        Screen::HostDetail => &[
            ("UP/DOWN", "Host"),
            ("ESC", "Back"),
            ("E", "Export"),
            ("C", "Copy"),
            ("/", "Search"),
            ("Q", "Quit"),
        ],
        Screen::Findings => &[
            ("UP/DOWN", "Move"),
            ("ENTER", "Detail"),
            ("E", "Export"),
            ("C", "Copy"),
            ("/", "Search"),
            ("Q", "Quit"),
        ],
        Screen::FindingDetail => &[
            ("UP/DOWN", "Finding"),
            ("ESC", "Back"),
            ("E", "Export"),
            ("C", "Copy"),
            ("/", "Search"),
            ("Q", "Quit"),
        ],
        Screen::AuscertList => &[
            ("UP/DOWN", "Move"),
            ("ENTER", "Lookup"),
            ("ESC", "Back"),
            ("Q", "Filter"),
        ],
        Screen::AuscertQids => &[
            ("UP/DOWN", "Move"),
            ("ENTER", "Hosts"),
            ("R", "Refresh"),
            ("ESC", "Back"),
            ("Q", "Quit"),
        ],
        Screen::AuscertHosts => &[
            ("UP/DOWN", "Move"),
            ("R", "Refresh"),
            ("ESC", "Back"),
            ("Q", "Quit"),
        ],
    }
}

/// Draw the whole screen. Updates `app.page_rows` for PageUp/PageDown.
pub fn draw(f: &mut Frame, app: &mut App, theme: Theme, show_banner: bool) {
    let area = f.area();
    render(f.buffer_mut(), area, app, theme, show_banner);
}

pub fn render(buf: &mut Buffer, area: Rect, app: &mut App, t: Theme, show_banner: bool) {
    for y in area.top()..area.bottom() {
        fill(buf, area.left(), y, area.width, t.base);
    }
    let (w, h) = (area.width, area.height);
    if w < MIN_W || h < MIN_H {
        let lines = [
            format!("Terminal too small: need at least {MIN_W}x{MIN_H}, now {w}x{h}."),
            "Resize the window, or press Q to quit.".to_string(),
        ];
        for (i, l) in lines.iter().enumerate() {
            if (i as u16) < h {
                put(buf, 0, i as u16, l, t.error, w);
            }
        }
        return;
    }
    let mut c = Canvas { buf, w, t };
    c.hline(0, "╔", "═", "╗", &[]);
    c.sides(1);
    let left = format!("▓▓ QUALYS-CLI {}", short_version());
    put(c.buf, 2, 1, &left, t.label, w - 3);
    let right = match app.screen {
        Screen::Search => "SEARCH",
        Screen::Pick => "CVE LOOKUP",
        Screen::Detail => {
            if app.vuln.is_none() && !app.tags.is_empty() {
                "TAG LOOKUP"
            } else {
                "QID LOOKUP"
            }
        }
        Screen::HostDetail => "HOST DETAIL",
        Screen::Findings => "FINDINGS",
        Screen::FindingDetail => "FINDING",
        Screen::Runbook => "RUNBOOK",
        Screen::AuscertList => "AUSCERT",
        Screen::AuscertQids => "AUSCERT QIDS",
        Screen::AuscertHosts => "AUSCERT HOSTS",
    };
    put(
        c.buf,
        w - 2 - right.chars().count() as u16,
        1,
        right,
        t.label,
        20,
    );
    c.hline(2, "╠", "═", "╣", &[]);

    match app.screen {
        Screen::Search => {
            let art = crate::banner::parse(crate::banner::ART_70);
            let banner_rows = art.len() as u16;
            let tall = banner_fits(show_banner, w, h);
            let prompt = if tall { 3 + banner_rows } else { 3 };
            if tall {
                for (i, row) in art.iter().enumerate() {
                    let y = 3 + i as u16;
                    c.sides(y);
                    for (x, pix) in row.iter().enumerate() {
                        let cx = 1 + x as u16;
                        if cx >= w - 1 {
                            break;
                        }
                        let style = Style::new()
                            .fg(Color::Rgb(pix.fg.0, pix.fg.1, pix.fg.2))
                            .bg(Color::Rgb(pix.bg.0, pix.bg.1, pix.bg.2));
                        put(c.buf, cx, y, &pix.ch.to_string(), style, 1);
                    }
                }
            }
            c.sides(prompt);
            let x = put(c.buf, 2, prompt, "SEARCH   : ", t.label, 11);
            let x = put(c.buf, x, prompt, &app.input, t.value, w - 3 - x);
            if !app.tag_focus {
                put(c.buf, x, prompt, "█", t.value, 1);
            }
            c.sides(prompt + 1);
            let x = put(c.buf, 2, prompt + 1, "TAG      : ", t.label, 11);
            let x = put(c.buf, x, prompt + 1, &app.tag_input, t.value, w - 3 - x);
            if app.tag_focus {
                put(c.buf, x, prompt + 1, "█", t.value, 1);
            }
            c.text(prompt + 2, "", t.base);
            c.text(
                prompt + 3,
                "Type a QID, a CVE id (CVE-YYYY-NNNN), or tag:Name.",
                t.base,
            );
            c.text(
                prompt + 4,
                "IP, hostname, or findings:host lists severity 3-5 QIDs.",
                t.base,
            );
            c.text(
                prompt + 5,
                "TAB moves to TAG: a tag there limits a QID or CVE search.",
                t.base,
            );
            let divider = prompt + 6;
            for y in divider..h - 4 {
                c.sides(y);
            }
            c.hline(divider, "╠", "═", "╣", &[]);
            c.hline(h - 4, "╠", "═", "╣", &[]);
            app.page_rows = 1;
        }
        Screen::Pick => {
            let cve = app.cve.clone().unwrap_or_default();
            c.field(3, "CVE", &cve);
            c.field(
                4,
                "QIDS",
                &format!("{} matching in the Knowledge Base", app.picks.len()),
            );
            c.text(5, "", t.base);
            c.text(
                6,
                "Pick a QID and press ENTER for its affected hosts.",
                t.base,
            );
            let rows = app
                .picks
                .iter()
                .map(|v| vec![v.qid.clone(), severity_label(&v.severity), v.title.clone()])
                .collect();
            let n = app.picks.len();
            app.page_rows = draw_table(
                &mut c,
                h,
                Table {
                    title: format!("MATCHING QIDS ({} of {n})", (app.pick_sel + 1).min(n)),
                    headers: &["QID", "SEVERITY", "TITLE"],
                    fixed: vec![12, 14],
                    rows,
                    sel: Some(app.pick_sel),
                },
            );
        }
        Screen::Detail => {
            let tag_mode = app.vuln.is_none() && !app.tags.is_empty();
            if let Some(v) = app.vuln.clone() {
                vuln_panel(&mut c, &v);
            } else if tag_mode {
                c.field(3, "TAGS", &app.tags.join(", "));
                c.field(4, "MATCH", &app.tag_match);
                c.text(5, "Hosts with a detection on these asset tags.", t.base);
            }
            let qid = app.vuln.as_ref().map(|v| v.qid.clone()).unwrap_or_default();
            let extra = w - MIN_W;
            let rows = app
                .hosts
                .iter()
                .map(|hst| {
                    let last = if tag_mode {
                        hst.detections
                            .iter()
                            .map(|d| short_time(&d.last_found))
                            .max()
                            .unwrap_or_default()
                    } else {
                        hst.detections
                            .iter()
                            .find(|d| d.qid == qid)
                            .map(|d| short_time(&d.last_found))
                            .unwrap_or_default()
                    };
                    vec![
                        hst.ip.clone(),
                        name_of(hst).to_string(),
                        hst.os.clone(),
                        last,
                    ]
                })
                .collect();
            app.page_rows = draw_table(
                &mut c,
                h,
                Table {
                    title: format!(
                        "{} ({})",
                        if tag_mode {
                            "TAGGED HOSTS"
                        } else {
                            "AFFECTED HOSTS"
                        },
                        host_count(app)
                    ),
                    headers: &["IP", "HOSTNAME", "OS", "LAST DETECTED (UTC)"],
                    fixed: vec![18, 20 + extra / 2, 15 + extra - extra / 2],
                    rows,
                    sel: Some(app.sel),
                },
            );
        }
        Screen::HostDetail => {
            let qid = app.vuln.as_ref().map(|v| v.qid.clone()).unwrap_or_default();
            let tag_mode = app.vuln.is_none() && !app.tags.is_empty();
            let hst: Host = app.selected_host().cloned().unwrap_or_default();
            c.field(3, "IP", &format!("{}    HOST ID: {}", hst.ip, hst.id));
            c.field(4, "HOSTNAME", name_of(&hst));
            c.field(5, "OS", &hst.os);
            c.field(6, "LAST SCAN", &short_time(&hst.last_scan));
            let rows = hst
                .detections
                .iter()
                .filter(|d| tag_mode || d.qid == qid)
                .map(|d| {
                    vec![
                        d.status.clone(),
                        d.dtype.clone(),
                        match d.severity.trim() {
                            "" => String::new(),
                            n => format!("{n}/5"),
                        },
                        short_time(&d.first_found),
                        short_time(&d.last_found),
                        d.times_found.clone(),
                    ]
                })
                .collect();
            let n = app.hosts.len();
            draw_table(
                &mut c,
                h,
                Table {
                    title: format!(
                        "{} (host {} of {n}, times in UTC)",
                        if tag_mode {
                            "DETECTIONS".to_string()
                        } else {
                            format!("DETECTIONS OF QID {qid}")
                        },
                        (app.sel + 1).min(n)
                    ),
                    headers: &[
                        "STATUS",
                        "TYPE",
                        "SEV",
                        "FIRST FOUND",
                        "LAST FOUND",
                        "TIMES",
                    ],
                    fixed: vec![11, 11, 6, 18, 18],
                    rows,
                    sel: None,
                },
            );
        }
        Screen::Findings => {
            let host = app.findings_host.clone().unwrap_or_else(|| "(any)".into());
            let tags = if app.findings_tags.is_empty() {
                "(none)".into()
            } else {
                app.findings_tags.join(", ")
            };
            c.field(3, "HOST", &host);
            c.field(4, "TAGS", &tags);
            c.field(5, "MATCH", &app.findings_match);
            c.field(6, "OPEN", "New, Active, Re-Opened, patch available");
            let rows = app
                .finding_rows
                .iter()
                .map(|r| {
                    vec![
                        if r.host_name.is_empty() {
                            r.host_ip.clone()
                        } else {
                            r.host_name.clone()
                        },
                        r.finding.qid.clone(),
                        match r.finding.severity.trim() {
                            "" => String::new(),
                            n => format!("{n}/5"),
                        },
                        r.finding.title.clone(),
                    ]
                })
                .collect();
            let n = app.finding_rows.len();
            app.page_rows = draw_table(
                &mut c,
                h,
                Table {
                    title: format!("OPEN PATCHABLE FINDINGS ({n})"),
                    headers: &["HOST", "QID", "SEV", "TITLE"],
                    fixed: vec![24, 10, 6],
                    rows,
                    sel: Some(app.sel),
                },
            );
        }
        Screen::FindingDetail => {
            let row = app.finding_rows.get(app.sel).cloned();
            draw_finding(&mut c, h, row.as_ref());
            app.page_rows = app.page_rows.max(1);
        }
        Screen::Runbook => {
            if let Some(f) = &app.runbook {
                draw_runbook(&mut c, h, f);
            }
        }
        Screen::AuscertList => {
            c.field(3, "SEARCH", &app.auscert_filter);
            c.text(
                4,
                "Filter by bulletin ID, title or CVE. Local store only.",
                t.base,
            );
            c.text(5, "", t.base);
            c.text(6, "", t.base);
            let rows = app
                .auscert_visible()
                .into_iter()
                .map(|b| {
                    let cvss = b.cvss_max.map(|n| format!("{n:.1}")).unwrap_or_default();
                    vec![
                        b.bulletin_id.clone(),
                        b.published_at.clone(),
                        cvss,
                        b.cve_names.len().to_string(),
                        b.title.clone(),
                    ]
                })
                .collect();
            let n = app.auscert_view.len();
            app.page_rows = draw_table(
                &mut c,
                h,
                Table {
                    title: format!("BULLETINS ({n})"),
                    headers: &["BULLETIN", "PUBLISHED", "CVSS", "CVES", "TITLE"],
                    fixed: vec![16, 28, 6, 6],
                    rows,
                    sel: if n == 0 { None } else { Some(app.auscert_sel) },
                },
            );
        }
        Screen::AuscertQids => {
            let id = app
                .auscert_bulletin
                .as_ref()
                .map(|b| b.bulletin_id.clone())
                .unwrap_or_default();
            let title = app
                .auscert_bulletin
                .as_ref()
                .map(|b| b.title.clone())
                .unwrap_or_default();
            c.field(3, "BULLETIN", &id);
            c.field(4, "TITLE", &title);
            c.text(5, "", t.base);
            c.text(6, "ENTER shows hosts with an open detection.", t.base);
            let rows = app
                .auscert_qids
                .iter()
                .map(|r| {
                    vec![
                        r.qid.clone(),
                        severity_label(&r.severity),
                        r.title.clone(),
                        r.cve.clone(),
                    ]
                })
                .collect();
            let n = app.auscert_qids.len();
            app.page_rows = draw_table(
                &mut c,
                h,
                Table {
                    title: format!("MATCHING QIDS ({n})"),
                    headers: &["QID", "SEVERITY", "TITLE", "CVE"],
                    fixed: vec![12, 14, 28],
                    rows,
                    sel: if n == 0 {
                        None
                    } else {
                        Some(app.auscert_qid_sel)
                    },
                },
            );
        }
        Screen::AuscertHosts => {
            let qid = app.auscert_qid.clone().unwrap_or_default();
            c.field(3, "QID", &qid);
            c.text(
                4,
                "Status New, Active or Re-Opened. Fixed is excluded.",
                t.base,
            );
            c.text(5, "", t.base);
            c.text(6, "", t.base);
            let rows = app
                .auscert_hosts
                .iter()
                .map(|hst| {
                    let status = hst
                        .detections
                        .iter()
                        .find(|d| d.qid == qid)
                        .map(|d| d.status.clone())
                        .unwrap_or_default();
                    vec![
                        hst.ip.clone(),
                        crate::hosts::name_of(hst).to_string(),
                        hst.os.clone(),
                        status,
                    ]
                })
                .collect();
            let n = app.auscert_hosts.len();
            app.page_rows = draw_table(
                &mut c,
                h,
                Table {
                    title: format!("AFFECTED HOSTS ({n})"),
                    headers: &["IP", "HOSTNAME", "OS", "STATUS"],
                    fixed: vec![18, 24, 18],
                    rows,
                    sel: if n == 0 {
                        None
                    } else {
                        Some(app.auscert_host_sel)
                    },
                },
            );
        }
    }

    // Status line and key bar.
    let status_style = match app.status_kind {
        StatusKind::Info => t.value,
        StatusKind::Loading => t.loading,
        StatusKind::Error => t.error,
    };
    let status = match app.status_kind {
        StatusKind::Loading => format!("LOADING: {}  (ESC cancels)", app.status),
        StatusKind::Error => format!("ERROR: {}", app.status),
        StatusKind::Info => app.status.clone(),
    };
    let status = match app.note() {
        Some(note) if app.status_kind != StatusKind::Loading => format!("{status}  {note}"),
        _ => status,
    };
    c.text(h - 3, &status, status_style);
    c.sides(h - 2);
    let mut x = 2;
    for (k, label) in key_bar(app.screen, app.choosing_export) {
        x = put(c.buf, x, h - 2, k, t.key, w - 1 - x);
        x = put(c.buf, x, h - 2, &format!(" {label}   "), t.base, w - 1 - x);
    }
    c.hline(h - 1, "╚", "═", "╝", &[]);
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::gui::state::Loaded;
    use crate::hosts::{self, Parsed as HParsed};
    use crate::kb::{self, Parsed};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    const KB: &str = include_str!("../testdata/kb_vuln_list_synthetic.xml");
    const HOSTS: &str = include_str!("../testdata/hosts_gui_synthetic.xml");

    /// An App showing QID 900001 with hosts from the synthetic fixtures.
    pub fn fixture_app() -> App {
        let Ok(Parsed::Vulns(v)) = kb::parse(KB) else {
            panic!()
        };
        let Ok(HParsed::Page { hosts, .. }) = hosts::parse(HOSTS) else {
            panic!()
        };
        let mut a = App::new();
        // Drive through the public state machine, as the run loop does.
        for ch in "900001".chars() {
            a.on_key(ratatui::crossterm::event::KeyEvent::from(
                ratatui::crossterm::event::KeyCode::Char(ch),
            ));
        }
        let crate::gui::state::Action::Fetch { id, .. } = a.on_key(
            ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Enter),
        ) else {
            panic!()
        };
        a.on_loaded(
            id,
            Ok(Loaded::Qid {
                vuln: Box::new(v[0].clone()),
                hosts,
                truncated: None,
            }),
        );
        a
    }

    pub fn render_to(app: &mut App, w: u16, h: u16, t: Theme) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, app, t, false)).unwrap();
        term.backend().buffer().clone()
    }

    pub fn row_text(b: &Buffer, y: u16) -> String {
        (0..b.area.width)
            .map(|x| b[(x, y)].symbol().to_string())
            .collect()
    }

    fn all_text(b: &Buffer) -> String {
        (0..b.area.height)
            .map(|y| row_text(b, y))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn detail_screen_layout() {
        let mut app = fixture_app();
        app.sel = 1;
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(row_text(&b, 0).starts_with("╔═"));
        let title = row_text(&b, 1);
        assert!(
            title.contains(&format!("QUALYS-CLI {}", short_version())),
            "{title}"
        );
        assert!(title.trim_end().ends_with("QID LOOKUP ║"), "{title}");
        assert!(text.contains("QID      : 900001"));
        assert!(text.contains("TITLE    : Synthetic Example Remote Code Execution"));
        assert!(text.contains("4/5 Critical"));
        assert!(text.contains("CVE-2099-0001  CVE-2099-0002"));
        assert!(text.contains("AFFECTED HOSTS (3 of 3)"));
        let header = row_text(&b, 10);
        for col in ["IP", "HOSTNAME", "OS", "LAST DETECTED"] {
            assert!(header.contains(col), "{header}");
        }
        assert!(row_text(&b, 12).contains("192.0.2.10"));
        assert!(row_text(&b, 12).contains("2026-01-02 00:00"));
        // Selected row: marker, highlight colours across the row.
        let sel = row_text(&b, 13);
        assert!(sel.starts_with("║►192.0.2.11"), "{sel}");
        assert_eq!(b[(5, 13)].bg, Color::Yellow);
        assert_eq!(b[(5, 13)].fg, Color::Black);
        assert_eq!(b[(40, 13)].bg, Color::Yellow);
        assert_eq!(b[(5, 12)].bg, Color::Blue);
        assert_eq!(b[(5, 12)].fg, Color::Cyan);
        assert_eq!(b[(0, 0)].fg, Color::White);
        let keys = row_text(&b, 22);
        assert!(keys.contains("UP/DOWN Move"), "{keys}");
        assert!(keys.contains("ENTER Host detail"));
        assert!(keys.contains("E Export"));
        assert!(keys.contains("Q Quit"));
        assert!(row_text(&b, 23).starts_with("╚═"));
        // Every row has the frame on both sides.
        for y in 0..24 {
            let r: Vec<char> = row_text(&b, y).chars().collect();
            assert!("╔║╠╟╚".contains(r[0]), "row {y}");
            assert!("╗║╣╢╝".contains(r[79]), "row {y}");
        }
    }

    #[test]
    fn no_color_keeps_layout() {
        let mut app = fixture_app();
        let colour = all_text(&render_to(&mut app, 80, 24, Theme::color()));
        let b = render_to(&mut app, 80, 24, Theme::from_env(Some("1".into())));
        assert_eq!(all_text(&b), colour);
        assert_eq!(b[(5, 12)].bg, Color::Reset);
        assert!(b[(5, 12)].modifier.contains(Modifier::REVERSED));
        assert!(matches!(
            Theme::from_env(Some(String::new())).base.bg,
            Some(Color::Blue)
        ));
    }

    #[test]
    fn too_small_terminal_message() {
        let mut app = fixture_app();
        let b = render_to(&mut app, 60, 20, Theme::color());
        assert!(row_text(&b, 0).contains("need at least 80x24, now 60x20"));
        let b = render_to(&mut app, 10, 1, Theme::color());
        assert_eq!(row_text(&b, 0), "Terminal t");
    }

    #[test]
    fn larger_terminal_and_scrolling() {
        let mut app = fixture_app();
        let b = render_to(&mut app, 120, 40, Theme::color());
        assert!(row_text(&b, 1).trim_end().ends_with("QID LOOKUP ║"));
        assert_eq!(app.page_rows, 40 - 5 - 12 + 1);
        // 80x24 shows 8 rows; select beyond and the row stays visible.
        let many: Vec<Host> = (1..=20)
            .map(|i| Host {
                ip: format!("192.0.2.{i}"),
                ..Default::default()
            })
            .collect();
        app.hosts = many;
        app.sel = 15;
        let b = render_to(&mut app, 80, 24, Theme::color());
        assert_eq!(app.page_rows, 8);
        assert!(row_text(&b, 19).starts_with("║►192.0.2.16 "));
        assert!(all_text(&b).contains("AFFECTED HOSTS (20 of 20)"));
    }

    #[test]
    fn runbook_screen_at_80x24() {
        use crate::gui::runbook::Setup;
        use crate::gui::state::Action;
        use ratatui::crossterm::event::{KeyCode, KeyEvent};
        let mut app = App::new();
        let b = render_to(&mut app, 80, 24, Theme::color());
        assert!(
            row_text(&b, 22).contains("F2 Runbook"),
            "{}",
            row_text(&b, 22)
        );
        assert!(
            row_text(&b, 22).contains("F3 AusCert"),
            "{}",
            row_text(&b, 22)
        );
        assert_eq!(
            app.on_key(KeyEvent::from(KeyCode::F(3))),
            Action::OpenAuscert
        );
        assert_eq!(
            app.on_key(KeyEvent::from(KeyCode::F(2))),
            Action::OpenRunbook
        );
        app.open_runbook(Setup {
            sites: vec![crate::runbook::conf::Site {
                tag: "SITE-A".into(),
                owner: None,
                team: None,
            }],
            rules_dir: "/home/user/.config/qualys/runbook".into(),
            defaults_used: vec!["rules.csv".into()],
            out_dir: "reports".into(),
            problem: None,
        });
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(row_text(&b, 1).contains("RUNBOOK"));
        assert!(text.contains("Build for : < One site >"), "{text}");
        assert!(text.contains("Site      : < SITE-A >"), "{text}");
        assert!(text.contains("Severity  : < 3-5 >"), "{text}");
        assert!(
            text.contains(
                "WARNING   : built-in examples for rules.csv; review them (--init-rules)"
            ),
            "{text}"
        );
        assert!(row_text(&b, 20).starts_with("╠"), "{text}");
        assert!(row_text(&b, 22).contains("ENTER Build"));
        let Action::Runbook(job) = app.on_key(KeyEvent::from(KeyCode::Enter)) else {
            panic!()
        };
        assert_eq!(job.selections.len(), 1);
        for i in 0..30 {
            app.runbook_progress(&format!("line {i}"));
        }
        app.runbook_progress("Wrote reports/RUNBOOK-SITE-A-001-20261201.xlsx");
        app.runbook_done(Ok(vec!["SITE-A: 20 host-actions".into()]));
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(text.contains("SITE-A: 20 host-actions"), "{text}");
        assert!(
            text.contains("Finished: reports/RUNBOOK-SITE-A-001-20261201.xlsx"),
            "{text}"
        );
        assert!(!text.contains("line 0 "), "older lines scroll off");
        // ESC returns to search; F2 brings back the same form.
        app.on_key(KeyEvent::from(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Search);
        let b = render_to(&mut app, 80, 24, Theme::color());
        assert!(all_text(&b).contains("SEARCH"));
    }

    #[test]
    fn tall_search_screen_draws_the_banner() {
        let mut app = App::new();
        let mut term = Terminal::new(TestBackend::new(80, 42)).unwrap();
        term.draw(|f| draw(f, &mut app, Theme::color(), true))
            .unwrap();
        let b = term.backend().buffer().clone();
        assert_eq!(b[(1, 3)].symbol(), "▀");
        assert!(row_text(&b, 18).contains("SEARCH"), "{}", row_text(&b, 18));
        assert!(row_text(&b, 19).contains("TAG"), "{}", row_text(&b, 19));
    }

    #[test]
    fn search_pick_and_host_screens() {
        let mut app = App::new();
        for ch in "cve-2099".chars() {
            app.on_key(ratatui::crossterm::event::KeyEvent::from(
                ratatui::crossterm::event::KeyCode::Char(ch),
            ));
        }
        let b = render_to(&mut app, 80, 24, Theme::color());
        assert!(all_text(&b).contains("SEARCH   : CVE-2099█"));
        assert!(row_text(&b, 22).contains("ENTER Search"));

        let mut app = fixture_app();
        app.screen = Screen::HostDetail;
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(text.contains("HOST DETAIL"));
        assert!(text.contains("IP       : 192.0.2.10    HOST ID: 1001"));
        assert!(text.contains("HOSTNAME : host-a.example.invalid"));
        assert!(row_text(&b, 12).contains("Active"));
        assert!(row_text(&b, 12).contains("2025-12-01 00:00"));
        assert!(row_text(&b, 22).contains("ESC Back"));

        let Ok(Parsed::Vulns(v)) = kb::parse(KB) else {
            panic!()
        };
        let mut app = App::new();
        app.screen = Screen::Pick;
        app.cve = Some("CVE-2099-0001".into());
        app.picks = v;
        app.pick_sel = 1;
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(text.contains("CVE LOOKUP"));
        assert!(text.contains("MATCHING QIDS (2 of 2)"));
        assert!(row_text(&b, 13).starts_with("║►900002"));
        assert!(row_text(&b, 12).contains("4/5 Critical"));
    }

    #[test]
    fn status_line_kinds_and_control_chars() {
        let mut app = fixture_app();
        app.error("HTTP 401: authentication failed");
        let b = render_to(&mut app, 80, 24, Theme::color());
        assert!(row_text(&b, 21).contains("ERROR: HTTP 401"));
        assert_eq!(b[(3, 21)].fg, Color::LightRed);
        app.hosts[0].os = "evil\x1b[2Jos".into();
        let b = render_to(&mut app, 80, 24, Theme::color());
        assert!(!all_text(&b).contains('\x1b'));
    }

    #[test]
    fn labels_and_times() {
        assert_eq!(severity_label("4"), "4/5 Critical");
        assert_eq!(severity_label("5"), "5/5 Urgent");
        assert_eq!(severity_label("1"), "1/5 Minimal");
        assert_eq!(severity_label("2"), "2/5 Medium");
        assert_eq!(severity_label("3"), "3/5 Serious");
        assert_eq!(severity_label(""), "unknown");
        assert_eq!(short_time("2026-10-30T22:14:05Z"), "2026-10-30 22:14");
        assert_eq!(short_time("n/a"), "n/a");
        assert_eq!(severity_bar("4"), "■■■■□");
        assert_eq!(fit("host-a.example.invalid", 18), "host-a.example.in~");
        assert_eq!(fit("short", 18), "short");
        let v = env!("CARGO_PKG_VERSION");
        let mut parts = v.split('.');
        let expect = format!("v{}.{}", parts.next().unwrap(), parts.next().unwrap());
        assert_eq!(short_version(), expect);
        assert_eq!(short_version(), "v1.4");
    }

    #[test]
    fn findings_screen_is_host_qid_title_without_a_reboot_control() {
        let mut app = App::new();
        app.screen = Screen::Findings;
        app.findings_view = true;
        app.findings_host = Some("192.0.2.10".into());
        app.findings_tags = vec!["SITE-B".into()];
        app.findings_match = "any".into();
        app.finding_rows = vec![crate::findings::FlatRow {
            host_name: "host-a.example.invalid".into(),
            host_ip: "192.0.2.10".into(),
            host_id: "1001".into(),
            finding: crate::findings::Finding {
                qid: "900001".into(),
                title: "Synthetic Example Remote Code Execution".into(),
                description: "Synthetic diagnosis text.".into(),
                severity: "4".into(),
                status: "Active".into(),
                cves: vec![crate::kb::Cve {
                    id: "CVE-2099-0001".into(),
                    url: String::new(),
                }],
                solution: "Synthetic solution text.".into(),
            },
        }];
        app.sel = 0;
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(text.contains("FINDINGS"), "{text}");
        assert!(text.contains("OPEN PATCHABLE FINDINGS (1)"));
        assert!(text.contains("HOST"));
        assert!(text.contains("900001"));
        assert!(
            text.contains("Synthetic Example Remote Code Execution")
                || text.contains("Synthetic Example")
        );
        assert!(!text.to_ascii_lowercase().contains("no-reboot"));
        assert!(!text.contains("REBOOT"));
        app.screen = Screen::FindingDetail;
        let b = render_to(&mut app, 80, 24, Theme::color());
        let text = all_text(&b);
        assert!(text.contains("FINDING"));
        assert!(text.contains("900001"));
        assert!(text.contains("SOLUTION"));
        assert!(text.contains("Synthetic solution"));
        assert!(text.contains("CVE-2099-0001"));
        assert!(text.contains("DESCRIPTION"));
        assert!(!text.to_ascii_lowercase().contains("no-reboot"));
    }
}
