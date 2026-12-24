//! Pure UI state for `qualys gui`. Key events go in, state comes out, and
//! any work for the outside world (a network request, a CSV export, quit)
//! is returned as an [`Action`]. No terminal or network access here, so the
//! whole state machine is unit tested without a terminal.

use crate::auscert::ListedBulletin;
use crate::gui::auscert::{bulletin_matches, unmatched_note, BulletinLookup, QidRow};
use crate::hosts::Host;
use crate::kb::Vuln;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Longest search input. A findings search is a host plus an optional tag list.
pub const MAX_INPUT: usize = 128;

/// A validated search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Qid(u64),
    /// Normalised to upper case, for example CVE-2024-12345.
    Cve(String),
    /// A QID, limited to hosts carrying this asset tag (TAG field).
    QidInTag {
        qid: u64,
        tag: String,
    },
    /// A CVE id, limited to hosts carrying this asset tag (TAG field).
    CveInTag {
        cve: String,
        tag: String,
    },
    /// Asset tag names. `match_mode` is `any` or `all`.
    Tags {
        names: Vec<String>,
        match_mode: String,
    },
    /// Open findings for a host, a tag, or both. The GUI defaults to
    /// severity 3 to 5 and does not apply the patchable filter.
    /// `match_mode` is `any` or `all` when `tags` is non-empty.
    Findings {
        host: Option<String>,
        tags: Vec<String>,
        match_mode: String,
        /// Highest first. Empty means every severity (CLI-style); the GUI
        /// always fills this with [`crate::findings::GUI_DEFAULT_SEV`].
        severities: Vec<u8>,
        patchable: bool,
    },
}

fn gui_findings(host: Option<String>, tags: Vec<String>, match_mode: String) -> Query {
    Query::Findings {
        host,
        tags,
        match_mode,
        severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
        patchable: false,
    }
}

/// Parse search input: digits are a QID, CVE-YYYY-NNNN (4 or more digits
/// in the last part, any case) is a CVE id, `tag:Name` or
/// `tag:all:Name,Other` is an asset-tag search, an IP or hostname (or
/// `findings:`) lists open findings severity 3 to 5. Anything else is an
/// error.
pub fn parse_query(input: &str) -> Result<Query, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("type a QID, CVE id, IP, hostname, tag:Name, or findings:host".into());
    }
    if let Some(rest) = strip_prefix_ignore_case(s, "findings:") {
        return parse_findings(rest);
    }
    if let Some(rest) = strip_prefix_ignore_case(s, "tag:") {
        let (mode, names_src) = if let Some(r) = strip_prefix_ignore_case(rest, "all:") {
            ("all", r)
        } else if let Some(r) = strip_prefix_ignore_case(rest, "any:") {
            ("any", r)
        } else {
            ("any", rest)
        };
        let names = crate::hosts::parse_tag_names(&[names_src.to_string()])
            .map_err(|e| format!("invalid tag search '{s}': {e}"))?;
        return Ok(Query::Tags {
            names,
            match_mode: mode.into(),
        });
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let n: u64 = s
            .parse()
            .map_err(|_| format!("invalid QID '{s}': number too large"))?;
        if n == 0 {
            return Err("invalid QID '0': QIDs start at 1".into());
        }
        return Ok(Query::Qid(n));
    }
    if let Ok(cve) = crate::kb::parse_cve(s) {
        return Ok(Query::Cve(cve));
    }
    // A failed CVE-shaped string must not fall through as a hostname.
    if s.to_ascii_uppercase().starts_with("CVE") {
        return Err(format!(
            "invalid search '{s}': use a QID, CVE id, IP, hostname, tag:Name, or findings:host"
        ));
    }
    if crate::findings::parse_host(s).is_ok() {
        return Ok(gui_findings(Some(s.to_string()), Vec::new(), "any".into()));
    }
    Err(format!(
        "invalid search '{s}': use a QID, CVE id, IP, hostname, tag:Name, or findings:host"
    ))
}

/// `findings:` body: one host, `tag:Name` / `tag:all:A,B`, or both.
fn parse_findings(rest: &str) -> Result<Query, String> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Err(
            "findings: needs a host, tag:Name, or both (findings:192.0.2.10 or findings:tag:SITE-B)"
                .into(),
        );
    }
    let mut host: Option<String> = None;
    let mut tags: Option<(String, Vec<String>)> = None;
    for part in rest.split_whitespace() {
        if let Some(tag_rest) = strip_prefix_ignore_case(part, "tag:") {
            if tags.is_some() {
                return Err("only one tag: list in a findings search".into());
            }
            let (mode, names_src) = if let Some(r) = strip_prefix_ignore_case(tag_rest, "all:") {
                ("all", r)
            } else if let Some(r) = strip_prefix_ignore_case(tag_rest, "any:") {
                ("any", r)
            } else {
                ("any", tag_rest)
            };
            let names = crate::hosts::parse_tag_names(&[names_src.to_string()])
                .map_err(|e| format!("invalid findings tag: {e}"))?;
            tags = Some((mode.to_string(), names));
        } else if host.is_some() {
            return Err(format!(
                "invalid findings search '{rest}': one host, then an optional tag:Name"
            ));
        } else {
            crate::findings::parse_host(part)?;
            host = Some(part.to_string());
        }
    }
    if host.is_none() && tags.is_none() {
        return Err(
            "findings: needs a host, tag:Name, or both (findings:192.0.2.10 or findings:tag:SITE-B)"
                .into(),
        );
    }
    let (match_mode, names) = tags.unwrap_or_else(|| ("any".into(), Vec::new()));
    Ok(gui_findings(host, names, match_mode))
}

fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn is_ip_like(input: &str) -> bool {
    !input.is_empty()
        && input
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || ch == '.' || ch == ':')
        && input.chars().any(|ch| ch == '.' || ch == ':')
}

fn is_hostname_like(input: &str) -> bool {
    !input.is_empty()
        && input
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic())
        && input
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_')
}

fn cve_prefix_continues(input: &str, c: char) -> bool {
    let up = format!("{}{}", input.to_ascii_uppercase(), c.to_ascii_uppercase());
    "CVE-".starts_with(&up)
        || (input.to_ascii_uppercase().starts_with("CVE-") && (c.is_ascii_digit() || c == '-'))
}

/// Note shown when the TAG field is filled for a search it does not apply to.
pub const TAG_IGNORED: &str =
    "Note: a tag only applies to QID or CVE searches; the TAG field was ignored";

/// Parse the TAG field: empty is no tag, otherwise one asset tag name.
pub fn parse_tag_field(input: &str) -> Result<Option<String>, String> {
    let s = input.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let names = crate::hosts::parse_tag_names(&[s.to_string()])
        .map_err(|e| format!("invalid TAG '{s}': {e}"))?;
    if names.len() != 1 {
        return Err(format!("invalid TAG '{s}': enter one tag name"));
    }
    Ok(names.into_iter().next())
}

/// Apply the TAG field to a parsed search. The tag limits QID and CVE
/// searches; for any other search it is ignored and the note is set.
pub fn with_tag(query: Query, tag: Option<String>) -> (Query, Option<&'static str>) {
    let Some(tag) = tag else {
        return (query, None);
    };
    match query {
        Query::Qid(qid) => (Query::QidInTag { qid, tag }, None),
        Query::Cve(cve) => (Query::CveInTag { cve, tag }, None),
        other => (other, Some(TAG_IGNORED)),
    }
}

/// Character to append to the search box, or none when the key is not
/// part of a QID, CVE id, IP, hostname, or `tag:` / `findings:` search.
/// Tag names keep their case.
pub fn search_char(input: &str, c: char) -> Option<char> {
    let low = input.to_ascii_lowercase();
    if low.starts_with("findings:") {
        return (c.is_ascii_alphanumeric() || " ,._+-/():".contains(c)).then_some(c);
    }
    if low.starts_with("tag:") {
        return (c.is_ascii_alphanumeric() || " ,._+-/()".contains(c)).then_some(c);
    }
    if matches!(low.as_str(), "tag" | "findings") && c == ':' {
        return Some(':');
    }
    let next = format!("{low}{}", c.to_ascii_lowercase());
    if !c.is_ascii_digit() && "findings".starts_with(&next) {
        return Some(c.to_ascii_uppercase());
    }
    if !c.is_ascii_digit() && "tag".starts_with(&next) {
        return Some(c.to_ascii_uppercase());
    }
    if cve_prefix_continues(input, c) {
        return Some(c.to_ascii_uppercase());
    }
    // Once the user has started a CVE id, do not accept hostname characters.
    if input.to_ascii_uppercase().starts_with("CVE") {
        return None;
    }
    if input.bytes().all(|b| b.is_ascii_digit()) {
        if c.is_ascii_digit() {
            return Some(c);
        }
        if c == '.' || c == ':' {
            return Some(c);
        }
    }
    if is_ip_like(input) && (c.is_ascii_hexdigit() || c == '.' || c == ':') {
        return Some(c);
    }
    if ((input.is_empty() && c.is_ascii_alphabetic()) || is_hostname_like(input))
        && (c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Some(c);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Search,
    Pick,
    Detail,
    HostDetail,
    Findings,
    FindingDetail,
    Runbook,
    AuscertList,
    AuscertQids,
    AuscertHosts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Loading,
    Error,
}

/// Work the run loop must do for the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    /// Start a request; `id` tags the reply so stale replies are ignored.
    Fetch {
        id: u64,
        query: Query,
    },
    /// CSV file, same columns as before.
    ExportCsv,
    /// JSON file of those columns.
    ExportJson,
    /// F2: read sites.toml and the rules folder, then call open_runbook.
    OpenRunbook,
    /// Build the runbook workbooks on a background thread.
    Runbook(Box<crate::runbook::Job>),
    /// Text for an OSC 52 copy. The host table copies the selected IP.
    /// Host detail copies every IP, one per line.
    Copy(String),
    /// F3: read the local bulletin store, then call open_auscert.
    OpenAuscert,
    /// Look up one bulletin's CVEs in the Knowledge Base.
    AuscertKb {
        id: u64,
        bulletin_id: String,
        cves: Vec<String>,
        refresh: bool,
    },
    /// Hosts with an open detection for one QID.
    AuscertHosts {
        id: u64,
        qid: u64,
        refresh: bool,
    },
}

/// Result of a background AusCert lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuscertLoaded {
    Qids(BulletinLookup),
    Hosts {
        qid: String,
        hosts: Vec<Host>,
        truncated: Option<String>,
        from_cache: bool,
    },
}

/// Result of a background request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// QIDs matching a CVE (details=Basic).
    Cve { cve: String, vulns: Vec<Vuln> },
    /// Full KB entry for a QID and the hosts with a detection for it.
    Qid {
        vuln: Box<Vuln>,
        hosts: Vec<Host>,
        truncated: Option<String>,
    },
    /// Hosts that carry the asset tags. No single QID.
    Tags {
        names: Vec<String>,
        match_mode: String,
        hosts: Vec<Host>,
        truncated: Option<String>,
    },
    /// Open findings, one row per host and QID.
    Findings {
        host: Option<String>,
        tags: Vec<String>,
        match_mode: String,
        rows: Vec<crate::findings::FlatRow>,
        truncated: Option<String>,
        note: Option<String>,
        patchable: bool,
    },
}

#[derive(Debug, Clone)]
pub struct App {
    pub screen: Screen,
    pub input: String,
    /// Optional TAG field under SEARCH: limits QID and CVE searches.
    pub tag_input: String,
    /// True while the TAG field has the keyboard focus.
    pub tag_focus: bool,
    /// Asset tag limiting the current QID or CVE lookup (TAG field).
    pub limit_tag: Option<String>,
    /// One-line note for the current search, for example an ignored TAG.
    pub note: Option<String>,
    pub status: String,
    pub status_kind: StatusKind,
    /// Id of the request in flight, if any.
    pub pending: Option<u64>,
    next_id: u64,
    pub cve: Option<String>,
    pub picks: Vec<Vuln>,
    pub pick_sel: usize,
    pub vuln: Option<Vuln>,
    pub hosts: Vec<Host>,
    pub truncated: Option<String>,
    pub sel: usize,
    /// Asset tags for a tag search. Empty during a QID or CVE lookup.
    pub tags: Vec<String>,
    /// `any` or `all` when `tags` is non-empty.
    pub tag_match: String,
    /// Open findings list. `findings_view` stays set so ESC from a new
    /// search returns here, including when the list is empty.
    pub findings_view: bool,
    pub finding_rows: Vec<crate::findings::FlatRow>,
    pub findings_host: Option<String>,
    pub findings_tags: Vec<String>,
    pub findings_match: String,
    pub findings_patchable: bool,
    /// Rows visible in the current list, set by the renderer (PageUp/Down).
    pub page_rows: usize,
    /// E was pressed; the next key picks CSV or JSON.
    pub choosing_export: bool,
    /// Runbook screen form, kept so ESC and F2 return to the same values.
    pub runbook: Option<crate::gui::runbook::Form>,
    /// Bulletins loaded from the local store, newest first.
    pub auscert_all: Vec<ListedBulletin>,
    /// Filter typed on the AusCert list.
    pub auscert_filter: String,
    /// Indexes into `auscert_all` that match the filter.
    pub auscert_view: Vec<usize>,
    pub auscert_sel: usize,
    pub auscert_bulletin: Option<ListedBulletin>,
    pub auscert_qids: Vec<QidRow>,
    pub auscert_qid_sel: usize,
    pub auscert_unmatched: Vec<String>,
    pub auscert_qid: Option<String>,
    pub auscert_hosts: Vec<Host>,
    pub auscert_host_sel: usize,
    /// Set when Esc cancels an AusCert lookup.
    pub auscert_cancel: Arc<AtomicBool>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

pub const RUNBOOK_HINT: &str =
    "UP/DOWN field, LEFT/RIGHT or SPACE change, type in text fields, ENTER builds";

pub const SEARCH_HINT: &str =
    "QID, CVE, IP, hostname, tag:Name, findings:host. TAB: TAG. ENTER: search";

impl App {
    pub fn new() -> Self {
        App {
            screen: Screen::Search,
            input: String::new(),
            tag_input: String::new(),
            tag_focus: false,
            limit_tag: None,
            note: None,
            status: SEARCH_HINT.into(),
            status_kind: StatusKind::Info,
            pending: None,
            next_id: 0,
            cve: None,
            picks: Vec::new(),
            pick_sel: 0,
            vuln: None,
            hosts: Vec::new(),
            truncated: None,
            sel: 0,
            tags: Vec::new(),
            tag_match: String::new(),
            findings_view: false,
            finding_rows: Vec::new(),
            findings_host: None,
            findings_tags: Vec::new(),
            findings_match: String::new(),
            findings_patchable: false,
            page_rows: 8,
            choosing_export: false,
            runbook: None,
            auscert_all: Vec::new(),
            auscert_filter: String::new(),
            auscert_view: Vec::new(),
            auscert_sel: 0,
            auscert_bulletin: None,
            auscert_qids: Vec::new(),
            auscert_qid_sel: 0,
            auscert_unmatched: Vec::new(),
            auscert_qid: None,
            auscert_hosts: Vec::new(),
            auscert_host_sel: 0,
            auscert_cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn loading(&self) -> bool {
        self.pending.is_some()
    }

    pub fn copied(&mut self, n: usize) {
        self.info(format!("Copied {n} IP(s)"));
    }

    pub(crate) fn info(&mut self, m: impl Into<String>) {
        self.status = m.into();
        self.status_kind = StatusKind::Info;
    }

    pub fn error(&mut self, m: impl Into<String>) {
        self.status = m.into();
        self.status_kind = StatusKind::Error;
    }

    /// The note for this search, if any, shown as one extra status line.
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    fn fetch(&mut self, query: Query) -> Action {
        self.next_id += 1;
        let id = self.next_id;
        self.pending = Some(id);
        let what = match &query {
            Query::Qid(q) => format!("Loading QID {q} and affected hosts..."),
            Query::Cve(c) => format!("Looking up {c} in the Knowledge Base..."),
            Query::QidInTag { qid, tag } => {
                format!("Loading QID {qid} and affected hosts tagged {tag}...")
            }
            Query::CveInTag { cve, tag } => {
                format!("Looking up {cve} in the Knowledge Base (tag {tag})...")
            }
            Query::Tags { names, match_mode } => {
                format!(
                    "Loading hosts tagged {} ({match_mode})...",
                    names.join(", ")
                )
            }
            Query::Findings {
                host,
                tags,
                severities,
                patchable,
                ..
            } => {
                let kind = if *patchable {
                    "open patchable findings"
                } else {
                    "open findings"
                };
                let sev = if severities.is_empty() {
                    String::new()
                } else {
                    let list = severities
                        .iter()
                        .rev()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    format!(" (severity {list})")
                };
                match (host, tags.is_empty()) {
                    (Some(h), true) => format!("Loading {kind} for {h}{sev}..."),
                    (None, false) => {
                        format!("Loading {kind} for tag {}{sev}...", tags.join(", "))
                    }
                    (Some(h), false) => {
                        format!("Loading {kind} for {h} (tag {}){sev}...", tags.join(", "))
                    }
                    (None, true) => format!("Loading {kind}{sev}..."),
                }
            }
        };
        self.status = what;
        self.status_kind = StatusKind::Loading;
        Action::Fetch { id, query }
    }

    fn new_search(&mut self) {
        self.screen = Screen::Search;
        self.input.clear();
        self.tag_input.clear();
        self.tag_focus = false;
        self.pending = None;
        self.info(SEARCH_HINT);
    }

    /// Handle one key event. Q (and Ctrl+C) always quit.
    pub fn on_key(&mut self, k: KeyEvent) -> Action {
        if k.kind == KeyEventKind::Release {
            return Action::None;
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) {
            return match k.code {
                KeyCode::Char('c') | KeyCode::Char('C') => Action::Quit,
                _ => Action::None,
            };
        }
        if self.screen == Screen::Runbook {
            // Text fields on this screen accept Q, so it handles Q itself.
            return self.key_runbook(k.code);
        }
        if matches!(
            self.screen,
            Screen::AuscertList | Screen::AuscertQids | Screen::AuscertHosts
        ) {
            // The list search box accepts Q, so that screen handles Q itself.
            return self.key_auscert(k.code);
        }
        if let KeyCode::Char('q') | KeyCode::Char('Q') = k.code {
            return Action::Quit;
        }
        if self.choosing_export {
            return self.key_export_choice(k.code);
        }
        match self.screen {
            Screen::Search => self.key_search(k.code),
            Screen::Pick => self.key_pick(k.code),
            Screen::Detail => self.key_detail(k.code),
            Screen::HostDetail => self.key_host(k.code),
            Screen::Findings => self.key_findings(k.code),
            Screen::FindingDetail => self.key_finding(k.code),
            Screen::Runbook => Action::None,
            Screen::AuscertList | Screen::AuscertQids | Screen::AuscertHosts => Action::None,
        }
    }

    /// Show the Runbook screen. Keeps earlier form values; refreshes the
    /// sites and rules folder read by the run loop.
    pub fn open_runbook(&mut self, setup: crate::gui::runbook::Setup) {
        let problem = setup.problem.clone();
        match &mut self.runbook {
            Some(f) if !f.running => {
                if f.site_sel >= setup.sites.len() {
                    f.site_sel = 0;
                }
                f.setup = setup;
            }
            Some(_) => {}
            None => self.runbook = Some(crate::gui::runbook::Form::new(setup)),
        }
        self.screen = Screen::Runbook;
        match problem {
            Some(p) => self.error(p),
            None => self.info(RUNBOOK_HINT),
        }
    }

    fn key_runbook(&mut self, code: KeyCode) -> Action {
        use crate::gui::runbook::FormAction;
        let Some(f) = self.runbook.as_mut() else {
            self.new_search();
            return Action::None;
        };
        match f.on_key(code) {
            FormAction::None => Action::None,
            FormAction::Quit => Action::Quit,
            FormAction::Back => {
                self.new_search();
                Action::None
            }
            FormAction::Invalid(e) => {
                self.error(e);
                Action::None
            }
            FormAction::Run(job) => {
                self.status = "Building the runbook...".into();
                self.status_kind = StatusKind::Loading;
                Action::Runbook(job)
            }
        }
    }

    /// Show the AusCert bulletin list from the local store.
    pub fn open_auscert(&mut self, loaded: Result<Vec<ListedBulletin>, String>) {
        self.pending = None;
        self.auscert_cancel.store(false, Ordering::Relaxed);
        self.auscert_filter.clear();
        self.auscert_sel = 0;
        self.auscert_bulletin = None;
        self.auscert_qids.clear();
        self.auscert_unmatched.clear();
        self.auscert_qid = None;
        self.auscert_hosts.clear();
        self.note = None;
        self.screen = Screen::AuscertList;
        match loaded {
            Ok(rows) => {
                self.auscert_all = rows;
                self.apply_auscert_filter();
                self.info(
                    "Type to filter by bulletin ID, title or CVE. ENTER looks up the bulletin",
                );
            }
            Err(e) => {
                self.auscert_all.clear();
                self.auscert_view.clear();
                self.error(e);
            }
        }
    }

    fn apply_auscert_filter(&mut self) {
        self.auscert_view = self
            .auscert_all
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                bulletin_matches(&b.bulletin_id, &b.title, &b.cve_names, &self.auscert_filter)
            })
            .map(|(i, _)| i)
            .collect();
        if self.auscert_sel >= self.auscert_view.len() {
            self.auscert_sel = self.auscert_view.len().saturating_sub(1);
        }
    }

    pub fn auscert_visible(&self) -> Vec<&ListedBulletin> {
        self.auscert_view
            .iter()
            .filter_map(|i| self.auscert_all.get(*i))
            .collect()
    }

    fn cancel_auscert(&mut self) {
        self.auscert_cancel.store(true, Ordering::Relaxed);
        self.pending = None;
        self.info("Cancelled");
    }

    fn start_auscert(&mut self, action: Action) -> Action {
        self.next_id += 1;
        let id = self.next_id;
        self.pending = Some(id);
        self.auscert_cancel.store(false, Ordering::Relaxed);
        self.status_kind = StatusKind::Loading;
        match action {
            Action::AuscertKb {
                bulletin_id,
                cves,
                refresh,
                ..
            } => {
                self.auscert_qids.clear();
                self.auscert_unmatched.clear();
                self.auscert_hosts.clear();
                self.status = format!(
                    "Checking CVEs for {bulletin_id}: 0 of {} (0 cached, 0 looked up)",
                    cves.len()
                );
                Action::AuscertKb {
                    id,
                    bulletin_id,
                    cves,
                    refresh,
                }
            }
            Action::AuscertHosts { qid, refresh, .. } => {
                self.auscert_hosts.clear();
                self.status = format!("Loading hosts for QID {qid}...");
                Action::AuscertHosts { id, qid, refresh }
            }
            other => other,
        }
    }

    /// Progress from a running bulletin lookup. Ignored after cancel.
    pub fn auscert_progress(
        &mut self,
        id: u64,
        done: usize,
        total: usize,
        cached: usize,
        looked_up: usize,
    ) {
        if self.pending != Some(id) {
            return;
        }
        let bulletin = self
            .auscert_bulletin
            .as_ref()
            .map(|b| b.bulletin_id.as_str())
            .unwrap_or("bulletin");
        self.status = format!(
            "Checking CVEs for {bulletin}: {done} of {total} ({cached} cached, {looked_up} looked up)"
        );
        self.status_kind = StatusKind::Loading;
    }

    /// Apply a finished AusCert lookup. Stale or cancelled replies are ignored.
    pub fn on_auscert_loaded(&mut self, id: u64, result: Result<AuscertLoaded, String>) {
        if self.pending != Some(id) {
            return;
        }
        self.pending = None;
        match result {
            Err(e) if e == "Cancelled" => self.info("Cancelled"),
            Err(e) => self.error(e),
            Ok(AuscertLoaded::Qids(found)) => {
                self.auscert_qids = found.rows;
                self.auscert_unmatched = found.unmatched;
                self.auscert_qid_sel = 0;
                self.note = unmatched_note(&self.auscert_unmatched);
                self.screen = Screen::AuscertQids;
                let n = self.auscert_qids.len();
                if n == 0 {
                    self.info(format!(
                        "{}: no QID in the Knowledge Base",
                        found.bulletin_id
                    ));
                } else {
                    self.info(format!("{n} QID row(s) for {}", found.bulletin_id));
                }
                if let Some(note) = found.cache_note {
                    self.note = match self.note.take() {
                        Some(prev) => Some(format!("{prev}  {note}")),
                        None => Some(note),
                    };
                }
            }
            Ok(AuscertLoaded::Hosts {
                qid,
                hosts,
                truncated,
                from_cache,
            }) => {
                self.auscert_qid = Some(qid.clone());
                self.auscert_hosts = hosts;
                self.auscert_host_sel = 0;
                self.screen = Screen::AuscertHosts;
                match (truncated, self.auscert_hosts.len()) {
                    (Some(t), n) => self.info(format!("{n} hosts loaded, TRUNCATED: {t}")),
                    (None, 0) => {
                        self.info(format!("No hosts with an open detection for QID {qid}"))
                    }
                    (None, n) => self.info(format!("{n} hosts loaded")),
                }
                if from_cache {
                    self.note = Some("Hosts from cache".into());
                } else {
                    self.note = Some("Hosts looked up now".into());
                }
            }
        }
    }

    fn key_auscert(&mut self, code: KeyCode) -> Action {
        match self.screen {
            Screen::AuscertList => self.key_auscert_list(code),
            Screen::AuscertQids => self.key_auscert_qids(code),
            Screen::AuscertHosts => self.key_auscert_hosts(code),
            _ => Action::None,
        }
    }

    fn key_auscert_list(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Esc => {
                if self.loading() {
                    self.cancel_auscert();
                } else if !self.auscert_filter.is_empty() {
                    self.auscert_filter.clear();
                    self.auscert_sel = 0;
                    self.apply_auscert_filter();
                    self.info(
                        "Type to filter by bulletin ID, title or CVE. ENTER looks up the bulletin",
                    );
                } else {
                    self.new_search();
                }
                Action::None
            }
            KeyCode::Enter if !self.loading() => {
                let Some(b) = self
                    .auscert_view
                    .get(self.auscert_sel)
                    .and_then(|i| self.auscert_all.get(*i))
                    .cloned()
                else {
                    return Action::None;
                };
                if b.cve_names.is_empty() {
                    self.error(format!("{} has no CVE names", b.bulletin_id));
                    return Action::None;
                }
                self.auscert_bulletin = Some(b.clone());
                self.start_auscert(Action::AuscertKb {
                    id: 0,
                    bulletin_id: b.bulletin_id,
                    cves: b.cve_names,
                    refresh: false,
                })
            }
            KeyCode::Backspace if !self.loading() => {
                self.auscert_filter.pop();
                self.auscert_sel = 0;
                self.apply_auscert_filter();
                Action::None
            }
            KeyCode::Char(c) if !self.loading() => {
                if !c.is_control() && self.auscert_filter.len() < MAX_INPUT {
                    self.auscert_filter.push(c);
                    self.auscert_sel = 0;
                    self.apply_auscert_filter();
                }
                Action::None
            }
            c => {
                self.auscert_sel =
                    move_sel(self.auscert_sel, self.auscert_view.len(), self.page_rows, c);
                Action::None
            }
        }
    }

    fn key_auscert_qids(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Char('q') | KeyCode::Char('Q') => Action::Quit,
            KeyCode::Char('r') | KeyCode::Char('R') if !self.loading() => {
                let Some(b) = self.auscert_bulletin.clone() else {
                    return Action::None;
                };
                self.start_auscert(Action::AuscertKb {
                    id: 0,
                    bulletin_id: b.bulletin_id,
                    cves: b.cve_names,
                    refresh: true,
                })
            }
            KeyCode::Esc => {
                if self.loading() {
                    self.cancel_auscert();
                } else {
                    self.screen = Screen::AuscertList;
                    self.note = None;
                    self.info(
                        "Type to filter by bulletin ID, title or CVE. ENTER looks up the bulletin",
                    );
                }
                Action::None
            }
            KeyCode::Enter if !self.loading() => {
                let Some(row) = self.auscert_qids.get(self.auscert_qid_sel) else {
                    return Action::None;
                };
                match row.qid.parse::<u64>() {
                    Ok(qid) => self.start_auscert(Action::AuscertHosts {
                        id: 0,
                        qid,
                        refresh: false,
                    }),
                    Err(_) => {
                        self.error(format!("invalid QID in response: '{}'", row.qid));
                        Action::None
                    }
                }
            }
            c => {
                self.auscert_qid_sel = move_sel(
                    self.auscert_qid_sel,
                    self.auscert_qids.len(),
                    self.page_rows,
                    c,
                );
                Action::None
            }
        }
    }

    fn key_auscert_hosts(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Char('q') | KeyCode::Char('Q') => Action::Quit,
            KeyCode::Char('r') | KeyCode::Char('R') if !self.loading() => {
                let Some(qid) = self.auscert_qid.as_deref().and_then(|q| q.parse().ok()) else {
                    return Action::None;
                };
                self.start_auscert(Action::AuscertHosts {
                    id: 0,
                    qid,
                    refresh: true,
                })
            }
            KeyCode::Esc => {
                if self.loading() {
                    self.cancel_auscert();
                } else {
                    self.screen = Screen::AuscertQids;
                    self.note = None;
                    self.info("");
                }
                Action::None
            }
            c => {
                self.auscert_host_sel = move_sel(
                    self.auscert_host_sel,
                    self.auscert_hosts.len(),
                    self.page_rows,
                    c,
                );
                Action::None
            }
        }
    }

    /// A progress line from the background run.
    pub fn runbook_progress(&mut self, line: &str) {
        if let Some(f) = self.runbook.as_mut() {
            f.on_progress(line);
        }
    }

    /// The background run ended.
    pub fn runbook_done(&mut self, result: Result<Vec<String>, String>) {
        if let Some(f) = self.runbook.as_mut() {
            match f.on_done(result) {
                Ok(m) => self.info(m),
                Err(e) => self.error(e),
            }
        }
    }

    /// ENTER on the search screen: parse SEARCH, apply the TAG field.
    fn submit_search(&mut self) -> Action {
        if self.loading() {
            return Action::None;
        }
        let query = match parse_query(&self.input) {
            Ok(q) => q,
            Err(e) => {
                self.error(e);
                return Action::None;
            }
        };
        let tag = match parse_tag_field(&self.tag_input) {
            Ok(t) => t,
            Err(e) => {
                self.error(e);
                return Action::None;
            }
        };
        let (query, note) = with_tag(query, tag);
        self.limit_tag = match &query {
            Query::QidInTag { tag, .. } | Query::CveInTag { tag, .. } => Some(tag.clone()),
            _ => None,
        };
        self.note = note.map(str::to_string);
        self.fetch(query)
    }

    fn key_search(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::F(2) if !self.loading() => Action::OpenRunbook,
            KeyCode::F(3) if !self.loading() => Action::OpenAuscert,
            KeyCode::Tab | KeyCode::BackTab => {
                self.tag_focus = !self.tag_focus;
                Action::None
            }
            KeyCode::Enter => self.submit_search(),
            KeyCode::Backspace => {
                if self.tag_focus {
                    self.tag_input.pop();
                } else {
                    self.input.pop();
                }
                Action::None
            }
            KeyCode::Esc => {
                if self.loading() {
                    self.pending = None;
                    self.info("Cancelled");
                } else if self.vuln.is_some() {
                    self.screen = Screen::Detail;
                    self.info("");
                } else if self.findings_view {
                    self.screen = Screen::Findings;
                    self.info("");
                } else {
                    self.input.clear();
                    self.tag_input.clear();
                    self.info(SEARCH_HINT);
                }
                Action::None
            }
            KeyCode::Char(c) if self.tag_focus => {
                // Tag names keep their case.
                if (c.is_alphanumeric() || " ,._+-/()".contains(c))
                    && self.tag_input.len() < MAX_INPUT
                    && !self.loading()
                {
                    self.tag_input.push(c);
                }
                Action::None
            }
            KeyCode::Char(c) => {
                if let Some(ch) = search_char(&self.input, c) {
                    if self.input.len() < MAX_INPUT && !self.loading() {
                        self.input.push(ch);
                    }
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    fn key_pick(&mut self, code: KeyCode) -> Action {
        let n = self.picks.len();
        match code {
            KeyCode::Enter if !self.loading() => match self.picks.get(self.pick_sel) {
                Some(v) => match v.qid.parse::<u64>() {
                    Ok(q) => match self.limit_tag.clone() {
                        Some(tag) => self.fetch(Query::QidInTag { qid: q, tag }),
                        None => self.fetch(Query::Qid(q)),
                    },
                    Err(_) => {
                        self.error(format!("invalid QID in response: '{}'", v.qid));
                        Action::None
                    }
                },
                None => Action::None,
            },
            KeyCode::Esc => {
                if self.loading() {
                    self.pending = None;
                    self.info("Cancelled");
                } else {
                    self.new_search();
                }
                Action::None
            }
            KeyCode::Char('/') | KeyCode::Char('s') | KeyCode::Char('S') => {
                self.new_search();
                Action::None
            }
            c => {
                self.pick_sel = move_sel(self.pick_sel, n, self.page_rows, c);
                Action::None
            }
        }
    }

    fn copy_selected(&mut self) -> Action {
        match self.hosts.get(self.sel).map(|h| h.ip.clone()) {
            Some(ip) if !ip.is_empty() => Action::Copy(ip),
            _ => {
                self.error("No IP to copy");
                Action::None
            }
        }
    }

    fn copy_all(&mut self) -> Action {
        let ips: Vec<&str> = self
            .hosts
            .iter()
            .map(|h| h.ip.as_str())
            .filter(|ip| !ip.is_empty())
            .collect();
        if ips.is_empty() {
            self.error("No IP to copy");
            Action::None
        } else {
            Action::Copy(ips.join("\n"))
        }
    }

    fn begin_export(&mut self, n: usize) -> Action {
        if n == 0 {
            self.error("No hosts to export");
            return Action::None;
        }
        self.choosing_export = true;
        self.info("Export: C writes CSV, J writes JSON, ESC cancels");
        Action::None
    }

    fn key_export_choice(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Char('c') | KeyCode::Char('C') => {
                self.choosing_export = false;
                Action::ExportCsv
            }
            KeyCode::Char('j') | KeyCode::Char('J') => {
                self.choosing_export = false;
                Action::ExportJson
            }
            KeyCode::Esc => {
                self.choosing_export = false;
                self.info("");
                Action::None
            }
            _ => {
                self.info("Export: C writes CSV, J writes JSON, ESC cancels");
                Action::None
            }
        }
    }

    fn key_detail(&mut self, code: KeyCode) -> Action {
        let n = self.hosts.len();
        match code {
            KeyCode::Enter => {
                if n > 0 {
                    self.screen = Screen::HostDetail;
                    self.info("");
                }
                Action::None
            }
            KeyCode::Esc => {
                if !self.picks.is_empty() && self.picks.len() > 1 {
                    self.screen = Screen::Pick;
                    self.info("");
                } else {
                    self.new_search();
                }
                Action::None
            }
            KeyCode::Char('/') | KeyCode::Char('s') | KeyCode::Char('S') => {
                self.new_search();
                Action::None
            }
            KeyCode::Char('e') | KeyCode::Char('E') => self.begin_export(n),
            KeyCode::Char('c') | KeyCode::Char('C') => self.copy_selected(),
            c => {
                self.sel = move_sel(self.sel, n, self.page_rows, c);
                Action::None
            }
        }
    }

    fn key_host(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Esc => {
                self.screen = Screen::Detail;
                self.info("");
                Action::None
            }
            KeyCode::Char('/') | KeyCode::Char('s') | KeyCode::Char('S') => {
                self.new_search();
                Action::None
            }
            KeyCode::Char('e') | KeyCode::Char('E') => self.begin_export(self.hosts.len()),
            KeyCode::Char('c') | KeyCode::Char('C') => self.copy_all(),
            c => {
                // Up/Down step through hosts without leaving the host view.
                self.sel = move_sel(self.sel, self.hosts.len(), self.page_rows, c);
                Action::None
            }
        }
    }

    fn copy_finding(&mut self) -> Action {
        match self.finding_rows.get(self.sel).map(|r| r.host_ip.clone()) {
            Some(ip) if !ip.is_empty() => Action::Copy(ip),
            _ => {
                self.error("No IP to copy");
                Action::None
            }
        }
    }

    fn key_findings(&mut self, code: KeyCode) -> Action {
        let n = self.finding_rows.len();
        match code {
            KeyCode::Enter => {
                if n > 0 {
                    self.screen = Screen::FindingDetail;
                    self.info("");
                }
                Action::None
            }
            KeyCode::Esc => {
                self.new_search();
                Action::None
            }
            KeyCode::Char('/') | KeyCode::Char('s') | KeyCode::Char('S') => {
                self.new_search();
                Action::None
            }
            KeyCode::Char('e') | KeyCode::Char('E') => self.begin_export(n),
            KeyCode::Char('c') | KeyCode::Char('C') => self.copy_finding(),
            c => {
                self.sel = move_sel(self.sel, n, self.page_rows, c);
                Action::None
            }
        }
    }

    fn key_finding(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Esc => {
                self.screen = Screen::Findings;
                self.info("");
                Action::None
            }
            KeyCode::Char('/') | KeyCode::Char('s') | KeyCode::Char('S') => {
                self.new_search();
                Action::None
            }
            KeyCode::Char('e') | KeyCode::Char('E') => self.begin_export(self.finding_rows.len()),
            KeyCode::Char('c') | KeyCode::Char('C') => self.copy_finding(),
            c => {
                self.sel = move_sel(self.sel, self.finding_rows.len(), self.page_rows, c);
                Action::None
            }
        }
    }

    /// Apply a finished request. Replies for a request that is no longer
    /// pending (cancelled or superseded) are ignored. May return a follow-up
    /// fetch (a CVE with exactly one QID goes straight to that QID).
    pub fn on_loaded(&mut self, id: u64, result: Result<Loaded, String>) -> Action {
        if self.pending != Some(id) {
            return Action::None;
        }
        self.pending = None;
        match result {
            Err(e) => {
                match &self.limit_tag {
                    // Messages already worded for the tag are shown as they are.
                    Some(_)
                        if e.starts_with("Unknown tag")
                            || e.starts_with("No hosts tagged")
                            || e.starts_with("Nothing matches") =>
                    {
                        self.error(e)
                    }
                    Some(tag) if e.to_ascii_lowercase().contains("tag") => self.error(format!(
                        "Unknown tag '{tag}', or the tag could not be used: {e}"
                    )),
                    _ => self.error(e),
                }
                Action::None
            }
            Ok(Loaded::Cve { cve, vulns }) => {
                self.cve = Some(cve.clone());
                self.picks = vulns;
                self.pick_sel = 0;
                match self.picks.len() {
                    0 => {
                        self.error(format!("{cve}: no QID in the Knowledge Base"));
                        Action::None
                    }
                    1 => match self.picks[0].qid.parse::<u64>() {
                        Ok(q) => match self.limit_tag.clone() {
                            Some(tag) => self.fetch(Query::QidInTag { qid: q, tag }),
                            None => self.fetch(Query::Qid(q)),
                        },
                        Err(_) => {
                            self.error("invalid QID in response");
                            Action::None
                        }
                    },
                    n => {
                        self.screen = Screen::Pick;
                        match &self.limit_tag {
                            Some(tag) => self.info(format!(
                                "{cve} maps to {n} QIDs: pick one; hosts are limited to tag {tag}"
                            )),
                            None => self.info(format!("{cve} maps to {n} QIDs: pick one")),
                        }
                        Action::None
                    }
                }
            }
            Ok(Loaded::Qid {
                vuln,
                hosts,
                truncated,
            }) => {
                if !self.picks.iter().any(|p| p.qid == vuln.qid) {
                    self.picks.clear();
                    self.cve = None;
                }
                let msg = match (&truncated, hosts.len()) {
                    (Some(t), n) => format!("{n} hosts loaded, TRUNCATED: {t}"),
                    (None, 0) => match &self.limit_tag {
                        Some(tag) => format!(
                            "No hosts tagged {tag} have an open detection for QID {}. Check the tag name if the tag is new",
                            vuln.qid
                        ),
                        None => "No hosts with an open detection for this QID".to_string(),
                    },
                    (None, n) => match &self.limit_tag {
                        Some(tag) => format!("{n} hosts tagged {tag} loaded"),
                        None => format!("{n} hosts loaded"),
                    },
                };
                self.tags.clear();
                self.tag_match.clear();
                self.findings_view = false;
                self.finding_rows.clear();
                self.note = None;
                self.vuln = Some(*vuln);
                self.hosts = hosts;
                self.truncated = truncated;
                self.sel = 0;
                self.screen = Screen::Detail;
                self.info(msg);
                Action::None
            }
            Ok(Loaded::Tags {
                names,
                match_mode,
                hosts,
                truncated,
            }) => {
                self.vuln = None;
                self.cve = None;
                self.picks.clear();
                self.findings_view = false;
                self.finding_rows.clear();
                self.tags = names.clone();
                self.tag_match = match_mode.clone();
                let msg = match (&truncated, hosts.len()) {
                    (Some(t), n) => format!("{n} hosts loaded, TRUNCATED: {t}"),
                    (None, 0) => format!("No hosts tagged {} ({match_mode})", names.join(", ")),
                    (None, n) => format!("{n} hosts tagged {} ({match_mode})", names.join(", ")),
                };
                self.hosts = hosts;
                self.truncated = truncated;
                self.sel = 0;
                self.screen = Screen::Detail;
                self.info(msg);
                Action::None
            }
            Ok(Loaded::Findings {
                host,
                tags,
                match_mode,
                rows,
                truncated,
                note,
                patchable,
            }) => {
                self.vuln = None;
                self.cve = None;
                self.picks.clear();
                self.hosts.clear();
                self.tags.clear();
                self.tag_match.clear();
                self.findings_view = true;
                self.findings_host = host;
                self.findings_tags = tags;
                self.findings_match = match_mode;
                self.findings_patchable = patchable;
                let n = rows.len();
                let hosts_n = rows
                    .iter()
                    .map(|r| r.host_id.as_str())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len();
                let kind = if patchable {
                    "open patchable finding"
                } else {
                    "open finding"
                };
                let plural = if n == 1 { "" } else { "s" };
                let msg = if n == 0 {
                    note.unwrap_or_else(|| {
                        if patchable {
                            "No open patchable findings".into()
                        } else {
                            "No open findings".into()
                        }
                    })
                } else {
                    match &truncated {
                        Some(t) => {
                            format!("{n} {kind}{plural} on {hosts_n} host(s), TRUNCATED: {t}")
                        }
                        None => format!("{n} {kind}{plural} on {hosts_n} host(s)"),
                    }
                };
                self.finding_rows = rows;
                self.truncated = truncated;
                self.sel = 0;
                self.screen = Screen::Findings;
                self.info(msg);
                Action::None
            }
        }
    }

    pub fn on_exported(&mut self, result: Result<String, String>) {
        match result {
            Ok(path) => self.info(format!("Exported {} hosts to {path}", self.hosts.len())),
            Err(e) => self.error(format!("Export failed: {e}")),
        }
    }

    pub fn selected_host(&self) -> Option<&Host> {
        self.hosts.get(self.sel)
    }
}

/// Move a selection in a list of `n` rows with Up/Down/PageUp/PageDown/
/// Home/End. Always stays in range.
pub fn move_sel(sel: usize, n: usize, page: usize, code: KeyCode) -> usize {
    if n == 0 {
        return 0;
    }
    let page = page.max(1);
    let last = n - 1;
    let sel = sel.min(last);
    match code {
        KeyCode::Up => sel.saturating_sub(1),
        KeyCode::Down => (sel + 1).min(last),
        KeyCode::PageUp => sel.saturating_sub(page),
        KeyCode::PageDown => (sel + page).min(last),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => sel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }
    fn typ(app: &mut App, s: &str) {
        for c in s.chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
    }
    fn host(ip: &str) -> Host {
        Host {
            ip: ip.into(),
            ..Default::default()
        }
    }
    fn vuln(q: &str) -> Vuln {
        Vuln {
            qid: q.into(),
            ..Default::default()
        }
    }
    fn loaded_qid(q: &str, n: usize) -> Loaded {
        Loaded::Qid {
            vuln: Box::new(vuln(q)),
            hosts: (0..n).map(|i| host(&format!("192.0.2.{i}"))).collect(),
            truncated: None,
        }
    }

    #[test]
    fn parse_query_qid_and_cve() {
        assert_eq!(parse_query("6600963"), Ok(Query::Qid(6600963)));
        assert_eq!(parse_query(" 42 "), Ok(Query::Qid(42)));
        assert_eq!(
            parse_query("cve-2024-12345"),
            Ok(Query::Cve("CVE-2024-12345".into()))
        );
        assert_eq!(
            parse_query("CVE-1999-0527"),
            Ok(Query::Cve("CVE-1999-0527".into()))
        );
        // "12a" is a valid hostname now (NetBIOS-style), so it is a findings search.
        assert_eq!(
            parse_query("12a"),
            Ok(Query::Findings {
                host: Some("12a".into()),
                tags: vec![],
                match_mode: "any".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            })
        );
        for bad in [
            "",
            "0",
            "-1",
            "CVE-24-1234",
            "CVE-2024-123",
            "CVE-2024-",
            "CVE-2024-1234-5",
            "CVE2024-1234",
            "CVE-20a4-1234",
            "99999999999999999999999",
            "CVE-2024-1234;rm",
            "CVE-1",
        ] {
            assert!(parse_query(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_query("tag:Web"),
            Ok(Query::Tags {
                names: vec!["Web".into()],
                match_mode: "any".into(),
            })
        );
        assert_eq!(
            parse_query("TAG:all:Web,Database"),
            Ok(Query::Tags {
                names: vec!["Web".into(), "Database".into()],
                match_mode: "all".into(),
            })
        );
        let mut a = App::new();
        typ(&mut a, "tag:Web");
        assert_eq!(a.input, "TAG:Web");
        assert_eq!(
            parse_query("findings:192.0.2.10"),
            Ok(Query::Findings {
                host: Some("192.0.2.10".into()),
                tags: vec![],
                match_mode: "any".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            })
        );
        assert_eq!(
            parse_query("192.0.2.10"),
            Ok(Query::Findings {
                host: Some("192.0.2.10".into()),
                tags: vec![],
                match_mode: "any".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            })
        );
        assert_eq!(
            parse_query("host-a.example.invalid"),
            Ok(Query::Findings {
                host: Some("host-a.example.invalid".into()),
                tags: vec![],
                match_mode: "any".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            })
        );
        assert_eq!(
            parse_query("FINDINGS:host-a.example.invalid tag:all:SITE-B,Web"),
            Ok(Query::Findings {
                host: Some("host-a.example.invalid".into()),
                tags: vec!["SITE-B".into(), "Web".into()],
                match_mode: "all".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            })
        );
        assert_eq!(
            parse_query("findings:tag:SITE-B"),
            Ok(Query::Findings {
                host: None,
                tags: vec!["SITE-B".into()],
                match_mode: "any".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            })
        );
        assert!(parse_query("findings:").is_err());
        assert!(parse_query("findings:bad host").is_err());
        let mut b = App::new();
        typ(&mut b, "findings:192.0.2.10");
        assert_eq!(b.input, "FINDINGS:192.0.2.10");
        let mut c = App::new();
        typ(&mut c, "192.0.2.10");
        assert_eq!(c.input, "192.0.2.10");
    }

    #[test]
    fn findings_search_opens_a_navigable_list() {
        let mut a = App::new();
        typ(&mut a, "findings:tag:SITE-B");
        let Action::Fetch { id, query } = a.on_key(key(KeyCode::Enter)) else {
            panic!("enter should fetch");
        };
        assert_eq!(
            query,
            Query::Findings {
                host: None,
                tags: vec!["SITE-B".into()],
                match_mode: "any".into(),
                severities: crate::findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            }
        );
        let row = |ip: &str, qid: &str| crate::findings::FlatRow {
            host_name: format!("h-{ip}"),
            host_ip: ip.into(),
            host_id: ip.into(),
            finding: crate::findings::Finding {
                qid: qid.into(),
                title: "Synthetic title".into(),
                description: "Synthetic description".into(),
                severity: "4".into(),
                status: "Active".into(),
                cves: vec![],
                solution: "Apply the package.".into(),
            },
        };
        a.on_loaded(
            id,
            Ok(Loaded::Findings {
                host: None,
                tags: vec!["SITE-B".into()],
                match_mode: "any".into(),
                rows: vec![row("192.0.2.10", "900001"), row("192.0.2.11", "900002")],
                truncated: None,
                note: None,
                patchable: false,
            }),
        );
        assert_eq!(a.screen, Screen::Findings);
        assert!(a.status.contains("2 open finding"));
        a.page_rows = 8;
        a.on_key(key(KeyCode::Down));
        assert_eq!(a.sel, 1);
        a.on_key(key(KeyCode::Enter));
        assert_eq!(a.screen, Screen::FindingDetail);
        assert_eq!(
            a.on_key(key(KeyCode::Char('c'))),
            Action::Copy("192.0.2.11".into())
        );
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Findings);
        a.on_key(key(KeyCode::Char('/')));
        assert_eq!(a.screen, Screen::Search);
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Findings);
    }

    #[test]
    fn typing_filters_and_enter_fetches() {
        let mut a = App::new();
        typ(&mut a, "cve-2099-x0001");
        assert_eq!(a.input, "CVE-2099-0001");
        let act = a.on_key(key(KeyCode::Enter));
        assert_eq!(
            act,
            Action::Fetch {
                id: 1,
                query: Query::Cve("CVE-2099-0001".into())
            }
        );
        assert_eq!(a.status_kind, StatusKind::Loading);
        // Enter again while loading does not start a second request.
        assert_eq!(a.on_key(key(KeyCode::Enter)), Action::None);
    }

    #[test]
    fn invalid_input_shows_error_and_no_fetch() {
        let mut a = App::new();
        typ(&mut a, "CVE-1");
        assert_eq!(a.on_key(key(KeyCode::Enter)), Action::None);
        assert_eq!(a.status_kind, StatusKind::Error);
        a.on_key(key(KeyCode::Backspace));
        assert_eq!(a.input, "CVE-");
    }

    #[test]
    fn q_and_ctrl_c_always_quit() {
        for screen in [
            Screen::Search,
            Screen::Pick,
            Screen::Detail,
            Screen::HostDetail,
            Screen::Findings,
            Screen::FindingDetail,
        ] {
            let mut a = App::new();
            a.screen = screen;
            a.pending = Some(9);
            assert_eq!(a.on_key(key(KeyCode::Char('q'))), Action::Quit);
            assert_eq!(a.on_key(key(KeyCode::Char('Q'))), Action::Quit);
            assert_eq!(
                a.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
                Action::Quit
            );
        }
    }

    #[test]
    fn qid_result_opens_detail_and_navigation() {
        let mut a = App::new();
        typ(&mut a, "900001");
        let Action::Fetch { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        a.on_loaded(id, Ok(loaded_qid("900001", 30)));
        assert_eq!(a.screen, Screen::Detail);
        assert_eq!(a.status, "30 hosts loaded");
        a.page_rows = 8;
        a.on_key(key(KeyCode::Down));
        assert_eq!(a.sel, 1);
        a.on_key(key(KeyCode::PageDown));
        assert_eq!(a.sel, 9);
        a.on_key(key(KeyCode::End));
        assert_eq!(a.sel, 29);
        a.on_key(key(KeyCode::Down));
        assert_eq!(a.sel, 29);
        a.on_key(key(KeyCode::PageUp));
        assert_eq!(a.sel, 21);
        a.on_key(key(KeyCode::Home));
        assert_eq!(a.sel, 0);
        a.on_key(key(KeyCode::Up));
        assert_eq!(a.sel, 0);
        a.on_key(key(KeyCode::Enter));
        assert_eq!(a.screen, Screen::HostDetail);
        assert_eq!(a.on_key(key(KeyCode::Char('e'))), Action::None);
        assert!(a.choosing_export);
        assert_eq!(a.on_key(key(KeyCode::Char('c'))), Action::ExportCsv);
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Detail);
        assert_eq!(a.on_key(key(KeyCode::Char('E'))), Action::None);
        assert_eq!(a.on_key(key(KeyCode::Char('j'))), Action::ExportJson);
        a.on_key(key(KeyCode::Char('/')));
        assert_eq!(a.screen, Screen::Search);
        assert!(a.input.is_empty());
        // Esc from a new search returns to the previous result.
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Detail);
        a.on_key(key(KeyCode::Char('s')));
        assert_eq!(a.screen, Screen::Search);
    }

    #[test]
    fn cve_with_several_qids_shows_pick_list() {
        let mut a = App::new();
        typ(&mut a, "CVE-2099-0001");
        let Action::Fetch { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        let act = a.on_loaded(
            id,
            Ok(Loaded::Cve {
                cve: "CVE-2099-0001".into(),
                vulns: vec![vuln("900001"), vuln("900002")],
            }),
        );
        assert_eq!(act, Action::None);
        assert_eq!(a.screen, Screen::Pick);
        a.on_key(key(KeyCode::Down));
        let act = a.on_key(key(KeyCode::Enter));
        let Action::Fetch { id, query } = act else {
            panic!()
        };
        assert_eq!(query, Query::Qid(900002));
        a.on_loaded(id, Ok(loaded_qid("900002", 1)));
        assert_eq!(a.screen, Screen::Detail);
        // Esc goes back to the pick list for that CVE.
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Pick);
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Search);
    }

    #[test]
    fn cve_with_one_qid_goes_straight_to_it_and_none_is_error() {
        let mut a = App::new();
        typ(&mut a, "CVE-2099-0001");
        let Action::Fetch { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        let act = a.on_loaded(
            id,
            Ok(Loaded::Cve {
                cve: "CVE-2099-0001".into(),
                vulns: vec![vuln("900001")],
            }),
        );
        assert!(matches!(
            act,
            Action::Fetch {
                query: Query::Qid(900001),
                ..
            }
        ));
        let mut b = App::new();
        typ(&mut b, "CVE-2099-0009");
        let Action::Fetch { id, .. } = b.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        b.on_loaded(
            id,
            Ok(Loaded::Cve {
                cve: "CVE-2099-0009".into(),
                vulns: vec![],
            }),
        );
        assert_eq!(b.screen, Screen::Search);
        assert_eq!(b.status_kind, StatusKind::Error);
        assert!(b.status.contains("no QID"));
    }

    #[test]
    fn errors_cancel_and_stale_replies() {
        let mut a = App::new();
        typ(&mut a, "1");
        let Action::Fetch { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        a.on_loaded(id, Err("HTTP 401: authentication failed".into()));
        assert_eq!(a.status_kind, StatusKind::Error);
        assert!(!a.loading());
        let Action::Fetch { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        a.on_key(key(KeyCode::Esc));
        assert!(!a.loading());
        assert_eq!(a.status, "Cancelled");
        // The cancelled reply arrives later and is ignored.
        a.on_loaded(id, Ok(loaded_qid("1", 3)));
        assert_eq!(a.screen, Screen::Search);
        assert!(a.hosts.is_empty());
    }

    #[test]
    fn export_needs_hosts_and_reports_path() {
        let mut a = App::new();
        a.screen = Screen::Detail;
        assert_eq!(a.on_key(key(KeyCode::Char('e'))), Action::None);
        assert_eq!(a.status_kind, StatusKind::Error);
        a.hosts = vec![host("192.0.2.1")];
        a.on_exported(Ok("qid-1-hosts.csv".into()));
        assert_eq!(a.status, "Exported 1 hosts to qid-1-hosts.csv");
        a.on_exported(Err("disk full".into()));
        assert!(a.status.contains("disk full"));
    }

    #[test]
    fn copy_selected_ip_and_all_ips() {
        let mut a = App::new();
        a.screen = Screen::Detail;
        assert_eq!(a.on_key(key(KeyCode::Char('c'))), Action::None);
        a.hosts = vec![host("192.0.2.10"), host("192.0.2.11")];
        a.sel = 1;
        assert_eq!(
            a.on_key(key(KeyCode::Char('C'))),
            Action::Copy("192.0.2.11".into())
        );
        a.screen = Screen::HostDetail;
        assert_eq!(
            a.on_key(key(KeyCode::Char('c'))),
            Action::Copy("192.0.2.10\n192.0.2.11".into())
        );
    }

    #[test]
    fn move_sel_bounds() {
        assert_eq!(move_sel(0, 0, 5, KeyCode::Down), 0);
        assert_eq!(move_sel(7, 3, 5, KeyCode::Up), 1);
        assert_eq!(move_sel(0, 3, 0, KeyCode::PageDown), 1);
    }

    fn enter(app: &mut App) -> Action {
        app.on_key(key(KeyCode::Enter))
    }

    #[test]
    fn tab_moves_between_search_and_tag_and_enter_runs_from_either() {
        let mut a = App::new();
        typ(&mut a, "900001");
        a.on_key(key(KeyCode::Tab));
        assert!(a.tag_focus);
        typ(&mut a, "SITE-A");
        assert_eq!(
            (a.input.as_str(), a.tag_input.as_str()),
            ("900001", "SITE-A")
        );
        a.on_key(key(KeyCode::BackTab));
        assert!(!a.tag_focus);
        a.on_key(key(KeyCode::Backspace));
        assert_eq!(a.input, "90000");
        typ(&mut a, "1");
        // Enter from the TAG field runs the search.
        a.on_key(key(KeyCode::Tab));
        assert_eq!(
            enter(&mut a),
            Action::Fetch {
                id: 1,
                query: Query::QidInTag {
                    qid: 900001,
                    tag: "SITE-A".into()
                }
            }
        );
    }

    #[test]
    fn qid_plus_tag_and_cve_plus_tag_limit_to_the_tag() {
        let mut a = App::new();
        typ(&mut a, "900001");
        a.on_key(key(KeyCode::Tab));
        typ(&mut a, "Web-Tier");
        let Action::Fetch { query, .. } = enter(&mut a) else {
            panic!()
        };
        assert_eq!(
            query,
            Query::QidInTag {
                qid: 900001,
                tag: "Web-Tier".into()
            }
        );
        assert_eq!(a.limit_tag.as_deref(), Some("Web-Tier"));
        assert_eq!(a.note(), None);

        let mut a = App::new();
        typ(&mut a, "cve-2099-0001");
        a.on_key(key(KeyCode::Tab));
        typ(&mut a, "SITE-B");
        let Action::Fetch { id, query } = enter(&mut a) else {
            panic!()
        };
        assert_eq!(
            query,
            Query::CveInTag {
                cve: "CVE-2099-0001".into(),
                tag: "SITE-B".into()
            }
        );
        // Several QIDs: the pick keeps the tag for whichever QID is chosen.
        let vulns: Vec<Vuln> = [900001, 900002]
            .iter()
            .map(|q| Vuln {
                qid: q.to_string(),
                ..Default::default()
            })
            .collect();
        assert_eq!(
            a.on_loaded(
                id,
                Ok(Loaded::Cve {
                    cve: "CVE-2099-0001".into(),
                    vulns
                })
            ),
            Action::None
        );
        assert_eq!(a.screen, Screen::Pick);
        assert!(a.status.contains("tag SITE-B"), "{}", a.status);
        a.on_key(key(KeyCode::Down));
        assert_eq!(
            enter(&mut a),
            Action::Fetch {
                id: id + 1,
                query: Query::QidInTag {
                    qid: 900002,
                    tag: "SITE-B".into()
                }
            }
        );
    }

    #[test]
    fn empty_tag_searches_exactly_as_today() {
        for (typed, want) in [
            ("900001", Query::Qid(900001)),
            ("CVE-2099-0001", Query::Cve("CVE-2099-0001".into())),
            ("tag:Web-Tier", parse_query("tag:Web-Tier").unwrap()),
            ("192.0.2.10", parse_query("192.0.2.10").unwrap()),
        ] {
            let mut plain = App::new();
            typ(&mut plain, typed);
            let a1 = enter(&mut plain);
            let mut tabbed = App::new();
            typ(&mut tabbed, typed);
            tabbed.on_key(key(KeyCode::Tab));
            typ(&mut tabbed, "   ");
            let a2 = enter(&mut tabbed);
            assert_eq!(a1, a2, "{typed}");
            let Action::Fetch { query, .. } = a1 else {
                panic!("{typed}")
            };
            assert_eq!(query, want, "{typed}");
            assert_eq!(tabbed.limit_tag, None);
            assert_eq!(tabbed.note(), None);
        }
    }

    #[test]
    fn ip_hostname_or_findings_with_tag_ignores_the_tag_with_a_note() {
        for typed in [
            "192.0.2.10",
            "host01.example.test",
            "findings:host02.example.test",
            "tag:Web-Tier",
        ] {
            let mut a = App::new();
            typ(&mut a, typed);
            a.on_key(key(KeyCode::Tab));
            typ(&mut a, "SITE-A");
            let Action::Fetch { query, .. } = enter(&mut a) else {
                panic!("{typed}")
            };
            assert_eq!(query, parse_query(typed).unwrap(), "{typed}");
            assert_eq!(a.note(), Some(TAG_IGNORED), "{typed}");
            assert_eq!(a.limit_tag, None);
        }
    }

    #[test]
    fn invalid_tag_field_is_an_error_and_unknown_tag_is_plain() {
        let mut a = App::new();
        typ(&mut a, "900001");
        a.on_key(key(KeyCode::Tab));
        typ(&mut a, "SITE-A,SITE-B");
        assert_eq!(enter(&mut a), Action::None);
        assert_eq!(a.status_kind, StatusKind::Error);
        assert!(a.status.contains("one tag name"), "{}", a.status);

        let mut a = App::new();
        typ(&mut a, "900001");
        a.on_key(key(KeyCode::Tab));
        typ(&mut a, "SITE-A");
        let Action::Fetch { id, .. } = enter(&mut a) else {
            panic!()
        };
        a.on_loaded(
            id,
            Err("Nothing matches QID 900001 in tag SITE-A: hosts carry the tag, but none has an open detection for this QID".into()),
        );
        assert_eq!(a.status_kind, StatusKind::Error);
        assert!(
            a.status
                .contains("Nothing matches QID 900001 in tag SITE-A"),
            "{}",
            a.status
        );
    }

    fn listed(id: &str, title: &str, cve: &str, date: &str) -> ListedBulletin {
        ListedBulletin {
            bulletin_id: id.into(),
            published_at: date.into(),
            title: title.into(),
            cvss_max: Some(7.5),
            cve_names: vec![cve.into()],
        }
    }

    #[test]
    fn auscert_list_filter_navigation_and_esc() {
        let mut a = App::new();
        assert_eq!(a.on_key(key(KeyCode::F(3))), Action::OpenAuscert);
        a.open_auscert(Ok(vec![
            listed(
                "ESB-2099.0002",
                "Newer bulletin",
                "CVE-2099-0002",
                "Wed, 23 Dec 2026 00:31:08 +0000",
            ),
            listed(
                "ESB-2099.0001",
                "Older bulletin",
                "CVE-2099-0001",
                "Tue, 01 Dec 2026 00:00:00 +0000",
            ),
        ]));
        assert_eq!(a.screen, Screen::AuscertList);
        assert_eq!(a.auscert_visible()[0].bulletin_id, "ESB-2099.0002");
        typ(&mut a, "0001");
        assert_eq!(a.auscert_view.len(), 1);
        assert_eq!(a.auscert_visible()[0].bulletin_id, "ESB-2099.0001");
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::AuscertList);
        assert!(a.auscert_filter.is_empty());
        assert_eq!(a.auscert_view.len(), 2);
        a.on_key(key(KeyCode::Down));
        assert_eq!(a.auscert_sel, 1);
        let Action::AuscertKb {
            id,
            bulletin_id,
            cves,
            refresh,
        } = a.on_key(key(KeyCode::Enter))
        else {
            panic!()
        };
        assert_eq!(bulletin_id, "ESB-2099.0001");
        assert_eq!(cves, ["CVE-2099-0001"]);
        assert!(!refresh);
        a.on_auscert_loaded(
            id,
            Ok(AuscertLoaded::Qids(BulletinLookup {
                bulletin_id: bulletin_id.clone(),
                rows: vec![QidRow {
                    qid: "900001".into(),
                    title: "Synthetic Example".into(),
                    severity: "4".into(),
                    cve: "CVE-2099-0001".into(),
                }],
                unmatched: vec!["CVE-2099-0099".into()],
                cache_note: None,
            })),
        );
        assert_eq!(a.screen, Screen::AuscertQids);
        assert_eq!(
            a.note.as_deref(),
            Some("No Knowledge Base match: CVE-2099-0099")
        );
        let Action::AuscertHosts { id, qid, refresh } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        assert_eq!(qid, 900001);
        assert!(!refresh);
        a.on_auscert_loaded(
            id,
            Ok(AuscertLoaded::Hosts {
                qid: "900001".into(),
                hosts: vec![host("192.0.2.10")],
                truncated: None,
                from_cache: false,
            }),
        );
        assert_eq!(a.screen, Screen::AuscertHosts);
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::AuscertQids);
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::AuscertList);
        a.on_key(key(KeyCode::Esc));
        assert_eq!(a.screen, Screen::Search);
    }

    #[test]
    fn auscert_refresh_on_qid_list() {
        let mut a = App::new();
        a.open_auscert(Ok(vec![listed(
            "ESB-2099.0001",
            "Older bulletin",
            "CVE-2099-0001",
            "Tue, 01 Dec 2026 00:00:00 +0000",
        )]));
        let Action::AuscertKb { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        a.on_auscert_loaded(
            id,
            Ok(AuscertLoaded::Qids(BulletinLookup {
                bulletin_id: "ESB-2099.0001".into(),
                rows: vec![QidRow {
                    qid: "900001".into(),
                    title: "Synthetic Example".into(),
                    severity: "4".into(),
                    cve: "CVE-2099-0001".into(),
                }],
                unmatched: vec![],
                cache_note: Some("1 CVE(s) from cache, saved 2026-12-23T12:00:00Z".into()),
            })),
        );
        assert!(a.note.as_deref().unwrap().contains("from cache"));
        let Action::AuscertKb { refresh, cves, .. } = a.on_key(key(KeyCode::Char('r'))) else {
            panic!()
        };
        assert!(refresh);
        assert_eq!(cves, ["CVE-2099-0001"]);
    }

    #[test]
    fn auscert_host_refresh_and_cache_note() {
        let mut a = App::new();
        a.open_auscert(Ok(vec![listed(
            "ESB-2099.0001",
            "Older bulletin",
            "CVE-2099-0001",
            "Tue, 01 Dec 2026 00:00:00 +0000",
        )]));
        a.screen = Screen::AuscertHosts;
        a.auscert_qid = Some("900001".into());
        a.on_auscert_loaded(
            0,
            Ok(AuscertLoaded::Hosts {
                qid: "900001".into(),
                hosts: vec![host("192.0.2.10")],
                truncated: None,
                from_cache: true,
            }),
        );
        // pending is none, so a stale id is ignored. Drive the note through a real lookup id.
        let Action::AuscertHosts { id, refresh, .. } = a.on_key(key(KeyCode::Char('r'))) else {
            panic!()
        };
        assert!(refresh);
        a.on_auscert_loaded(
            id,
            Ok(AuscertLoaded::Hosts {
                qid: "900001".into(),
                hosts: vec![host("192.0.2.10")],
                truncated: None,
                from_cache: true,
            }),
        );
        assert_eq!(a.note.as_deref(), Some("Hosts from cache"));
        assert_eq!(a.screen, Screen::AuscertHosts);
    }

    #[test]
    fn auscert_cancel_ignores_late_results() {
        let mut a = App::new();
        a.open_auscert(Ok(vec![listed(
            "ESB-2099.0001",
            "Older bulletin",
            "CVE-2099-0001",
            "Tue, 01 Dec 2026 00:00:00 +0000",
        )]));
        let Action::AuscertKb { id, .. } = a.on_key(key(KeyCode::Enter)) else {
            panic!()
        };
        a.auscert_progress(id, 1, 2, 1, 0);
        assert!(a.status.contains("Checking CVEs"), "{}", a.status);
        assert!(a.status.contains("1 of 2"), "{}", a.status);
        assert!(a.status.contains("1 cached"), "{}", a.status);
        a.on_key(key(KeyCode::Esc));
        assert!(!a.loading());
        assert!(a.auscert_cancel.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(a.screen, Screen::AuscertList);
        assert_eq!(a.status, "Cancelled");
        a.on_auscert_loaded(
            id,
            Ok(AuscertLoaded::Qids(BulletinLookup {
                bulletin_id: "ESB-2099.0001".into(),
                rows: vec![QidRow {
                    qid: "900001".into(),
                    title: "Synthetic Example".into(),
                    severity: "4".into(),
                    cve: "CVE-2099-0001".into(),
                }],
                unmatched: vec![],
                cache_note: None,
            })),
        );
        assert_eq!(a.screen, Screen::AuscertList);
        assert!(a.auscert_qids.is_empty());
        a.auscert_progress(id, 2, 2, 2, 0);
        assert_eq!(a.status, "Cancelled");
    }

    #[test]
    fn auscert_missing_store_shows_fetch_hint() {
        let mut a = App::new();
        a.open_auscert(Err(
            "No bulletin store at /tmp/missing.db. Run qualys auscert fetch.".into(),
        ));
        assert_eq!(a.screen, Screen::AuscertList);
        assert_eq!(a.status_kind, StatusKind::Error);
        assert!(a.status.contains("qualys auscert fetch"), "{}", a.status);
    }
}
