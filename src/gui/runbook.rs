//! Runbook screen of `qualys gui`: pick a site, every site or tags, set the
//! options and output folder, run with progress, and show the workbook paths.
//!
//! The form is pure state. It builds the same [`runbook::Args`] as the CLI and
//! validates them with [`runbook::plan`], so both paths accept exactly the same
//! input. The run itself happens on a background thread in `gui::run`.

use crate::runbook::{self, Job};
use ratatui::crossterm::event::KeyCode;
use std::path::PathBuf;

/// Where the findings come from and what the workbook covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    Site,
    AllSites,
    Tags,
}

impl Pick {
    pub fn label(self) -> &'static str {
        match self {
            Pick::Site => "One site",
            Pick::AllSites => "All sites",
            Pick::Tags => "Tags",
        }
    }
    fn next(self, forward: bool) -> Pick {
        let all = [Pick::Site, Pick::AllSites, Pick::Tags];
        let i = all.iter().position(|p| *p == self).unwrap_or(0);
        let n = if forward { i + 1 } else { i + all.len() - 1 };
        all[n % all.len()]
    }
}

/// Severity choices. Nothing below 3 is offered.
pub const SEVERITIES: [&str; 3] = ["3-5", "4-5", "5"];

/// Form fields, in screen order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Pick,
    Site,
    Tags,
    Severity,
    Reopened,
    Scores,
    OutDir,
}

pub const FIELDS: [Field; 7] = [
    Field::Pick,
    Field::Site,
    Field::Tags,
    Field::Severity,
    Field::Reopened,
    Field::Scores,
    Field::OutDir,
];

impl Field {
    pub fn label(self) -> &'static str {
        match self {
            Field::Pick => "Build for",
            Field::Site => "Site",
            Field::Tags => "Tags",
            Field::Severity => "Severity",
            Field::Reopened => "Re-Opened",
            Field::Scores => "Scores",
            Field::OutDir => "Output",
        }
    }
    pub fn is_text(self) -> bool {
        matches!(self, Field::Tags | Field::OutDir)
    }
}

/// What the run loop needs to open the screen: read from disk by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Setup {
    pub sites: Vec<runbook::conf::Site>,
    pub rules_dir: String,
    /// Rule files missing locally, so the built-in examples are used.
    pub defaults_used: Vec<String>,
    pub out_dir: String,
    /// Problem reading sites.toml or the rule files, shown on the screen.
    pub problem: Option<String>,
}

const MAX_TEXT: usize = 400;
const MAX_LINES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub setup: Setup,
    pub pick: Pick,
    pub site_sel: usize,
    pub tags: String,
    pub severity: usize,
    pub include_reopened: bool,
    pub scores: bool,
    pub out_dir: String,
    pub focus: usize,
    pub running: bool,
    /// Progress and result lines, newest last.
    pub lines: Vec<String>,
    /// Workbooks written by the last run.
    pub written: Vec<String>,
}

/// What a key asks the run loop to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormAction {
    None,
    Back,
    Quit,
    Run(Box<Job>),
    /// The form is not valid; show this message.
    Invalid(String),
}

impl Form {
    pub fn new(setup: Setup) -> Self {
        let pick = if setup.sites.is_empty() {
            Pick::Tags
        } else {
            Pick::Site
        };
        Form {
            out_dir: setup.out_dir.clone(),
            setup,
            pick,
            site_sel: 0,
            tags: String::new(),
            severity: 0,
            include_reopened: false,
            scores: false,
            focus: 0,
            running: false,
            lines: Vec::new(),
            written: Vec::new(),
        }
    }

    pub fn field(&self) -> Field {
        FIELDS[self.focus.min(FIELDS.len() - 1)]
    }

    /// Text shown for a field.
    pub fn value(&self, f: Field) -> String {
        let on = |b: bool| if b { "[x]" } else { "[ ]" };
        match f {
            Field::Pick => format!("< {} >", self.pick.label()),
            Field::Site => match self.pick {
                Pick::Site => match self.setup.sites.get(self.site_sel) {
                    Some(s) => format!("< {} >", s.tag),
                    None => "no sites in sites.toml; use Tags".into(),
                },
                Pick::AllSites => format!("{} site(s) from sites.toml", self.setup.sites.len()),
                Pick::Tags => "(not used)".into(),
            },
            Field::Tags => {
                if self.pick == Pick::Tags {
                    self.tags.clone()
                } else {
                    "(not used)".into()
                }
            }
            Field::Severity => format!("< {} >", SEVERITIES[self.severity]),
            Field::Reopened => format!("{} include Re-Opened findings", on(self.include_reopened)),
            Field::Scores => format!("{} add ARS, ACS and TruRisk", on(self.scores)),
            Field::OutDir => self.out_dir.clone(),
        }
    }

    /// CLI-equivalent arguments for the current form.
    pub fn args(&self) -> runbook::Args {
        let mut a = runbook::Args {
            sev: Some(SEVERITIES[self.severity].into()),
            include_reopened: self.include_reopened,
            scores: self.scores,
            ..Default::default()
        };
        match self.pick {
            Pick::Site => {
                if let Some(s) = self.setup.sites.get(self.site_sel) {
                    a.sites = vec![s.tag.clone()];
                }
            }
            Pick::AllSites => a.sites = vec!["all".into()],
            Pick::Tags => {
                if !self.tags.trim().is_empty() {
                    a.tags = vec![self.tags.trim().to_string()];
                }
            }
        }
        if !self.out_dir.trim().is_empty() {
            a.out_dir = Some(PathBuf::from(self.out_dir.trim()));
        }
        a
    }

    fn text_mut(&mut self) -> Option<&mut String> {
        match self.field() {
            Field::Tags if self.pick == Pick::Tags => Some(&mut self.tags),
            Field::OutDir => Some(&mut self.out_dir),
            _ => None,
        }
    }

    fn change(&mut self, forward: bool) {
        match self.field() {
            Field::Pick => self.pick = self.pick.next(forward),
            Field::Site => {
                let n = self.setup.sites.len();
                if self.pick == Pick::Site && n > 0 {
                    self.site_sel = if forward {
                        (self.site_sel + 1) % n
                    } else {
                        (self.site_sel + n - 1) % n
                    };
                }
            }
            Field::Severity => {
                let n = SEVERITIES.len();
                self.severity = if forward {
                    (self.severity + 1) % n
                } else {
                    (self.severity + n - 1) % n
                };
            }
            Field::Reopened => self.include_reopened = !self.include_reopened,
            Field::Scores => self.scores = !self.scores,
            _ => {}
        }
    }

    pub fn on_key(&mut self, code: KeyCode) -> FormAction {
        if self.running {
            // The run cannot be stopped half way; Q still quits the program.
            return match code {
                KeyCode::Char('q') | KeyCode::Char('Q') => FormAction::Quit,
                _ => FormAction::None,
            };
        }
        match code {
            KeyCode::Esc => FormAction::Back,
            KeyCode::Up | KeyCode::BackTab => {
                self.focus = (self.focus + FIELDS.len() - 1) % FIELDS.len();
                FormAction::None
            }
            KeyCode::Down | KeyCode::Tab => {
                self.focus = (self.focus + 1) % FIELDS.len();
                FormAction::None
            }
            KeyCode::Left => {
                self.change(false);
                FormAction::None
            }
            KeyCode::Right => {
                self.change(true);
                FormAction::None
            }
            KeyCode::Enter => self.start(),
            KeyCode::Backspace => {
                if let Some(t) = self.text_mut() {
                    t.pop();
                }
                FormAction::None
            }
            KeyCode::Char(c) => {
                let text_field = self.field().is_text();
                if let Some(t) = self.text_mut() {
                    if !c.is_control() && t.chars().count() < MAX_TEXT {
                        t.push(c);
                    }
                    return FormAction::None;
                }
                if text_field {
                    // Tags field while it is not used: ignore typing.
                    return FormAction::None;
                }
                match c {
                    ' ' => {
                        self.change(true);
                        FormAction::None
                    }
                    'q' | 'Q' => FormAction::Quit,
                    _ => FormAction::None,
                }
            }
            _ => FormAction::None,
        }
    }

    fn start(&mut self) -> FormAction {
        let sites = self.setup.sites.clone();
        match runbook::plan(&self.args(), &sites) {
            Ok(job) => {
                self.running = true;
                self.lines.clear();
                self.written.clear();
                self.lines.push("Starting...".into());
                FormAction::Run(Box::new(job))
            }
            Err(e) => FormAction::Invalid(e),
        }
    }

    pub fn on_progress(&mut self, line: &str) {
        if let Some(path) = line.strip_prefix("Wrote ") {
            self.written.push(path.to_string());
        }
        self.lines.push(line.to_string());
        if self.lines.len() > MAX_LINES {
            self.lines.remove(0);
        }
    }

    /// The run ended. Returns the status line for the screen.
    pub fn on_done(&mut self, result: Result<Vec<String>, String>) -> Result<String, String> {
        self.running = false;
        match result {
            Ok(summary) => {
                for l in &summary {
                    self.on_progress(l);
                }
                Ok(match self.written.len() {
                    0 => "Finished: no workbook saved (see the lines above)".into(),
                    1 => format!("Finished: {}", self.written[0]),
                    n => format!("Finished: {n} workbooks written"),
                })
            }
            Err(e) => {
                self.on_progress(&format!("Failed: {e}"));
                Err(e)
            }
        }
    }
}

/// Text summary lines for a finished run, as the CLI prints them.
pub fn summary_lines(ex: &runbook::Executed) -> Vec<String> {
    let mut out = Vec::new();
    for d in &ex.doc.workbooks {
        let h = &d.headline;
        out.push(format!(
            "{}: {} host-actions, {} QIDs on {} servers; {} flagged",
            d.selector, h.host_actions, h.qids, h.servers, h.flagged
        ));
        for c in d.qa.iter().filter(|c| !c.passed) {
            out.push(format!("QA {} failed: {}", c.id, c.name));
        }
        for w in &d.warnings {
            out.push(format!("QA warning: {w}"));
        }
        if d.output.is_none() {
            out.push("Workbook not saved: a QA check failed".into());
        }
    }
    for f in &ex.doc.failures {
        out.push(format!("Failed: {}: {}", f.selector, f.error));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runbook::{conf::Site, Selection};

    fn setup() -> Setup {
        Setup {
            sites: vec![
                Site {
                    tag: "SITE-A".into(),
                    owner: None,
                    team: None,
                },
                Site {
                    tag: "SITE-B".into(),
                    owner: None,
                    team: None,
                },
            ],
            rules_dir: "/tmp/runbook".into(),
            defaults_used: vec![],
            out_dir: "reports".into(),
            problem: None,
        }
    }

    fn keys(f: &mut Form, ks: &[KeyCode]) -> FormAction {
        let mut last = FormAction::None;
        for k in ks {
            last = f.on_key(*k);
        }
        last
    }

    #[test]
    fn site_pick_builds_a_site_job() {
        let mut f = Form::new(setup());
        let a = keys(&mut f, &[KeyCode::Down, KeyCode::Right, KeyCode::Enter]);
        let FormAction::Run(job) = a else {
            panic!("{a:?}")
        };
        assert_eq!(job.selections, vec![Selection::Site("SITE-B".into())]);
        assert_eq!(job.sevs, vec![5, 4, 3]);
        assert_eq!(job.out_dir, PathBuf::from("reports"));
        assert!(f.running);
        // Keys are ignored while running, except Q.
        assert_eq!(f.on_key(KeyCode::Esc), FormAction::None);
        assert_eq!(f.on_key(KeyCode::Char('q')), FormAction::Quit);
    }

    #[test]
    fn all_sites_tags_and_options() {
        let mut f = Form::new(setup());
        let FormAction::Run(job) = keys(&mut f, &[KeyCode::Right, KeyCode::Enter]) else {
            panic!()
        };
        assert_eq!(job.selections.len(), 2);
        let mut f = Form::new(setup());
        keys(&mut f, &[KeyCode::Left, KeyCode::Down, KeyCode::Down]);
        assert_eq!(f.pick, Pick::Tags);
        for c in "Web-Tier,quiet-zone".chars() {
            f.on_key(KeyCode::Char(c));
        }
        assert_eq!(f.tags, "Web-Tier,quiet-zone", "q types into a text field");
        keys(
            &mut f,
            &[
                KeyCode::Down,
                KeyCode::Right,
                KeyCode::Down,
                KeyCode::Char(' '),
                KeyCode::Down,
                KeyCode::Char(' '),
            ],
        );
        let FormAction::Run(job) = f.on_key(KeyCode::Enter) else {
            panic!()
        };
        assert_eq!(
            job.selections,
            vec![Selection::Tags {
                names: vec!["Web-Tier".into(), "quiet-zone".into()],
                match_mode: "any".into()
            }]
        );
        assert_eq!(job.sevs, vec![5, 4]);
        assert!(job.include_reopened && job.scores);
    }

    #[test]
    fn invalid_form_and_results() {
        let mut s = setup();
        s.sites.clear();
        let mut f = Form::new(s);
        assert_eq!(f.pick, Pick::Tags);
        let FormAction::Invalid(e) = f.on_key(KeyCode::Enter) else {
            panic!()
        };
        assert!(e.contains("required"), "{e}");
        assert!(!f.running);
        f.running = true;
        f.on_progress("Pulling detections...");
        let st = f.on_done(Ok(vec!["Wrote reports/x.xlsx".into()])).unwrap();
        assert_eq!(st, "Finished: reports/x.xlsx");
        assert_eq!(f.written, vec!["reports/x.xlsx"]);
        assert!(!f.running);
        assert!(f.on_done(Err("boom".into())).is_err());
        assert_eq!(f.lines.last().unwrap(), "Failed: boom");
        assert_eq!(f.on_key(KeyCode::Esc), FormAction::Back);
    }

    #[test]
    fn summary_lines_include_qa_warnings() {
        use crate::runbook::{conf, engine, exclude};
        let cfg = conf::builtin();
        let out = engine::build(vec![], &cfg, &Default::default());
        let mut d = crate::runbook::summarise(&out, &cfg, exclude::for_api(0));
        d.selector = "SITE-A".into();
        d.warnings = vec!["Example warning one.".into(), "Example warning two.".into()];
        let ex = runbook::Executed {
            doc: runbook::RunbookDoc {
                command: "runbook".into(),
                source: "api".into(),
                workbooks: vec![d],
                failures: vec![],
            },
            qa_failed: false,
            password: String::new(),
        };
        let l = summary_lines(&ex);
        assert!(l[0].starts_with("SITE-A: 0 host-actions"), "{l:?}");
        assert_eq!(l[1], "QA warning: Example warning one.");
        assert_eq!(l[2], "QA warning: Example warning two.");
    }
}
