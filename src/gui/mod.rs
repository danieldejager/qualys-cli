//! `qualys gui`: full-screen DOS style lookup by QID or CVE.
//!
//! The UI state is a pure struct ([`state::App`]); rendering is a pure
//! function ([`view::render`]); network work runs on a background thread
//! and reports back over a channel, so key handling never blocks and Q
//! always quits. The terminal is restored on exit, on error and on panic
//! (ratatui::try_init installs a panic hook that restores it first).
//!
//! Requests reuse the shared helpers: kb::credentials for the profile and
//! password, kb::post_checked through conntest for HTTP, kb::parse_vulns,
//! and hosts::collect for Host List Detection with safe pagination.
//!
//! CVE lookup: POST {url}/api/2.0/fo/knowledge_base/vuln/ with action=list,
//! details=Basic and cve=<CVE id>. The `cve` parameter is documented in the
//! Qualys Cloud Platform 10.25 API release notes ("KnowledgeBase: Add CVE
//! Endpoint to Gather QID details", sample `action=list&cve=CVE-1999-0527`);
//! it lists the QIDs that exactly match the CVE.

pub mod auscert;
pub mod csv;
pub mod runbook;
pub mod state;
pub mod view;

use crate::config::{self, Settings};
use crate::conntest::{self, DETECTION_PATH};
use crate::findings;
use crate::hosts::{self, Collected};
use crate::kb::{self, Fetcher};
use crate::secrets::KeyringStore;
use ratatui::crossterm::event::{self, Event};
use state::{Action, App, AuscertLoaded, Loaded, Query};
use std::io::IsTerminal;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    /// Draw the picture on the search screen when the terminal is tall enough.
    pub show_banner: bool,
}

/// Run one lookup. `kb_fetch` posts to the KB endpoint, `det_fetch` to the
/// Host List Detection endpoint. Pure apart from the fetchers, so it is
/// tested against fixtures and a local mock server.
pub fn load(
    query: &Query,
    kb_fetch: &Fetcher,
    det_fetch: &Fetcher,
    settings: &Settings,
    username: &str,
    password: &str,
) -> Result<Loaded, String> {
    match query {
        Query::CveInTag { cve, .. } => load(
            &Query::Cve(cve.clone()),
            kb_fetch,
            det_fetch,
            settings,
            username,
            password,
        ),
        Query::Cve(cve) => {
            let vulns = kb::cve_vulns(kb_fetch, settings, username, password, cve)?;
            Ok(Loaded::Cve {
                cve: cve.clone(),
                vulns,
            })
        }
        Query::Tags { names, match_mode } => {
            let mut form = hosts::detection_form(&[], hosts::DEFAULT_STATUS, hosts::DEFAULT_LIMIT);
            hosts::apply_tags(&mut form, names, match_mode);
            let Collected {
                hosts, truncated, ..
            } = hosts::collect(det_fetch, settings, username, password, &form, None)?;
            Ok(Loaded::Tags {
                names: names.clone(),
                match_mode: match_mode.clone(),
                hosts,
                truncated,
            })
        }
        Query::Findings {
            host,
            tags,
            match_mode,
            severities,
            patchable,
        } => {
            let sev = if severities.is_empty() {
                None
            } else {
                Some(
                    severities
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                )
            };
            let args = findings::Args {
                host: host.clone(),
                tags: tags.clone(),
                tag_match: if tags.is_empty() {
                    None
                } else {
                    Some(match_mode.clone())
                },
                sev,
                patchable: *patchable,
                ..Default::default()
            };
            let prepared = findings::prepare(&args)?;
            let report = findings::fetch_report(
                det_fetch, kb_fetch, settings, username, password, &prepared,
            )?;
            let rows = report.rows();
            Ok(Loaded::Findings {
                host: report.host,
                tags: report.tags,
                match_mode: report.tag_match.unwrap_or_else(|| "any".into()),
                rows,
                truncated: report.truncated,
                note: report.note,
                patchable: report.patchable,
            })
        }
        Query::QidInTag { qid, tag } => {
            let Loaded::Qid {
                vuln,
                hosts,
                truncated,
            } = load(
                &Query::Qid(*qid),
                kb_fetch,
                det_fetch,
                settings,
                username,
                password,
            )?
            else {
                unreachable!("QID lookup result")
            };
            // Same detection status and request as the plain QID lookup,
            // plus the Host List Detection tag filter.
            let mut form =
                hosts::detection_form(&[*qid], hosts::DEFAULT_STATUS, hosts::DEFAULT_LIMIT);
            hosts::apply_tags(&mut form, std::slice::from_ref(tag), "any");
            let Collected {
                hosts: tagged,
                truncated: tag_truncated,
                ..
            } = hosts::collect(det_fetch, settings, username, password, &form, None)
                .map_err(|e| tag_error(tag, e))?;
            // The unfiltered lookup already found hosts, so an empty tagged
            // result means the tag is unknown or holds none of them.
            if tagged.is_empty() && !hosts.is_empty() {
                let mut probe =
                    hosts::detection_form(&[], hosts::DEFAULT_STATUS, hosts::DEFAULT_LIMIT);
                hosts::apply_tags(&mut probe, std::slice::from_ref(tag), "any");
                let seen = hosts::collect(det_fetch, settings, username, password, &probe, None)
                    .map_err(|e| tag_error(tag, e))?;
                if seen.hosts.is_empty() {
                    return Err(format!(
                        "No hosts tagged {tag} were found: the tag may be unknown, or no tagged host has an open detection"
                    ));
                }
                return Err(format!(
                    "Nothing matches QID {qid} in tag {tag}: hosts carry the tag, but none has an open detection for this QID"
                ));
            }
            Ok(Loaded::Qid {
                vuln,
                hosts: tagged,
                truncated: truncated.or(tag_truncated),
            })
        }
        Query::Qid(q) => {
            let ids = q.to_string();
            let form = [
                ("action", "list"),
                ("details", "All"),
                ("ids", ids.as_str()),
            ];
            let body = kb::post_checked(kb_fetch, settings, username, password, &form)?;
            let vuln = kb::parse_vulns(&body, password)?
                .into_iter()
                .find(|v| v.qid == ids)
                .ok_or_else(|| format!("QID {q} not found in the Knowledge Base"))?;
            let base = hosts::detection_form(&[*q], hosts::DEFAULT_STATUS, hosts::DEFAULT_LIMIT);
            let Collected {
                hosts, truncated, ..
            } = hosts::collect(det_fetch, settings, username, password, &base, None)?;
            Ok(Loaded::Qid {
                vuln: Box::new(vuln),
                hosts,
                truncated,
            })
        }
    }
}

/// Plain wording for a detection request error while a tag filter is set.
fn tag_error(tag: &str, e: String) -> String {
    if e.to_ascii_lowercase().contains("tag") {
        format!("Unknown tag '{tag}', or the tag could not be used: {e}")
    } else {
        e
    }
}

/// Resolve credentials and run [`load`] with the real HTTP client.
fn load_live(profile: Option<&str>, query: &Query) -> Result<Loaded, String> {
    let config_path = config::default_config_path()?;
    let env = |k: &str| std::env::var(k).ok();
    let (settings, username, password) =
        kb::credentials(profile, &config_path, &env, &KeyringStore)?;
    let kb_fetch = |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form(&s.url, s, u, p, f)
    };
    let det_fetch = |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form_to(&s.url, DETECTION_PATH, s, u, p, f)
    };
    load(
        query, &kb_fetch, &det_fetch, &settings, &username, &password,
    )
}

/// Messages from a background runbook build.
enum RunbookMsg {
    Progress(String),
    Done(Result<Vec<String>, String>),
}

enum AuscertMsg {
    Progress {
        id: u64,
        done: usize,
        total: usize,
        cached: usize,
        looked_up: usize,
    },
    Done(u64, Result<AuscertLoaded, String>),
}

fn auscert_kb_live(
    profile: Option<&str>,
    bulletin_id: &str,
    cves: &[String],
    cancel: &std::sync::atomic::AtomicBool,
    refresh: bool,
    progress: &mut dyn FnMut(usize, usize, usize, usize),
) -> Result<AuscertLoaded, String> {
    let config_path = config::default_config_path()?;
    let env = |k: &str| std::env::var(k).ok();
    let db_path = crate::auscert::gui_database_path()?;
    let saved_at = crate::auscert::cache_saved_at();
    let (settings, username, password) =
        kb::credentials(profile, &config_path, &env, &KeyringStore)?;
    let kb_fetch = |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form(&s.url, s, u, p, f)
    };
    let found = auscert::lookup_bulletin(
        &kb_fetch,
        &auscert::BulletinJob {
            settings: &settings,
            username: &username,
            password: &password,
            bulletin_id,
            cves,
            cancel,
            db_path: &db_path,
            refresh,
            saved_at: &saved_at,
        },
        progress,
    )?;
    Ok(AuscertLoaded::Qids(found))
}

fn auscert_hosts_live(
    profile: Option<&str>,
    qid: u64,
    cancel: &std::sync::atomic::AtomicBool,
    refresh: bool,
) -> Result<AuscertLoaded, String> {
    let config_path = config::default_config_path()?;
    let env = |k: &str| std::env::var(k).ok();
    let (settings, username, password) =
        kb::credentials(profile, &config_path, &env, &KeyringStore)?;
    let det_fetch = |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form_to(&s.url, DETECTION_PATH, s, u, p, f)
    };
    let (hosts, truncated, from_cache) = auscert::lookup_hosts_gui(
        &det_fetch, &settings, &username, &password, qid, cancel, refresh,
    )?;
    Ok(AuscertLoaded::Hosts {
        qid: qid.to_string(),
        hosts,
        truncated,
        from_cache,
    })
}

/// Read sites.toml and the rule files for the Runbook screen.
fn runbook_setup() -> runbook::Setup {
    let cwd = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|_| ".".into());
    let mut s = runbook::Setup {
        out_dir: cwd,
        ..Default::default()
    };
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => {
            s.problem = Some(e);
            return s;
        }
    };
    let dir = config_path
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default();
    let rules_dir = crate::runbook::conf::default_rules_dir(&config_path);
    s.rules_dir = rules_dir.display().to_string();
    match crate::runbook::conf::load(&dir, &rules_dir) {
        Ok(cfg) => {
            s.rules_dir = cfg.rules_dir.display().to_string();
            s.sites = cfg.sites;
            s.defaults_used = cfg.defaults_used;
        }
        Err(e) => s.problem = Some(e),
    }
    s
}

/// Build the workbooks for a job with the real HTTP client.
fn runbook_live(
    job: &crate::runbook::Job,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<String>, String> {
    let config_path = config::default_config_path()?;
    let env = |k: &str| std::env::var(k).ok();
    let post = crate::runbook::api::live_poster;
    let sleep = |d: Duration| std::thread::sleep(d);
    let renv = crate::runbook::Env {
        config_path,
        env: &env,
        store: &KeyringStore,
        post: &post,
        sleep: &sleep,
    };
    let ex = crate::runbook::execute(job, &renv, progress)?;
    Ok(runbook::summary_lines(&ex))
}

/// Restores the terminal when dropped (normal exit and error paths).
struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

pub fn run(args: &Args) -> Result<(), String> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(
            "qualys gui needs an interactive terminal (stdin and stdout must be a TTY); \
                    use qualys kb, qualys hosts or qualys findings for plain output"
                .into(),
        );
    }
    let theme = view::Theme::from_env(std::env::var("NO_COLOR").ok());
    let mut terminal =
        ratatui::try_init().map_err(|e| format!("could not start the terminal UI: {e}"))?;
    let _restore = Restore;
    let mut app = App::new();
    let (tx, rx) = mpsc::channel::<(u64, Result<Loaded, String>)>();
    let (rtx, rrx) = mpsc::channel::<RunbookMsg>();
    let (atx, arx) = mpsc::channel::<AuscertMsg>();
    let mut noted_banner = false;
    loop {
        if args.show_banner && !noted_banner {
            let area = terminal
                .size()
                .map_err(|e| format!("terminal error: {e}"))?;
            if view::banner_fits(true, area.width, area.height) {
                noted_banner = true;
                if let Ok(cfg) = config::default_config_path() {
                    let _ = crate::banner::mark_done(&crate::banner::flag_path(&cfg));
                }
            }
        }
        terminal
            .draw(|f| view::draw(f, &mut app, theme, args.show_banner))
            .map_err(|e| format!("terminal error: {e}"))?;
        let mut action = Action::None;
        if event::poll(Duration::from_millis(100)).map_err(|e| format!("terminal error: {e}"))? {
            if let Event::Key(k) = event::read().map_err(|e| format!("terminal error: {e}"))? {
                action = app.on_key(k);
            }
        }
        if action == Action::None {
            if let Ok((id, result)) = rx.try_recv() {
                action = app.on_loaded(id, result);
            }
        }
        while let Ok(m) = rrx.try_recv() {
            match m {
                RunbookMsg::Progress(l) => app.runbook_progress(&l),
                RunbookMsg::Done(r) => app.runbook_done(r),
            }
        }
        while let Ok(m) = arx.try_recv() {
            match m {
                AuscertMsg::Progress {
                    id,
                    done,
                    total,
                    cached,
                    looked_up,
                } => app.auscert_progress(id, done, total, cached, looked_up),
                AuscertMsg::Done(id, result) => app.on_auscert_loaded(id, result),
            }
        }
        match action {
            Action::None => {}
            Action::Quit => return Ok(()),
            Action::Fetch { id, query } => {
                let tx = tx.clone();
                let profile = args.profile.clone();
                std::thread::spawn(move || {
                    let r = load_live(profile.as_deref(), &query);
                    let _ = tx.send((id, r));
                });
            }
            Action::OpenRunbook => app.open_runbook(runbook_setup()),
            Action::OpenAuscert => app.open_auscert(crate::auscert::list_stored_bulletins()),
            Action::AuscertKb {
                id,
                bulletin_id,
                cves,
                refresh,
            } => {
                let atx = atx.clone();
                let profile = args.profile.clone();
                let cancel = app.auscert_cancel.clone();
                std::thread::spawn(move || {
                    let ptx = atx.clone();
                    let mut progress =
                        |done: usize, total: usize, cached: usize, looked_up: usize| {
                            let _ = ptx.send(AuscertMsg::Progress {
                                id,
                                done,
                                total,
                                cached,
                                looked_up,
                            });
                        };
                    let r = auscert_kb_live(
                        profile.as_deref(),
                        &bulletin_id,
                        &cves,
                        &cancel,
                        refresh,
                        &mut progress,
                    );
                    let _ = atx.send(AuscertMsg::Done(id, r));
                });
            }
            Action::AuscertHosts { id, qid, refresh } => {
                let atx = atx.clone();
                let profile = args.profile.clone();
                let cancel = app.auscert_cancel.clone();
                std::thread::spawn(move || {
                    let r = auscert_hosts_live(profile.as_deref(), qid, &cancel, refresh);
                    let _ = atx.send(AuscertMsg::Done(id, r));
                });
            }
            Action::Runbook(job) => {
                let rtx = rtx.clone();
                std::thread::spawn(move || {
                    let ptx = rtx.clone();
                    let mut progress = |l: &str| {
                        let _ = ptx.send(RunbookMsg::Progress(l.to_string()));
                    };
                    let r = runbook_live(&job, &mut progress);
                    let _ = rtx.send(RunbookMsg::Done(r));
                });
            }
            Action::Copy(text) => {
                let n = text.lines().filter(|l| !l.is_empty()).count();
                match crate::osc52::write(&text) {
                    Ok(()) => app.copied(n),
                    Err(e) => app.error(format!("Copy failed: {e}")),
                }
            }
            Action::ExportCsv | Action::ExportJson => {
                let json = matches!(action, Action::ExportJson);
                if matches!(
                    app.screen,
                    state::Screen::Findings | state::Screen::FindingDetail
                ) {
                    let ext = if json { "json" } else { "csv" };
                    let stem =
                        findings::export_stem(app.findings_host.as_deref(), &app.findings_tags);
                    let rows = app.finding_rows.clone();
                    let n = rows.len();
                    let r = std::env::current_dir()
                        .map_err(|e| e.to_string())
                        .and_then(|d| findings::export_named(&d, &stem, &rows, ext));
                    match r {
                        Ok(p) => app.info(format!("Exported {n} findings to {}", p.display())),
                        Err(e) => app.error(format!("Export failed: {e}")),
                    }
                } else {
                    let qid = app.vuln.as_ref().map(|v| v.qid.clone()).unwrap_or_default();
                    let r = std::env::current_dir()
                        .map_err(|e| e.to_string())
                        .and_then(|d| {
                            if app.vuln.is_none() && !app.tags.is_empty() {
                                let stem = crate::hosts::export_stem(&[], &app.tags);
                                let ext = if json { "json" } else { "csv" };
                                crate::hosts::export_named(&d, &stem, &[], &app.hosts, ext)
                            } else if json {
                                crate::hosts::export_gui_json(&d, &qid, &app.hosts)
                            } else {
                                csv::export(&d, &qid, &app.hosts)
                            }
                        });
                    app.on_exported(r.map(|p| p.display().to_string()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntest::{mock, TestError};

    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";
    const KB: &str = include_str!("../testdata/kb_vuln_list_synthetic.xml");
    const HOSTS: &str = include_str!("../testdata/hosts_gui_synthetic.xml");
    const NO_MATCH: &str = include_str!("../testdata/kb_no_match_synthetic.xml");

    fn settings(url: &str) -> Settings {
        Settings {
            profile: "default".into(),
            url: url.into(),
            username: Some("alice".into()),
            timeout_secs: 5,
            verify_tls: true,
            proxy: None,
        }
    }

    fn never(
        _: &Settings,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<(u16, String), TestError> {
        panic!("must not be called")
    }

    #[test]
    fn cve_lookup_sends_cve_param_to_kb_endpoint() {
        let (base, rx) = mock::serve_with(200, KB);
        let kb_fetch = move |s: &Settings, u: &str, p: &str, f: &[(&str, &str)]| {
            conntest::post_form(&base, s, u, p, f)
        };
        let r = load(
            &Query::Cve("CVE-2099-0001".into()),
            &kb_fetch,
            &never,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap();
        let Loaded::Cve { cve, vulns } = r else {
            panic!()
        };
        assert_eq!(cve, "CVE-2099-0001");
        assert_eq!(vulns.len(), 2);
        let req = rx.recv().unwrap();
        assert!(
            req.starts_with("POST /api/2.0/fo/knowledge_base/vuln/ HTTP/1.1"),
            "{req}"
        );
        assert!(
            req.ends_with("action=list&details=Basic&cve=CVE-2099-0001"),
            "{req}"
        );
        assert!(!req.contains(PW));
    }

    #[test]
    fn qid_lookup_gets_kb_entry_and_hosts() {
        let kb_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert_eq!(
                f,
                &[("action", "list"), ("details", "All"), ("ids", "900001")]
            );
            Ok((200, KB.to_string()))
        };
        let det_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.contains(&("qids", "900001")));
            assert!(f.contains(&("status", "New,Active,Re-Opened")));
            Ok((200, HOSTS.to_string()))
        };
        let r = load(
            &Query::Qid(900001),
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap();
        let Loaded::Qid {
            vuln,
            hosts,
            truncated,
        } = r
        else {
            panic!()
        };
        assert_eq!(vuln.title, "Synthetic Example Remote Code Execution");
        assert_eq!(hosts.len(), 3);
        assert_eq!(truncated, None);
    }

    #[test]
    fn tag_lookup_sends_host_list_detection_tag_params() {
        let kb_fetch = never;
        let det_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(!f.iter().any(|(k, _)| *k == "qids"));
            assert!(f.contains(&("use_tags", "1")));
            assert!(f.contains(&("tag_set_by", "name")));
            assert!(f.contains(&("tag_include_selector", "all")));
            assert!(f.contains(&("tag_set_include", "Web,Database")));
            assert!(f.contains(&("status", "New,Active,Re-Opened")));
            assert!(f.contains(&("output_format", "XML")));
            Ok((200, HOSTS.to_string()))
        };
        let r = load(
            &Query::Tags {
                names: vec!["Web".into(), "Database".into()],
                match_mode: "all".into(),
            },
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap();
        let Loaded::Tags {
            names,
            match_mode,
            hosts,
            ..
        } = r
        else {
            panic!()
        };
        assert_eq!(names, ["Web", "Database"]);
        assert_eq!(match_mode, "all");
        assert_eq!(hosts.len(), 3);
    }

    #[test]
    fn findings_lookup_lists_severity_3_to_5_without_patchable_filter() {
        let det_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.contains(&("ips", "192.0.2.10")));
            assert!(f.contains(&("status", "New,Active,Re-Opened")));
            assert!(f.contains(&("severities", "5,4,3")));
            assert!(!f.iter().any(|(k, _)| *k == "qids"));
            Ok((
                200,
                include_str!("../testdata/findings_detection_synthetic.xml").to_string(),
            ))
        };
        let kb_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(!f.iter().any(|(k, _)| *k == "is_patchable"));
            assert!(f.contains(&("details", "All")));
            Ok((
                200,
                include_str!("../testdata/kb_vuln_list_synthetic.xml").to_string(),
            ))
        };
        let r = load(
            &Query::Findings {
                host: Some("192.0.2.10".into()),
                tags: vec![],
                match_mode: "any".into(),
                severities: findings::GUI_DEFAULT_SEV.to_vec(),
                patchable: false,
            },
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap();
        let Loaded::Findings {
            rows,
            note,
            patchable,
            ..
        } = r
        else {
            panic!("findings")
        };
        assert!(note.is_none(), "{note:?}");
        assert!(!patchable);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].finding.qid, "900001");
        assert_eq!(rows[0].host_ip, "192.0.2.10");
        assert!(rows[0].finding.solution.contains("Synthetic solution"));
        // Severity 2 (900002) is outside the GUI default 3–5 filter.
        assert!(!rows.iter().any(|r| r.finding.qid == "900002"));
    }

    #[test]
    fn errors_are_reported_and_scrubbed() {
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, NO_MATCH.to_string()));
        let e = load(
            &Query::Qid(42),
            &kb_fetch,
            &never,
            &settings("https://x.invalid"),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(e.contains("QID 42 not found"), "{e}");
        let leaky = |_: &Settings, _: &str, p: &str, _: &[(&str, &str)]| {
            Ok((401, format!("<html>{p}</html>")))
        };
        let e = load(
            &Query::Qid(1),
            &leaky,
            &never,
            &settings("https://x.invalid"),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(e.contains("401"), "{e}");
        assert!(!e.contains(PW));
        let net = |_: &Settings, _: &str, p: &str, _: &[(&str, &str)]| {
            Err(TestError::Network(format!("boom {p}")))
        };
        let e = load(
            &Query::Cve("CVE-2099-0001".into()),
            &net,
            &never,
            &settings("https://x.invalid"),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(!e.contains(PW));
    }

    fn form_value<'a>(f: &'a [(&str, &str)], k: &str) -> Option<&'a str> {
        f.iter().find(|(n, _)| *n == k).map(|(_, v)| *v)
    }

    #[test]
    fn qid_in_tag_sends_the_tag_filter_and_returns_tagged_hosts() {
        let det_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert_eq!(form_value(f, "qids"), Some("900001"));
            assert_eq!(form_value(f, "status"), Some("New,Active,Re-Opened"));
            if form_value(f, "use_tags").is_some() {
                assert_eq!(form_value(f, "tag_set_by"), Some("name"));
                assert_eq!(form_value(f, "tag_include_selector"), Some("any"));
                assert_eq!(form_value(f, "tag_set_include"), Some("SITE-A"));
            }
            Ok((200, HOSTS.to_string()))
        };
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, KB.to_string()));
        let q = Query::QidInTag {
            qid: 900001,
            tag: "SITE-A".into(),
        };
        let r = load(
            &q,
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap();
        let Loaded::Qid { hosts, .. } = r else {
            panic!()
        };
        assert_eq!(hosts.len(), 3);
    }

    #[test]
    fn cve_in_tag_only_resolves_the_cve() {
        let kb_fetch = |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            assert!(f.iter().any(|(k, v)| *k == "cve" && *v == "CVE-2099-0001"));
            Ok((200, KB.to_string()))
        };
        let q = Query::CveInTag {
            cve: "CVE-2099-0001".into(),
            tag: "SITE-A".into(),
        };
        let r = load(
            &q,
            &kb_fetch,
            &never,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap();
        let Loaded::Cve { vulns, .. } = r else {
            panic!()
        };
        assert_eq!(vulns.len(), 2);
    }

    #[test]
    fn qid_in_tag_says_plainly_when_nothing_matches_or_the_tag_is_unknown() {
        let kb_fetch =
            |_: &Settings, _: &str, _: &str, _: &[(&str, &str)]| Ok((200, KB.to_string()));
        let empty = include_str!("../testdata/hosts_empty_synthetic.xml");
        let q = Query::QidInTag {
            qid: 900001,
            tag: "SITE-B".into(),
        };
        // Tagged request empty, unfiltered QID has hosts, tag probe has hosts:
        // the tag exists but nothing in it matches the QID.
        let det_fetch = move |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            let tagged = form_value(f, "use_tags").is_some();
            let with_qid = form_value(f, "qids").is_some();
            if tagged && with_qid {
                Ok((200, empty.to_string()))
            } else {
                Ok((200, HOSTS.to_string()))
            }
        };
        let e = load(
            &q,
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(
            e.starts_with("Nothing matches QID 900001 in tag SITE-B"),
            "{e}"
        );

        // Tag probe empty too: the tag may be unknown.
        let det_fetch = move |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            if form_value(f, "use_tags").is_some() {
                Ok((200, empty.to_string()))
            } else {
                Ok((200, HOSTS.to_string()))
            }
        };
        let e = load(
            &q,
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(e.starts_with("No hosts tagged SITE-B were found"), "{e}");

        // The API rejects the tag.
        let err = include_str!("../testdata/simple_return_error_synthetic.xml").replace(
            "parameter ids has invalid value",
            "tag SITE-B does not exist",
        );
        let det_fetch = move |_: &Settings, _: &str, _: &str, f: &[(&str, &str)]| {
            if form_value(f, "use_tags").is_some() {
                Ok((200, err.clone()))
            } else {
                Ok((200, HOSTS.to_string()))
            }
        };
        let e = load(
            &q,
            &kb_fetch,
            &det_fetch,
            &settings("https://unused.invalid"),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(e.starts_with("Unknown tag 'SITE-B'"), "{e}");
    }
}
