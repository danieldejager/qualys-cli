//! Help must work at every level and every command must carry examples.

use std::process::{Command, Output};

fn qualys(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qualys"))
        .args(args)
        .env_remove("QUALYS_PASSWORD")
        .output()
        .expect("run qualys")
}

fn assert_full_help(args: &[&str]) {
    let o = qualys(args);
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{args:?} exit {:?}: {}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(stdout.contains("Usage:"), "{args:?} lacks Usage:\n{stdout}");
    assert!(
        stdout.contains("Examples:"),
        "{args:?} lacks Examples:\n{stdout}"
    );
}

const SUBCOMMANDS: &[&str] = &[
    "configure",
    "kb",
    "hosts",
    "findings",
    "runbook",
    "auscert",
    "gui",
    "uninstall",
    "logout",
    "docs",
    "swagger",
];

#[test]
fn version_matches_the_crate() {
    let o = qualys(&["--version"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        out.contains(version),
        "stdout {out:?} does not contain {version}"
    );
    assert_eq!(version, "1.3.2");
}

#[test]
fn top_level_help_forms() {
    assert_full_help(&["--help"]);
    assert_full_help(&["help"]);
}

#[test]
fn every_subcommand_help_form() {
    for c in SUBCOMMANDS {
        assert_full_help(&[c, "help"]);
        assert_full_help(&[c, "--help"]);
        assert_full_help(&["help", c]);
    }
}

#[test]
fn auscert_subcommand_help_forms() {
    for c in [
        "status",
        "configure",
        "fetch",
        "agent",
        "list",
        "show",
        "compare",
        "sla",
        "init-policy",
    ] {
        assert_full_help(&["auscert", c, "help"]);
        assert_full_help(&["auscert", c, "--help"]);
        assert_full_help(&["help", "auscert", c]);
    }
}

#[test]
fn findings_help_lists_patchable_findings_and_not_reboot() {
    for form in [
        &["findings", "help"][..],
        &["findings", "--help"],
        &["help", "findings"],
    ] {
        let o = qualys(form);
        assert!(o.status.success(), "{form:?}");
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.contains("--host <HOST>"), "{form:?}\n{out}");
        assert!(out.contains("[alias: --ip]"), "{form:?}\n{out}");
        assert!(out.contains("--sev <SEV[,SEV...]>"), "{form:?}\n{out}");
        assert!(out.contains("--patchable"), "{form:?}\n{out}");
        assert!(out.contains("--tag <NAME[,NAME...]>"), "{form:?}");
        assert!(
            out.contains("qualys findings --host 192.0.2.10\n"),
            "{form:?}"
        );
        assert!(
            out.contains("qualys findings --ip 192.0.2.10\n"),
            "{form:?}"
        );
        assert!(
            out.contains("qualys findings --host 192.0.2.10 --sev 3,4,5\n"),
            "{form:?}"
        );
        assert!(out.contains("qualys findings --tag SITE-B\n"), "{form:?}");
        assert!(out.contains("is_patchable"), "{form:?}");
        assert!(out.contains("PATCHABLE"), "{form:?}");
        assert!(out.contains("Patch Management"), "{form:?}");
        assert!(out.contains("reboot"), "{form:?}");
        assert!(!out.contains("--no-reboot"), "{form:?}");
        assert!(!out.contains("No-Reboot"), "{form:?}");
    }
    let missing = qualys(&["findings", "--json"]);
    assert_eq!(missing.status.code(), Some(2));
    let err = String::from_utf8_lossy(&missing.stderr);
    let v: serde_json::Value = serde_json::from_str(err.trim()).expect(&err);
    assert!(
        v["error"].as_str().unwrap_or("").contains("--host"),
        "{err}"
    );
}

#[test]
fn findings_invalid_host_fails_before_any_network() {
    let o = Command::new(env!("CARGO_BIN_EXE_qualys"))
        .args(["findings", "--host", "bad host"])
        .env("QUALYS_PASSWORD", "unused")
        .env("QUALYS_URL", "https://192.0.2.1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("invalid host"), "{err}");
    assert!(
        o.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[test]
fn hosts_help_has_cve_examples() {
    for form in [
        &["hosts", "help"][..],
        &["hosts", "--help"],
        &["help", "hosts"],
    ] {
        let o = qualys(form);
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.contains("--cve <CVE[,CVE...]>"), "{form:?}\n{out}");
        assert!(
            out.contains("qualys hosts --cve CVE-2024-12345\n"),
            "{form:?}"
        );
        assert!(out.contains("qualys hosts --cve CVE-2024-12345,CVE-2023-4567"));
        assert!(out.contains("One of --qid, --cve, --tag or --status (with no value) is required."));
    }
}

#[test]
fn hosts_qid_and_cve_are_exclusive_and_one_is_required() {
    let o = qualys(&["hosts"]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("required arguments were not provided"),
        "{err}"
    );
    assert!(err.contains("--qid") && err.contains("--cve"), "{err}");
    let o = qualys(&["hosts", "--qid", "1", "--cve", "CVE-2024-1234"]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("cannot be used with"), "{err}");
}

#[test]
fn hosts_help_has_status_mode_flags_and_examples() {
    for form in [
        &["hosts", "help"][..],
        &["hosts", "--help"],
        &["help", "hosts"],
    ] {
        let o = qualys(form);
        assert!(o.status.success(), "{form:?}");
        let out = String::from_utf8_lossy(&o.stdout);
        for flag in [
            "--status [<STATUS[,STATUS...]>]",
            "--sev <SEV[,SEV...]>",
            "--days <N>",
            "--trend",
            "--json",
            "--tag <NAME[,NAME...]>",
            "--tag-match <any|all>",
            "--verbose",
        ] {
            assert!(out.contains(flag), "{form:?} lacks {flag}\n{out}");
        }
        for ex in [
            "qualys hosts --status\n",
            "qualys hosts --status --sev 4,5 --days 90 --trend\n",
            "qualys hosts --status --sev 5 --days 30 --json\n",
            "qualys hosts --status --verbose\n",
            "qualys hosts --qid 6600963 --json\n",
        ] {
            assert!(out.contains(ex), "{form:?} lacks example {ex}");
        }
    }
    let o = qualys(&["help"]);
    assert!(String::from_utf8_lossy(&o.stdout)
        .contains("qualys hosts --status --sev 4,5 --days 90 --trend"));
}

#[test]
fn hosts_status_mode_validation() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["hosts", "--status", "--qid", "1"],
            "cannot be used with --qid or --cve",
        ),
        (
            &["hosts", "--qid", "1", "--status"],
            "cannot be used with --qid or --cve",
        ),
        (&["hosts", "--status", "Fixed"], "one of them is required"),
        (
            &["hosts", "--qid", "1", "--status", "Fixed", "--trend"],
            "work only in status mode",
        ),
        (&["hosts", "--sev", "4"], "--status"),
        (&["hosts", "--trend"], "--status"),
        (&["hosts", "--status", "--raw"], "use --json"),
    ];
    for (args, want) in cases {
        let o = qualys(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains(want), "{args:?}: {err}");
    }
}

#[test]
fn hosts_status_bad_sev_fails_before_any_network() {
    let o = Command::new(env!("CARGO_BIN_EXE_qualys"))
        .args(["hosts", "--status", "--sev", "4,9"])
        .env("QUALYS_PASSWORD", "unused")
        .env("QUALYS_URL", "https://192.0.2.1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("invalid --sev value '9'"), "{err}");
}

#[test]
fn hosts_invalid_cve_fails_before_any_network() {
    // A bad CVE is rejected before config or credentials are even read.
    let o = Command::new(env!("CARGO_BIN_EXE_qualys"))
        .args(["hosts", "--cve", "CVE-24-1"])
        .env("QUALYS_PASSWORD", "unused")
        .env("QUALYS_URL", "https://192.0.2.1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("invalid CVE id 'CVE-24-1'"), "{err}");
}

#[test]
fn short_h_exits_zero_with_usage() {
    for c in SUBCOMMANDS {
        let o = qualys(&[c, "-h"]);
        assert!(o.status.success());
        assert!(String::from_utf8_lossy(&o.stdout).contains("Usage:"));
    }
}

#[test]
fn unknown_argument_still_errors() {
    let o = qualys(&["hosts", "--bogus"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("unexpected argument"));
    let o = qualys(&["hosts", "nothelp"]);
    assert_eq!(o.status.code(), Some(2));
    let o = qualys(&["kb"]);
    assert_eq!(o.status.code(), Some(2), "missing --qid must still error");
}

#[test]
fn plain_gui_exits_1_and_names_the_text_commands() {
    let o = qualys(&["gui", "--plain"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.starts_with("error:"), "{err}");
    assert!(err.contains("qualys kb"), "{err}");
    assert!(err.contains("qualys hosts"), "{err}");
    assert!(err.contains("qualys findings"), "{err}");
    assert!(o.stdout.is_empty());
}

#[test]
fn banner_flags_are_in_help() {
    let top = String::from_utf8_lossy(&qualys(&["--help"]).stdout).into_owned();
    assert!(top.contains("--banner"), "{top}");
    assert!(top.contains("--no-banner"), "{top}");
    assert!(top.contains("--plain"), "{top}");
    assert!(top.contains("qualys --banner kb --qid 6600963\n"), "{top}");
    assert!(
        top.contains("qualys --no-banner kb --qid 6600963\n"),
        "{top}"
    );
    assert!(
        top.contains("qualys --plain hosts --qid 6600963\n"),
        "{top}"
    );
    let gui = String::from_utf8_lossy(&qualys(&["gui", "help"]).stdout).into_owned();
    assert!(gui.contains("qualys gui --banner\n"), "{gui}");
    assert!(gui.contains("qualys gui --no-banner\n"), "{gui}");
    assert!(gui.contains("qualys gui --plain\n"), "{gui}");
}

#[test]
fn json_error_is_an_object_on_stderr() {
    let o = qualys(&["kb", "--qid", "12x", "--json"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        o.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let err = String::from_utf8_lossy(&o.stderr);
    let v: serde_json::Value = serde_json::from_str(err.trim()).expect(&err);
    assert!(
        v["error"].as_str().unwrap_or("").contains("invalid QID"),
        "{err}"
    );
}

#[test]
fn output_file_gets_configure_show_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let o = qualys(&["configure", "--show", "--output", path.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        o.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(v.get("credential_stored").is_some(), "{text}");
    assert!(v.get("password").is_none(), "{text}");
}

#[test]
fn uninstall_dry_run_json_is_one_object() {
    let o = qualys(&["uninstall", "--dry-run", "--json"]);
    let stdout = String::from_utf8_lossy(&o.stdout);
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect(&stdout);
    assert_eq!(v["command"], "uninstall");
    assert_eq!(v["dry_run"], true);
    let outcome = v["outcome"].as_str().unwrap_or("");
    assert!(matches!(outcome, "done" | "failed" | "cancelled"), "{v}");
    let code = o.status.code();
    if outcome == "failed" {
        assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&o.stderr));
    } else {
        assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn export_and_gui_json_usage_errors_are_objects() {
    let bad = qualys(&["hosts", "--qid", "900001", "--export", "xml", "--json"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
    let v: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&bad.stderr).trim()).unwrap();
    assert!(v["error"].as_str().unwrap_or("").contains("csv or json"));

    let trend = qualys(&["hosts", "--status", "--export", "csv", "--json"]);
    assert_eq!(trend.status.code(), Some(2));
    let v: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&trend.stderr).trim()).unwrap();
    assert!(v["error"].as_str().unwrap_or("").contains("status mode"));

    let gui = qualys(&["gui", "--json"]);
    assert_eq!(gui.status.code(), Some(2));
    assert!(gui.stdout.is_empty());
    let v: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&gui.stderr).trim()).unwrap();
    assert!(v["error"].as_str().unwrap_or("").contains("interactive"));
}

#[test]
fn json_examples_are_in_help() {
    let kb = String::from_utf8_lossy(&qualys(&["kb", "help"]).stdout).into_owned();
    assert!(kb.contains("qualys kb --qid 6600963 --json\n"), "{kb}");
    let cfg = String::from_utf8_lossy(&qualys(&["configure", "help"]).stdout).into_owned();
    assert!(cfg.contains("qualys configure --show --json\n"), "{cfg}");
}

#[test]
fn bad_qid_exits_1_with_the_error_on_stderr_only() {
    let o = qualys(&["kb", "--qid", "12x"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.starts_with("error:"), "{err}");
    assert!(err.contains("invalid QID"), "{err}");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(!out.contains("error:"), "{out}");
    assert!(out.is_empty(), "{out}");
}

#[test]
fn gui_without_a_terminal_errors_cleanly() {
    // Under the test harness stdout is a pipe, never a TTY.
    let o = qualys(&["gui"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "no screen output when not a TTY");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("needs an interactive terminal"), "{err}");
}

#[test]
fn uninstall_and_logout_help_and_flags() {
    for c in ["uninstall", "logout"] {
        for form in [&[c, "help"][..], &[c, "--help"], &["help", c]] {
            let o = qualys(form);
            assert!(o.status.success(), "{form:?}");
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(out.contains("--dry-run") && out.contains("--yes"), "{out}");
            assert!(out.contains("Examples:"), "{out}");
        }
    }
}

#[test]
fn uninstall_without_tty_or_yes_refuses() {
    // stdin is not a terminal under the test harness; nothing is touched.
    let o = Command::new(env!("CARGO_BIN_EXE_qualys"))
        .arg("uninstall")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run qualys");
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("pass --yes"), "{err}");
    assert!(o.stdout.is_empty());
}

#[test]
fn docs_api_path_only_writes_the_embedded_page() {
    let o = qualys(&["docs", "api", "--path-only"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let path = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let html = std::fs::read_to_string(&path).unwrap();
    assert!(html.contains("SwaggerUIBundle"), "{path}");
    let dir = std::path::Path::new(&path).parent().unwrap();
    let yaml = std::fs::read_to_string(dir.join("qualys-api.yaml")).unwrap();
    assert!(yaml.contains("tag_set_include"));
    assert!(dir.join("vendor/swagger-ui-bundle.js").is_file());
    assert!(dir.join("vendor/swagger-ui.css").is_file());

    let alias = qualys(&["swagger", "show", "--json", "--path-only"]);
    assert!(
        alias.status.success(),
        "{}",
        String::from_utf8_lossy(&alias.stderr)
    );
    let text = String::from_utf8_lossy(&alias.stdout);
    assert!(text.contains("\"path\""), "{text}");
    assert!(text.contains("index.html"), "{text}");
}

#[test]
fn docs_cli_path_only_writes_html() {
    let o = qualys(&["docs", "cli", "--path-only"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let path = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let html = std::fs::read_to_string(&path).unwrap();
    assert!(html.contains("qualys CLI reference"), "{path}");
    assert!(html.contains("Exit codes"));
}
