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

const SUBCOMMANDS: &[&str] = &["configure", "kb", "hosts", "gui"];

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
        assert!(out.contains("Exactly one of --qid or --cve is required."));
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
fn gui_without_a_terminal_errors_cleanly() {
    // Under the test harness stdout is a pipe, never a TTY.
    let o = qualys(&["gui"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "no screen output when not a TTY");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("needs an interactive terminal"), "{err}");
}
