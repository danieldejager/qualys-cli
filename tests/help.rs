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
