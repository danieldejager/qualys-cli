//! `qualys uninstall` and `qualys logout`: remove what the CLI stores.
//!
//! What the CLI stores (kept in one place so nothing is missed):
//! * OS keystore entries: service [`secrets::SERVICE`], account = profile
//!   name, one per profile. Keystores cannot be listed, so every candidate
//!   profile is probed: profiles in the config file, [`config::DEFAULT_PROFILE`]
//!   and QUALYS_PROFILE. Secret values are never printed.
//! * Per-user directories from [`config::state_dirs`] (the config directory
//!   holding [`config::CONFIG_FILE`], plus cache and data directories).
//!
//! It never deletes its own binary; it prints the command to do so.

use crate::config::{self, DEFAULT_PROFILE};
use crate::secrets::{SecretError, SecretStore, SERVICE};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Keystore entries, config, cache and any other state.
    Uninstall,
    /// Keystore entries only.
    Logout,
}

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub dry_run: bool,
    pub yes: bool,
    /// One JSON status object instead of the text inventory.
    pub json: bool,
    /// When set with json, write the object here instead of stdout.
    pub output: Option<PathBuf>,
}

pub struct Ctx<'a> {
    pub config_path: PathBuf,
    pub state_dirs: Vec<PathBuf>,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub store: &'a dyn SecretStore,
    pub out: &'a mut dyn Write,
    pub is_tty: bool,
    /// Asks the question and returns true for yes. Only called on a TTY.
    pub confirm: &'a mut dyn FnMut(&str) -> bool,
    /// Path of the running binary, for the removal hint.
    pub exe: Option<PathBuf>,
}

/// Outcome: Ok(()) when everything listed was removed (or nothing to do).
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Cancelled,
    /// Number of items that could not be removed.
    Failed(usize),
}

#[derive(Debug, Default)]
pub struct Inventory {
    /// Profiles with a keystore entry.
    pub accounts: Vec<String>,
    /// Profiles that could not be checked, with the reason.
    pub unchecked: Vec<(String, String)>,
    /// Existing directories (uninstall only).
    pub dirs: Vec<PathBuf>,
    /// The config file when it lies outside every directory above.
    pub files: Vec<PathBuf>,
}

impl Inventory {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.dirs.is_empty() && self.files.is_empty()
    }
}

/// Error used when not on a TTY and without --yes.
pub const NEED_YES: &str = "refusing to remove anything without confirmation: not running in a terminal, so pass --yes (or --dry-run to only list)";

/// Candidate profile names whose keystore entry may exist.
pub fn candidate_profiles(config_path: &Path, env: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut v = vec![DEFAULT_PROFILE.to_string()];
    if let Ok(f) = config::load(config_path) {
        v.extend(f.profiles.keys().cloned());
    }
    if let Some(p) = env("QUALYS_PROFILE").map(|s| s.trim().to_string()) {
        if !p.is_empty() {
            v.push(p);
        }
    }
    let mut out: Vec<String> = Vec::new();
    for p in v {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

fn has_entry(store: &dyn SecretStore, account: &str) -> Result<bool, SecretError> {
    // The value is dropped at once and never shown.
    store.get(account).map(|v| v.is_some())
}

pub fn inventory(mode: Mode, ctx: &Ctx) -> Inventory {
    let mut inv = Inventory::default();
    for p in candidate_profiles(&ctx.config_path, ctx.env) {
        match has_entry(ctx.store, &p) {
            Ok(true) => inv.accounts.push(p),
            Ok(false) => {}
            Err(e) => inv.unchecked.push((p, e.to_string())),
        }
    }
    if mode == Mode::Uninstall {
        for d in &ctx.state_dirs {
            if d.exists() {
                inv.dirs.push(d.clone());
            }
        }
        let inside = inv.dirs.iter().any(|d| ctx.config_path.starts_with(d));
        if !inside && ctx.config_path.exists() {
            inv.files.push(ctx.config_path.clone());
        }
    }
    inv
}

fn label(account: &str) -> String {
    format!("service \"{SERVICE}\", account \"{account}\"")
}

fn print_inventory(mode: Mode, inv: &Inventory, ctx: &mut Ctx) -> std::io::Result<()> {
    let o = &mut ctx.out;
    let what = match mode {
        Mode::Uninstall => "qualys-cli data on this computer",
        Mode::Logout => "stored qualys-cli credentials",
    };
    writeln!(o, "Found {what}:")?;
    writeln!(o, "  Credentials in {}:", ctx.store.name())?;
    if inv.accounts.is_empty() && inv.unchecked.is_empty() {
        writeln!(o, "    (none)")?;
    }
    for a in &inv.accounts {
        writeln!(o, "    {}", label(a))?;
    }
    for (a, e) in &inv.unchecked {
        writeln!(o, "    could not check {}: {e}", label(a))?;
    }
    if mode == Mode::Uninstall {
        writeln!(o, "  Files and directories:")?;
        if inv.dirs.is_empty() && inv.files.is_empty() {
            writeln!(o, "    (none)")?;
        }
        for d in &inv.dirs {
            writeln!(o, "    {} (directory and everything in it)", d.display())?;
        }
        for f in &inv.files {
            writeln!(o, "    {}", f.display())?;
        }
    }
    Ok(())
}

/// POSIX single quoting.
fn sh_quote(p: &str) -> String {
    format!("'{}'", p.replace('\'', "'\\''"))
}

/// The command that removes the binary, for this platform.
pub fn remove_binary_hint(exe: &Path, windows: bool) -> String {
    let p = exe.display().to_string();
    if windows {
        format!(
            "To remove the program itself, close this window first (a running .exe is locked), then in PowerShell run:\n  Remove-Item -LiteralPath '{}'",
            p.replace('\'', "''")
        )
    } else {
        format!("To remove the program itself, run:\n  rm {}", sh_quote(&p))
    }
}

pub fn run(mode: Mode, args: &Args, ctx: &mut Ctx) -> Result<Outcome, String> {
    if args.json {
        return run_json(mode, args, ctx);
    }
    let w = |e: std::io::Error| format!("output error: {e}");
    // Refuse before touching anything when no one can confirm.
    if mode == Mode::Uninstall && !args.dry_run && !args.yes && !ctx.is_tty {
        return Err(NEED_YES.into());
    }
    let inv = inventory(mode, ctx);
    print_inventory(mode, &inv, ctx).map_err(w)?;
    let unchecked = inv.unchecked.len();
    let finish = |ctx: &mut Ctx| -> std::io::Result<()> {
        if mode == Mode::Uninstall {
            if let Some(exe) = &ctx.exe {
                writeln!(ctx.out)?;
                writeln!(ctx.out, "{}", remove_binary_hint(exe, cfg!(windows)))?;
            }
            writeln!(
                ctx.out,
                "Also remove any PATH entry you added for qualys (shell profile or Windows Environment Variables)."
            )?;
        }
        Ok(())
    };
    if inv.is_empty() {
        writeln!(ctx.out, "Nothing to remove.").map_err(w)?;
        finish(ctx).map_err(w)?;
        return Ok(if unchecked > 0 {
            Outcome::Failed(unchecked)
        } else {
            Outcome::Done
        });
    }
    if args.dry_run {
        writeln!(ctx.out, "Dry run: nothing was changed.").map_err(w)?;
        return Ok(Outcome::Done);
    }
    // Logout only removes credentials (re-creatable with qualys configure),
    // so it does not ask; uninstall asks on a TTY unless --yes.
    if mode == Mode::Uninstall && !args.yes && !(ctx.confirm)("Remove all of the above? [y/N] ") {
        writeln!(ctx.out, "Cancelled: nothing was changed.").map_err(w)?;
        return Ok(Outcome::Cancelled);
    }
    let mut failures: Vec<String> = Vec::new();
    let mut removed = 0usize;
    for a in &inv.accounts {
        match ctx.store.delete(a) {
            Ok(_) => {
                removed += 1;
                writeln!(ctx.out, "Removed credential {}", label(a)).map_err(w)?;
            }
            Err(e) => failures.push(format!("credential {}: {e}", label(a))),
        }
    }
    for d in &inv.dirs {
        match std::fs::remove_dir_all(d) {
            Ok(()) => {
                removed += 1;
                writeln!(ctx.out, "Removed {}", d.display()).map_err(w)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failures.push(format!("{}: {e}", d.display())),
        }
    }
    for f in &inv.files {
        match std::fs::remove_file(f) {
            Ok(()) => {
                removed += 1;
                writeln!(ctx.out, "Removed {}", f.display()).map_err(w)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failures.push(format!("{}: {e}", f.display())),
        }
    }
    for (a, e) in &inv.unchecked {
        failures.push(format!("could not check {}: {e}", label(a)));
    }
    writeln!(ctx.out, "Removed {removed} item(s).").map_err(w)?;
    if !failures.is_empty() {
        writeln!(ctx.out, "Could not remove {} item(s):", failures.len()).map_err(w)?;
        for f in &failures {
            writeln!(ctx.out, "  {f}").map_err(w)?;
        }
    }
    finish(ctx).map_err(w)?;
    Ok(if failures.is_empty() {
        Outcome::Done
    } else {
        Outcome::Failed(failures.len())
    })
}

fn run_json(mode: Mode, args: &Args, ctx: &mut Ctx) -> Result<Outcome, String> {
    if mode == Mode::Uninstall && !args.dry_run && !args.yes && !ctx.is_tty {
        return Err(NEED_YES.into());
    }
    let inv = inventory(mode, ctx);
    let command = match mode {
        Mode::Uninstall => "uninstall",
        Mode::Logout => "logout",
    };
    let mut removed_credentials = Vec::new();
    let mut removed_paths = Vec::new();
    let mut failures = Vec::new();
    let mut note: Option<String> = None;
    let outcome;
    if inv.is_empty() {
        note = Some("Nothing to remove.".into());
        outcome = if inv.unchecked.is_empty() {
            "done"
        } else {
            "failed"
        };
    } else if args.dry_run {
        note = Some("Dry run: nothing was changed.".into());
        outcome = "done";
    } else if mode == Mode::Uninstall
        && !args.yes
        && !(ctx.confirm)("Remove all of the above? [y/N] ")
    {
        note = Some("Cancelled: nothing was changed.".into());
        outcome = "cancelled";
    } else {
        for a in &inv.accounts {
            match ctx.store.delete(a) {
                Ok(_) => removed_credentials.push(a.clone()),
                Err(e) => failures.push(format!("credential {}: {e}", label(a))),
            }
        }
        if mode == Mode::Uninstall {
            for d in &inv.dirs {
                match std::fs::remove_dir_all(d) {
                    Ok(()) => removed_paths.push(d.display().to_string()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => failures.push(format!("{}: {e}", d.display())),
                }
            }
            for f in &inv.files {
                match std::fs::remove_file(f) {
                    Ok(()) => removed_paths.push(f.display().to_string()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => failures.push(format!("{}: {e}", f.display())),
                }
            }
        }
        for (a, e) in &inv.unchecked {
            failures.push(format!("could not check {}: {e}", label(a)));
        }
        outcome = if failures.is_empty() {
            "done"
        } else {
            "failed"
        };
    }
    let binary_hint = if mode == Mode::Uninstall {
        ctx.exe
            .as_ref()
            .map(|exe| remove_binary_hint(exe, cfg!(windows)))
    } else {
        None
    };
    let doc = serde_json::json!({
        "command": command,
        "outcome": outcome,
        "dry_run": args.dry_run,
        "credentials": inv.accounts,
        "unchecked": inv.unchecked.iter().map(|(a, e)| serde_json::json!({"account": a, "error": e})).collect::<Vec<_>>(),
        "directories": inv.dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "files": inv.files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "removed_credentials": removed_credentials,
        "removed_paths": removed_paths,
        "failures": failures,
        "note": note,
        "binary_hint": binary_hint,
    });
    crate::jsonout::write_json_to(ctx.out, args.output.as_deref(), &doc, "")?;
    Ok(match outcome {
        "cancelled" => Outcome::Cancelled,
        "failed" => Outcome::Failed(failures.len()),
        _ => Outcome::Done,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigFile, ProfileFile};
    use crate::secrets::fake::MemStore;
    use std::cell::RefCell;

    const PW1: &str = "Zebra-Quokka-7731-NotARealPassword";
    const PW2: &str = "Otter-Lynx-4410-AlsoNotReal";

    /// Wraps a MemStore; delete of `fail_on` fails.
    struct Flaky {
        inner: MemStore,
        fail_on: &'static str,
    }
    impl SecretStore for Flaky {
        fn name(&self) -> &'static str {
            "Test Store"
        }
        fn get(&self, a: &str) -> Result<Option<String>, SecretError> {
            self.inner.get(a)
        }
        fn set(&self, a: &str, s: &str) -> Result<(), SecretError> {
            self.inner.set(a, s)
        }
        fn delete(&self, a: &str) -> Result<bool, SecretError> {
            if a == self.fail_on {
                return Err(SecretError::Other("access denied".into()));
            }
            self.inner.delete(a)
        }
    }

    struct Fx {
        _tmp: tempfile::TempDir,
        cfg_dir: PathBuf,
        cache_dir: PathBuf,
        config_path: PathBuf,
        store: MemStore,
    }

    fn fixture() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("config").join(config::APP_NAME);
        let cache_dir = tmp.path().join("cache").join(config::APP_NAME);
        let config_path = cfg_dir.join(config::CONFIG_FILE);
        let mut f = ConfigFile::default();
        f.profiles.insert("default".into(), ProfileFile::default());
        f.profiles.insert("eu".into(), ProfileFile::default());
        config::save(&config_path, &f).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(cache_dir.join("kb.cache"), "x").unwrap();
        let store = MemStore::default();
        store.set("default", PW1).unwrap();
        store.set("eu", PW2).unwrap();
        Fx {
            _tmp: tmp,
            cfg_dir,
            cache_dir,
            config_path,
            store,
        }
    }

    struct Ran {
        res: Result<Outcome, String>,
        out: String,
        asked: usize,
    }

    fn go(mode: Mode, a: &Args, fx: &Fx, store: &dyn SecretStore, tty: bool, answer: bool) -> Ran {
        let env = |_: &str| None;
        let mut buf = Vec::new();
        let asked = RefCell::new(0);
        let mut confirm = |_: &str| {
            *asked.borrow_mut() += 1;
            answer
        };
        let res = {
            let mut ctx = Ctx {
                config_path: fx.config_path.clone(),
                state_dirs: vec![fx.cfg_dir.clone(), fx.cache_dir.clone()],
                env: &env,
                store,
                out: &mut buf,
                is_tty: tty,
                confirm: &mut confirm,
                exe: Some(PathBuf::from("/opt/it's/qualys")),
            };
            run(mode, a, &mut ctx)
        };
        let out = String::from_utf8(buf).unwrap();
        assert!(
            !out.contains(PW1) && !out.contains(PW2),
            "secret leaked:\n{out}"
        );
        if let Err(e) = &res {
            assert!(!e.contains(PW1) && !e.contains(PW2));
        }
        let asked = *asked.borrow();
        Ran { res, out, asked }
    }

    fn yes() -> Args {
        Args {
            yes: true,
            ..Default::default()
        }
    }

    #[test]
    fn inventory_and_dry_run_change_nothing() {
        let fx = fixture();
        let a = Args {
            dry_run: true,
            ..Default::default()
        };
        let r = go(Mode::Uninstall, &a, &fx, &fx.store, false, false);
        assert_eq!(r.res, Ok(Outcome::Done));
        assert!(
            r.out
                .contains("service \"qualys-cli\", account \"default\""),
            "{}",
            r.out
        );
        assert!(r.out.contains("account \"eu\""));
        assert!(r.out.contains(&fx.cfg_dir.display().to_string()));
        assert!(r.out.contains(&fx.cache_dir.display().to_string()));
        assert!(r.out.contains("Dry run: nothing was changed."));
        assert_eq!(r.asked, 0);
        assert!(fx.config_path.exists() && fx.cache_dir.exists());
        assert_eq!(fx.store.map.borrow().len(), 2);
    }

    #[test]
    fn yes_removes_everything_and_second_run_is_clean() {
        let fx = fixture();
        let r = go(Mode::Uninstall, &yes(), &fx, &fx.store, false, false);
        assert_eq!(r.res, Ok(Outcome::Done), "{}", r.out);
        assert_eq!(r.asked, 0);
        assert!(fx.store.map.borrow().is_empty());
        assert!(!fx.cfg_dir.exists() && !fx.cache_dir.exists());
        assert!(r.out.contains("Removed 4 item(s)."), "{}", r.out);
        assert!(
            r.out.contains("rm '/opt/it'\\''s/qualys'") || cfg!(windows),
            "{}",
            r.out
        );
        assert!(r.out.contains("PATH entry"));
        let r2 = go(Mode::Uninstall, &yes(), &fx, &fx.store, false, false);
        assert_eq!(r2.res, Ok(Outcome::Done));
        assert!(r2.out.contains("Nothing to remove."), "{}", r2.out);
    }

    #[test]
    fn tty_confirmation() {
        let fx = fixture();
        let r = go(
            Mode::Uninstall,
            &Args::default(),
            &fx,
            &fx.store,
            true,
            false,
        );
        assert_eq!(r.res, Ok(Outcome::Cancelled));
        assert_eq!(r.asked, 1);
        assert!(fx.config_path.exists());
        assert_eq!(fx.store.map.borrow().len(), 2);
        let r = go(
            Mode::Uninstall,
            &Args::default(),
            &fx,
            &fx.store,
            true,
            true,
        );
        assert_eq!(r.res, Ok(Outcome::Done));
        assert!(!fx.cfg_dir.exists());
    }

    #[test]
    fn non_tty_without_yes_refuses_before_anything() {
        let fx = fixture();
        let r = go(
            Mode::Uninstall,
            &Args::default(),
            &fx,
            &fx.store,
            false,
            true,
        );
        assert_eq!(r.res, Err(NEED_YES.to_string()));
        assert!(r.out.is_empty());
        assert!(fx.config_path.exists());
        assert_eq!(fx.store.map.borrow().len(), 2);
    }

    #[test]
    fn partial_failure_continues_and_reports() {
        let fx = fixture();
        let flaky = Flaky {
            inner: MemStore::default(),
            fail_on: "eu",
        };
        flaky.set("default", PW1).unwrap();
        flaky.set("eu", PW2).unwrap();
        let r = go(Mode::Uninstall, &yes(), &fx, &flaky, false, false);
        assert_eq!(r.res, Ok(Outcome::Failed(1)), "{}", r.out);
        assert!(r.out.contains("Could not remove 1 item(s):"));
        assert!(r
            .out
            .contains("account \"eu\": secret store error: access denied"));
        assert!(!fx.cfg_dir.exists(), "continued past the failure");
        assert!(flaky.inner.map.borrow().contains_key("eu"));
        assert!(!flaky.inner.map.borrow().contains_key("default"));
    }

    #[test]
    fn unavailable_store_is_reported_not_hidden() {
        let fx = fixture();
        let store = MemStore {
            unavailable: true,
            ..Default::default()
        };
        let r = go(Mode::Uninstall, &yes(), &fx, &store, false, false);
        assert!(matches!(r.res, Ok(Outcome::Failed(_))), "{}", r.out);
        assert!(r.out.contains("could not check"));
        assert!(!fx.cfg_dir.exists());
    }

    #[test]
    fn logout_removes_only_credentials_without_asking() {
        let fx = fixture();
        let r = go(Mode::Logout, &Args::default(), &fx, &fx.store, false, false);
        assert_eq!(r.res, Ok(Outcome::Done), "{}", r.out);
        assert_eq!(r.asked, 0);
        assert!(fx.store.map.borrow().is_empty());
        assert!(fx.config_path.exists() && fx.cache_dir.exists());
        assert!(!r.out.contains("Files and directories"));
        assert!(!r.out.contains("rm "));
        let r2 = go(Mode::Logout, &Args::default(), &fx, &fx.store, false, false);
        assert!(r2.out.contains("Nothing to remove."));
        // Dry run changes nothing.
        let fx = fixture();
        let a = Args {
            dry_run: true,
            ..Default::default()
        };
        let r = go(Mode::Logout, &a, &fx, &fx.store, false, false);
        assert!(r.out.contains("Dry run"));
        assert_eq!(fx.store.map.borrow().len(), 2);
    }

    #[test]
    fn env_profile_is_probed() {
        let fx = fixture();
        fx.store.set("lab", "Lab-Secret-0001").unwrap();
        let env = |k: &str| (k == "QUALYS_PROFILE").then(|| "lab".to_string());
        let names = candidate_profiles(&fx.config_path, &env);
        assert_eq!(names, vec!["default", "eu", "lab"]);
    }

    #[test]
    fn windows_hint() {
        let h = remove_binary_hint(Path::new(r"C:\Tools\it's\qualys.exe"), true);
        assert!(
            h.contains(r"Remove-Item -LiteralPath 'C:\Tools\it''s\qualys.exe'"),
            "{h}"
        );
        assert!(h.contains("locked"));
    }

    /// Nothing the CLI writes is missed: the config file lives inside one of
    /// the state directories uninstall removes, and the keystore service is
    /// the one secrets.rs writes with.
    #[test]
    fn uninstall_covers_everything_the_cli_writes() {
        let cfg = config::default_config_path().unwrap();
        let dirs = config::state_dirs();
        assert!(
            dirs.iter().any(|d| cfg.starts_with(d)),
            "{cfg:?} not in {dirs:?}"
        );
        for d in &dirs {
            assert!(
                d.components().any(|c| c.as_os_str() == config::APP_NAME),
                "{d:?} is not an app directory"
            );
        }
        assert_eq!(SERVICE, config::APP_NAME);
    }
}
