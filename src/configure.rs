//! `qualys configure`: prompt or read settings, test the connection, then save.

use crate::config::{self, Overrides, Settings};
use crate::conntest::{scrub_secret, Tester};
use crate::secrets::{SecretStore, SERVICE};
use serde::Serialize;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub password_stdin: bool,
    pub timeout: Option<u64>,
    pub no_verify_tls: bool,
    pub proxy: Option<String>,
    pub no_test: bool,
    pub show: bool,
    pub delete: bool,
    /// With --show, print one JSON document. The secret value is never included.
    pub json: bool,
    /// When set with json, write the document here instead of stdout.
    pub output: Option<std::path::PathBuf>,
}

/// Everything with side effects, injected so tests stay hermetic.
pub struct Ctx<'a> {
    pub config_path: PathBuf,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub store: &'a dyn SecretStore,
    pub tester: &'a Tester,
    pub out: &'a mut dyn Write,
    pub input: &'a mut dyn BufRead,
    pub read_secret: &'a mut dyn FnMut(&str) -> io::Result<String>,
    pub interactive: bool,
}

enum PwSource {
    New,
    Env,
    Stored,
}

fn w(e: io::Error) -> String {
    format!("output error: {e}")
}

pub fn run(args: &Args, ctx: &mut Ctx) -> Result<(), String> {
    let profile = config::resolve_profile(args.profile.as_deref(), ctx.env);
    if args.show {
        return show(&profile, args.json, args.output.as_deref(), ctx);
    }
    if args.delete {
        return delete(&profile, ctx);
    }
    configure(&profile, args, ctx)
}

/// An unavailable store is treated as "no stored password".
fn stored_password(profile: &str, store: &dyn SecretStore) -> Option<String> {
    store.get(profile).ok().flatten()
}

fn prompt(ctx: &mut Ctx, label: &str, default: Option<&str>) -> Result<String, String> {
    match default {
        Some(d) if !d.is_empty() => write!(ctx.out, "{label} [{d}]: ").map_err(w)?,
        _ => write!(ctx.out, "{label}: ").map_err(w)?,
    }
    ctx.out.flush().map_err(w)?;
    let mut line = String::new();
    if ctx.input.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
        return Err("input closed before configuration was complete; nothing was saved".into());
    }
    let v = line.trim();
    Ok(if v.is_empty() {
        default.unwrap_or("").to_string()
    } else {
        v.to_string()
    })
}

fn configure(profile: &str, args: &Args, ctx: &mut Ctx) -> Result<(), String> {
    let mut file = config::load(&ctx.config_path)?;
    let flags = Overrides {
        url: args.url.clone(),
        username: args.username.clone(),
        timeout_secs: args.timeout,
        verify_tls: if args.no_verify_tls {
            Some(false)
        } else {
            None
        },
        proxy: args.proxy.clone(),
    };
    let mut s: Settings = config::resolve(profile, &file, ctx.env, &flags)?;
    let existing = stored_password(profile, ctx.store);
    let env_pw = (ctx.env)("QUALYS_PASSWORD").filter(|p| !p.is_empty());

    let (password, source) = if ctx.interactive {
        writeln!(
            ctx.out,
            "Configuring profile '{profile}'. Press Enter to keep the value in brackets."
        )
        .map_err(w)?;
        loop {
            let v = prompt(ctx, "API URL", Some(&s.url.clone()))?;
            match config::validate_url(&v) {
                Ok(u) => {
                    s.url = u;
                    break;
                }
                Err(e) => writeln!(ctx.out, "  {e}").map_err(w)?,
            }
        }
        loop {
            let v = prompt(ctx, "Username", s.username.clone().as_deref())?;
            if !v.is_empty() {
                s.username = Some(v);
                break;
            }
            writeln!(ctx.out, "  username is required").map_err(w)?;
        }
        let have_default = existing.is_some() || env_pw.is_some();
        let label = match (&existing, &env_pw) {
            (Some(_), _) => "Password [(stored)]: ",
            (None, Some(_)) => "Password [(from QUALYS_PASSWORD)]: ",
            _ => "Password: ",
        };
        let typed = loop {
            let p = (ctx.read_secret)(label).map_err(|e| format!("cannot read password: {e}"))?;
            if !p.is_empty() || have_default {
                break p;
            }
            writeln!(ctx.out, "  password is required").map_err(w)?;
        };
        let pw = if !typed.is_empty() {
            (typed, PwSource::New)
        } else if let Some(p) = existing.clone() {
            (p, PwSource::Stored)
        } else {
            (env_pw.clone().unwrap_or_default(), PwSource::Env)
        };
        loop {
            let v = prompt(
                ctx,
                "Request timeout seconds",
                Some(&s.timeout_secs.to_string()),
            )?;
            match v.parse::<u64>() {
                Ok(n) if n > 0 => {
                    s.timeout_secs = n;
                    break;
                }
                _ => {
                    writeln!(ctx.out, "  enter a whole number of seconds, at least 1").map_err(w)?
                }
            }
        }
        loop {
            let d = if s.verify_tls { "yes" } else { "no" };
            let v = prompt(ctx, "Verify TLS certificates (yes/no)", Some(d))?;
            match config::parse_bool(&v) {
                Some(b) => {
                    s.verify_tls = b;
                    break;
                }
                None => writeln!(ctx.out, "  answer yes or no").map_err(w)?,
            }
        }
        loop {
            let cur = s.proxy.clone().unwrap_or_else(|| "none".into());
            let v = prompt(ctx, "Proxy URL (or none)", Some(&cur))?;
            let v = if v.eq_ignore_ascii_case("none") {
                String::new()
            } else {
                v
            };
            match config::validate_proxy(&v) {
                Ok(p) => {
                    s.proxy = p;
                    break;
                }
                Err(e) => writeln!(ctx.out, "  {e}").map_err(w)?,
            }
        }
        pw
    } else if args.password_stdin {
        let mut line = String::new();
        ctx.input
            .read_line(&mut line)
            .map_err(|e| format!("cannot read password from stdin: {e}"))?;
        let p = line.trim_end_matches(['\r', '\n']).to_string();
        if p.is_empty() {
            return Err(
                "--password-stdin was given but no password was read; nothing was saved".into(),
            );
        }
        (p, PwSource::New)
    } else if let Some(p) = env_pw.clone() {
        (p, PwSource::Env)
    } else if let Some(p) = existing.clone() {
        (p, PwSource::Stored)
    } else {
        return Err("no password: use --password-stdin, set QUALYS_PASSWORD, or run interactively; nothing was saved".into());
    };

    let username = s
        .username
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or("no username: use --username or QUALYS_USERNAME; nothing was saved")?;

    if args.no_test {
        writeln!(ctx.out, "Connection test skipped (--no-test).").map_err(w)?;
    } else {
        writeln!(ctx.out, "Testing connection to {} ...", s.url).map_err(w)?;
        if let Err(e) = (ctx.tester)(&s, &username, &password) {
            return Err(scrub_secret(
                &format!("Connection test failed: {e}. Nothing was saved."),
                &password,
            ));
        }
        writeln!(ctx.out, "Connection test passed.").map_err(w)?;
    }

    file.profiles
        .insert(profile.to_string(), s.to_profile_file());
    config::save(&ctx.config_path, &file)?;
    writeln!(
        ctx.out,
        "Saved settings for profile '{profile}' to {}",
        ctx.config_path.display()
    )
    .map_err(w)?;

    let name = ctx.store.name();
    match source {
        PwSource::New => match ctx.store.set(profile, &password) {
            Ok(()) => writeln!(
                ctx.out,
                "Password stored in {name} (service '{SERVICE}', account '{profile}')."
            )
            .map_err(w)?,
            Err(e) => {
                let e = scrub_secret(&e.to_string(), &password);
                writeln!(
                    ctx.out,
                    "WARNING: the password could NOT be stored ({e}).\n\
                     It was not written to any file. Set QUALYS_PASSWORD in your environment to supply it."
                )
                .map_err(w)?
            }
        },
        PwSource::Env => writeln!(
            ctx.out,
            "Password taken from QUALYS_PASSWORD; it was not stored."
        )
        .map_err(w)?,
        PwSource::Stored => writeln!(ctx.out, "Password unchanged in {name}.").map_err(w)?,
    }
    Ok(())
}

#[derive(Serialize)]
struct ShowJson<'a> {
    profile: &'a str,
    configured: bool,
    config_file: String,
    url: &'a str,
    username: Option<&'a str>,
    /// "stored" or "not stored". Never the secret.
    credential_stored: &'a str,
    credential_store: Option<&'a str>,
    credential_from_env: bool,
    timeout_secs: u64,
    verify_tls: bool,
    proxy: Option<&'a str>,
    auth: &'static str,
}

fn show(
    profile: &str,
    json: bool,
    output: Option<&std::path::Path>,
    ctx: &mut Ctx,
) -> Result<(), String> {
    let file = config::load(&ctx.config_path)?;
    let s = config::resolve(profile, &file, ctx.env, &Overrides::default())?;
    let in_file = file.profiles.contains_key(profile);
    let (password_state, password_store, secret, unavailable) = match ctx.store.get(profile) {
        Ok(Some(secret)) => (
            "stored".to_string(),
            Some(ctx.store.name().to_string()),
            secret,
            false,
        ),
        Ok(None) => ("not stored".to_string(), None, String::new(), false),
        Err(_) => ("not stored".to_string(), None, String::new(), true),
    };
    let pw = if let Some(name) = password_store.as_deref() {
        format!("(stored in {name})")
    } else if unavailable {
        format!("(not stored: {} unavailable)", ctx.store.name())
    } else {
        "(not stored)".to_string()
    };
    let env_pw = (ctx.env)("QUALYS_PASSWORD").is_some_and(|p| !p.is_empty());
    if json {
        let doc = ShowJson {
            profile,
            configured: in_file,
            config_file: ctx.config_path.display().to_string(),
            url: &s.url,
            username: s.username.as_deref(),
            credential_stored: &password_state,
            credential_store: password_store.as_deref(),
            credential_from_env: env_pw,
            timeout_secs: s.timeout_secs,
            verify_tls: s.verify_tls,
            proxy: s.proxy.as_deref(),
            auth: "HTTP Basic",
        };
        let env_secret = (ctx.env)("QUALYS_PASSWORD").unwrap_or_default();
        let scrubbed_secret = if secret.is_empty() {
            env_secret
        } else {
            secret
        };
        return crate::jsonout::write_json_to(ctx.out, output, &doc, &scrubbed_secret);
    }
    let o = &mut ctx.out;
    writeln!(o, "Config file: {}", ctx.config_path.display()).map_err(w)?;
    writeln!(
        o,
        "Profile:     {profile}{}",
        if in_file {
            ""
        } else {
            " (not configured; showing defaults)"
        }
    )
    .map_err(w)?;
    writeln!(o, "API URL:     {}", s.url).map_err(w)?;
    writeln!(
        o,
        "Username:    {}",
        s.username.as_deref().unwrap_or("(not set)")
    )
    .map_err(w)?;
    writeln!(
        o,
        "Password:    {pw}{}",
        if env_pw {
            " (QUALYS_PASSWORD is set and takes precedence)"
        } else {
            ""
        }
    )
    .map_err(w)?;
    writeln!(o, "Timeout:     {}s", s.timeout_secs).map_err(w)?;
    writeln!(
        o,
        "Verify TLS:  {}",
        if s.verify_tls { "yes" } else { "no" }
    )
    .map_err(w)?;
    writeln!(o, "Proxy:       {}", s.proxy.as_deref().unwrap_or("none")).map_err(w)?;
    writeln!(o, "Auth:        HTTP Basic").map_err(w)?;
    Ok(())
}

fn delete(profile: &str, ctx: &mut Ctx) -> Result<(), String> {
    let mut file = config::load(&ctx.config_path)?;
    let removed_file = file.profiles.remove(profile).is_some();
    if removed_file {
        config::save(&ctx.config_path, &file)?;
        writeln!(
            ctx.out,
            "Removed profile '{profile}' from {}",
            ctx.config_path.display()
        )
        .map_err(w)?;
    } else {
        writeln!(
            ctx.out,
            "Profile '{profile}' is not in {}",
            ctx.config_path.display()
        )
        .map_err(w)?;
    }
    match ctx.store.delete(profile) {
        Ok(true) => writeln!(ctx.out, "Removed password from {}.", ctx.store.name()).map_err(w)?,
        Ok(false) => {
            writeln!(ctx.out, "No password was stored in {}.", ctx.store.name()).map_err(w)?
        }
        Err(e) => writeln!(ctx.out, "Could not check {}: {e}", ctx.store.name()).map_err(w)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntest::{self, TestError};
    use crate::secrets::fake::MemStore;
    use std::collections::HashMap;

    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";

    struct Run {
        result: Result<(), String>,
        out: String,
    }

    #[allow(clippy::too_many_arguments)]
    fn go(
        args: &Args,
        path: &std::path::Path,
        store: &MemStore,
        env: &[(&str, &str)],
        tester: &Tester,
        stdin: &str,
        secrets: Vec<&str>,
        interactive: bool,
    ) -> Run {
        let env: HashMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let env_fn = move |k: &str| env.get(k).cloned();
        let mut out = Vec::new();
        let mut input = io::Cursor::new(stdin.as_bytes().to_vec());
        let mut secrets: Vec<String> = secrets.into_iter().rev().map(String::from).collect();
        let mut read_secret = |_: &str| Ok(secrets.pop().unwrap_or_default());
        let mut ctx = Ctx {
            config_path: path.to_path_buf(),
            env: &env_fn,
            store,
            tester,
            out: &mut out,
            input: &mut input,
            read_secret: &mut read_secret,
            interactive,
        };
        let result = run(args, &mut ctx);
        Run {
            result,
            out: String::from_utf8(out).unwrap(),
        }
    }

    fn ok_tester(_: &Settings, _: &str, _: &str) -> Result<(), TestError> {
        Ok(())
    }

    fn flags() -> Args {
        Args {
            url: Some("https://qualysapi.qualys.com/".into()),
            username: Some("alice".into()),
            password_stdin: true,
            ..Default::default()
        }
    }

    #[test]
    fn success_saves_settings_and_password_separately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let r = go(
            &flags(),
            &path,
            &store,
            &[],
            &ok_tester,
            &format!("{PW}\n"),
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(r.out.contains("Connection test passed."));
        assert!(r.out.contains("Password stored in Test Store"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("alice"));
        assert!(text.contains("url = \"https://qualysapi.qualys.com\""));
        assert!(!text.contains(PW));
        assert!(!r.out.contains(PW));
        assert_eq!(
            store.map.borrow().get("default").map(String::as_str),
            Some(PW)
        );
    }

    #[test]
    fn failed_test_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let fail = |_: &Settings, _: &str, _: &str| Err(TestError::AuthFailed);
        let r = go(
            &flags(),
            &path,
            &store,
            &[],
            &fail,
            &format!("{PW}\n"),
            vec![],
            false,
        );
        let err = r.result.unwrap_err();
        assert!(err.contains("authentication failed"));
        assert!(err.contains("Nothing was saved"));
        assert!(!err.contains(PW) && !r.out.contains(PW));
        assert!(!path.exists());
        assert!(store.map.borrow().is_empty());
    }

    #[test]
    fn failed_test_against_mock_server_stores_nothing() {
        for status in [401u16, 403, 429] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let store = MemStore::default();
            let (base, _rx) = conntest::mock::serve_once(status);
            let tester = move |s: &Settings, u: &str, p: &str| conntest::request(&base, s, u, p);
            let r = go(
                &flags(),
                &path,
                &store,
                &[],
                &tester,
                &format!("{PW}\n"),
                vec![],
                false,
            );
            let err = r.result.unwrap_err();
            assert!(!err.contains(PW));
            assert!(!path.exists());
            assert!(store.map.borrow().is_empty());
        }
    }

    #[test]
    fn mock_server_200_saves() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let (base, _rx) = conntest::mock::serve_once(200);
        let tester = move |s: &Settings, u: &str, p: &str| conntest::request(&base, s, u, p);
        let r = go(
            &flags(),
            &path,
            &store,
            &[],
            &tester,
            &format!("{PW}\n"),
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(path.exists());
    }

    #[test]
    fn error_text_is_scrubbed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let leaky = |_: &Settings, _: &str, p: &str| Err(TestError::Network(format!("boom {p}")));
        let r = go(
            &flags(),
            &path,
            &store,
            &[],
            &leaky,
            &format!("{PW}\n"),
            vec![],
            false,
        );
        let err = r.result.unwrap_err();
        assert!(!err.contains(PW), "{err}");
        assert!(err.contains("[redacted]"));
    }

    #[test]
    fn unavailable_store_still_saves_settings_and_warns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore {
            unavailable: true,
            ..Default::default()
        };
        let r = go(
            &flags(),
            &path,
            &store,
            &[],
            &ok_tester,
            &format!("{PW}\n"),
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(r.out.contains("Connection test passed."));
        assert!(r.out.contains("could NOT be stored"));
        assert!(r.out.contains("QUALYS_PASSWORD"));
        assert!(!r.out.contains(PW));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(PW));
    }

    #[test]
    fn show_never_prints_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        go(
            &flags(),
            &path,
            &store,
            &[],
            &ok_tester,
            &format!("{PW}\n"),
            vec![],
            false,
        )
        .result
        .unwrap();
        let show = Args {
            show: true,
            ..Default::default()
        };
        let r = go(
            &show,
            &path,
            &store,
            &[("QUALYS_PASSWORD", PW)],
            &ok_tester,
            "",
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(r.out.contains("Password:    (stored in Test Store)"));
        assert!(r.out.contains("Username:    alice"));
        assert!(!r.out.contains(PW));

        let show_json = Args {
            show: true,
            json: true,
            ..Default::default()
        };
        let r = go(
            &show_json,
            &path,
            &store,
            &[("QUALYS_PASSWORD", PW)],
            &ok_tester,
            "",
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(!r.out.contains(PW), "{}", r.out);
        let v: serde_json::Value = serde_json::from_str(&r.out).unwrap();
        crate::jsonschema::check_named("configure-show", &v).unwrap();
        assert_eq!(v["credential_stored"], "stored");
        assert_eq!(v["username"], "alice");
        assert_eq!(v["credential_from_env"], true);
        assert!(v.get("password").is_none());
        assert_eq!(v["auth"], "HTTP Basic");

        let empty = MemStore::default();
        let r = go(&show, &path, &empty, &[], &ok_tester, "", vec![], false);
        assert!(r.out.contains("Password:    (not stored)"));
    }

    #[test]
    fn delete_removes_profile_and_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let mut a = flags();
        a.profile = Some("work".into());
        go(
            &a,
            &path,
            &store,
            &[],
            &ok_tester,
            &format!("{PW}\n"),
            vec![],
            false,
        )
        .result
        .unwrap();
        let del = Args {
            delete: true,
            profile: Some("work".into()),
            ..Default::default()
        };
        let r = go(&del, &path, &store, &[], &ok_tester, "", vec![], false);
        r.result.unwrap();
        assert!(store.map.borrow().is_empty());
        assert!(!config::load(&path).unwrap().profiles.contains_key("work"));
    }

    #[test]
    fn interactive_rerun_keeps_stored_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let none = Args::default();
        // First run: url, user, timeout, verify, proxy via stdin; password via hidden reader.
        let r = go(
            &none,
            &path,
            &store,
            &[],
            &ok_tester,
            "http://bad\nhttps://qualysapi.qg2.apps.qualys.com/\nbob\n30\nno\nhttp://proxy.example:3128\n",
            vec![PW],
            true,
        );
        r.result.unwrap();
        assert!(r.out.contains("must start with https://"));
        // Second run: Enter everywhere keeps values and the stored password.
        let r = go(
            &none,
            &path,
            &store,
            &[],
            &ok_tester,
            "\n\n\n\n\n",
            vec![""],
            true,
        );
        r.result.unwrap();
        assert!(r
            .out
            .contains("API URL [https://qualysapi.qg2.apps.qualys.com]"));
        assert!(r.out.contains("Username [bob]"));
        assert!(r
            .out
            .contains("Proxy URL (or none) [http://proxy.example:3128]"));
        assert!(r.out.contains("Password unchanged"));
        let p = config::load(&path).unwrap().profiles["default"].clone();
        assert_eq!(p.timeout_secs, Some(30));
        assert_eq!(p.verify_tls, Some(false));
        assert_eq!(
            store.map.borrow().get("default").map(String::as_str),
            Some(PW)
        );
    }

    #[test]
    fn no_test_skips_tester() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let boom = |_: &Settings, _: &str, _: &str| -> Result<(), TestError> {
            panic!("tester must not be called")
        };
        let mut a = flags();
        a.no_test = true;
        let r = go(
            &a,
            &path,
            &store,
            &[],
            &boom,
            &format!("{PW}\n"),
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(r.out.contains("skipped"));
    }

    #[test]
    fn env_password_is_used_but_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemStore::default();
        let mut a = flags();
        a.password_stdin = false;
        let r = go(
            &a,
            &path,
            &store,
            &[("QUALYS_PASSWORD", PW)],
            &ok_tester,
            "",
            vec![],
            false,
        );
        r.result.unwrap();
        assert!(r.out.contains("not stored"));
        assert!(store.map.borrow().is_empty());
    }
}
