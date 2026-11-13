//! Configuration: file format, location, validation and precedence resolution.
//!
//! Precedence, lowest to highest: config file, environment variables, command
//! line flags. Later commands are expected to reuse [`resolve`].

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_URL: &str = "https://qualysapi.qualys.com";
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_PROFILE: &str = "default";

/// Non-secret settings for one profile as stored in config.toml.
/// There is deliberately no password field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFile {
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileFile>,
}

/// Values given on the command line. `None` means not given.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub url: Option<String>,
    pub username: Option<String>,
    pub timeout_secs: Option<u64>,
    pub verify_tls: Option<bool>,
    pub proxy: Option<String>,
}

/// Fully resolved non-secret settings for a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub profile: String,
    pub url: String,
    pub username: Option<String>,
    pub timeout_secs: u64,
    pub verify_tls: bool,
    pub proxy: Option<String>,
}

impl Settings {
    pub fn to_profile_file(&self) -> ProfileFile {
        ProfileFile {
            url: Some(self.url.clone()),
            username: self.username.clone(),
            timeout_secs: Some(self.timeout_secs),
            verify_tls: Some(self.verify_tls),
            proxy: self.proxy.clone(),
        }
    }
}

/// Platform config file path: Linux ~/.config/qualys-cli/config.toml,
/// macOS ~/Library/Application Support/qualys-cli/config.toml,
/// Windows %APPDATA%\qualys-cli\config\config.toml.
pub fn default_config_path() -> Result<PathBuf, String> {
    project_dirs()
        .map(|d| d.config_dir().join(CONFIG_FILE))
        .ok_or_else(|| "could not determine the user config directory".to_string())
}

/// Application name used for every per-user directory. Central so that
/// `qualys uninstall` removes exactly what the CLI writes.
pub const APP_NAME: &str = "qualys-cli";
/// File name of the config file inside the config directory.
pub const CONFIG_FILE: &str = "config.toml";

fn project_dirs() -> Option<directories::ProjectDirs> {
    directories::ProjectDirs::from("", "", APP_NAME)
}

/// Every per-user directory the CLI owns or may own, deduplicated, outermost
/// first. Today only the config directory is written (the KB lookup cache is
/// in memory for one run); cache and data directories are listed so any
/// future or stray state is removed too. On Windows the shared parent
/// (%APPDATA%\qualys-cli and %LOCALAPPDATA%\qualys-cli) is included.
pub fn state_dirs() -> Vec<PathBuf> {
    let Some(d) = project_dirs() else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = Vec::new();
    for p in [
        d.config_dir(),
        d.config_local_dir(),
        d.cache_dir(),
        d.data_dir(),
        d.data_local_dir(),
        d.preference_dir(),
    ] {
        // Windows nests config, cache and data under one APP_NAME folder.
        let owned = if p.file_name().is_some_and(|n| n != APP_NAME) {
            p.parent()
                .filter(|q| q.file_name().is_some_and(|n| n == APP_NAME))
                .unwrap_or(p)
        } else {
            p
        };
        let owned = owned.to_path_buf();
        if !v.contains(&owned) {
            v.push(owned);
        }
    }
    v
}

pub fn load(path: &Path) -> Result<ConfigFile, String> {
    match fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).map_err(|e| format!("invalid config {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ConfigFile::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Write the config file, creating the directory. Mode 0600 on unix.
pub fn save(path: &Path, cfg: &ConfigFile) -> Result<(), String> {
    let text = toml::to_string_pretty(cfg).map_err(|e| format!("cannot encode config: {e}"))?;
    if let Some(dir) = path.parent() {
        create_dir(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set permissions on {}: {e}", path.display()))?;
    }
    f.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn create_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Require https, strip trailing slashes.
pub fn validate_url(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let rest = match s.get(..8) {
        Some(p) if p.eq_ignore_ascii_case("https://") => &s[8..],
        _ => return Err(format!("API URL must start with https:// (got '{s}')")),
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        return Err(format!("API URL has no valid host (got '{s}')"));
    }
    Ok(format!("https://{rest}"))
}

/// Proxy is optional; empty means none. http or https proxies only.
pub fn validate_proxy(raw: &str) -> Result<Option<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let lower = s.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err("proxy URL must start with http:// or https://".to_string());
    }
    Ok(Some(s.trim_end_matches('/').to_string()))
}

pub fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" | "on" => Some(true),
        "0" | "false" | "no" | "n" | "off" => Some(false),
        _ => None,
    }
}

/// Profile name: flag, then QUALYS_PROFILE, then "default".
pub fn resolve_profile(flag: Option<&str>, env: &dyn Fn(&str) -> Option<String>) -> String {
    flag.map(str::to_string)
        .or_else(|| env("QUALYS_PROFILE").filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_PROFILE.to_string())
}

/// Resolve settings: file, then env vars, then flags. `env` is injected so
/// tests do not depend on the process environment.
pub fn resolve(
    profile: &str,
    file: &ConfigFile,
    env: &dyn Fn(&str) -> Option<String>,
    flags: &Overrides,
) -> Result<Settings, String> {
    let p = file.profiles.get(profile).cloned().unwrap_or_default();
    let env_nonempty = |k: &str| env(k).filter(|v| !v.trim().is_empty());

    let url = flags
        .url
        .clone()
        .or_else(|| env_nonempty("QUALYS_URL"))
        .or(p.url)
        .unwrap_or_else(|| DEFAULT_URL.to_string());
    let url = validate_url(&url)?;

    let username = flags
        .username
        .clone()
        .or_else(|| env_nonempty("QUALYS_USERNAME"))
        .or(p.username);

    let env_timeout = match env_nonempty("QUALYS_TIMEOUT") {
        Some(v) => Some(v.trim().parse::<u64>().map_err(|_| {
            format!("QUALYS_TIMEOUT must be a whole number of seconds (got '{v}')")
        })?),
        None => None,
    };
    let timeout_secs = flags
        .timeout_secs
        .or(env_timeout)
        .or(p.timeout_secs)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    if timeout_secs == 0 {
        return Err("timeout must be at least 1 second".to_string());
    }

    let env_verify = match env_nonempty("QUALYS_VERIFY_TLS") {
        Some(v) => Some(
            parse_bool(&v)
                .ok_or_else(|| format!("QUALYS_VERIFY_TLS must be true or false (got '{v}')"))?,
        ),
        None => None,
    };
    let verify_tls = flags
        .verify_tls
        .or(env_verify)
        .or(p.verify_tls)
        .unwrap_or(true);

    let proxy = match flags
        .proxy
        .clone()
        .or_else(|| env("QUALYS_PROXY"))
        .or(p.proxy)
    {
        Some(v) => validate_proxy(&v)?,
        None => None,
    };

    Ok(Settings {
        profile: profile.to_string(),
        url,
        username,
        timeout_secs,
        verify_tls,
        proxy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn default_path_ends_with_config_toml() {
        let p = default_config_path().unwrap();
        assert!(p.ends_with("config.toml"));
        assert!(p.to_string_lossy().contains("qualys-cli"));
    }

    #[test]
    fn toml_round_trip_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("config.toml");
        let mut cfg = ConfigFile::default();
        cfg.profiles.insert(
            "work".into(),
            ProfileFile {
                url: Some("https://qualysapi.qg2.apps.qualys.com".into()),
                username: Some("alice".into()),
                timeout_secs: Some(30),
                verify_tls: Some(false),
                proxy: Some("http://proxy.example:3128".into()),
            },
        );
        save(&path, &cfg).unwrap();
        assert_eq!(load(&path).unwrap(), cfg);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn missing_file_is_empty_config() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load(&dir.path().join("nope.toml")).unwrap(),
            ConfigFile::default()
        );
    }

    #[test]
    fn password_field_is_rejected_in_file() {
        let r: Result<ConfigFile, _> = toml::from_str("[profiles.default]\npassword = \"x\"\n");
        assert!(r.is_err());
    }

    #[test]
    fn url_validation() {
        assert!(validate_url("http://qualysapi.qualys.com").is_err());
        assert!(validate_url("ftp://x").is_err());
        assert!(validate_url("https://").is_err());
        assert_eq!(
            validate_url("https://qualysapi.qualys.com").unwrap(),
            "https://qualysapi.qualys.com"
        );
        assert_eq!(
            validate_url(" HTTPS://qualysapi.qualys.eu/// ").unwrap(),
            "https://qualysapi.qualys.eu"
        );
    }

    #[test]
    fn proxy_validation() {
        assert_eq!(validate_proxy("").unwrap(), None);
        assert!(validate_proxy("socks5://x:1080").is_err());
        assert_eq!(
            validate_proxy("http://p:3128/").unwrap().as_deref(),
            Some("http://p:3128")
        );
    }

    #[test]
    fn defaults_when_nothing_set() {
        let s = resolve(
            "default",
            &ConfigFile::default(),
            &env_from(&[]),
            &Overrides::default(),
        )
        .unwrap();
        assert_eq!(s.url, DEFAULT_URL);
        assert_eq!(s.timeout_secs, 60);
        assert!(s.verify_tls);
        assert_eq!(s.username, None);
        assert_eq!(s.proxy, None);
    }

    #[test]
    fn precedence_file_env_flags() {
        let mut cfg = ConfigFile::default();
        cfg.profiles.insert(
            "default".into(),
            ProfileFile {
                url: Some("https://file.example".into()),
                username: Some("fileuser".into()),
                timeout_secs: Some(10),
                verify_tls: Some(true),
                proxy: Some("http://fileproxy:1".into()),
            },
        );
        let none = env_from(&[]);
        let s = resolve("default", &cfg, &none, &Overrides::default()).unwrap();
        assert_eq!(s.url, "https://file.example");
        assert_eq!(s.username.as_deref(), Some("fileuser"));

        let env = env_from(&[
            ("QUALYS_URL", "https://env.example/"),
            ("QUALYS_USERNAME", "envuser"),
            ("QUALYS_TIMEOUT", "20"),
            ("QUALYS_VERIFY_TLS", "false"),
            ("QUALYS_PROXY", "http://envproxy:2"),
        ]);
        let s = resolve("default", &cfg, &env, &Overrides::default()).unwrap();
        assert_eq!(s.url, "https://env.example");
        assert_eq!(s.username.as_deref(), Some("envuser"));
        assert_eq!(s.timeout_secs, 20);
        assert!(!s.verify_tls);
        assert_eq!(s.proxy.as_deref(), Some("http://envproxy:2"));

        let flags = Overrides {
            url: Some("https://flag.example".into()),
            username: Some("flaguser".into()),
            timeout_secs: Some(30),
            verify_tls: Some(true),
            proxy: Some("http://flagproxy:3".into()),
        };
        let s = resolve("default", &cfg, &env, &flags).unwrap();
        assert_eq!(s.url, "https://flag.example");
        assert_eq!(s.username.as_deref(), Some("flaguser"));
        assert_eq!(s.timeout_secs, 30);
        assert!(s.verify_tls);
        assert_eq!(s.proxy.as_deref(), Some("http://flagproxy:3"));
    }

    #[test]
    fn env_proxy_empty_clears_file_proxy() {
        let mut cfg = ConfigFile::default();
        cfg.profiles.insert(
            "default".into(),
            ProfileFile {
                proxy: Some("http://fileproxy:1".into()),
                ..Default::default()
            },
        );
        let s = resolve(
            "default",
            &cfg,
            &env_from(&[("QUALYS_PROXY", "")]),
            &Overrides::default(),
        )
        .unwrap();
        assert_eq!(s.proxy, None);
    }

    #[test]
    fn bad_env_values_are_errors() {
        let c = ConfigFile::default();
        let o = Overrides::default();
        assert!(resolve("default", &c, &env_from(&[("QUALYS_TIMEOUT", "abc")]), &o).is_err());
        assert!(resolve(
            "default",
            &c,
            &env_from(&[("QUALYS_VERIFY_TLS", "maybe")]),
            &o
        )
        .is_err());
        assert!(resolve("default", &c, &env_from(&[("QUALYS_URL", "http://x")]), &o).is_err());
    }

    #[test]
    fn profile_resolution() {
        assert_eq!(resolve_profile(None, &env_from(&[])), "default");
        assert_eq!(
            resolve_profile(None, &env_from(&[("QUALYS_PROFILE", "e")])),
            "e"
        );
        assert_eq!(
            resolve_profile(Some("f"), &env_from(&[("QUALYS_PROFILE", "e")])),
            "f"
        );
    }
}
