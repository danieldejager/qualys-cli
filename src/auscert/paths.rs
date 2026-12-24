//! Paths for the qualys-cli AusCert bulletin store and policy files.
//!
//! The store lives in `auscert/` beside `config.toml`. On macOS that is
//! `~/Library/Application Support/qualys-cli/auscert/bulletins.db`.
//! `QUALYS_AUSCERT_HOME` overrides the auscert directory. `--database`
//! overrides the SQLite file.

use std::path::{Path, PathBuf};

pub const HOME_ENV: &str = "QUALYS_AUSCERT_HOME";
pub const RSS_ENV: &str = "QUALYS_AUSCERT_RSS_URL";
pub const DB_FILE: &str = "bulletins.db";
pub const CONFIG_FILE: &str = "config.toml";
pub const POLICY_DIR: &str = "auscert";
pub const SLA_FILE: &str = "sla.toml";
pub const OUTSIDE_FILE: &str = "outside-policy.toml";
pub const DEFAULT_RSS_URL: &str = "https://portal.auscert.org.au/rss/bulletins/";

/// AusCert directory: env override, else `auscert/` beside config.toml.
pub fn auscert_dir(config_path: &Path, env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(home) = env(HOME_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(POLICY_DIR)
}

pub fn default_database_path(config_path: &Path, env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    auscert_dir(config_path, env).join(DB_FILE)
}

pub fn schedule_path(config_path: &Path, env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    auscert_dir(config_path, env).join(CONFIG_FILE)
}

pub fn resolve_database(
    flag: Option<&Path>,
    config_path: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> PathBuf {
    match flag {
        Some(p) => p.to_path_buf(),
        None => default_database_path(config_path, env),
    }
}

pub fn resolve_policy_dir(
    flag: Option<&Path>,
    config_path: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> PathBuf {
    match flag {
        Some(p) => p.to_path_buf(),
        None => auscert_dir(config_path, env),
    }
}

pub fn rss_url(env: &dyn Fn(&str) -> Option<String>) -> String {
    env(RSS_ENV)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_RSS_URL.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_override_and_flag() {
        let env = |k: &str| match k {
            "QUALYS_AUSCERT_HOME" => Some("/tmp/auscert-home".into()),
            _ => None,
        };
        let cfg = Path::new("/tmp/qualys/config.toml");
        assert_eq!(
            default_database_path(cfg, &env),
            PathBuf::from("/tmp/auscert-home/bulletins.db")
        );
        assert_eq!(
            resolve_database(Some(Path::new("/tmp/custom.db")), cfg, &env),
            PathBuf::from("/tmp/custom.db")
        );
    }
}
