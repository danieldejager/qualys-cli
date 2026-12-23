//! Paths for the das-hound database and the analyst AusCert policy files.
//!
//! The database path follows das-hound: `DAS_HOUND_HOME` overrides the data
//! directory, otherwise the platform default is used. `--database` wins over
//! both. This module never creates or writes the das-hound database.

use std::path::{Path, PathBuf};

pub const HOME_ENV: &str = "DAS_HOUND_HOME";
pub const DB_FILE: &str = "das-hound.db";
pub const POLICY_DIR: &str = "auscert";
pub const SLA_FILE: &str = "sla.toml";
pub const OUTSIDE_FILE: &str = "outside-policy.toml";

/// Data directory used by das-hound.
pub fn default_data_dir(env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(home) = env(HOME_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    #[cfg(target_os = "macos")]
    {
        home_dir(env)
            .join("Library")
            .join("Application Support")
            .join("das-hound")
    }
    #[cfg(target_os = "windows")]
    {
        env("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir(env).join("AppData").join("Local"))
            .join("das-hound")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir(env).join(".local").join("share"))
            .join("das-hound")
    }
}

pub fn default_database_path(env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    default_data_dir(env).join(DB_FILE)
}

/// `--database` if given, else the das-hound default (honouring DAS_HOUND_HOME).
pub fn resolve_database(flag: Option<&Path>, env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    match flag {
        Some(p) => p.to_path_buf(),
        None => default_database_path(env),
    }
}

/// Policy folder: `--policy-dir`, else `auscert/` beside `config.toml`.
pub fn resolve_policy_dir(flag: Option<&Path>, config_path: &Path) -> PathBuf {
    match flag {
        Some(p) => p.to_path_buf(),
        None => config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(POLICY_DIR),
    }
}

fn home_dir(env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    env("HOME")
        .or_else(|| env("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_override_and_flag() {
        let env = |k: &str| match k {
            "DAS_HOUND_HOME" => Some("/tmp/hound-home".into()),
            "HOME" => Some("/home/analyst".into()),
            _ => None,
        };
        assert_eq!(
            default_database_path(&env),
            PathBuf::from("/tmp/hound-home/das-hound.db")
        );
        assert_eq!(
            resolve_database(Some(Path::new("/tmp/custom.db")), &env),
            PathBuf::from("/tmp/custom.db")
        );
    }
}
