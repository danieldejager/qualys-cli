//! OS secret storage behind a trait, so tests use an in-memory fake.

/// Keystore service name; the same as the app directory name.
pub const SERVICE: &str = crate::config::APP_NAME;

#[derive(Debug)]
pub enum SecretError {
    /// No usable secret store (for example headless Linux without a
    /// Secret Service daemon).
    Unavailable(String),
    Other(String),
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretError::Unavailable(m) => write!(f, "secret store unavailable: {m}"),
            SecretError::Other(m) => write!(f, "secret store error: {m}"),
        }
    }
}

pub trait SecretStore {
    /// Human name of the store, e.g. "macOS Keychain".
    fn name(&self) -> &'static str;
    fn get(&self, account: &str) -> Result<Option<String>, SecretError>;
    fn set(&self, account: &str, secret: &str) -> Result<(), SecretError>;
    /// Returns Ok(true) if an entry was removed.
    fn delete(&self, account: &str) -> Result<bool, SecretError>;
}

pub fn platform_store_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS Keychain"
    } else if cfg!(target_os = "windows") {
        "Windows Credential Manager"
    } else {
        "Secret Service"
    }
}

/// Real OS store via the keyring crate. Service "qualys-cli", account = profile.
pub struct KeyringStore;

fn map_err(e: keyring::Error) -> SecretError {
    // keyring errors never contain the secret value.
    match e {
        keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_) => {
            SecretError::Unavailable(e.to_string())
        }
        other => SecretError::Other(other.to_string()),
    }
}

impl SecretStore for KeyringStore {
    fn name(&self) -> &'static str {
        platform_store_name()
    }
    fn get(&self, account: &str) -> Result<Option<String>, SecretError> {
        let entry = keyring::Entry::new(SERVICE, account).map_err(map_err)?;
        match entry.get_password() {
            Ok(p) => Ok(Some(p)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(map_err(e)),
        }
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), SecretError> {
        let entry = keyring::Entry::new(SERVICE, account).map_err(map_err)?;
        entry.set_password(secret).map_err(map_err)
    }
    fn delete(&self, account: &str) -> Result<bool, SecretError> {
        let entry = keyring::Entry::new(SERVICE, account).map_err(map_err)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(map_err(e)),
        }
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// In-memory store for tests. `available = false` simulates headless Linux.
    #[derive(Default)]
    pub struct MemStore {
        pub map: RefCell<HashMap<String, String>>,
        pub unavailable: bool,
    }

    impl SecretStore for MemStore {
        fn name(&self) -> &'static str {
            "Test Store"
        }
        fn get(&self, a: &str) -> Result<Option<String>, SecretError> {
            if self.unavailable {
                return Err(SecretError::Unavailable("no daemon".into()));
            }
            Ok(self.map.borrow().get(a).cloned())
        }
        fn set(&self, a: &str, s: &str) -> Result<(), SecretError> {
            if self.unavailable {
                return Err(SecretError::Unavailable("no daemon".into()));
            }
            self.map.borrow_mut().insert(a.into(), s.into());
            Ok(())
        }
        fn delete(&self, a: &str) -> Result<bool, SecretError> {
            if self.unavailable {
                return Err(SecretError::Unavailable("no daemon".into()));
            }
            Ok(self.map.borrow_mut().remove(a).is_some())
        }
    }
}
