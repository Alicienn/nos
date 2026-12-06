//! Credential references and masked resolved credentials (`BRIEF-SEC-1`, `BRIEF-SEC-5`).
//!
//! Profiles and inventory store **only** environment variable names ([`CredentialRefs`]).
//! Values are resolved only at `Connect` time into [`Credentials`], whose `Debug` and `Display`
//! always redact secrets (`***`) and which does not implement `Clone`.

use std::collections::BTreeMap;
use std::fmt;

use crate::errors::AdapterError;

/// Secret byte wrapper that redacts its contents in `Debug` and `Display`, does not implement
/// `Clone`, and zeroes its buffer on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps raw secret bytes.
    ///
    /// ```
    /// use nos_adapter::credentials::SecretBytes;
    ///
    /// let s = SecretBytes::new(b"demo-secret".to_vec());
    /// assert!(!format!("{s:?}").contains("demo-secret"));
    /// ```
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrows the raw secret bytes for transmission in `ConnectRequest`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
        self.0.clear();
    }
}

/// Resolved credentials passed exclusively to `AdapterBackend::connect`.
///
/// Intentionally does **not** implement `Clone`, and redacts all secret values in `Debug` and `Display`.
///
/// ```
/// use nos_adapter::credentials::Credentials;
///
/// let creds = Credentials::with_username("admin");
/// assert_eq!(creds.username(), "admin");
/// ```
pub struct Credentials {
    username: String,
    secrets: BTreeMap<String, SecretBytes>,
}

impl Credentials {
    /// Creates credentials with a username and no secret entries.
    ///
    /// ```
    /// use nos_adapter::credentials::Credentials;
    ///
    /// let c = Credentials::with_username("netops");
    /// assert!(c.secrets().is_empty());
    /// ```
    pub fn with_username(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            secrets: BTreeMap::new(),
        }
    }

    /// Inserts a named secret entry (e.g., `"password"`, `"token"`, `"community"`).
    pub fn insert_secret(&mut self, key: impl Into<String>, value: Vec<u8>) {
        self.secrets.insert(key.into(), SecretBytes::new(value));
    }

    /// Rebuilds an independent copy (used by the gRPC client to replay `Connect` after a
    /// `NOT_CONNECTED` answer). Deliberately crate-private: `Credentials` is not `Clone`.
    pub(crate) fn duplicate(&self) -> Credentials {
        let mut copy = Credentials::with_username(self.username.clone());
        for (key, value) in &self.secrets {
            copy.insert_secret(key.clone(), value.as_bytes().to_vec());
        }
        copy
    }

    /// Returns the resolved username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the map of secret keys to redacted secret byte buffers.
    pub fn secrets(&self) -> &BTreeMap<String, SecretBytes> {
        &self.secrets
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("secret_keys", &keys)
            .finish()
    }
}

impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Credentials(username={}, secrets=[{}])",
            self.username,
            self.secrets.len()
        )
    }
}

/// Environment-variable references for device credentials (`credential_refs`).
///
/// Never stores plaintext secret values.
///
/// ```
/// use std::collections::BTreeMap;
/// use nos_adapter::credentials::CredentialRefs;
///
/// let refs = CredentialRefs::new(Some("USER_VAR".to_owned()), BTreeMap::new());
/// assert_eq!(refs.username_var.as_deref(), Some("USER_VAR"));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialRefs {
    /// Optional environment variable name for the username.
    pub username_var: Option<String>,
    /// Map from credential key (e.g. `"password"`, `"community"`, `"token"`) to environment variable name.
    pub secret_vars: BTreeMap<String, String>,
}

impl CredentialRefs {
    /// Builds a [`CredentialRefs`] from a username variable name and secret variable mappings.
    pub fn new(username_var: Option<String>, secret_vars: BTreeMap<String, String>) -> Self {
        Self {
            username_var,
            secret_vars,
        }
    }

    /// Resolves all referenced environment variables at `Connect` time using the supplied lookup closure.
    ///
    /// Returns [`AdapterError::MissingCredentialVar`] naming the missing or empty variable without
    /// echoing any resolved secret value.
    ///
    /// ```no_run
    /// use std::collections::BTreeMap;
    /// use nos_adapter::credentials::CredentialRefs;
    ///
    /// let refs = CredentialRefs::new(Some("U".to_owned()), BTreeMap::new());
    /// let _ = refs.resolve(&|name| std::env::var(name).ok());
    /// ```
    pub fn resolve(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Credentials, AdapterError> {
        let read = |variable: &str| -> Result<String, AdapterError> {
            match env(variable) {
                Some(value) if !value.is_empty() => Ok(value),
                _ => Err(AdapterError::MissingCredentialVar {
                    variable: variable.to_owned(),
                }),
            }
        };
        let username = match &self.username_var {
            Some(variable) => read(variable)?,
            None => String::new(),
        };
        let mut credentials = Credentials::with_username(username);
        for (key, variable) in &self.secret_vars {
            credentials.insert_secret(key.clone(), read(variable)?.into_bytes());
        }
        Ok(credentials)
    }
}
