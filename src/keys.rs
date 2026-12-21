//! Credential references, certificates and rotation metadata.
//!
//! No-key-material rule: this module holds references only. It never
//! stores, prints or routes a real key value, and no repository file
//! ever holds one. A reference names an environment variable or a file;
//! the secret itself stays outside the repository.

use std::fmt;
use std::path::Path;

/// The no-key-material contract, stated once for callers and tests.
pub const CONTRACT: &str = "never key material";

const DEFAULT_INTERVAL_DAYS: u32 = 90;
const DEFAULT_WARN_BEFORE_DAYS: u32 = 14;

/// A typed, secret-free key reference.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRef {
    pub id: String,
    pub kind: KeyKind,
    pub holder: Holder,
    #[serde(default)]
    pub rotation: Rotation,
}

/// The kind of credential a reference names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyKind {
    ApiKey,
    OauthToken,
    Certificate,
    SshKey,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::OauthToken => "oauth-token",
            Self::Certificate => "certificate",
            Self::SshKey => "ssh-key",
        }
    }
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a secret lives. Exactly one location form; never the secret itself.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Holder {
    #[serde(rename = "env")]
    EnvVar { name: String },
    #[serde(rename = "sops_path")]
    SopsPath { path: String },
    #[serde(rename = "file")]
    File { path: String },
}

impl Holder {
    pub fn location_kind(&self) -> &'static str {
        match self {
            Self::EnvVar { .. } => "env",
            Self::SopsPath { .. } => "sops_path",
            Self::File { .. } => "file",
        }
    }
}

/// Rotation metadata for a referenced credential.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    #[serde(default = "default_interval_days")]
    pub interval_days: u32,
    #[serde(default)]
    pub last_rotated: Option<String>,
    #[serde(default = "default_warn_before_days")]
    pub warn_before_days: u32,
}

fn default_interval_days() -> u32 {
    DEFAULT_INTERVAL_DAYS
}

fn default_warn_before_days() -> u32 {
    DEFAULT_WARN_BEFORE_DAYS
}

impl Default for Rotation {
    fn default() -> Self {
        Self {
            interval_days: DEFAULT_INTERVAL_DAYS,
            last_rotated: None,
            warn_before_days: DEFAULT_WARN_BEFORE_DAYS,
        }
    }
}

/// A registry of key references, loaded from a TOML file (`[[keys]]`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default)]
    pub keys: Vec<KeyRef>,
}

/// Structured validation/parsing error. Kinds and ids only — never the
/// offending value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError {
    pub kind: &'static str,
    pub subject: String,
}

impl KeyError {
    fn new(kind: &'static str, subject: impl Into<String>) -> Self {
        Self {
            kind,
            subject: subject.into(),
        }
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.subject)
    }
}

impl std::error::Error for KeyError {}

impl KeyRef {
    /// Validate this reference. Returns a structured error that never echoes
    /// the offending value.
    pub fn validate(&self) -> Result<(), KeyError> {
        // Check secret-shape before any error path that might echo the id.
        validate_no_secret_material("id", &self.id, "registry")?;
        validate_id(&self.id)?;
        match &self.holder {
            Holder::EnvVar { name } => {
                validate_no_secret_material("env-name", name, &self.id)?;
                validate_env_name(name, &self.id)?;
            }
            Holder::SopsPath { path } => {
                validate_no_secret_material("sops-path", path, &self.id)?;
                validate_relative_path(path, "sops-path", &self.id)?;
            }
            Holder::File { path } => {
                validate_no_secret_material("file-path", path, &self.id)?;
                validate_relative_path(path, "file-path", &self.id)?;
            }
        }
        validate_rotation(&self.rotation, &self.id)?;
        Ok(())
    }
}

impl Registry {
    /// Parse a registry from TOML. Strict: unknown fields are rejected.
    /// On success, keys are sorted by id.
    pub fn from_toml_str(input: &str) -> Result<Self, KeyError> {
        let registry: Self = toml::from_str(input)
            .map_err(|e| KeyError::new(toml_error_kind(e.message()), "registry"))?;
        registry.validate()?;
        Ok(registry.sorted_by_id())
    }

    /// Load a registry from a TOML file.
    pub fn load(path: &Path) -> Result<Self, KeyError> {
        let input = std::fs::read_to_string(path)
            .map_err(|_| KeyError::new("unreadable-registry", "registry"))?;
        Self::from_toml_str(&input)
    }

    /// Validate all references and reject duplicates.
    pub fn validate(&self) -> Result<(), KeyError> {
        let mut ids: Vec<&str> = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            key.validate()?;
            if ids.contains(&key.id.as_str()) {
                return Err(KeyError::new("duplicate-id", key.id.clone()));
            }
            ids.push(&key.id);
        }
        Ok(())
    }

    /// Return a copy with keys sorted by id.
    pub fn sorted_by_id(&self) -> Self {
        let mut keys = self.keys.clone();
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        Self { keys }
    }
}

fn validate_id(id: &str) -> Result<(), KeyError> {
    if id.is_empty() {
        return Err(KeyError::new("invalid-id", "registry"));
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return Err(KeyError::new("invalid-id", "registry"));
    };
    if !is_lower_alnum(first) {
        return Err(KeyError::new("invalid-id", "registry"));
    }
    if !chars.all(|c| is_lower_alnum(c) || c == '-') {
        return Err(KeyError::new("invalid-id", "registry"));
    }
    Ok(())
}

fn is_lower_alnum(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn validate_env_name(name: &str, subject: &str) -> Result<(), KeyError> {
    if name.is_empty() {
        return Err(KeyError::new("invalid-env-name", subject));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(KeyError::new("invalid-env-name", subject));
    };
    if !first.is_ascii_uppercase() {
        return Err(KeyError::new("invalid-env-name", subject));
    }
    if !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
        return Err(KeyError::new("invalid-env-name", subject));
    }
    Ok(())
}

fn validate_relative_path(path: &str, kind: &'static str, subject: &str) -> Result<(), KeyError> {
    if path.is_empty() {
        return Err(KeyError::new(kind, subject));
    }
    if path.starts_with('/') {
        return Err(KeyError::new("absolute-path", subject));
    }
    // Reject Windows-style absolute prefixes and any parent traversal.
    if path.contains('\\') {
        return Err(KeyError::new(kind, subject));
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(KeyError::new("absolute-path", subject));
    }
    for component in p.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(KeyError::new("path-traversal", subject));
            }
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(KeyError::new("absolute-path", subject));
            }
        }
    }
    Ok(())
}

fn validate_rotation(rotation: &Rotation, subject: &str) -> Result<(), KeyError> {
    if rotation.interval_days == 0 {
        return Err(KeyError::new("invalid-rotation", subject));
    }
    if rotation.warn_before_days > rotation.interval_days {
        return Err(KeyError::new("invalid-rotation", subject));
    }
    if let Some(date) = &rotation.last_rotated {
        validate_date(date, subject)?;
        validate_no_secret_material("last-rotated", date, subject)?;
    }
    Ok(())
}

fn validate_date(value: &str, subject: &str) -> Result<(), KeyError> {
    parse_date(value)
        .map(|_| ())
        .map_err(|_| KeyError::new("invalid-date", subject))
}

/// Parse a strict `YYYY-MM-DD` civil date (including leap-year validation).
/// Never echoes the input in the returned error.
pub fn parse_date(s: &str) -> Result<(i32, u32, u32), KeyError> {
    if s.len() != 10 {
        return Err(KeyError::new("invalid-date", "date"));
    }
    let bytes = s.as_bytes();
    let is_digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    let is_dash = |i: usize| bytes.get(i) == Some(&b'-');
    if !(is_digit(0)
        && is_digit(1)
        && is_digit(2)
        && is_digit(3)
        && is_dash(4)
        && is_digit(5)
        && is_digit(6)
        && is_dash(7)
        && is_digit(8)
        && is_digit(9))
    {
        return Err(KeyError::new("invalid-date", "date"));
    }
    let year: i32 = s[0..4]
        .parse()
        .map_err(|_| KeyError::new("invalid-date", "date"))?;
    let month: u32 = s[5..7]
        .parse()
        .map_err(|_| KeyError::new("invalid-date", "date"))?;
    let day: u32 = s[8..10]
        .parse()
        .map_err(|_| KeyError::new("invalid-date", "date"))?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return Err(KeyError::new("invalid-date", "date"));
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return Err(KeyError::new("invalid-date", "date")),
    };
    if day > max_day {
        return Err(KeyError::new("invalid-date", "date"));
    }
    Ok((year, month, day))
}

fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn validate_no_secret_material(
    field: &'static str,
    value: &str,
    subject: &str,
) -> Result<(), KeyError> {
    if looks_like_secret(value, field) {
        return Err(KeyError::new(secret_error_kind(field), subject));
    }
    Ok(())
}

fn looks_like_secret(value: &str, field: &'static str) -> bool {
    // Built from pieces so no key-shaped literal sits on a source line.
    let p1 = "sk";
    let p2 = "-";
    let p3 = "-----";
    let p4 = "BEGIN";
    let p5 = "ghp";
    let p6 = "_";
    let p7 = "AKI";
    let p8 = "A";
    let p9 = "xoxb";
    let p10 = "-";
    let p11 = "Bear";
    let p12 = "er ";
    let needles: [String; 6] = [
        [p1, p2].concat(),
        [p3, p4].concat(),
        [p5, p6].concat(),
        [p7, p8].concat(),
        [p9, p10].concat(),
        [p11, p12].concat(),
    ];
    if needles
        .iter()
        .any(|needle| contains_at_word_boundary(value, needle))
    {
        return true;
    }
    // Long-token heuristic applies to id/path fields (not env var names,
    // which have their own strict [A-Z][A-Z0-9_]* shape).
    match field {
        "id" | "sops-path" | "file-path" => has_long_token(value),
        _ => false,
    }
}

fn contains_at_word_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let idx = start + pos;
        let boundary_before = if idx == 0 {
            true
        } else {
            haystack[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| !c.is_ascii_alphanumeric())
        };
        if boundary_before {
            return true;
        }
        // Advance by one byte; the needle is ASCII so byte boundaries are safe.
        start = idx + 1;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

fn has_long_token(value: &str) -> bool {
    let mut run: usize = 0;
    for c in value.chars() {
        if is_token_char(c) {
            run += 1;
            if run >= 32 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-')
}

fn secret_error_kind(field: &'static str) -> &'static str {
    match field {
        "id" => "secret-shaped-id",
        "env-name" => "secret-shaped-env-name",
        "sops-path" => "secret-shaped-sops-path",
        "file-path" => "secret-shaped-file-path",
        "last-rotated" => "secret-shaped-last-rotated",
        _ => "secret-shaped-value",
    }
}

fn toml_error_kind(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("unknown field") {
        "unknown-field"
    } else if lower.contains("duplicate") {
        "duplicate-field"
    } else if lower.contains("missing field") {
        "missing-field"
    } else if lower.contains("invalid type")
        || lower.contains("wanted")
        || lower.contains("expected")
    {
        "invalid-type"
    } else {
        "invalid-toml"
    }
}
