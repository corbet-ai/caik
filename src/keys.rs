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

/// Computed rotation status relative to a reference date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationStatus {
    Fresh,
    DueSoon { days_left: i64 },
    Overdue { days_over: i64 },
    NeverRotated,
}

impl Rotation {
    /// Compute rotation status on `today` (`(year, month, day)`).
    ///
    /// `Registry::load` and `Registry::from_toml_str` validate `last_rotated`
    /// with [`parse_date`], so an unparsable stored date is unreachable through
    /// validated registries. A debug assertion catches direct construction of
    /// an unvalidated `Rotation` with a malformed date; in release builds the
    /// defensive fallback returns [`RotationStatus::NeverRotated`].
    pub fn status_on(&self, today: (i32, u32, u32)) -> RotationStatus {
        let Some(raw) = self.last_rotated.as_deref() else {
            return RotationStatus::NeverRotated;
        };
        let Ok((ly, lm, ld)) = parse_date(raw) else {
            debug_assert!(
                false,
                "unvalidated Rotation: last_rotated must be a valid YYYY-MM-DD date"
            );
            return RotationStatus::NeverRotated;
        };
        let due_day = days_from_civil(ly, lm, ld) + i64::from(self.interval_days);
        let days_left = due_day - days_from_civil(today.0, today.1, today.2);
        if days_left < 0 {
            RotationStatus::Overdue {
                days_over: -days_left,
            }
        } else if days_left <= i64::from(self.warn_before_days) {
            RotationStatus::DueSoon { days_left }
        } else {
            RotationStatus::Fresh
        }
    }
}

/// A key reference approaching its rotation deadline.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DueEntry {
    pub id: String,
    pub days_left: i64,
}

/// A key reference past its rotation deadline.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OverdueEntry {
    pub id: String,
    pub days_over: i64,
}

/// JSON-serializable rotation report containing ids and day counts only.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RotationReport {
    pub today: String,
    pub due: Vec<DueEntry>,
    pub overdue: Vec<OverdueEntry>,
    pub never_rotated: Vec<String>,
    pub fresh: usize,
}

impl RotationReport {
    /// True when any key is due soon, overdue, or never rotated.
    pub fn has_attention(&self) -> bool {
        !self.due.is_empty() || !self.overdue.is_empty() || !self.never_rotated.is_empty()
    }

    /// Format the report as plain text lines sorted by key id, ending with
    /// `ok: N fresh`. Derived directly from this report so text and JSON
    /// output cannot drift.
    pub fn format_text(&self) -> String {
        let mut entries: Vec<(&str, String)> =
            Vec::with_capacity(self.overdue.len() + self.due.len() + self.never_rotated.len());
        for entry in &self.overdue {
            entries.push((
                entry.id.as_str(),
                format!("{} overdue by {}d", entry.id, entry.days_over),
            ));
        }
        for entry in &self.due {
            entries.push((
                entry.id.as_str(),
                format!("{} due in {}d", entry.id, entry.days_left),
            ));
        }
        for id in &self.never_rotated {
            entries.push((id.as_str(), format!("{id} never rotated")));
        }
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut lines: Vec<String> = entries.into_iter().map(|(_, line)| line).collect();
        lines.push(format!("ok: {} fresh", self.fresh));
        lines.join("\n")
    }
}

/// Days since 1970-01-01 using Howard Hinnant's civil-from-date algorithm.
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Civil date `(year, month, day)` from days since 1970-01-01 using
/// Howard Hinnant's inverse algorithm.
pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y as i32, m as u32, d as u32)
}

/// Current system date in UTC as `(year, month, day)`.
pub fn today_utc() -> (i32, u32, u32) {
    let secs = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let days = secs.div_euclid(86_400);
    civil_from_days(days)
}

/// Format a civil date as `YYYY-MM-DD`.
pub fn format_date((y, m, d): (i32, u32, u32)) -> String {
    format!("{y:04}-{m:02}-{d:02}")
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

    /// Build a rotation status report for `today`, sorted by key id.
    pub fn rotation_report(&self, today: (i32, u32, u32)) -> RotationReport {
        let sorted = self.sorted_by_id();
        let mut due = Vec::new();
        let mut overdue = Vec::new();
        let mut never_rotated = Vec::new();
        let mut fresh = 0usize;
        for key in sorted.keys {
            match key.rotation.status_on(today) {
                RotationStatus::Fresh => fresh += 1,
                RotationStatus::DueSoon { days_left } => due.push(DueEntry {
                    id: key.id,
                    days_left,
                }),
                RotationStatus::Overdue { days_over } => overdue.push(OverdueEntry {
                    id: key.id,
                    days_over,
                }),
                RotationStatus::NeverRotated => never_rotated.push(key.id),
            }
        }
        RotationReport {
            today: format_date(today),
            due,
            overdue,
            never_rotated,
            fresh,
        }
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
    let mut has_normal = false;
    for component in p.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(KeyError::new("path-traversal", subject));
            }
            std::path::Component::Normal(_) => has_normal = true,
            std::path::Component::CurDir => {}
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(KeyError::new("absolute-path", subject));
            }
        }
    }
    if !has_normal {
        return Err(KeyError::new(kind, subject));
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

/// Whether `value` holds a run of 32 or more token characters that looks random.
///
/// `-`, `_` and `/` join a run and do not end it: many keys are written in
/// base64url and hold them. A long id or path made of plain words is told apart by
/// its pieces: in a random token some piece is long or mixes letters and digits,
/// while the pieces of `openai-production-west-2026-main` do neither.
fn has_long_token(value: &str) -> bool {
    value
        .split(|c| !is_token_char(c))
        .any(|run| run.len() >= 32 && run.split(['-', '_', '/']).any(looks_random))
}

/// Eight characters of a piece may be a word or a date; mixed, they are hardly
/// either. `ed25519` has seven.
fn looks_random(piece: &str) -> bool {
    let classes = [
        piece.bytes().any(|b| b.is_ascii_lowercase()),
        piece.bytes().any(|b| b.is_ascii_uppercase()),
        piece.bytes().any(|b| b.is_ascii_digit()),
        piece.bytes().any(|b| matches!(b, b'+' | b'=')),
    ];
    piece.len() >= 32 || piece.len() >= 8 && classes.iter().filter(|c| **c).count() >= 2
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
