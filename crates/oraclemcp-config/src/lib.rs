#![forbid(unsafe_code)]

//! Layered, validated configuration for the `oraclemcp` Oracle MCP server
//! (plan §5.9, §8.4; bead P0-2).
//!
//! One validated, versioned [`OracleMcpConfig`] with strict precedence —
//! built-in defaults < `config.toml` < environment (`ORACLEMCP_*`) < CLI
//! overrides — assembled with [`figment`]. Unknown keys are rejected
//! (`deny_unknown_fields`), validation runs at load (fail fast), and `base`
//! inheritance across connection profiles is resolved with cycle detection.

pub mod config_docs;
pub mod discovery;
mod profile;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Read as _;
use std::net::IpAddr;
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};

use cap_fs_ext::{DirExt as _, FollowSymlinks, MetadataExt as _, OpenOptionsFollowExt as _};
use cap_std::ambient_authority;
#[cfg(unix)]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::fs::{Dir as CapDir, OpenOptions as CapOpenOptions};
use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use config_docs::{ConfigFieldDoc, config_field_docs};
pub use oraclemcp_error as error;
pub use oraclemcp_guard::{
    OperatingLevel, SQL_POLICY_VERSION, SqlPolicyConfig, SqlPolicyEffectConfig,
    SqlPolicyMatchConfig, SqlPolicyRuleConfig, SqlPolicyValidationError, SqlPolicyVerb,
};
pub use profile::{
    AppContextConfig, ConnectionProfile, CumulativeQueryCostBudgetConfig,
    DEFAULT_MAX_SUBSCRIPTIONS, DrcpRoutingConfig, DrcpSessionPurity, MAX_POOL_ACQUIRE_TIMEOUT_SECS,
    OciConfig, PoolConfig, PoolMetadata, ProfileMetadata, ProxyAuthConfig, ResultColumnMatchConfig,
    ResultMaskingActionConfig, ResultMaskingConfig, ResultMaskingRuleConfig, SessionIdentityConfig,
    resolve_inheritance,
};

/// The config schema version this build understands. A config declaring a
/// higher version is rejected (forward-incompatible) rather than silently
/// mis-read.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// Default environment-variable prefix for config overrides.
pub const ENV_PREFIX: &str = "ORACLEMCP_";
/// Environment variable that points at a specific TOML config file.
///
/// This is a launcher/control variable, not part of the config schema.
pub const CONFIG_PATH_ENV: &str = "ORACLEMCP_CONFIG";

/// Bound startup config reads before passing their bytes to Figment. This is
/// deliberately the same ceiling as the reviewed runtime config operation
/// path: generous for profile inventories while refusing a swapped stream or
/// an unexpectedly large local file.
const MAX_CONFIG_SOURCE_BYTES: usize = 16 * 1024 * 1024;

/// A failed descriptor-bound read of a security-sensitive configured file.
///
/// This error deliberately carries no pathname or file contents: TLS material,
/// IAM credentials, and profile hooks can be configured outside the normal
/// state root, and their location is not useful in a server-facing diagnostic.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum SensitiveFileReadError {
    /// The path did not name one stable, no-follow regular-file descriptor.
    #[error("configured file is unusable: {0}")]
    Unusable(&'static str),
    /// The supplied byte ceiling could not safely bound the read, or was exceeded.
    #[error("configured file exceeds its bounded read limit")]
    TooLarge,
}

impl SensitiveFileReadError {
    const fn reason(&self) -> &'static str {
        match self {
            Self::Unusable(reason) => reason,
            Self::TooLarge => "file exceeds the requested bounded read limit",
        }
    }
}

/// Read a configured security-sensitive file through a held no-follow parent
/// capability, refusing special files, symlinks, path swaps, and reads beyond
/// `max_bytes`.
///
/// The returned bytes come from the same descriptor whose identity was checked
/// against the pre-open observation. The parent is re-authenticated before the
/// descriptor is consumed, so a concurrent parent replacement is refused
/// rather than silently redirecting the read. Callers choose an artifact-sized
/// cap and decide whether the bytes must be UTF-8; diagnostics remain
/// path-redacted through [`SensitiveFileReadError`].
pub fn read_sensitive_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, SensitiveFileReadError> {
    let normalized = normalize_startup_config_path(path)
        .map_err(|_| SensitiveFileReadError::Unusable("path does not name a safe file"))?;
    let (parent_path, name) = startup_config_parent_and_name(&normalized)
        .map_err(|_| SensitiveFileReadError::Unusable("path does not name a safe file"))?;
    let parent = open_startup_config_parent(&parent_path)
        .map_err(|_| SensitiveFileReadError::Unusable("parent is not a safe existing directory"))?;
    let before = parent.symlink_metadata(&name).map_err(|error| {
        SensitiveFileReadError::Unusable(if error.kind() == std::io::ErrorKind::NotFound {
            "file disappeared before it could be opened"
        } else {
            "file metadata could not be read safely"
        })
    })?;
    if before.file_type().is_symlink() {
        return Err(SensitiveFileReadError::Unusable("file is a symbolic link"));
    }
    if !before.is_file() {
        return Err(SensitiveFileReadError::Unusable(
            "file is not a regular file",
        ));
    }

    run_startup_config_open_hook();

    let mut options = CapOpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let mut file = parent.open_with(&name, &options).map_err(|_| {
        SensitiveFileReadError::Unusable("file could not be opened without following links")
    })?;
    let after = file.metadata().map_err(|_| {
        SensitiveFileReadError::Unusable("opened file metadata could not be inspected")
    })?;
    verify_startup_config_parent(&parent, &parent_path, &normalized).map_err(|_| {
        SensitiveFileReadError::Unusable("parent directory changed while the file was opened")
    })?;
    if !after.is_file() || before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(SensitiveFileReadError::Unusable(
            "file changed while it was opened",
        ));
    }

    let max_bytes_u64 = u64::try_from(max_bytes).map_err(|_| SensitiveFileReadError::TooLarge)?;
    let read_limit = max_bytes_u64
        .checked_add(1)
        .ok_or(SensitiveFileReadError::TooLarge)?;
    if after.len() > max_bytes_u64 {
        return Err(SensitiveFileReadError::TooLarge);
    }
    let capacity = usize::try_from(after.len()).map_err(|_| SensitiveFileReadError::TooLarge)?;
    let mut bytes = Vec::with_capacity(capacity);
    (&mut file)
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| SensitiveFileReadError::Unusable("file could not be read safely"))?;
    if bytes.len() > max_bytes {
        return Err(SensitiveFileReadError::TooLarge);
    }
    run_sensitive_file_post_read_hook();
    verify_startup_config_parent(&parent, &parent_path, &normalized).map_err(|_| {
        SensitiveFileReadError::Unusable("parent directory changed while the file was read")
    })?;
    let final_metadata = file.metadata().map_err(|_| {
        SensitiveFileReadError::Unusable("opened file metadata could not be inspected")
    })?;
    if !final_metadata.is_file()
        || before.dev() != final_metadata.dev()
        || before.ino() != final_metadata.ino()
    {
        return Err(SensitiveFileReadError::Unusable(
            "file changed while it was read",
        ));
    }
    Ok(bytes)
}

const IGNORED_ENV_KEYS: &[&str] = &[
    "audit_key",
    "config",
    "connect_detail",
    "custom_tools_hmac_key",
    "http_allow_remote",
    "live_xe",
    "live_xe_contention",
    "log",
    "multi_db_live_xe",
    "phase0_lanes",
    "phase0_probes_per_lane",
    "stdio_token",
    "test_app_context",
    "test_drcp",
    "test_drcp_class",
    "test_dsn",
    "test_dsn_a",
    "test_dsn_b",
    "test_edition",
    "test_password",
    "test_password_a",
    "test_password_b",
    "test_proxy_target_schema",
    "test_proxy_user",
    "test_ssl_server_cert_dn",
    "test_ssl_server_dn_match",
    "test_user",
    "test_user_a",
    "test_user_b",
    "test_use_sni",
    "test_wallet_location",
    "test_wallet_password",
    "tools_dir",
];

/// Read a startup config source through a held, no-follow directory capability.
///
/// `Toml::file` opens a pathname later, after the caller has checked it. That
/// lets a concurrent replacement change the bytes being parsed (and, on Unix,
/// turn the source into a blocking FIFO). Bind validation and reading to the
/// same descriptor instead: retain the parent capability, refuse links, check
/// the descriptor identity against the observation, and bound the bytes before
/// passing an owned string to Figment.
fn read_startup_config_source(path: &Path) -> Result<String, ConfigError> {
    let bytes = read_sensitive_file(path, MAX_CONFIG_SOURCE_BYTES).map_err(|error| {
        let reason = if error == SensitiveFileReadError::TooLarge {
            "file exceeds the 16 MiB startup-config limit"
        } else {
            error.reason()
        };
        startup_config_read_error(path, reason)
    })?;
    String::from_utf8(bytes)
        .map_err(|_| startup_config_read_error(path, "file is not valid UTF-8 TOML"))
}

fn normalize_startup_config_path(path: &Path) -> Result<PathBuf, ConfigError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(startup_config_read_error(path, "path does not name a file"));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| startup_config_read_error(path, "path does not name a file"))?;
    let absolute = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| startup_config_read_error(path, "launch directory is unavailable"))?
            .join(parent)
    };

    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(startup_config_read_error(
                        path,
                        "path escapes its filesystem root",
                    ));
                }
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(startup_config_read_error(
            path,
            "path has no filesystem root",
        ));
    }
    Ok(normalized.join(name))
}

fn startup_config_parent_and_name(path: &Path) -> Result<(PathBuf, OsString), ConfigError> {
    let parent = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| startup_config_read_error(path, "path does not name a file"))?
        .to_os_string();
    Ok((parent, name))
}

/// Open every parent component without following links, then retain that
/// directory capability for the source metadata check and read.
fn open_startup_config_parent(path: &Path) -> Result<CapDir, ConfigError> {
    let mut current = startup_config_capability_root(path)?;
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                current = current.open_dir_nofollow(name).map_err(|_| {
                    startup_config_read_error(path, "parent is not a safe existing directory")
                })?;
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                return Err(startup_config_read_error(
                    path,
                    "parent path contains traversal",
                ));
            }
        }
    }
    Ok(current)
}

fn startup_config_capability_root(path: &Path) -> Result<CapDir, ConfigError> {
    let root = if path.is_absolute() {
        #[cfg(windows)]
        {
            let mut root = PathBuf::new();
            for component in path.components() {
                root.push(component.as_os_str());
                if matches!(component, Component::RootDir) {
                    break;
                }
            }
            root
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/")
        }
    } else {
        PathBuf::from(".")
    };
    CapDir::open_ambient_dir(&root, ambient_authority())
        .map_err(|_| startup_config_read_error(path, "filesystem root could not be opened"))
}

fn verify_startup_config_parent(
    held_parent: &CapDir,
    parent_path: &Path,
    display_path: &Path,
) -> Result<(), ConfigError> {
    let current_parent = open_startup_config_parent(parent_path)?;
    let held = held_parent.dir_metadata().map_err(|_| {
        startup_config_read_error(display_path, "held parent directory could not be inspected")
    })?;
    let current = current_parent.dir_metadata().map_err(|_| {
        startup_config_read_error(
            display_path,
            "current parent directory could not be inspected",
        )
    })?;
    if held.dev() != current.dev() || held.ino() != current.ino() {
        return Err(startup_config_read_error(
            display_path,
            "parent directory changed while the file was opened",
        ));
    }
    Ok(())
}

fn startup_config_read_error(path: &Path, reason: &'static str) -> ConfigError {
    ConfigError::StartupConfigSourceUnusable {
        path: path.display().to_string(),
        reason,
    }
}

#[cfg(test)]
thread_local! {
    static STARTUP_CONFIG_OPEN_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn set_startup_config_open_hook(hook: impl FnOnce() + 'static) {
    STARTUP_CONFIG_OPEN_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_startup_config_open_hook() {
    let hook = STARTUP_CONFIG_OPEN_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
thread_local! {
    static SENSITIVE_FILE_POST_READ_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn set_sensitive_file_post_read_hook(hook: impl FnOnce() + 'static) {
    SENSITIVE_FILE_POST_READ_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_sensitive_file_post_read_hook() {
    let hook = SENSITIVE_FILE_POST_READ_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_sensitive_file_post_read_hook() {}

#[cfg(not(test))]
fn run_startup_config_open_hook() {}

fn default_schema_version() -> u32 {
    SUPPORTED_SCHEMA_VERSION
}

/// The validated top-level server configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleMcpConfig {
    /// Config schema version for upgrade migrations.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional profile name to use when the launcher does not pass
    /// `serve --profile <name>`. This keeps multi-client MCP config small.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    /// Optional least-privilege profile used for fleet-wide database
    /// observability such as `v$session` and DB evidence. When unset, the
    /// operator surface degrades to self-lane/local telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_profile: Option<String>,
    /// Native Streamable HTTP transport configuration.
    #[serde(default)]
    pub http: HttpConfig,
    /// Out-of-band, hash-chained, keyed-MAC audit log configuration.
    #[serde(default)]
    pub audit: AuditConfig,
    /// Named connection profiles.
    #[serde(default)]
    pub profiles: Vec<ConnectionProfile>,
}

impl Default for OracleMcpConfig {
    fn default() -> Self {
        OracleMcpConfig {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            default_profile: None,
            monitor_profile: None,
            http: HttpConfig::default(),
            audit: AuditConfig::default(),
            profiles: Vec::new(),
        }
    }
}

/// Out-of-band durable audit configuration (plan §5.13, §6.4; bead A8).
///
/// The audit log is an append-only, hash-chained, HMAC-SHA256-signed JSONL file
/// written out-of-band of the Oracle session. `path` is where it lives;
/// `key_ref` is a secret-ref (mirrors `wallet_password_ref`: `env:VAR`,
/// `file:/path`, `keyring:service/account`, future `vault:...`, or dev-only
/// `literal:`) for the keyed MAC; `key_id` labels the active key for rotation.
/// When unset, the binary picks a safe default path and fails closed at startup
/// if an operating level above ReadOnly is reachable without a configured key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// Append-only audit log file path. When `None`, the binary chooses a safe
    /// default under the XDG state home.
    pub path: Option<PathBuf>,
    /// Secret reference for the HMAC signing key
    /// (`env:`/`file:`/`keyring:`/future `vault:`/dev-only `literal:`). The
    /// resolved key must contain at least 32 bytes.
    pub key_ref: Option<String>,
    /// Identifier of the active signing key, recorded in each record so the key
    /// can be rotated while old records keep verifying. Defaults to `default`.
    pub key_id: Option<String>,
    /// Historical verification-only keys retained for mixed-key chain and old
    /// anchor authentication. Exactly one active signer remains `key_ref` /
    /// `key_id`; these entries are never used to sign new records.
    pub verification_keys: Vec<AuditVerificationKeyConfig>,
    /// Optional shipping of the signed audit chain to an external WORM/SIEM
    /// destination (bead D2). **Off by default** — when `None`, nothing is
    /// forwarded and the auditor uses the local file sink alone.
    pub shipping: Option<AuditShippingConfig>,
    /// Persist redacted guard refusals to the local, unsigned security-event
    /// trail while the signed audit chain is unavailable. Defaults to `true`;
    /// set `false` only to opt out of this non-tamper-evident diagnostic floor.
    pub unsigned_refusal_log: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: None,
            key_ref: None,
            key_id: None,
            verification_keys: Vec::new(),
            shipping: None,
            unsigned_refusal_log: true,
        }
    }
}

impl AuditConfig {
    /// The configured key id, or the `"default"` label.
    #[must_use]
    pub fn key_id_or_default(&self) -> &str {
        self.key_id.as_deref().unwrap_or("default")
    }

    /// Validate unambiguous active and historical key identifiers/references.
    /// Secret resolution performs the additional same-material check.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !valid_audit_key_id(self.key_id_or_default()) {
            return Err(ConfigError::InvalidAuditKeyring {
                reason: "active audit key_id is empty or unsafe",
            });
        }
        let active_id = self.key_id_or_default();
        let mut ids = BTreeSet::new();
        ids.insert(active_id);
        let mut refs = BTreeSet::new();
        if let Some(key_ref) = self.key_ref.as_deref() {
            if key_ref.trim().is_empty() {
                return Err(ConfigError::InvalidAuditKeyring {
                    reason: "active audit key_ref is empty",
                });
            }
            refs.insert(key_ref);
        }
        for historical in &self.verification_keys {
            if !valid_audit_key_id(&historical.key_id) {
                return Err(ConfigError::InvalidAuditKeyring {
                    reason: "historical audit key_id is empty or unsafe",
                });
            }
            if historical.key_ref.trim().is_empty() {
                return Err(ConfigError::InvalidAuditKeyring {
                    reason: "historical audit key_ref is empty",
                });
            }
            if !ids.insert(&historical.key_id) {
                return Err(ConfigError::InvalidAuditKeyring {
                    reason: "audit key ids must be unique across active and historical keys",
                });
            }
            if !refs.insert(&historical.key_ref) {
                return Err(ConfigError::InvalidAuditKeyring {
                    reason: "one audit secret reference cannot be assigned to multiple key ids",
                });
            }
        }
        Ok(())
    }
}

impl std::fmt::Debug for AuditConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditConfig")
            .field("path", &self.path)
            .field("key_ref", &self.key_ref.as_ref().map(|_| "***redacted***"))
            .field("key_id", &self.key_id)
            .field("verification_keys", &self.verification_keys)
            .field("shipping", &self.shipping)
            .field("unsigned_refusal_log", &self.unsigned_refusal_log)
            .finish()
    }
}

/// One historical audit verification key reference.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditVerificationKeyConfig {
    /// Unique identifier carried by historical records/anchors.
    pub key_id: String,
    /// Secret reference resolving the historical HMAC key bytes.
    pub key_ref: String,
}

impl std::fmt::Debug for AuditVerificationKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditVerificationKeyConfig")
            .field("key_id", &self.key_id)
            .field("key_ref", &"***redacted***")
            .finish()
    }
}

fn valid_audit_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 128
        && key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Audit-log shipping configuration (bead D2): mirror each signed, durable
/// record to an external write-once-read-many (WORM) store and/or a SIEM
/// endpoint. The local signed chain stays authoritative; shipping is a
/// fail-safe mirror (a forwarding failure never loses the local record).
///
/// At least one destination (`worm_path` or `siem_endpoint`) must be set for the
/// shipping decorator to be installed; an empty config is rejected so a typo'd
/// `[audit.shipping]` table is not silently a no-op.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditShippingConfig {
    /// Append-only WORM mirror file path. Point it at a WORM-mounted volume or
    /// an object-lock bucket's sync directory. The mirror is byte-identical
    /// JSONL, so `oraclemcp audit verify <worm_path>` verifies it under the
    /// signing key.
    pub worm_path: Option<PathBuf>,
    /// SIEM endpoint that receives one signed record per POST. Remote endpoints
    /// must use HTTPS. Plain HTTP is restricted to literal loopback IPs and
    /// cannot carry an authentication header.
    pub siem_endpoint: Option<SiemEndpoint>,
    /// SIEM wire format: `json` (default), `cef`, or `syslog`.
    pub siem_format: Option<String>,
    /// Secret reference for an outbound SIEM auth header value
    /// (`env:`/`file:`/`keyring:`/future `vault:`/dev-only `literal:`), e.g. a
    /// Splunk HEC token.
    pub siem_auth_header_ref: Option<String>,
    /// Header name for the SIEM auth value. Defaults to `Authorization`.
    pub siem_auth_header_name: Option<String>,
}

/// A SIEM endpoint whose transport policy has been validated.
///
/// HTTPS is accepted for any syntactically valid authority. Plain HTTP is an
/// intentionally narrow local-development exception: its host must be a
/// literal loopback IP (`127.0.0.0/8` or `[::1]`). Hostnames such as
/// `localhost` are not accepted because name resolution is mutable and cannot
/// prove that the effective peer is local.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SiemEndpoint(String);

impl SiemEndpoint {
    /// Parse and enforce the SIEM transport policy without making a network
    /// request.
    ///
    /// # Errors
    /// Returns a typed, secret-free error for malformed URLs, unsupported
    /// schemes, or non-loopback plaintext destinations.
    pub fn parse(endpoint: impl Into<String>) -> Result<Self, SiemEndpointError> {
        let endpoint = endpoint.into();
        if endpoint.is_empty() {
            return Err(SiemEndpointError::Empty);
        }
        if endpoint.chars().any(char::is_whitespace) || endpoint.chars().any(char::is_control) {
            return Err(SiemEndpointError::UnsafeCharacter);
        }
        if endpoint.contains('#') {
            return Err(SiemEndpointError::Fragment);
        }

        let (confidential, rest) = if let Some(rest) = endpoint.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = endpoint.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(SiemEndpointError::UnsupportedScheme);
        };
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let host = validate_siem_authority(authority)?;

        if !confidential {
            let ip = host
                .parse::<IpAddr>()
                .map_err(|_| SiemEndpointError::RemotePlaintext)?;
            if !ip.is_loopback() {
                return Err(SiemEndpointError::RemotePlaintext);
            }
        }
        Ok(Self(endpoint))
    }

    /// The validated endpoint string used by the HTTP client.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether requests to this endpoint are protected by TLS.
    #[must_use]
    pub fn uses_confidential_transport(&self) -> bool {
        self.0.starts_with("https://")
    }

    /// A safe origin-only label for logs. Paths and queries are deliberately
    /// omitted because operators sometimes place ingest material there.
    #[must_use]
    pub fn diagnostic_origin(&self) -> &str {
        let authority_start = self
            .0
            .find("://")
            .map_or(0, |index| index.saturating_add(3));
        let authority_end = self.0[authority_start..]
            .find(['/', '?'])
            .map_or(self.0.len(), |index| authority_start.saturating_add(index));
        &self.0[..authority_end]
    }
}

impl Deref for SiemEndpoint {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for SiemEndpoint {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Debug for SiemEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("SiemEndpoint")
            .field(&self.diagnostic_origin())
            .finish()
    }
}

impl<'de> Deserialize<'de> for SiemEndpoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let endpoint = String::deserialize(deserializer)?;
        Self::parse(endpoint).map_err(serde::de::Error::custom)
    }
}

/// Why a SIEM endpoint was rejected. Messages never echo the endpoint, its
/// query string, an authentication value, or an audit payload.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SiemEndpointError {
    /// No endpoint value was supplied.
    #[error("SIEM endpoint must not be empty")]
    Empty,
    /// Only the network transports implemented by the forwarder are allowed.
    #[error("SIEM endpoint scheme must be https (or http for a literal loopback IP)")]
    UnsupportedScheme,
    /// The URL contained whitespace or a control character.
    #[error("SIEM endpoint must not contain whitespace or control characters")]
    UnsafeCharacter,
    /// URI fragments are client-side only and ambiguous for an ingest target.
    #[error("SIEM endpoint must not contain a fragment")]
    Fragment,
    /// The authority was absent or malformed.
    #[error("SIEM endpoint must contain a valid host and optional non-zero port")]
    InvalidAuthority,
    /// Credentials embedded in a URL are both ambiguous and leak-prone.
    #[error("SIEM endpoint must not contain URL userinfo")]
    UserInfo,
    /// Plaintext was requested for a destination not proven to be loopback.
    #[error("remote SIEM endpoints require https; http is limited to literal loopback IPs")]
    RemotePlaintext,
}

fn validate_siem_authority(authority: &str) -> Result<&str, SiemEndpointError> {
    if authority.is_empty() {
        return Err(SiemEndpointError::InvalidAuthority);
    }
    if authority.contains('@') {
        return Err(SiemEndpointError::UserInfo);
    }

    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or(SiemEndpointError::InvalidAuthority)?;
        let host = &bracketed[..close];
        if !matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
            return Err(SiemEndpointError::InvalidAuthority);
        }
        validate_siem_port(&bracketed[close + 1..])?;
        return Ok(host);
    }

    if authority.contains(['[', ']']) || authority.matches(':').count() > 1 {
        return Err(SiemEndpointError::InvalidAuthority);
    }
    let (host, port) = authority
        .rsplit_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    if host.is_empty() {
        return Err(SiemEndpointError::InvalidAuthority);
    }
    if let Some(port) = port {
        validate_siem_port_value(port)?;
    }
    Ok(host)
}

fn validate_siem_port(suffix: &str) -> Result<(), SiemEndpointError> {
    if suffix.is_empty() {
        return Ok(());
    }
    let port = suffix
        .strip_prefix(':')
        .ok_or(SiemEndpointError::InvalidAuthority)?;
    validate_siem_port_value(port)
}

fn validate_siem_port_value(port: &str) -> Result<(), SiemEndpointError> {
    let port = port
        .parse::<u16>()
        .map_err(|_| SiemEndpointError::InvalidAuthority)?;
    if port == 0 {
        return Err(SiemEndpointError::InvalidAuthority);
    }
    Ok(())
}

impl AuditShippingConfig {
    /// The configured SIEM format string, or the `"json"` default.
    #[must_use]
    pub fn siem_format_or_default(&self) -> &str {
        self.siem_format.as_deref().unwrap_or("json")
    }

    /// The SIEM auth header name, or the `Authorization` default.
    #[must_use]
    pub fn siem_auth_header_name_or_default(&self) -> &str {
        self.siem_auth_header_name
            .as_deref()
            .unwrap_or("Authorization")
    }

    /// Whether any destination is configured (a WORM path or a SIEM endpoint).
    #[must_use]
    pub fn has_destination(&self) -> bool {
        self.worm_path.is_some() || self.siem_endpoint.is_some()
    }

    /// Validate the shipping config: at least one destination, and SIEM auth
    /// only alongside a SIEM endpoint.
    ///
    /// # Errors
    /// Returns [`ConfigError::InvalidAuditShipping`] when no destination is set
    /// or a SIEM auth ref is given without an endpoint.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.has_destination() {
            return Err(ConfigError::InvalidAuditShipping {
                reason: "set at least one of audit.shipping.worm_path or \
                         audit.shipping.siem_endpoint",
            });
        }
        if self.siem_endpoint.is_none()
            && (self.siem_auth_header_ref.is_some() || self.siem_format.is_some())
        {
            return Err(ConfigError::InvalidAuditShipping {
                reason: "audit.shipping.siem_format / siem_auth_header_ref require \
                         audit.shipping.siem_endpoint",
            });
        }
        if self.siem_auth_header_ref.is_some()
            && self
                .siem_endpoint
                .as_ref()
                .is_some_and(|endpoint| !endpoint.uses_confidential_transport())
        {
            return Err(ConfigError::InvalidAuditShipping {
                reason: "audit.shipping.siem_auth_header_ref requires an https SIEM endpoint",
            });
        }
        Ok(())
    }
}

/// Default idle TTL for stateful Streamable HTTP sessions.
pub const DEFAULT_HTTP_STATEFUL_IDLE_TTL_SECONDS: u64 = 900;
/// Default maximum number of simultaneous, not-yet-authenticated mTLS
/// handshakes on the dedicated control listener.
pub const DEFAULT_HTTP_CONTROL_PREAUTH_WORKERS: usize = 4;
/// Hard configuration ceiling for every dedicated control-listener worker
/// class. This keeps a typo from turning an incident-response listener into an
/// unbounded thread source.
pub const MAX_HTTP_CONTROL_WORKERS: usize = 64;

fn default_http_stateful_idle_ttl_seconds() -> u64 {
    DEFAULT_HTTP_STATEFUL_IDLE_TTL_SECONDS
}

/// Native Streamable HTTP transport configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Allowed `Host` authorities beyond loopback.
    pub allowed_hosts: Vec<String>,
    /// Allowed browser `Origin` values beyond loopback origins.
    pub allowed_origins: Vec<String>,
    /// Prefer direct JSON responses for stateless requests.
    pub json_response: bool,
    /// Maximum simultaneous pinned MCP sessions for one profile.
    pub stateful_per_profile_cap: usize,
    /// Maximum simultaneous pinned MCP sessions across this process.
    pub stateful_host_cap: usize,
    /// Seconds before an idle stateful session is reaped. The watchdog closes
    /// the owning lane by mailbox; it never touches the Oracle connection from
    /// the HTTP/listener thread. `0` disables idle reaping.
    #[serde(default = "default_http_stateful_idle_ttl_seconds")]
    pub stateful_idle_ttl_seconds: u64,
    /// Optional OAuth 2.1 resource-server protection for `/mcp`.
    pub oauth: Option<HttpOAuthConfig>,
    /// Optional mTLS client registry. Client-CA verification alone proves only
    /// certificate issuance; the leaf fingerprint must be listed here before it
    /// becomes a server-derived principal.
    pub mtls: HttpMtlsConfig,
    /// Optional TLS material for the native HTTPS listener.
    pub tls: Option<HttpTlsConfig>,
    /// Optional separately bounded, mandatory-mTLS control listener. This
    /// listener admits only registered certificate identities and only serves
    /// readiness or operator routes.
    pub control: Option<HttpControlConfig>,
    /// Operator-authority policy for `/operator/v1`.
    pub operator: HttpOperatorConfig,
    /// Release gate for the browser Safe SQL Workbench. The workbench remains
    /// disabled unless this is explicitly enabled and the runtime profile
    /// ceiling still admits the requested operation.
    pub dashboard_workbench: bool,
    /// Assert that every external client reaches this plaintext listener only
    /// through a trusted HTTPS terminator. This affects cookie transport
    /// security only; it never trusts `Forwarded`/`X-Forwarded-*` headers and
    /// does not relax authentication or remote-bind policy.
    #[serde(default)]
    pub trusted_https_termination: bool,
    /// Allow binding to non-loopback addresses without auth/TLS when combined
    /// with `serve --allow-no-auth`. Default `false` (fail-closed). Can also be
    /// enabled at serve time via `ORACLEMCP_HTTP_ALLOW_REMOTE=1` (ignored during
    /// config load; see `IGNORED_ENV_KEYS`).
    #[serde(default)]
    pub allow_remote: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            json_response: false,
            stateful_per_profile_cap: 8,
            stateful_host_cap: 64,
            stateful_idle_ttl_seconds: DEFAULT_HTTP_STATEFUL_IDLE_TTL_SECONDS,
            oauth: None,
            mtls: HttpMtlsConfig::default(),
            tls: None,
            control: None,
            operator: HttpOperatorConfig::default(),
            dashboard_workbench: false,
            trusted_https_termination: false,
            allow_remote: false,
        }
    }
}

impl HttpConfig {
    /// Trim every HTTP string field whose validator already treats surrounding
    /// whitespace as insignificant. Keeping the validated spelling in memory
    /// would make later exact-match enforcement disagree with configuration
    /// validation.
    fn trim_validated_strings(&mut self) {
        normalize_http_guard_allowlists(&mut self.allowed_hosts, &mut self.allowed_origins);
        trim_strings(&mut self.mtls.client_fingerprints);
        normalize_mtls_operator_subjects(&mut self.operator.allowed_subjects);
        if let Some(oauth) = &mut self.oauth {
            oauth.resource = trim_option(oauth.resource.take());
            trim_strings(&mut oauth.allowed_issuers);
            trim_strings(&mut oauth.authorization_servers);
            trim_strings(&mut oauth.required_scopes);
            oauth.hs256_secret_ref = trim_option(oauth.hs256_secret_ref.take());
            oauth.metadata_url = trim_option(oauth.metadata_url.take());
        }
        if let Some(control) = &mut self.control {
            control.listen = control.listen.trim().to_owned();
        }
    }

    /// Validate the HTTP transport config in isolation.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_non_empty_list("http.allowed_hosts", &self.allowed_hosts)?;
        validate_non_empty_list("http.allowed_origins", &self.allowed_origins)?;
        for (field, cap) in [
            (
                "http.stateful_per_profile_cap",
                self.stateful_per_profile_cap,
            ),
            ("http.stateful_host_cap", self.stateful_host_cap),
        ] {
            if cap == 0 {
                return Err(ConfigError::InvalidHttp {
                    field,
                    reason: "must be greater than zero",
                });
            }
        }
        if let Some(oauth) = &self.oauth {
            oauth.validate()?;
        }
        self.mtls.validate()?;
        if let Some(tls) = &self.tls {
            tls.validate()?;
        }
        if let Some(control) = &self.control {
            control.validate()?;
            let Some(tls) = self.tls.as_ref() else {
                return Err(ConfigError::InvalidHttp {
                    field: "http.control",
                    reason: "requires http.tls with a client_ca_path (mandatory mTLS)",
                });
            };
            if tls.client_ca_path.is_none() {
                return Err(ConfigError::InvalidHttp {
                    field: "http.control",
                    reason: "requires http.tls.client_ca_path (mandatory mTLS)",
                });
            }
            if self.mtls.client_fingerprints.is_empty() {
                return Err(ConfigError::InvalidHttp {
                    field: "http.control",
                    reason: "requires at least one registered http.mtls.client_fingerprints entry",
                });
            }
            let has_remote_operator = self.operator.allowed_subjects.iter().any(|subject| {
                let Some(fingerprint) = subject.strip_prefix("mtls:") else {
                    return false;
                };
                let Some(fingerprint) = normalize_sha256_fingerprint(fingerprint) else {
                    return false;
                };
                self.mtls
                    .client_fingerprints
                    .iter()
                    .filter_map(|candidate| normalize_sha256_fingerprint(candidate))
                    .any(|candidate| candidate == fingerprint)
            });
            if !has_remote_operator {
                return Err(ConfigError::InvalidHttp {
                    field: "http.control",
                    reason: "requires an allowed mtls:<registered-fingerprint> in http.operator.allowed_subjects",
                });
            }
        }
        self.operator.validate()?;
        Ok(())
    }
}

fn trim_strings(values: &mut [String]) {
    for value in values {
        *value = value.trim().to_owned();
    }
}

/// Canonicalize HTTP guard configuration only when the entry proves to be one
/// complete authority or browser origin. Unknown grammar remains trim-only: a
/// configuration spelling that the guard previously rejected must never gain a
/// match merely because configuration loading tried to tidy it.
fn normalize_http_guard_allowlists(hosts: &mut [String], origins: &mut [String]) {
    for host in hosts {
        let trimmed = host.trim();
        *host = normalize_http_authority(trimmed).unwrap_or_else(|| trimmed.to_owned());
    }
    for origin in origins {
        let trimmed = origin.trim();
        *origin = normalize_http_origin(trimmed).unwrap_or_else(|| trimmed.to_owned());
    }
}

/// Return a case-canonical HTTP authority when its complete grammar is proven.
/// The original spelling is deliberately retained for unsupported host forms.
fn normalize_http_authority(authority: &str) -> Option<String> {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (literal, suffix) = bracketed.split_once(']')?;
        if literal.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = match suffix {
            "" => None,
            _ => Some(suffix.strip_prefix(':')?),
        };
        (format!("[{}]", literal.to_ascii_lowercase()), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (authority, None),
        };
        if host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return None;
        }
        (host.to_ascii_lowercase(), port)
    };
    let port = match port {
        Some(port)
            if !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok() =>
        {
            format!(":{port}")
        }
        Some(_) => return None,
        None => String::new(),
    };
    Some(format!("{host}{port}"))
}

/// Canonicalize a browser origin only when it has no path, query, fragment, or
/// credentials. Exactly one trailing slash is cosmetic in operator config;
/// any remaining slash keeps the original value unchanged.
fn normalize_http_origin(origin: &str) -> Option<String> {
    let (scheme, authority) = origin.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return None;
    }
    let authority = normalize_http_authority(authority)?;
    let authority = match (scheme.as_str(), authority.as_str()) {
        ("http", authority) if authority.ends_with(":80") => &authority[..authority.len() - 3],
        ("https", authority) if authority.ends_with(":443") => &authority[..authority.len() - 4],
        _ => authority.as_str(),
    };
    Some(format!("{scheme}://{authority}"))
}

/// Canonicalize only the mTLS subjects that already prove to name a SHA-256
/// certificate fingerprint. This preserves the identity exactly while making
/// the configured value identical to the runtime `mtls:sha256:<lowercase-hex>`
/// principal key. Other subject kinds, malformed mTLS entries, and differently
/// cased kinds remain trim-only so load-time normalization never widens a match.
fn normalize_mtls_operator_subjects(subjects: &mut [String]) {
    for subject in subjects {
        let trimmed = subject.trim();
        *subject = trimmed
            .strip_prefix("mtls:")
            .and_then(normalize_sha256_fingerprint)
            .map(|fingerprint| format!("mtls:{fingerprint}"))
            .unwrap_or_else(|| trimmed.to_owned());
    }
}

fn trim_option(value: Option<String>) -> Option<String> {
    value.map(|value| value.trim().to_owned())
}

/// Dedicated remote control-listener configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpControlConfig {
    /// Separate socket address for the mandatory-mTLS control listener.
    pub listen: String,
    /// Maximum concurrent TLS handshakes before certificate identity exists.
    pub preauth_workers: usize,
    /// Authenticated operator-request worker reserve.
    pub operator_workers: usize,
    /// Authenticated health/readiness worker reserve.
    pub doctor_workers: usize,
}

impl Default for HttpControlConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7071".to_owned(),
            preauth_workers: DEFAULT_HTTP_CONTROL_PREAUTH_WORKERS,
            operator_workers: 1,
            doctor_workers: 1,
        }
    }
}

impl HttpControlConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.listen.trim().is_empty() {
            return Err(ConfigError::InvalidHttp {
                field: "http.control.listen",
                reason: "must be non-empty",
            });
        }
        for (field, value) in [
            ("http.control.preauth_workers", self.preauth_workers),
            ("http.control.operator_workers", self.operator_workers),
            ("http.control.doctor_workers", self.doctor_workers),
        ] {
            if value == 0 || value > MAX_HTTP_CONTROL_WORKERS {
                return Err(ConfigError::InvalidHttp {
                    field,
                    reason: "must be between 1 and 64",
                });
            }
        }
        if self.operator_workers.saturating_add(self.doctor_workers) > MAX_HTTP_CONTROL_WORKERS {
            return Err(ConfigError::InvalidHttp {
                field: "http.control",
                reason: "operator_workers + doctor_workers must not exceed 64",
            });
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

/// Operator-authority policy for the native HTTP operator API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpOperatorConfig {
    /// Allow unauthenticated loopback requests from the local process owner to
    /// act as the single local operator. Authenticated principals still require
    /// an explicit `allowed_subjects` entry.
    #[serde(default = "default_true")]
    pub allow_loopback_owner: bool,
    /// Server-derived principal keys allowed to act as operator, such as
    /// `oauth:<stable-hash>` or `mtls:<certificate-fingerprint>`.
    pub allowed_subjects: Vec<String>,
}

impl Default for HttpOperatorConfig {
    fn default() -> Self {
        Self {
            allow_loopback_owner: true,
            allowed_subjects: Vec::new(),
        }
    }
}

impl HttpOperatorConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        for subject in &self.allowed_subjects {
            let Some((kind, stable_id)) = subject.split_once(':') else {
                return Err(ConfigError::InvalidOperator {
                    field: "http.operator.allowed_subjects",
                    reason: "entries must be server-derived keys like oauth:<stable-id> or mtls:<fingerprint>",
                });
            };
            if kind.trim().is_empty() || stable_id.trim().is_empty() {
                return Err(ConfigError::InvalidOperator {
                    field: "http.operator.allowed_subjects",
                    reason: "entries must have non-empty kind and stable id",
                });
            }
        }
        Ok(())
    }
}

/// mTLS application-identity registry for the native HTTP transport.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpMtlsConfig {
    /// Registered client leaf-certificate fingerprints. Values are SHA-256 over
    /// the DER leaf certificate and may be written as `sha256:<hex>` or `<hex>`.
    /// At runtime they become principal keys `mtls:sha256:<hex>`.
    pub client_fingerprints: Vec<String>,
}

impl HttpMtlsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = BTreeSet::new();
        for fingerprint in &self.client_fingerprints {
            let Some(normalized) = normalize_sha256_fingerprint(fingerprint) else {
                return Err(ConfigError::InvalidHttp {
                    field: "http.mtls.client_fingerprints",
                    reason: "entries must be sha256:<64 lowercase-or-uppercase hex chars>",
                });
            };
            if !seen.insert(normalized) {
                return Err(ConfigError::InvalidHttp {
                    field: "http.mtls.client_fingerprints",
                    reason: "entries must be unique",
                });
            }
        }
        Ok(())
    }
}

/// OAuth 2.1 resource-server configuration for the native HTTP transport.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpOAuthConfig {
    /// Canonical resource/audience identifier expected in JWT `aud`.
    pub resource: Option<String>,
    /// Allowed JWT issuers (`iss`). Empty means invalid config.
    pub allowed_issuers: Vec<String>,
    /// Authorization servers advertised in RFC 9728 metadata.
    pub authorization_servers: Vec<String>,
    /// Scopes that every token must carry before dispatch.
    pub required_scopes: Vec<String>,
    /// Secret reference used by the built-in HS256 verifier. The resolved key
    /// must contain at least 32 bytes.
    pub hs256_secret_ref: Option<String>,
    /// Metadata URL advertised in `WWW-Authenticate`; defaults from resource.
    pub metadata_url: Option<String>,
}

impl HttpOAuthConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        validate_required_string("http.oauth.resource", self.resource.as_deref())?;
        validate_http_challenge_value("http.oauth.resource", self.resource.as_deref())?;
        validate_non_empty_list("http.oauth.allowed_issuers", &self.allowed_issuers)?;
        validate_non_empty_list(
            "http.oauth.authorization_servers",
            &self.authorization_servers,
        )?;
        validate_non_empty_list("http.oauth.required_scopes", &self.required_scopes)?;
        validate_required_string(
            "http.oauth.hs256_secret_ref",
            self.hs256_secret_ref.as_deref(),
        )?;
        if let Some(metadata_url) = self.metadata_url.as_deref() {
            validate_required_string("http.oauth.metadata_url", Some(metadata_url))?;
            validate_http_challenge_value("http.oauth.metadata_url", Some(metadata_url))?;
        }
        Ok(())
    }
}

fn validate_http_challenge_value(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), ConfigError> {
    if value.is_some_and(|value| {
        !value
            .bytes()
            .all(|byte| matches!(byte, 0x21..=0x7e) && !matches!(byte, b'"' | b'\\'))
    }) {
        return Err(ConfigError::InvalidHttp {
            field,
            reason: "must use visible ASCII without quotes or backslashes",
        });
    }
    Ok(())
}

fn normalize_sha256_fingerprint(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    let hex = value.strip_prefix("sha256:").unwrap_or(&value);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("sha256:{hex}"))
}

/// TLS material paths for native HTTPS serving.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpTlsConfig {
    /// Server certificate chain PEM path.
    pub cert_chain_path: Option<PathBuf>,
    /// Server private key PEM path.
    pub private_key_path: Option<PathBuf>,
    /// Client CA PEM path. When present, mTLS is required.
    pub client_ca_path: Option<PathBuf>,
}

impl HttpTlsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let has_cert = self.cert_chain_path.is_some();
        let has_key = self.private_key_path.is_some();
        if has_cert != has_key {
            return Err(ConfigError::InvalidHttp {
                field: "http.tls",
                reason: "cert_chain_path and private_key_path must be configured together",
            });
        }
        if self.client_ca_path.is_some() && !has_cert {
            return Err(ConfigError::InvalidHttp {
                field: "http.tls.client_ca_path",
                reason: "requires cert_chain_path and private_key_path",
            });
        }
        Ok(())
    }
}

fn validate_required_string(field: &'static str, value: Option<&str>) -> Result<(), ConfigError> {
    match value.map(str::trim) {
        Some(value) if !value.is_empty() => Ok(()),
        _ => Err(ConfigError::InvalidHttp {
            field,
            reason: "must be non-empty",
        }),
    }
}

fn validate_non_empty_list(field: &'static str, values: &[String]) -> Result<(), ConfigError> {
    if values.iter().any(|value| value.trim().is_empty()) {
        return Err(ConfigError::InvalidHttp {
            field,
            reason: "entries must be non-empty",
        });
    }
    Ok(())
}

impl OracleMcpConfig {
    /// Directories searched for a default config file, in precedence order:
    /// `$XDG_CONFIG_HOME/oraclemcp` (when set to an absolute path, per the XDG
    /// Base Directory spec) ahead of the `~/.config/oraclemcp` fallback. On
    /// most machines `XDG_CONFIG_HOME` is unset or already `~/.config`, so the
    /// two collapse into one entry.
    #[must_use]
    pub fn config_search_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::with_capacity(2);
        if let Some(base) = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
            && base.is_absolute()
        {
            dirs.push(base.join("oraclemcp"));
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let fallback = home.join(".config").join("oraclemcp");
            if !dirs.contains(&fallback) {
                dirs.push(fallback);
            }
        }
        dirs
    }

    /// Resolve and validate an explicit `$ORACLEMCP_CONFIG` pointer.
    ///
    /// An explicit operator pointer is a hard contract: if it is set but cannot
    /// be used as a config file, we fail closed with an actionable error rather
    /// than silently booting with defaults + zero profiles (which figment's
    /// `Toml::file` would otherwise do for a missing/directory path). The value
    /// is trimmed first; an *empty* value (exported but blank) is treated as
    /// unset so normal XDG/`~/.config` discovery still runs.
    ///
    /// - non-absolute → rejected: a relative value makes figment walk the
    ///   current + ancestor directories, so the loaded profiles/ceilings would
    ///   depend on the launch directory (security-relevant).
    /// - not an existing regular file (missing, or a directory) → rejected,
    ///   distinguishing the two so the operator knows which to fix.
    fn resolve_explicit_config_path() -> Result<Option<PathBuf>, ConfigError> {
        let Some(raw) = std::env::var_os(CONFIG_PATH_ENV) else {
            return Ok(None);
        };
        // Trim surrounding whitespace: a value with a stray trailing newline /
        // space must not silently resolve to a different (or no) file.
        let trimmed = raw.to_string_lossy();
        let trimmed = trimmed.trim();
        if trimmed.is_empty() {
            // Exported-but-empty: behave as if unset and fall through to
            // discovery instead of loading nothing AND suppressing the fallback.
            return Ok(None);
        }
        let path = PathBuf::from(trimmed);
        if !path.is_absolute() {
            return Err(ConfigError::ExplicitConfigPathUnusable {
                path: trimmed.to_owned(),
                reason: "path must be absolute (a relative value would resolve \
                         against the launch directory); use a full path",
            });
        }
        if path.is_dir() {
            return Err(ConfigError::ExplicitConfigPathUnusable {
                path: trimmed.to_owned(),
                reason: "path is a directory, not a file; point ORACLEMCP_CONFIG \
                         at the profiles.toml / config.toml file itself",
            });
        }
        if !path.is_file() {
            return Err(ConfigError::ExplicitConfigPathUnusable {
                path: trimmed.to_owned(),
                reason: "no such file; create it or unset ORACLEMCP_CONFIG to use \
                         XDG / ~/.config discovery",
            });
        }
        Ok(Some(path))
    }

    /// Validate a `--config` file supplied directly by the operator.
    ///
    /// Unlike `$ORACLEMCP_CONFIG`, a CLI path may intentionally be relative to
    /// the launch directory. It is still an explicit operator contract, so an
    /// unusable path must be refused rather than delegated to `Toml::file`,
    /// whose missing-file behavior would otherwise silently retain defaults.
    fn validate_cli_config_path(path: &Path) -> Result<(), ConfigError> {
        if path.is_dir() {
            return Err(ConfigError::CliConfigPathUnusable {
                path: path.display().to_string(),
                reason: "path is a directory, not a file; point --config at the profiles.toml / config.toml file itself",
            });
        }
        if !path.is_file() {
            return Err(ConfigError::CliConfigPathUnusable {
                path: path.display().to_string(),
                reason: "no such regular file; create it or omit --config to use XDG / ~/.config discovery",
            });
        }
        Ok(())
    }

    /// Return the discovered default config file, if one is present. This is the
    /// **discovery** path only (`$XDG_CONFIG_HOME` then `~/.config`); an explicit
    /// `$ORACLEMCP_CONFIG` pointer is resolved+validated separately by
    /// [`figment`](Self::figment) / [`load`](Self::load) via
    /// [`resolve_explicit_config_path`](Self::resolve_explicit_config_path).
    ///
    /// Precedence (across discovery + explicit env, as applied by `figment`):
    /// 1. `$ORACLEMCP_CONFIG` (must resolve to an absolute, existing file)
    /// 2. `$XDG_CONFIG_HOME/oraclemcp/profiles.toml`, then `config.toml`
    ///    (only when `XDG_CONFIG_HOME` is set to an absolute path)
    /// 3. `~/.config/oraclemcp/profiles.toml`, then `config.toml`
    #[must_use]
    pub fn default_config_path() -> Option<PathBuf> {
        // An explicit, valid ORACLEMCP_CONFIG still wins for callers (e.g. the
        // setup write-target) that ask for "the effective config path"; an
        // invalid one is ignored here (this getter is infallible) and surfaces
        // as a hard error only on the actual load path.
        if let Ok(Some(explicit)) = Self::resolve_explicit_config_path() {
            return Some(explicit);
        }
        Self::config_search_dirs()
            .into_iter()
            .flat_map(|dir| [dir.join("profiles.toml"), dir.join("config.toml")])
            .find(|path| path.is_file())
    }

    /// Build the layered [`Figment`] (defaults < `config.toml` < env), without
    /// extracting. Callers (the binary) may `.merge()` CLI overrides last —
    /// CLI has the highest precedence — before calling [`Self::from_figment`].
    ///
    /// Fails closed if either explicit config source is unusable: `$ORACLEMCP_CONFIG`
    /// (see [`resolve_explicit_config_path`](Self::resolve_explicit_config_path))
    /// or the CLI `--config` path (which may remain relative).
    pub fn figment(config_path: Option<&Path>) -> Result<Figment, ConfigError> {
        let mut fig = Figment::from(Serialized::defaults(OracleMcpConfig::default()));
        // Precedence: an explicit CLI `config_path` wins; else a validated
        // `$ORACLEMCP_CONFIG`; else XDG/`~/.config` discovery.
        let resolved = match config_path {
            Some(path) => {
                Self::validate_cli_config_path(path)?;
                Some(path.to_path_buf())
            }
            None => match Self::resolve_explicit_config_path()? {
                Some(explicit) => Some(explicit),
                None => Self::config_search_dirs()
                    .into_iter()
                    .flat_map(|dir| [dir.join("profiles.toml"), dir.join("config.toml")])
                    .find(|path| path.is_file()),
            },
        };
        if let Some(path) = resolved {
            let source = read_startup_config_source(&path)?;
            fig = fig.merge(Toml::string(&source));
        }
        Ok(fig.merge(
            Env::prefixed(ENV_PREFIX)
                .split("__")
                .ignore(IGNORED_ENV_KEYS),
        ))
    }

    /// Extract and validate from a composed [`Figment`].
    pub fn from_figment(figment: &Figment) -> Result<Self, ConfigError> {
        let cfg: OracleMcpConfig = figment.extract().map_err(ConfigError::from)?;
        cfg.into_validated()
    }

    /// Load from an optional `config.toml` plus the environment (the common
    /// path). Use [`figment`](Self::figment) + [`from_figment`](Self::from_figment)
    /// to also layer CLI overrides.
    pub fn load(config_path: Option<&Path>) -> Result<Self, ConfigError> {
        Self::from_figment(&Self::figment(config_path)?)
    }

    /// Parse + validate directly from a TOML string (tests / embedding).
    pub fn from_toml_str(toml: &str) -> Result<Self, ConfigError> {
        let figment = Figment::from(Serialized::defaults(OracleMcpConfig::default()))
            .merge(Toml::string(toml));
        Self::from_figment(&figment)
    }

    /// Resolve inheritance and validate, consuming and returning `self`.
    fn into_validated(mut self) -> Result<Self, ConfigError> {
        if self.schema_version > SUPPORTED_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: SUPPORTED_SCHEMA_VERSION,
            });
        }
        self.http.trim_validated_strings();
        self.http.validate()?;
        self.audit.validate()?;
        if let Some(shipping) = self.audit.shipping.as_ref() {
            shipping.validate()?;
        }
        resolve_inheritance(&mut self.profiles)?;
        for profile in &mut self.profiles {
            profile.desugar_proxy_bracket_username()?;
        }
        if let Some(default_profile) = self.default_profile.as_deref()
            && !self.profiles.iter().any(|p| p.name == default_profile)
        {
            return Err(ConfigError::UnknownDefaultProfile(
                default_profile.to_owned(),
            ));
        }
        if let Some(monitor_profile) = self.monitor_profile.as_deref()
            && !self.profiles.iter().any(|p| p.name == monitor_profile)
        {
            return Err(ConfigError::UnknownMonitorProfile(
                monitor_profile.to_owned(),
            ));
        }
        for prof in &self.profiles {
            match prof.connect_string.as_deref() {
                Some(s) if !s.trim().is_empty() => {}
                _ => return Err(ConfigError::MissingConnectString(prof.name.clone())),
            }
            // A protected (production) profile pins its ceiling at READ_ONLY
            // (§6.6); a higher max_level on a protected profile is a config
            // error, caught at load rather than silently weakening the lock.
            if prof.protected() && prof.max_level() != OperatingLevel::ReadOnly {
                return Err(ConfigError::ProtectedNotReadOnly(prof.name.clone()));
            }
            if prof.default_level() > prof.max_level() {
                return Err(ConfigError::DefaultLevelExceedsMax {
                    profile: prof.name.clone(),
                    default_level: prof.default_level(),
                    max_level: prof.max_level(),
                });
            }
            if let Some(proxy) = &prof.proxy_auth {
                let proxy_user = proxy
                    .proxy_user()
                    .ok_or_else(|| ConfigError::IncompleteProxyAuth(prof.name.clone()))?;
                proxy
                    .target_schema()
                    .ok_or_else(|| ConfigError::IncompleteProxyAuth(prof.name.clone()))?;
                if let Some(username) = prof.username.as_deref()
                    && username.trim() != proxy_user
                {
                    return Err(ConfigError::ProxyUsernameMismatch(prof.name.clone()));
                }
            }
            prof.validate_thin_routing()?;
            prof.validate_edition_change_requests()?;
            if let Some(masking) = &prof.masking {
                masking.validate(&prof.name)?;
            }
            if let Some(sql_policy) = &prof.sql_policy {
                sql_policy
                    .validate()
                    .map_err(|error| ConfigError::InvalidSqlPolicy {
                        profile: prof.name.clone(),
                        field: error.field,
                        reason: error.reason,
                    })?;
            }
            validate_trusted_proof_targets(
                &prof.name,
                "trusted_views",
                prof.trusted_views.as_deref(),
                2,
            )?;
            validate_trusted_proof_targets(
                &prof.name,
                "trusted_policy_functions",
                prof.trusted_policy_functions.as_deref(),
                3,
            )?;
            if let Some(entries) = &prof.app_context {
                AppContextConfig::validate_list(&prof.name, entries)?;
            }
        }
        Ok(self)
    }

    /// Look up a profile by name. This is the **operator/CLI** lookup: it sees
    /// every configured profile regardless of MCP exposure. The agent-facing
    /// served surface must use [`Self::mcp_profile`] instead, which fails closed
    /// on non-`mcp_exposed` profiles (E5).
    #[must_use]
    pub fn profile(&self, name: &str) -> Option<&ConnectionProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Look up a profile by name for the MCP **served** surface (E5
    /// connection-scope isolation). Returns `None` — exactly as if the profile
    /// did not exist — for any profile hidden with `mcp_exposed = false`
    /// (per-profile opt-out; profiles are exposed by default). This is the gate
    /// the agent-facing dispatch (`oracle_switch_profile`, `oracle_search_objects`,
    /// `completion/complete`) routes profile lookups through, so a hidden or
    /// guessed name is never switchable, searchable, or completable.
    #[must_use]
    pub fn mcp_profile(&self, name: &str) -> Option<&ConnectionProfile> {
        self.profiles
            .iter()
            .find(|p| p.name == name && p.mcp_exposed())
    }

    /// Whether `name` is a configured profile exposed to the MCP served surface
    /// (E5). A hidden (`mcp_exposed = false`) or unknown name is
    /// indistinguishable: both return `false`.
    #[must_use]
    pub fn is_mcp_exposed(&self, name: &str) -> bool {
        self.mcp_profile(name).is_some()
    }

    /// Non-secret metadata for every profile (`profiles` CLI / operator view).
    /// No secret reference is ever included (plan §8.4). This includes
    /// non-`mcp_exposed` profiles, since the operator is allowed to see the full
    /// topology; the agent-facing surface uses [`Self::list_mcp_profiles`].
    #[must_use]
    pub fn list_profiles(&self) -> Vec<ProfileMetadata> {
        self.profiles
            .iter()
            .map(|profile| {
                let mut metadata = profile.metadata();
                metadata.is_default =
                    self.default_profile.as_deref() == Some(profile.name.as_str());
                metadata
            })
            .collect()
    }

    /// Non-secret metadata for only the MCP-exposed profiles (E5) — every profile
    /// except those hidden with `mcp_exposed = false`. This is what the served
    /// `oracle_list_profiles` tool returns; a hidden profile is omitted entirely
    /// (not redacted): it is invisible to the agent.
    #[must_use]
    pub fn list_mcp_profiles(&self) -> Vec<ProfileMetadata> {
        self.list_profiles()
            .into_iter()
            .filter(|metadata| metadata.mcp_exposed)
            .collect()
    }
}

/// Per-profile action a hot config reload may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadProfileAction {
    /// Existing lanes may keep using the profile.
    Retain,
    /// The profile is new and may be used by future lanes.
    Add,
    /// Existing lanes using this profile must drain; new lanes/switches are
    /// refused until they use a fresh compatible profile.
    Drain,
}

/// Why a profile received its reload action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadProfileReason {
    /// No effective fields changed.
    Unchanged,
    /// Only compatible local metadata changed.
    CompatibleMetadataChanged,
    /// The profile exists only in the new config.
    NewProfile,
    /// The profile was removed from the new config.
    Removed,
    /// Connection/session/security fields changed and require lane drain.
    IncompatibleChange,
}

/// One profile's reload decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReloadProfileDecision {
    /// Profile name.
    pub profile: String,
    /// Action to apply for active/new lanes.
    pub action: ReloadProfileAction,
    /// Reason for the action.
    pub reason: ReloadProfileReason,
    /// MCP exposure of the profile in the newly installed snapshot. `None`
    /// means the profile was removed. Reload consumers use this value instead
    /// of retaining the process-start exposure snapshot.
    pub next_mcp_exposed: Option<bool>,
    /// Whether this transition changed MCP exposure. Retain decisions leave a
    /// runtime exposure override untouched, which preserves the special case
    /// where an operator deliberately starts on an initially hidden profile.
    pub mcp_exposure_changed: bool,
}

/// A validated config-to-config reload plan.
///
/// This plan is deliberately conservative: profile changes that can affect the
/// Oracle connection, session setup, pool, served exposure, or operating-level
/// ceiling drain the profile. Cosmetic discovery metadata may be retained.
/// HTTP/audit/default-profile/monitor-profile changes are not hot-applied by the current
/// service process; callers should reject those reloads and ask for restart
/// rather than silently mutating live state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfigReloadPlan {
    /// Whether this config transition may be hot-applied.
    pub hot_reloadable: bool,
    /// Reasons this transition requires a process restart instead of reload.
    pub restart_required: Vec<&'static str>,
    /// Stable profile decisions sorted by profile name.
    pub profiles: Vec<ReloadProfileDecision>,
}

impl ConfigReloadPlan {
    /// Build a reload plan between two already validated config snapshots.
    #[must_use]
    pub fn between(current: &OracleMcpConfig, next: &OracleMcpConfig) -> Self {
        let mut restart_required = Vec::new();
        if current.http != next.http {
            restart_required.push("http transport config changed");
        }
        if current.audit != next.audit {
            restart_required.push("audit config changed");
        }
        if current.default_profile != next.default_profile {
            restart_required.push("default_profile changed");
        }
        if current.monitor_profile != next.monitor_profile {
            restart_required.push("monitor_profile changed");
        }

        let current_profiles = profile_map(current);
        let next_profiles = profile_map(next);
        let names: BTreeSet<_> = current_profiles
            .keys()
            .chain(next_profiles.keys())
            .copied()
            .collect();
        if names.iter().any(|name| {
            profile_transition_expands_writable_authority(
                current_profiles.get(name).copied(),
                next_profiles.get(name).copied(),
            )
        }) {
            // Audit signing and durable write-intent storage are provisioned
            // once from the startup-reachable ceiling. A hot reload must never
            // make a higher or newly exposed writable ceiling reachable without
            // rebuilding those fail-closed prerequisites.
            restart_required.push("profile writable authority or exposure expanded");
        }
        let profiles = names
            .into_iter()
            .map(
                |name| match (current_profiles.get(name), next_profiles.get(name)) {
                    (Some(before), Some(after)) if before == after => ReloadProfileDecision {
                        profile: name.to_owned(),
                        action: ReloadProfileAction::Retain,
                        reason: ReloadProfileReason::Unchanged,
                        next_mcp_exposed: Some(after.mcp_exposed()),
                        mcp_exposure_changed: false,
                    },
                    (Some(before), Some(after)) if profile_hot_reload_compatible(before, after) => {
                        ReloadProfileDecision {
                            profile: name.to_owned(),
                            action: ReloadProfileAction::Retain,
                            reason: ReloadProfileReason::CompatibleMetadataChanged,
                            next_mcp_exposed: Some(after.mcp_exposed()),
                            mcp_exposure_changed: false,
                        }
                    }
                    (Some(before), Some(after)) => ReloadProfileDecision {
                        profile: name.to_owned(),
                        action: ReloadProfileAction::Drain,
                        reason: ReloadProfileReason::IncompatibleChange,
                        next_mcp_exposed: Some(after.mcp_exposed()),
                        mcp_exposure_changed: before.mcp_exposed() != after.mcp_exposed(),
                    },
                    (Some(_), None) => ReloadProfileDecision {
                        profile: name.to_owned(),
                        action: ReloadProfileAction::Drain,
                        reason: ReloadProfileReason::Removed,
                        next_mcp_exposed: None,
                        mcp_exposure_changed: true,
                    },
                    (None, Some(after)) => ReloadProfileDecision {
                        profile: name.to_owned(),
                        action: ReloadProfileAction::Add,
                        reason: ReloadProfileReason::NewProfile,
                        next_mcp_exposed: Some(after.mcp_exposed()),
                        mcp_exposure_changed: true,
                    },
                    (None, None) => unreachable!("profile name came from one side"),
                },
            )
            .collect();

        Self {
            hot_reloadable: restart_required.is_empty(),
            restart_required,
            profiles,
        }
    }

    /// Profile names that must be marked draining.
    #[must_use]
    pub fn draining_profiles(&self) -> Vec<String> {
        self.profiles
            .iter()
            .filter(|decision| decision.action == ReloadProfileAction::Drain)
            .map(|decision| decision.profile.clone())
            .collect()
    }
}

fn profile_map(cfg: &OracleMcpConfig) -> BTreeMap<&str, &ConnectionProfile> {
    cfg.profiles
        .iter()
        .map(|profile| (profile.name.as_str(), profile))
        .collect()
}

fn profile_transition_expands_writable_authority(
    before: Option<&ConnectionProfile>,
    after: Option<&ConnectionProfile>,
) -> bool {
    let Some(after) = after else {
        return false;
    };
    match before {
        None => after.mcp_exposed() && after.max_level() > OperatingLevel::ReadOnly,
        Some(before) => {
            // A ceiling increase matters even while MCP-hidden: the profile may
            // be the operator-selected active profile, which is deliberately
            // reachable outside the MCP exposure policy.
            after.max_level() > before.max_level()
                || (!before.mcp_exposed()
                    && after.mcp_exposed()
                    && after.max_level() > OperatingLevel::ReadOnly)
        }
    }
}

fn profile_hot_reload_compatible(before: &ConnectionProfile, after: &ConnectionProfile) -> bool {
    before.name == after.name
        && before.connect_string == after.connect_string
        && before.username == after.username
        && before.credential_ref == after.credential_ref
        && before.login_script == after.login_script
        && before.login_statements == after.login_statements
        && before.trusted_session_statements == after.trusted_session_statements
        && before.session_release_statements == after.session_release_statements
        && before.logoff_statements == after.logoff_statements
        && before.call_timeout_seconds == after.call_timeout_seconds
        && before.impact_dependency_timeout_ms == after.impact_dependency_timeout_ms
        && before.max_query_cost == after.max_query_cost
        && before.cumulative_query_cost_budget == after.cumulative_query_cost_budget
        && before.connect_timeout_seconds == after.connect_timeout_seconds
        && before.inactivity_timeout_seconds == after.inactivity_timeout_seconds
        && before.keepalive_minutes == after.keepalive_minutes
        && before.sdu == after.sdu
        && before.max_level == after.max_level
        && before.default_level == after.default_level
        && before.metadata_read_only_transaction() == after.metadata_read_only_transaction()
        && before.edition_change_requests() == after.edition_change_requests()
        && before.edition_change_request_ttl_days() == after.edition_change_request_ttl_days()
        && before.protected == after.protected
        && before.require_signed_tools == after.require_signed_tools
        && before.read_only_standby == after.read_only_standby
        && before.explain_plan_table == after.explain_plan_table
        && before.allow_change_notification == after.allow_change_notification
        && before.require_fga_evidence == after.require_fga_evidence
        && before.require_security_feature_evidence == after.require_security_feature_evidence
        && before.require_hard_parse_evidence == after.require_hard_parse_evidence
        && before.require_query_cost_estimate == after.require_query_cost_estimate
        && before.require_impact() == after.require_impact()
        && before.preview_rate_per_minute() == after.preview_rate_per_minute()
        && before.mcp_exposed == after.mcp_exposed
        && before.dashboard_ddl_workbench == after.dashboard_ddl_workbench
        && before.session_identity == after.session_identity
        && before.pool == after.pool
        && before.oci == after.oci
        && before.drcp == after.drcp
        && before.proxy_auth == after.proxy_auth
        && before.app_context == after.app_context
        && before.masking == after.masking
        && before.sql_policy == after.sql_policy
}

fn validate_trusted_proof_targets(
    profile: &str,
    field: &'static str,
    entries: Option<&[String]>,
    parts: usize,
) -> Result<(), ConfigError> {
    for entry in entries.unwrap_or_default() {
        let valid = oraclemcp_guard::parse_trusted_proof_target(entry).is_some_and(|identity| {
            identity.len() == parts || (field == "trusted_policy_functions" && identity.len() == 2)
        });
        if !valid {
            return Err(ConfigError::InvalidTrustedProofTarget {
                profile: profile.to_owned(),
                field,
                entry: entry.clone(),
                reason: "expected exact quoted-or-simple Oracle identifier components; wildcards are not supported",
            });
        }
    }
    Ok(())
}

/// Configuration load / validation error.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// figment parse / extract failure (unknown keys, type errors, …).
    #[error("config error: {0}")]
    Figment(String),
    /// A configured trusted-proof target was not an exact Oracle identity.
    #[error("connection profile `{profile}` has invalid {field} entry `{entry}`: {reason}")]
    InvalidTrustedProofTarget {
        /// Profile containing the invalid entry.
        profile: String,
        /// Configuration field containing the entry.
        field: &'static str,
        /// Invalid non-secret identifier entry.
        entry: String,
        /// Stable validation failure reason.
        reason: &'static str,
    },
    /// `$ORACLEMCP_CONFIG` was set to an explicit path that cannot be used as a
    /// config file. An explicit operator pointer must resolve to a real file:
    /// silently ignoring it (booting with zero profiles) would violate
    /// fail-closed. `reason` distinguishes not-absolute / missing / a directory.
    #[error("ORACLEMCP_CONFIG points at {path:?} which is unusable: {reason}")]
    ExplicitConfigPathUnusable {
        /// The (trimmed) value of `$ORACLEMCP_CONFIG`.
        path: String,
        /// Why it cannot be used, with the actionable next step.
        reason: &'static str,
    },
    /// The explicit `--config` path cannot be used as a regular config file.
    /// Unlike the environment source, a relative CLI path is intentionally
    /// allowed; it is resolved by the process launch directory.
    #[error("--config path {path:?} is unusable: {reason}")]
    CliConfigPathUnusable {
        /// The exact CLI path supplied by the operator.
        path: String,
        /// Why it cannot be safely loaded.
        reason: &'static str,
    },
    /// The config file changed or became unsafe between the explicit-path
    /// validation and the descriptor-bound startup read. Never continue with
    /// defaults in that case: the source may carry profile authority ceilings.
    #[error("config source {path:?} is unusable: {reason}")]
    StartupConfigSourceUnusable {
        /// The operator-selected or discovered config path.
        path: String,
        /// A non-secret, stable reason for the refusal.
        reason: &'static str,
    },
    /// A profile has no usable `connect_string` after inheritance.
    #[error("connection profile `{0}` is missing a connect_string")]
    MissingConnectString(String),
    /// A profile's `base` names a profile that does not exist.
    #[error("connection profile `{0}` references unknown base `{1}`")]
    UnknownBase(String, String),
    /// A `base` inheritance cycle was detected.
    #[error("connection profile inheritance cycle: {0}")]
    InheritanceCycle(String),
    /// Two profiles share a name.
    #[error("duplicate connection profile name `{0}`")]
    DuplicateProfile(String),
    /// The configured default profile does not exist.
    #[error("default_profile references unknown profile `{0}`")]
    UnknownDefaultProfile(String),
    /// The configured monitor profile does not exist.
    #[error("monitor_profile references unknown profile `{0}`")]
    UnknownMonitorProfile(String),
    /// The config declares a newer schema than this build supports.
    #[error("unsupported config schema_version {found}; this build supports {supported}")]
    UnsupportedSchemaVersion {
        /// The version the config declared.
        found: u32,
        /// The version this build supports.
        supported: u32,
    },
    /// A `protected` profile declared a `max_level` above `READ_ONLY`.
    #[error("protected profile `{0}` must pin max_level = READ_ONLY (§6.6)")]
    ProtectedNotReadOnly(String),
    /// Invalid opt-in or TTL for the guarded edition lifecycle.
    #[error("invalid edition change requests for {profile}: {reason}")]
    InvalidEditionChangeRequests {
        profile: String,
        reason: &'static str,
    },
    /// A profile's default operating level is above its immutable ceiling.
    #[error(
        "connection profile `{profile}` has default_level {default_level} above max_level {max_level}"
    )]
    DefaultLevelExceedsMax {
        /// Profile name.
        profile: String,
        /// Configured default level.
        default_level: OperatingLevel,
        /// Configured ceiling.
        max_level: OperatingLevel,
    },
    /// Proxy auth was enabled without both required identities.
    #[error("connection profile `{0}` proxy_auth requires non-empty proxy_user and target_schema")]
    IncompleteProxyAuth(String),
    /// Top-level username conflicts with `proxy_auth.proxy_user`.
    #[error("connection profile `{0}` proxy_auth.proxy_user must match username when both are set")]
    ProxyUsernameMismatch(String),
    /// Bracket proxy syntax was incomplete or mixed with ordinary username text.
    #[error(
        "connection profile `{0}` has malformed proxy username syntax; use username = \"proxy_user[target_schema]\" or an explicit [profiles.proxy_auth] block"
    )]
    MalformedProxyBracketUsername(String),
    /// The driver's token-auth-only proxy syntax has no base identity that a
    /// server profile can bind to.
    #[error(
        "connection profile `{0}` cannot use the driver's proxy-only username form \"[proxy]\"; use username = \"proxy_user[target_schema]\" or an explicit [profiles.proxy_auth] block"
    )]
    ProxyOnlyBracketUsername(String),
    /// Both supported proxy-auth configuration shapes were specified together.
    #[error(
        "connection profile `{0}` configures both username = \"proxy_user[target_schema]\" and [profiles.proxy_auth]; choose one form"
    )]
    DuplicateProxyAuthSyntax(String),
    /// A profile declared an SDU outside the thin driver's supported range.
    #[error("connection profile `{profile}` has invalid sdu {sdu}; expected {min}..={max}")]
    InvalidSdu {
        /// Profile name.
        profile: String,
        /// Configured SDU value.
        sdu: u32,
        /// Minimum supported SDU.
        min: u32,
        /// Maximum supported SDU.
        max: u32,
    },
    /// A profile set `call_timeout_seconds = 0`. Before #48 that silently
    /// removed both the per-call and the whole-request timeout (a query ran for
    /// over 30 minutes); the documented minimum is 1, so refuse it at load.
    #[error(
        "profiles.{profile}.call_timeout_seconds = 0 is below the minimum 1 (0 disables both the per-call and whole-request timeout)"
    )]
    CallTimeoutBelowMinimum {
        /// Profile name.
        profile: String,
    },
    /// Preview admission cannot be disabled with an unbounded zero limit.
    #[error("profiles.{profile}.preview_rate_per_minute = 0 is below the minimum 1")]
    PreviewRateBelowMinimum {
        /// Profile name.
        profile: String,
    },
    /// A profile declared invalid DRCP routing settings.
    #[error("connection profile `{profile}` has invalid drcp.{field}: {reason}")]
    InvalidDrcp {
        /// Profile name.
        profile: String,
        /// Field name.
        field: &'static str,
        /// Static validation reason.
        reason: &'static str,
    },
    /// A profile declared invalid local client-side pool settings.
    #[error("connection profile `{profile}` has invalid pool.{field}: {reason}")]
    InvalidPool {
        /// Profile name.
        profile: String,
        /// Field name.
        field: &'static str,
        /// Static validation reason.
        reason: &'static str,
    },
    /// A profile declared an invalid cumulative per-principal query-cost budget.
    #[error(
        "connection profile `{profile}` has invalid cumulative_query_cost_budget.{field}: {reason}"
    )]
    InvalidCumulativeQueryCostBudget {
        /// Profile name.
        profile: String,
        /// Invalid budget field.
        field: &'static str,
        /// Why the field was rejected.
        reason: &'static str,
    },
    /// Driver-level app-context entry is malformed.
    #[error("connection profile `{profile}` app_context[{index}].{field} {reason}")]
    InvalidAppContext {
        /// Profile name.
        profile: String,
        /// Entry index in the configured list.
        index: usize,
        /// Field name.
        field: &'static str,
        /// Validation failure.
        reason: &'static str,
    },
    /// Profile-scoped result masking policy is malformed.
    #[error("connection profile `{profile}` has invalid masking.{field}: {reason}")]
    InvalidMasking {
        /// Profile name.
        profile: String,
        /// Field name.
        field: &'static str,
        /// Validation failure.
        reason: &'static str,
    },
    /// Profile-scoped Arc N SQL policy is malformed or could loosen the base
    /// classifier verdict.
    #[error("connection profile `{profile}` has invalid sql_policy.{field}: {reason}")]
    InvalidSqlPolicy {
        /// Profile containing the rejected policy.
        profile: String,
        /// Policy-relative field, including a rule index when applicable.
        field: String,
        /// Non-secret, actionable rejection reason.
        reason: String,
    },
    /// Native HTTP transport configuration is malformed.
    #[error("invalid {field}: {reason}")]
    InvalidHttp {
        /// Field name.
        field: &'static str,
        /// Validation failure.
        reason: &'static str,
    },
    /// Operator-authority configuration is malformed.
    #[error("invalid {field}: {reason}")]
    InvalidOperator {
        /// Field name.
        field: &'static str,
        /// Validation failure.
        reason: &'static str,
    },
    /// Audit-log shipping configuration is malformed (bead D2).
    #[error("invalid audit.shipping: {reason}")]
    InvalidAuditShipping {
        /// Validation failure.
        reason: &'static str,
    },
    /// Active/historical audit keyring configuration is ambiguous or unsafe.
    #[error("invalid audit keyring: {reason}")]
    InvalidAuditKeyring {
        /// Validation failure without any secret reference/value.
        reason: &'static str,
    },
}

impl From<figment::Error> for ConfigError {
    fn from(e: figment::Error) -> Self {
        ConfigError::Figment(e.to_string())
    }
}

#[cfg(test)]
#[path = "lib/config_path_tests.rs"]
mod config_path_tests;

#[cfg(test)]
#[path = "lib/config_source_tests.rs"]
mod config_source_tests;

#[cfg(test)]
#[path = "lib/sensitive_file_tests.rs"]
mod sensitive_file_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_valid_with_default_schema_version() {
        let cfg = OracleMcpConfig::from_toml_str("").expect("empty config loads");
        assert_eq!(cfg.schema_version, SUPPORTED_SCHEMA_VERSION);
        assert_eq!(cfg.http, HttpConfig::default());
        assert!(cfg.profiles.is_empty());
    }

    #[test]
    fn legacy_schema_v1_config_still_loads_after_v2_additive_fields() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            schema_version = 1

            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            "#,
        )
        .expect("schema v1 config loads");

        assert_eq!(cfg.schema_version, 1);
        assert!(!cfg.http.dashboard_workbench);
        assert!(cfg.monitor_profile.is_none());
        assert!(!cfg.profiles[0].dashboard_ddl_workbench());
    }

    #[test]
    fn trusted_views_rejects_wildcards_and_malformed_names() {
        for entry in ["APP.*", "APP.V@LINK", "APP..V", "APP.V;SELECT 1 FROM DUAL"] {
            let source = format!(
                r#"[[profiles]]
name = "proof"
connect_string = "synthetic:1521/service"
trusted_views = ['{entry}']
"#
            );
            assert!(
                matches!(
                    OracleMcpConfig::from_toml_str(&source),
                    Err(ConfigError::InvalidTrustedProofTarget { .. })
                ),
                "{entry}"
            );
        }
    }

    #[test]
    fn trusted_proof_config_accepts_standalone_packaged_and_quoted_identities() {
        let config = OracleMcpConfig::from_toml_str(
            r#"
[[profiles]]
name = "proof"
connect_string = "synthetic:1521/service"
protected = true
trusted_views = ['app.report', '"Mixed.Owner"."view name"']
trusted_policy_functions = ['APP.FN', 'APP.PKG.FN', '"Mixed.Owner"."Policy Function"']
"#,
        )
        .expect("exact identities are eligible configuration even on protected profiles");
        assert_eq!(
            config.profiles[0].max_level(),
            oraclemcp_guard::OperatingLevel::ReadOnly
        );
        assert_eq!(
            config.profiles[0]
                .trusted_policy_functions
                .as_ref()
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn http_allow_remote_loads_from_toml() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http]
            allow_remote = true
            "#,
        )
        .expect("allow_remote loads");
        assert!(cfg.http.allow_remote);

        let default_cfg = OracleMcpConfig::from_toml_str("").expect("empty loads");
        assert!(!default_cfg.http.allow_remote);
    }

    #[test]
    fn trusted_https_termination_is_explicit_and_defaults_off() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http]
            trusted_https_termination = true
            "#,
        )
        .expect("trusted HTTPS termination loads");
        assert!(cfg.http.trusted_https_termination);

        let default_cfg = OracleMcpConfig::from_toml_str("").expect("empty loads");
        assert!(!default_cfg.http.trusted_https_termination);
    }

    #[test]
    fn schema_v2_dashboard_and_monitor_fields_load_and_validate() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            schema_version = 2
            default_profile = "app_ro"
            monitor_profile = "monitor_ro"

            [http]
            dashboard_workbench = true

            [[profiles]]
            name = "app_ro"
            connect_string = "app:1521/svc"
            dashboard_ddl_workbench = true

            [[profiles]]
            name = "monitor_ro"
            connect_string = "monitor:1521/svc"
            mcp_exposed = false
            "#,
        )
        .expect("schema v2 config loads");

        assert_eq!(cfg.schema_version, SUPPORTED_SCHEMA_VERSION);
        assert_eq!(cfg.monitor_profile.as_deref(), Some("monitor_ro"));
        assert!(cfg.http.dashboard_workbench);
        assert!(cfg.profile("app_ro").unwrap().dashboard_ddl_workbench());
    }

    #[test]
    fn unknown_monitor_profile_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            monitor_profile = "missing"

            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            "#,
        )
        .expect_err("unknown monitor profile rejected");

        assert!(matches!(err, ConfigError::UnknownMonitorProfile(name) if name == "missing"));
    }

    #[test]
    fn http_lane_capacity_defaults_and_zero_refusals() {
        let defaults = HttpConfig::default();
        assert_eq!(defaults.stateful_per_profile_cap, 8);
        assert_eq!(defaults.stateful_host_cap, 64);
        for source in [
            "[http]\nstateful_per_profile_cap = 0",
            "[http]\nstateful_host_cap = 0",
        ] {
            assert!(matches!(
                OracleMcpConfig::from_toml_str(source),
                Err(ConfigError::InvalidHttp { .. })
            ));
        }
        assert!(
            OracleMcpConfig::from_toml_str("[http]\nstateful = false").is_err(),
            "removed opt-in key must not resurrect single-principal mode"
        );
    }

    #[test]
    fn http_oauth_config_loads_and_validates() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http]
            allowed_hosts = ["mcp.example.com"]
            allowed_origins = ["https://app.example.com"]
            json_response = true
            stateful_per_profile_cap = 3
            stateful_host_cap = 12
            stateful_idle_ttl_seconds = 60

            [http.oauth]
            resource = "https://mcp.example.com/mcp"
            allowed_issuers = ["https://idp.example.com"]
            authorization_servers = ["https://idp.example.com"]
            required_scopes = ["oracle:read"]
            hs256_secret_ref = "env:ORACLEMCP_OAUTH_HS256_SECRET"
            metadata_url = "https://mcp.example.com/.well-known/oauth-protected-resource"
            "#,
        )
        .expect("http oauth config loads");

        assert_eq!(cfg.http.allowed_hosts, vec!["mcp.example.com"]);
        assert_eq!(cfg.http.stateful_per_profile_cap, 3);
        assert_eq!(cfg.http.stateful_host_cap, 12);
        assert_eq!(cfg.http.stateful_idle_ttl_seconds, 60);
        let oauth = cfg.http.oauth.expect("oauth config");
        assert_eq!(
            oauth.resource.as_deref(),
            Some("https://mcp.example.com/mcp")
        );
        assert_eq!(oauth.required_scopes, vec!["oracle:read"]);
    }

    #[test]
    fn oauth_challenge_urls_reject_header_unsafe_values() {
        fn valid_oauth() -> HttpOAuthConfig {
            HttpOAuthConfig {
                resource: Some("https://mcp.example.com/mcp".to_owned()),
                allowed_issuers: vec!["https://idp.example.com".to_owned()],
                authorization_servers: vec!["https://idp.example.com".to_owned()],
                required_scopes: vec!["oracle:read".to_owned()],
                hs256_secret_ref: Some("env:AUTH_KEY".to_owned()),
                metadata_url: Some(
                    "https://mcp.example.com/.well-known/oauth-protected-resource".to_owned(),
                ),
            }
        }

        for hostile in [
            "https://mcp.example/metadata\r\nx-injected: yes",
            "https://mcp.example/metadata\"",
            "https://mcp.example/meta\\data",
            "https://mcp.example/meta data",
            "https://mcp.example/m\u{e9}tadata",
        ] {
            let mut oauth = valid_oauth();
            oauth.metadata_url = Some(hostile.to_owned());
            assert!(matches!(
                oauth.validate(),
                Err(ConfigError::InvalidHttp {
                    field: "http.oauth.metadata_url",
                    ..
                })
            ));
        }

        let mut oauth = valid_oauth();
        oauth.resource = Some("https://mcp.example/mcp\r\nx-injected: yes".to_owned());
        assert!(matches!(
            oauth.validate(),
            Err(ConfigError::InvalidHttp {
                field: "http.oauth.resource",
                ..
            })
        ));

        valid_oauth()
            .validate()
            .expect("header-safe canonical URLs remain valid");

        let error = OracleMcpConfig::from_toml_str(
            r#"
            [http.oauth]
            resource = "https://mcp.example.com/mcp"
            allowed_issuers = ["https://idp.example.com"]
            authorization_servers = ["https://idp.example.com"]
            required_scopes = ["oracle:read"]
            hs256_secret_ref = "env:AUTH_KEY"
            metadata_url = "https://mcp.example/metadata\r\nx-injected: yes"
            "#,
        )
        .expect_err("configuration loading must reject challenge header injection");
        assert!(matches!(
            error,
            ConfigError::InvalidHttp {
                field: "http.oauth.metadata_url",
                ..
            }
        ));
    }

    #[test]
    fn validated_http_strings_are_trimmed_before_storage() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http]
            allowed_hosts = [" mcp.example.com "]
            allowed_origins = [" https://app.example.com "]

            [http.oauth]
            resource = " https://mcp.example.com/mcp "
            allowed_issuers = [" https://issuer.example.com "]
            authorization_servers = [" https://issuer.example.com "]
            required_scopes = [" oracle:read "]
            hs256_secret_ref = " env:AUTH_KEY "
            metadata_url = " https://issuer.example.com/metadata "

            [http.mtls]
            client_fingerprints = [" sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff "]

            [http.operator]
            allowed_subjects = [" oauth:stable-subject "]
            "#,
        )
        .expect("whitespace-bearing HTTP config validates");

        assert_eq!(cfg.http.allowed_hosts, ["mcp.example.com"]);
        assert_eq!(cfg.http.allowed_origins, ["https://app.example.com"]);
        assert_eq!(
            cfg.http.mtls.client_fingerprints,
            ["sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
        );
        assert_eq!(cfg.http.operator.allowed_subjects, ["oauth:stable-subject"]);
        let oauth = cfg.http.oauth.expect("OAuth config");
        assert_eq!(
            oauth.resource.as_deref(),
            Some("https://mcp.example.com/mcp")
        );
        assert_eq!(oauth.allowed_issuers, ["https://issuer.example.com"]);
        assert_eq!(oauth.authorization_servers, ["https://issuer.example.com"]);
        assert_eq!(oauth.required_scopes, ["oracle:read"]);
        assert_eq!(oauth.hs256_secret_ref.as_deref(), Some("env:AUTH_KEY"));
        assert_eq!(
            oauth.metadata_url.as_deref(),
            Some("https://issuer.example.com/metadata")
        );
    }

    #[test]
    fn http_guard_allowlists_canonicalize_only_proven_authorities() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http]
            allowed_hosts = [
              " MCP.INTERNAL:443 ",
              "mcp.internal/path",
              "MCP INTERNAL"
            ]
            allowed_origins = [
              " HTTPS://APP.EXAMPLE:443/ ",
              "https://app.example/path",
              "https://app.example//",
              "ftp://app.example"
            ]
            "#,
        )
        .expect("non-empty guard entries load");

        assert_eq!(
            cfg.http.allowed_hosts,
            ["mcp.internal:443", "mcp.internal/path", "MCP INTERNAL"],
            "only a complete HTTP authority is case-normalized"
        );
        assert_eq!(
            cfg.http.allowed_origins,
            [
                "https://app.example",
                "https://app.example/path",
                "https://app.example//",
                "ftp://app.example",
            ],
            "path, repeated slash, and unsupported schemes remain exact-match entries"
        );
    }

    #[test]
    fn http_operator_config_loads_and_validates() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http.operator]
            allow_loopback_owner = false
            allowed_subjects = ["oauth:subject-hash", "mtls:cert-fingerprint"]
            "#,
        )
        .expect("operator config loads");

        assert!(!cfg.http.operator.allow_loopback_owner);
        assert_eq!(
            cfg.http.operator.allowed_subjects,
            vec!["oauth:subject-hash", "mtls:cert-fingerprint"]
        );
    }

    #[test]
    fn mtls_operator_subjects_normalize_only_proven_fingerprints() {
        const UPPER_HEX: &str = "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100";
        let cfg = OracleMcpConfig::from_toml_str(&format!(
            r#"
            [http.operator]
            allowed_subjects = [
              " oauth:Stable-Id ",
              " mtls:SHA256:{UPPER_HEX} ",
              " MTLS:SHA256:{UPPER_HEX} ",
              " mtls:sha256:not-a-fingerprint "
            ]
            "#,
        ))
        .expect("operator subjects parse");

        assert_eq!(
            cfg.http.operator.allowed_subjects,
            vec![
                "oauth:Stable-Id",
                "mtls:sha256:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
                "MTLS:SHA256:FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
                "mtls:sha256:not-a-fingerprint",
            ],
            "only a proven, exact-kind mTLS fingerprint becomes the runtime principal key"
        );
    }

    #[test]
    fn malformed_http_operator_subject_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [http.operator]
            allowed_subjects = ["not-a-server-derived-key"]
            "#,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            ConfigError::InvalidOperator {
                field: "http.operator.allowed_subjects",
                ..
            }
        ));
    }

    #[test]
    fn dedicated_control_listener_requires_registered_mtls_operator() {
        const FINGERPRINT: &str =
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let cfg = OracleMcpConfig::from_toml_str(&format!(
            r#"
            [http.control]
            listen = "0.0.0.0:7071"
            preauth_workers = 4
            operator_workers = 1
            doctor_workers = 1

            [http.tls]
            cert_chain_path = "/run/oraclemcp/server.pem"
            private_key_path = "/run/oraclemcp/server.key"
            client_ca_path = "/run/oraclemcp/client-ca.pem"

            [http.mtls]
            client_fingerprints = ["{FINGERPRINT}"]

            [http.operator]
            allow_loopback_owner = false
            allowed_subjects = ["mtls:{FINGERPRINT}"]
            "#,
        ))
        .expect("separately bounded mTLS control listener validates");
        let control = cfg.http.control.expect("control config");
        assert_eq!(control.listen, "0.0.0.0:7071");
        assert_eq!(control.preauth_workers, 4);
        assert_eq!(control.operator_workers, 1);
        assert_eq!(control.doctor_workers, 1);
    }

    #[test]
    fn dedicated_control_listener_fails_closed_without_mtls_prerequisites() {
        for toml in [
            r#"
                [http.control]
                listen = "127.0.0.1:7071"
            "#,
            r#"
                [http.control]
                listen = "127.0.0.1:7071"

                [http.tls]
                cert_chain_path = "server.pem"
                private_key_path = "server.key"
            "#,
            r#"
                [http.control]
                listen = "127.0.0.1:7071"

                [http.tls]
                cert_chain_path = "server.pem"
                private_key_path = "server.key"
                client_ca_path = "client-ca.pem"
            "#,
        ] {
            assert!(matches!(
                OracleMcpConfig::from_toml_str(toml),
                Err(ConfigError::InvalidHttp {
                    field: "http.control",
                    ..
                })
            ));
        }
    }

    #[test]
    fn dedicated_control_listener_caps_are_bounded() {
        const FINGERPRINT: &str =
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let err = OracleMcpConfig::from_toml_str(&format!(
            r#"
            [http.control]
            preauth_workers = 65

            [http.tls]
            cert_chain_path = "server.pem"
            private_key_path = "server.key"
            client_ca_path = "client-ca.pem"

            [http.mtls]
            client_fingerprints = ["{FINGERPRINT}"]

            [http.operator]
            allowed_subjects = ["mtls:{FINGERPRINT}"]
            "#,
        ))
        .expect_err("oversized control worker cap rejected");
        assert!(matches!(
            err,
            ConfigError::InvalidHttp {
                field: "http.control.preauth_workers",
                ..
            }
        ));
    }

    #[test]
    fn http_mtls_client_fingerprints_load_and_validate() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [http.mtls]
            client_fingerprints = [
              "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
              "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
            ]
            "#,
        )
        .expect("mTLS client registry loads");

        assert_eq!(
            cfg.http.mtls.client_fingerprints,
            vec![
                "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
            ]
        );
    }

    #[test]
    fn malformed_http_mtls_fingerprint_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [http.mtls]
            client_fingerprints = ["sha256:not-a-fingerprint"]
            "#,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            ConfigError::InvalidHttp {
                field: "http.mtls.client_fingerprints",
                ..
            }
        ));
    }

    #[test]
    fn partial_http_oauth_config_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [http.oauth]
            resource = "https://mcp.example.com/mcp"
            allowed_issuers = ["https://idp.example.com"]
            authorization_servers = ["https://idp.example.com"]
            "#,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidHttp {
                field: "http.oauth.hs256_secret_ref",
                ..
            }
        ));
    }

    #[test]
    fn half_configured_http_tls_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [http.tls]
            cert_chain_path = "/etc/oraclemcp/server.pem"
            "#,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidHttp {
                field: "http.tls",
                ..
            }
        ));
    }

    #[test]
    fn profile_loads_and_defaults_to_read_only() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "dev"
            connect_string = "localhost:1521/FREEPDB1"
            "#,
        )
        .expect("loads");
        let dev = cfg.profile("dev").expect("dev profile");
        assert_eq!(dev.max_level(), OperatingLevel::ReadOnly);
        assert_eq!(dev.default_level(), OperatingLevel::ReadOnly);
        assert!(!dev.protected());
    }

    #[test]
    fn default_profile_must_reference_a_known_profile() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            default_profile = "dev"

            [[profiles]]
            name = "dev"
            connect_string = "localhost:1521/FREEPDB1"
            "#,
        )
        .expect("loads");
        assert_eq!(cfg.default_profile.as_deref(), Some("dev"));

        let err = OracleMcpConfig::from_toml_str(
            r#"
            default_profile = "missing"

            [[profiles]]
            name = "dev"
            connect_string = "localhost:1521/FREEPDB1"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::UnknownDefaultProfile(_)));
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        let err = OracleMcpConfig::from_toml_str("nonsense_key = 42").unwrap_err();
        assert!(matches!(err, ConfigError::Figment(_)), "got {err:?}");
    }

    #[test]
    fn unknown_profile_key_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "dev"
            connect_string = "h:1521/s"
            wide_open = true
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Figment(_)), "got {err:?}");
    }

    #[test]
    fn missing_connect_string_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "dev"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::MissingConnectString(_)));
    }

    #[test]
    fn protected_profile_must_be_read_only() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            protected = true
            max_level = "DDL"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::ProtectedNotReadOnly(_)));
    }

    #[test]
    fn default_level_cannot_exceed_max_level() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "dev"
            connect_string = "dev:1521/svc"
            max_level = "READ_WRITE"
            default_level = "DDL"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::DefaultLevelExceedsMax { .. }));
    }

    #[test]
    fn newer_schema_version_is_rejected() {
        let err = OracleMcpConfig::from_toml_str("schema_version = 999").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::UnsupportedSchemaVersion { found: 999, .. }
        ));
    }

    #[test]
    fn inheritance_resolves_through_base() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "shared"
            connect_string = "host:1521/svc"
            max_level = "READ_WRITE"

            [[profiles]]
            name = "dev"
            base = "shared"
            "#,
        )
        .expect("loads");
        let dev = cfg.profile("dev").expect("dev");
        assert_eq!(dev.connect_string.as_deref(), Some("host:1521/svc"));
        assert_eq!(dev.max_level(), OperatingLevel::ReadWrite);
    }

    #[test]
    // figment::Jail's closure return type (Result<(), figment::Error>) fixes a
    // large Err variant we cannot shrink; the lint is irrelevant in a test.
    #[allow(clippy::result_large_err)]
    fn env_overrides_toml_with_correct_precedence() {
        figment::Jail::expect_with(|jail| {
            jail.set_env("ORACLEMCP_SCHEMA_VERSION", "1");
            let figment = Figment::from(Serialized::defaults(OracleMcpConfig::default()))
                .merge(Toml::string("schema_version = 1"))
                .merge(Env::prefixed(ENV_PREFIX).split("__"));
            let cfg = OracleMcpConfig::from_figment(&figment).expect("loads");
            assert_eq!(cfg.schema_version, 1);
            Ok(())
        });
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn load_discovers_profiles_toml_under_config_home() {
        figment::Jail::expect_with(|jail| {
            jail.create_dir(".config/oraclemcp")?;
            jail.create_file(
                ".config/oraclemcp/profiles.toml",
                r#"
                [[profiles]]
                name = "dev"
                connect_string = "localhost:1521/FREEPDB1"
                "#,
            )?;
            let home = jail.directory().display().to_string();
            jail.set_env("HOME", home);
            // Pin the fallback path: an XDG_CONFIG_HOME without oraclemcp
            // config must not disturb ~/.config discovery.
            jail.set_env(
                "XDG_CONFIG_HOME",
                jail.directory().join("xdg-empty").display().to_string(),
            );

            let cfg = OracleMcpConfig::load(None).expect("loads discovered profile");

            assert!(cfg.profile("dev").is_some());
            Ok(())
        });
    }

    /// Field-test regression: config discovery precedence is
    /// `$ORACLEMCP_CONFIG` > `$XDG_CONFIG_HOME/oraclemcp/...` >
    /// `~/.config/oraclemcp/...`, and a relative `XDG_CONFIG_HOME` is ignored
    /// per the XDG Base Directory spec.
    #[test]
    #[allow(clippy::result_large_err)]
    fn xdg_config_home_precedes_home_config_and_explicit_env_stays_highest() {
        figment::Jail::expect_with(|jail| {
            jail.create_dir(".config/oraclemcp")?;
            jail.create_file(
                ".config/oraclemcp/profiles.toml",
                r#"
                [[profiles]]
                name = "home_profile"
                connect_string = "localhost:1521/FREEPDB1"
                "#,
            )?;
            jail.create_dir("xdg/oraclemcp")?;
            jail.create_file(
                "xdg/oraclemcp/profiles.toml",
                r#"
                [[profiles]]
                name = "xdg_profile"
                connect_string = "localhost:1521/FREEPDB1"
                "#,
            )?;
            jail.create_file(
                "explicit.toml",
                r#"
                [[profiles]]
                name = "explicit_profile"
                connect_string = "localhost:1521/FREEPDB1"
                "#,
            )?;
            let home = jail.directory().display().to_string();
            jail.set_env("HOME", &home);
            jail.set_env(
                "XDG_CONFIG_HOME",
                jail.directory().join("xdg").display().to_string(),
            );

            // XDG_CONFIG_HOME beats the ~/.config fallback.
            let cfg = OracleMcpConfig::load(None).expect("loads XDG profile");
            assert!(cfg.profile("xdg_profile").is_some());
            assert!(cfg.profile("home_profile").is_none());
            assert_eq!(
                OracleMcpConfig::default_config_path(),
                Some(
                    jail.directory()
                        .join("xdg")
                        .join("oraclemcp")
                        .join("profiles.toml")
                )
            );

            // ORACLEMCP_CONFIG stays highest.
            jail.set_env(
                CONFIG_PATH_ENV,
                jail.directory().join("explicit.toml").display().to_string(),
            );
            let cfg = OracleMcpConfig::load(None).expect("loads explicit config");
            assert!(cfg.profile("explicit_profile").is_some());
            assert!(cfg.profile("xdg_profile").is_none());
            Ok(())
        });
        // A relative XDG_CONFIG_HOME is ignored per the XDG spec: discovery
        // falls back to ~/.config.
        figment::Jail::expect_with(|jail| {
            jail.create_dir(".config/oraclemcp")?;
            jail.create_file(
                ".config/oraclemcp/profiles.toml",
                r#"
                [[profiles]]
                name = "home_profile"
                connect_string = "localhost:1521/FREEPDB1"
                "#,
            )?;
            jail.create_dir("xdg-rel/oraclemcp")?;
            jail.create_file(
                "xdg-rel/oraclemcp/profiles.toml",
                r#"
                [[profiles]]
                name = "relative_xdg_profile"
                connect_string = "localhost:1521/FREEPDB1"
                "#,
            )?;
            let home = jail.directory().display().to_string();
            jail.set_env("HOME", &home);
            jail.set_env("XDG_CONFIG_HOME", "xdg-rel");

            let cfg = OracleMcpConfig::load(None).expect("falls back to ~/.config");
            assert!(cfg.profile("home_profile").is_some());
            assert!(cfg.profile("relative_xdg_profile").is_none());
            Ok(())
        });
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn explicit_config_env_is_validated_fail_closed() {
        // An explicit ORACLEMCP_CONFIG is an operator contract: an unusable
        // pointer must be a hard, actionable error, never a silent boot with
        // defaults + zero profiles (F1/F2/F3 from the 2026-07 bug hunt).

        // F2a — a missing path is rejected (not silently ignored by figment).
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.set_env(
                CONFIG_PATH_ENV,
                jail.directory()
                    .join("does-not-exist.toml")
                    .display()
                    .to_string(),
            );
            let err = OracleMcpConfig::load(None).expect_err("missing explicit path must error");
            assert!(
                matches!(err, ConfigError::ExplicitConfigPathUnusable { .. }),
                "expected ExplicitConfigPathUnusable, got {err:?}"
            );
            assert!(err.to_string().contains("no such file"));
            Ok(())
        });

        // F2b — a directory is rejected, distinguished from a missing file.
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.create_dir("a-dir")?;
            jail.set_env(
                CONFIG_PATH_ENV,
                jail.directory().join("a-dir").display().to_string(),
            );
            let err = OracleMcpConfig::load(None).expect_err("directory must error");
            assert!(err.to_string().contains("is a directory"), "got {err}");
            Ok(())
        });

        // F1 — a relative value is rejected (would resolve against the launch
        // directory / ancestors, making the loaded config depend on cwd).
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.create_file(
                "rel.toml",
                "[[profiles]]\nname=\"p\"\nconnect_string=\"localhost:1521/FREEPDB1\"\n",
            )?;
            jail.set_env(CONFIG_PATH_ENV, "rel.toml");
            let err = OracleMcpConfig::load(None).expect_err("relative path must error");
            assert!(err.to_string().contains("must be absolute"), "got {err}");
            Ok(())
        });

        // F2c — trailing whitespace is trimmed, then validated as its real
        // target (here: an existing file, which loads).
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.create_file(
                "ws.toml",
                "[[profiles]]\nname=\"ws_profile\"\nconnect_string=\"localhost:1521/FREEPDB1\"\n",
            )?;
            let with_ws = format!("{}\n  ", jail.directory().join("ws.toml").display());
            jail.set_env(CONFIG_PATH_ENV, with_ws);
            let cfg = OracleMcpConfig::load(None).expect("trimmed explicit path loads");
            assert!(cfg.profile("ws_profile").is_some());
            Ok(())
        });

        // F3 — an exported-but-empty value behaves as unset: discovery still
        // runs (does not load nothing AND suppress the ~/.config fallback).
        figment::Jail::expect_with(|jail| {
            jail.create_dir(".config/oraclemcp")?;
            jail.create_file(
                ".config/oraclemcp/profiles.toml",
                "[[profiles]]\nname=\"home_profile\"\nconnect_string=\"localhost:1521/FREEPDB1\"\n",
            )?;
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.set_env(CONFIG_PATH_ENV, "   ");
            let cfg = OracleMcpConfig::load(None).expect("empty env falls back to discovery");
            assert!(
                cfg.profile("home_profile").is_some(),
                "empty ORACLEMCP_CONFIG must fall back to ~/.config discovery"
            );
            Ok(())
        });
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn explicit_config_env_rejects_nonregular_and_edge_paths() {
        // Pass-1 bug-hunt (2026-07): an explicit ORACLEMCP_CONFIG that resolves
        // to anything other than a real regular file must fail closed, never
        // silently boot with defaults + zero profiles. Probes: a symlink to a
        // directory, a FIFO, a real file with a trailing slash, and a very long
        // path.

        // A symlink TO A DIRECTORY: `is_dir()` follows the link, so it must be
        // rejected as a directory (not silently followed to nothing).
        #[cfg(unix)]
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.create_dir("realdir")?;
            let link = jail.directory().join("link-to-dir");
            std::os::unix::fs::symlink(jail.directory().join("realdir"), &link)
                .expect("create symlink");
            jail.set_env(CONFIG_PATH_ENV, link.display().to_string());
            let err = OracleMcpConfig::load(None).expect_err("symlink-to-dir must error");
            assert!(
                matches!(err, ConfigError::ExplicitConfigPathUnusable { .. }),
                "expected ExplicitConfigPathUnusable, got {err:?}"
            );
            assert!(err.to_string().contains("is a directory"), "got {err}");
            Ok(())
        });

        // A FIFO (named pipe) is not a regular file: fail closed rather than
        // block forever trying to read it as a config file.
        #[cfg(unix)]
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            let fifo = jail.directory().join("cfg.fifo");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if made {
                jail.set_env(CONFIG_PATH_ENV, fifo.display().to_string());
                let err = OracleMcpConfig::load(None).expect_err("FIFO must error");
                assert!(
                    matches!(err, ConfigError::ExplicitConfigPathUnusable { .. }),
                    "a FIFO must fail closed, got {err:?}"
                );
            }
            Ok(())
        });

        // A real regular file with a TRAILING SLASH: POSIX stat of "file/"
        // yields ENOTDIR, so it is neither a dir nor a regular file → rejected.
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            jail.create_file(
                "cfg.toml",
                "[[profiles]]\nname=\"p\"\nconnect_string=\"localhost:1521/FREEPDB1\"\n",
            )?;
            let with_slash = format!("{}/", jail.directory().join("cfg.toml").display());
            jail.set_env(CONFIG_PATH_ENV, with_slash);
            let err = OracleMcpConfig::load(None).expect_err("file-with-trailing-slash must error");
            assert!(
                matches!(err, ConfigError::ExplicitConfigPathUnusable { .. }),
                "trailing slash on a regular file must fail closed, got {err:?}"
            );
            Ok(())
        });

        // A very long absolute path: no panic, no silent fallback — rejected as
        // a missing/unusable file.
        figment::Jail::expect_with(|jail| {
            jail.set_env("HOME", jail.directory().display().to_string());
            let long = format!("/{}", "a".repeat(5000));
            jail.set_env(CONFIG_PATH_ENV, long);
            let err = OracleMcpConfig::load(None).expect_err("very long path must error");
            assert!(
                matches!(err, ConfigError::ExplicitConfigPathUnusable { .. }),
                "a very long unusable path must fail closed, got {err:?}"
            );
            Ok(())
        });
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn empty_xdg_is_ignored_and_empty_discovery_yields_none() {
        // NOTE: this crate is `#![forbid(unsafe_code)]`, and edition-2024
        // `std::env::remove_var` is `unsafe`, so we cannot truly UNSET HOME in a
        // test. Instead we assert the equivalent observable behavior with a
        // fresh (empty) HOME and an empty-string XDG_CONFIG_HOME.
        figment::Jail::expect_with(|jail| {
            let home = jail.directory().display().to_string();
            jail.set_env("HOME", &home);
            // An empty-string XDG_CONFIG_HOME is not absolute → ignored, so
            // discovery collapses to just the single ~/.config fallback dir.
            jail.set_env("XDG_CONFIG_HOME", "");
            let dirs = OracleMcpConfig::config_search_dirs();
            assert_eq!(
                dirs,
                vec![PathBuf::from(&home).join(".config").join("oraclemcp")],
                "empty XDG_CONFIG_HOME must be ignored as non-absolute"
            );
            // No config file exists under the fresh HOME and ORACLEMCP_CONFIG is
            // unset (ambient) → discovery finds nothing.
            assert_eq!(OracleMcpConfig::default_config_path(), None);
            Ok(())
        });
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn launcher_env_vars_do_not_become_unknown_config_keys() {
        figment::Jail::expect_with(|jail| {
            let home = jail.directory().display().to_string();
            jail.set_env("HOME", home);
            jail.set_env("ORACLEMCP_LOG", "debug");
            jail.set_env("ORACLEMCP_CONNECT_DETAIL", "1");
            jail.set_env("ORACLEMCP_STDIO_TOKEN", "token-for-stdio");
            jail.set_env("ORACLEMCP_TOOLS_DIR", "/tmp/oraclemcp-tools");
            jail.set_env("ORACLEMCP_CUSTOM_TOOLS_HMAC_KEY", "test-hmac-key");
            jail.set_env("ORACLEMCP_LIVE_XE", "1");
            jail.set_env("ORACLEMCP_LIVE_XE_CONTENTION", "1");
            jail.set_env("ORACLEMCP_MULTI_DB_LIVE_XE", "1");
            jail.set_env("ORACLEMCP_PHASE0_LANES", "4");
            jail.set_env("ORACLEMCP_PHASE0_PROBES_PER_LANE", "2");
            jail.set_env("ORACLEMCP_TEST_DSN", "localhost:1521/FREEPDB1");
            jail.set_env("ORACLEMCP_TEST_USER", "ORACLEMCP_TEST");
            jail.set_env("ORACLEMCP_TEST_PASSWORD", "test-password");
            jail.set_env("ORACLEMCP_TEST_DSN_A", "localhost:1521/FREEPDB1");
            jail.set_env("ORACLEMCP_TEST_USER_A", "ORACLEMCP_TEST_A");
            jail.set_env("ORACLEMCP_TEST_PASSWORD_A", "test-password-a");
            jail.set_env("ORACLEMCP_TEST_DSN_B", "localhost:1523/FREEPDB1");
            jail.set_env("ORACLEMCP_TEST_USER_B", "ORACLEMCP_TEST_B");
            jail.set_env("ORACLEMCP_TEST_PASSWORD_B", "test-password-b");
            jail.set_env("ORACLEMCP_TEST_EDITION", "ORA$BASE");
            jail.set_env("ORACLEMCP_TEST_APP_CONTEXT", "NS:key:value");
            jail.set_env("ORACLEMCP_TEST_DRCP", "1");
            jail.set_env("ORACLEMCP_TEST_DRCP_CLASS", "ORACLEMCP");
            jail.set_env("ORACLEMCP_TEST_WALLET_LOCATION", "/tmp/wallet");
            jail.set_env("ORACLEMCP_TEST_WALLET_PASSWORD", "wallet-password");
            jail.set_env("ORACLEMCP_TEST_SSL_SERVER_DN_MATCH", "true");
            jail.set_env("ORACLEMCP_TEST_SSL_SERVER_CERT_DN", "CN=test");
            jail.set_env("ORACLEMCP_TEST_USE_SNI", "true");
            jail.set_env("ORACLEMCP_TEST_PROXY_USER", "PROXY_USER");
            jail.set_env("ORACLEMCP_TEST_PROXY_TARGET_SCHEMA", "TARGET_SCHEMA");
            jail.set_env("ORACLEMCP_HTTP_ALLOW_REMOTE", "1");

            let cfg = OracleMcpConfig::load(None).expect("control env vars are ignored");

            assert!(cfg.profiles.is_empty());
            Ok(())
        });
    }

    #[test]
    fn audit_config_loads_and_defaults_empty() {
        let cfg = OracleMcpConfig::from_toml_str("").expect("empty loads");
        assert_eq!(cfg.audit, AuditConfig::default());
        assert!(cfg.audit.path.is_none());
        assert_eq!(cfg.audit.key_id_or_default(), "default");
        assert!(cfg.audit.unsigned_refusal_log);

        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [audit]
            path = "/var/log/oraclemcp/audit.jsonl"
            key_ref = "env:ORACLEMCP_AUDIT_KEY"
            key_id = "2026-q2"
            unsigned_refusal_log = false
            "#,
        )
        .expect("audit config loads");
        assert_eq!(
            cfg.audit.path.as_deref(),
            Some(Path::new("/var/log/oraclemcp/audit.jsonl"))
        );
        assert_eq!(
            cfg.audit.key_ref.as_deref(),
            Some("env:ORACLEMCP_AUDIT_KEY")
        );
        assert_eq!(cfg.audit.key_id_or_default(), "2026-q2");
        assert!(!cfg.audit.unsigned_refusal_log);
    }

    #[test]
    fn audit_historical_verification_keyring_loads_and_redacts_debug() {
        let sentinel_ref = "env:QA37_OLD_KEY_REF_MUST_NOT_APPEAR";
        let cfg = OracleMcpConfig::from_toml_str(&format!(
            r#"
            [audit]
            key_ref = "env:QA37_ACTIVE_KEY_REF_MUST_NOT_APPEAR"
            key_id = "2026-q3"

            [[audit.verification_keys]]
            key_id = "2026-q2"
            key_ref = "{sentinel_ref}"

            [[audit.verification_keys]]
            key_id = "2026-q1"
            key_ref = "file:/private/audit-q1.key"
            "#
        ))
        .expect("mixed-key config loads");
        assert_eq!(cfg.audit.verification_keys.len(), 2);
        assert_eq!(cfg.audit.verification_keys[0].key_id, "2026-q2");
        assert_eq!(cfg.audit.verification_keys[0].key_ref, sentinel_ref);

        let debug = format!("{:?}", cfg.audit);
        assert!(!debug.contains("QA37_ACTIVE_KEY_REF_MUST_NOT_APPEAR"));
        assert!(!debug.contains("QA37_OLD_KEY_REF_MUST_NOT_APPEAR"));
        assert!(!debug.contains("/private/audit-q1.key"));
        assert!(debug.contains("***redacted***"));
    }

    #[test]
    fn audit_keyring_rejects_duplicate_ids_references_and_unsafe_ids() {
        for (name, historical) in [
            (
                "active-id collision",
                r#"
                [[audit.verification_keys]]
                key_id = "active"
                key_ref = "env:OLD"
                "#,
            ),
            (
                "historical-id collision",
                r#"
                [[audit.verification_keys]]
                key_id = "old"
                key_ref = "env:OLD1"
                [[audit.verification_keys]]
                key_id = "old"
                key_ref = "env:OLD2"
                "#,
            ),
            (
                "reference reuse",
                r#"
                [[audit.verification_keys]]
                key_id = "old"
                key_ref = "env:ACTIVE"
                "#,
            ),
            (
                "empty id",
                r#"
                [[audit.verification_keys]]
                key_id = ""
                key_ref = "env:OLD"
                "#,
            ),
        ] {
            let toml = format!(
                r#"
                [audit]
                key_ref = "env:ACTIVE"
                key_id = "active"
                {historical}
                "#
            );
            let error = OracleMcpConfig::from_toml_str(&toml).expect_err(name);
            assert!(
                matches!(error, ConfigError::InvalidAuditKeyring { .. }),
                "{name}: {error:?}"
            );
            assert!(!error.to_string().contains("env:ACTIVE"));
            assert!(!error.to_string().contains("env:OLD"));
        }
    }

    #[test]
    fn audit_shipping_is_off_by_default() {
        let cfg = OracleMcpConfig::from_toml_str("").expect("empty loads");
        assert!(
            cfg.audit.shipping.is_none(),
            "audit shipping is off by default (no [audit.shipping] table)"
        );
    }

    #[test]
    fn audit_shipping_worm_and_siem_load() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [audit]
            key_ref = "env:ORACLEMCP_AUDIT_KEY"

            [audit.shipping]
            worm_path = "/mnt/worm/oraclemcp-audit.jsonl"
            siem_endpoint = "https://siem.example.com/services/collector/raw"
            siem_format = "cef"
            siem_auth_header_ref = "env:SIEM_TOKEN"
            "#,
        )
        .expect("shipping config loads");
        let shipping = cfg.audit.shipping.expect("shipping present");
        assert_eq!(
            shipping.worm_path.as_deref(),
            Some(Path::new("/mnt/worm/oraclemcp-audit.jsonl"))
        );
        assert_eq!(
            shipping.siem_endpoint.as_deref(),
            Some("https://siem.example.com/services/collector/raw")
        );
        assert_eq!(
            shipping
                .siem_endpoint
                .as_ref()
                .expect("SIEM endpoint")
                .diagnostic_origin(),
            "https://siem.example.com"
        );
        assert_eq!(shipping.siem_format_or_default(), "cef");
        assert_eq!(shipping.siem_auth_header_name_or_default(), "Authorization");
        assert!(shipping.has_destination());
        shipping.validate().expect("valid shipping config");
    }

    #[test]
    fn audit_shipping_requires_a_destination() {
        // An empty [audit.shipping] table is a likely typo (a no-op mirror), so
        // it is rejected rather than silently forwarding nothing.
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [audit.shipping]
            "#,
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidAuditShipping { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn audit_shipping_siem_auth_requires_endpoint() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [audit.shipping]
            worm_path = "/mnt/worm/a.jsonl"
            siem_auth_header_ref = "env:SIEM_TOKEN"
            "#,
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidAuditShipping { .. }),
            "SIEM auth without a SIEM endpoint is rejected, got {err:?}"
        );
    }

    #[test]
    fn audit_shipping_rejects_remote_plaintext_and_unsupported_urls() {
        for endpoint in [
            "http://siem.example.com/ingest",
            "http://10.0.0.8:8080/ingest",
            "http://localhost:8080/ingest",
            "ftp://siem.example.com/ingest",
            "https:///missing-host",
            "https://user:secret@siem.example.com/ingest", // sensitive-lint:allow deliberate invalid fixture
            "https://siem.example.com:0/ingest",
            "https://siem.example.com/ingest#fragment",
            "https://siem.example.com/ingest\r\nx-forged: value",
        ] {
            let toml = format!(
                r#"
                [audit.shipping]
                siem_endpoint = {endpoint:?}
                "#
            );
            let err = OracleMcpConfig::from_toml_str(&toml)
                .expect_err("unsafe or malformed SIEM endpoint must fail closed");
            let error = err.to_string();
            assert!(
                !error.contains("user:secret") && !error.contains("x-forged"),
                "validation error must not echo endpoint material: {error}"
            );
        }
    }

    /// The test above (`audit_shipping_rejects_remote_plaintext_and_unsupported_urls`)
    /// only proves each malformed endpoint fails *somehow*; it never discriminates
    /// which [`SiemEndpointError`] variant fired, so a regression that swapped one
    /// rejection reason for another (e.g. `ftp://` misclassified as
    /// `InvalidAuthority` instead of `UnsupportedScheme`) would pass silently. Pin
    /// the exact variant for every rejection path, including the ones with no
    /// coverage at all until now (`Empty`, `UnsafeCharacter`, `Fragment`,
    /// `UnsupportedScheme`, `UserInfo`).
    #[test]
    fn siem_endpoint_parse_discriminates_each_error_variant() {
        assert_eq!(SiemEndpoint::parse(""), Err(SiemEndpointError::Empty));
        assert_eq!(
            SiemEndpoint::parse("https://siem.example.com/ingest\r\nx-forged: value"),
            Err(SiemEndpointError::UnsafeCharacter),
            "an embedded CR must be rejected before scheme/authority parsing, \
             not misclassified as a malformed authority"
        );
        assert_eq!(
            SiemEndpoint::parse("https://siem.example.com/a\tb"),
            Err(SiemEndpointError::UnsafeCharacter),
            "a literal tab is a control/whitespace character, not a URL error"
        );
        assert_eq!(
            SiemEndpoint::parse("https://siem.example.com/ingest#fragment"),
            Err(SiemEndpointError::Fragment)
        );
        assert_eq!(
            SiemEndpoint::parse("ftp://siem.example.com/ingest"),
            Err(SiemEndpointError::UnsupportedScheme),
            "a non-http(s) scheme must be UnsupportedScheme, not InvalidAuthority"
        );
        assert_eq!(
            SiemEndpoint::parse("siem.example.com/ingest"),
            Err(SiemEndpointError::UnsupportedScheme),
            "a scheme-less endpoint is UnsupportedScheme (checked before authority parsing)"
        );
        assert_eq!(
            SiemEndpoint::parse("https:///missing-host"),
            Err(SiemEndpointError::InvalidAuthority)
        );
        assert_eq!(
            SiemEndpoint::parse("https://siem.example.com:0/ingest"),
            Err(SiemEndpointError::InvalidAuthority),
            "port 0 is not a usable destination port"
        );
        assert_eq!(
            SiemEndpoint::parse("https://siem.example.com:notaport/ingest"),
            Err(SiemEndpointError::InvalidAuthority)
        );
        assert_eq!(
            SiemEndpoint::parse(
                "https://user:secret@siem.example.com/ingest", // sensitive-lint:allow deliberate invalid fixture
            ),
            Err(SiemEndpointError::UserInfo),
            "embedded URL userinfo must be its own distinct variant, not folded \
             into InvalidAuthority"
        );
        assert_eq!(
            SiemEndpoint::parse("http://siem.example.com/ingest"),
            Err(SiemEndpointError::RemotePlaintext),
            "a non-loopback host over http is RemotePlaintext, not UnsupportedScheme"
        );
        assert_eq!(
            SiemEndpoint::parse("http://10.0.0.8:8080/ingest"),
            Err(SiemEndpointError::RemotePlaintext)
        );
        assert_eq!(
            SiemEndpoint::parse("http://localhost:8080/ingest"),
            Err(SiemEndpointError::RemotePlaintext),
            "a hostname is never treated as a literal loopback IP, even \
             `localhost` — only a parsed loopback IpAddr qualifies"
        );
    }

    #[test]
    fn audit_shipping_accepts_https_and_explicit_literal_loopback_http() {
        for endpoint in [
            "https://siem.example.com/ingest?tenant=alpha",
            "https://[2001:db8::1]:8443/ingest",
            "http://127.0.0.1:8080/ingest",
            "http://127.255.255.254/ingest",
            "http://[::1]:8080/ingest",
        ] {
            let parsed = SiemEndpoint::parse(endpoint).expect("endpoint allowed by policy");
            assert_eq!(parsed.as_str(), endpoint);
        }
    }

    #[test]
    fn loopback_plaintext_cannot_carry_a_siem_auth_secret() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [audit.shipping]
            siem_endpoint = "http://127.0.0.1:8080/ingest"
            siem_auth_header_ref = "env:SIEM_TOKEN"
            "#,
        )
        .expect_err("auth material over plaintext must fail even on loopback");
        assert!(
            matches!(err, ConfigError::InvalidAuditShipping { .. }),
            "got {err:?}"
        );
        let error = err.to_string();
        assert!(error.contains("requires an https SIEM endpoint"));
        assert!(!error.contains("SIEM_TOKEN"));
    }

    #[test]
    fn protected_config_has_no_insecure_siem_override() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [audit.shipping]
            siem_endpoint = "http://127.0.0.1:8080/ingest"
            siem_auth_header_ref = "env:SIEM_TOKEN"
            allow_insecure_transport = true

            [[profiles]]
            name = "protected"
            connect_string = "127.0.0.1:1521/FREEPDB1"
            protected = true
            "#,
        )
        .expect_err("protected config must not gain an insecure SIEM override");
        assert!(matches!(err, ConfigError::Figment(_)), "got {err:?}");
        assert!(!err.to_string().contains("SIEM_TOKEN"));
    }

    #[test]
    fn siem_diagnostic_origin_omits_path_and_query_material() {
        let endpoint = SiemEndpoint::parse(
            "https://siem.example.com:8443/private/token-path?access_token=secret",
        )
        .expect("valid HTTPS endpoint");
        assert_eq!(
            endpoint.diagnostic_origin(),
            "https://siem.example.com:8443"
        );
        assert!(!endpoint.diagnostic_origin().contains("secret"));
        assert!(!format!("{endpoint:?}").contains("secret"));
    }

    #[test]
    fn unknown_audit_key_is_rejected() {
        let err = OracleMcpConfig::from_toml_str(
            r#"
            [audit]
            secret = "oops"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Figment(_)), "got {err:?}");
    }

    #[test]
    fn list_profiles_excludes_connection_and_credentials() {
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            default_profile = "prod"

            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            username = "svc_acct"
            credential_ref = "keyring:prod"

            [profiles.oci]
            wallet_password_ref = "file:/run/secrets/prod-wallet-password"
            "#,
        )
        .expect("loads");
        let json = serde_json::to_string(&cfg.list_profiles()).expect("serialize");
        assert!(!json.contains("keyring:prod"));
        assert!(!json.contains("/run/secrets/prod-wallet-password"));
        assert!(!json.contains("svc_acct"));
        assert!(!json.contains("prod:1521/svc"));
        assert!(!json.contains("connect_string"));
        assert!(json.contains("\"is_default\":true"));
    }

    #[test]
    fn mcp_exposure_defaults_open_and_hides_only_explicit_false() {
        // E5 per-profile opt-out: a profile is exposed by default; only an
        // explicit `mcp_exposed = false` hides it from the served surface. The
        // operator-facing list_profiles always sees both.
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "exposed_default"
            connect_string = "internal:1521/svc"

            [[profiles]]
            name = "hidden"
            connect_string = "ro:1521/svc"
            mcp_exposed = false
            "#,
        )
        .expect("loads");

        // Default-open: the unflagged profile is exposed; the `= false` one hidden.
        assert!(cfg.profile("exposed_default").unwrap().mcp_exposed());
        assert!(!cfg.profile("hidden").unwrap().mcp_exposed());
        assert!(cfg.mcp_profile("exposed_default").is_some());
        assert!(cfg.mcp_profile("hidden").is_none());
        assert!(cfg.is_mcp_exposed("exposed_default"));
        assert!(!cfg.is_mcp_exposed("hidden"));

        // A guessed/unknown name is indistinguishable from a hidden one.
        assert!(cfg.mcp_profile("does_not_exist").is_none());
        assert!(!cfg.is_mcp_exposed("does_not_exist"));

        // The served list shows only the exposed profile; the operator/CLI list
        // shows both.
        let served: Vec<String> = cfg
            .list_mcp_profiles()
            .iter()
            .map(|p| p.name.clone())
            .collect();
        assert_eq!(served, vec!["exposed_default".to_owned()]);
        let all: Vec<String> = cfg.list_profiles().iter().map(|p| p.name.clone()).collect();
        assert_eq!(all, vec!["exposed_default".to_owned(), "hidden".to_owned()]);
    }

    #[test]
    fn mcp_exposure_has_no_global_flip() {
        // Regression guard for the old footgun: one profile's setting must NOT
        // change another profile's exposure. With no flags, all are exposed; when
        // one profile sets `= false`, ONLY that one is hidden and the others stay
        // exposed (no global activation / allow-list flip).
        let none_flagged = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "a"
            connect_string = "db:1521/svc"

            [[profiles]]
            name = "b"
            connect_string = "db2:1521/svc"
            "#,
        )
        .expect("loads");
        assert!(none_flagged.is_mcp_exposed("a"));
        assert!(none_flagged.is_mcp_exposed("b"));

        let one_hidden = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "a"
            connect_string = "db:1521/svc"
            mcp_exposed = false

            [[profiles]]
            name = "b"
            connect_string = "db2:1521/svc"
            "#,
        )
        .expect("loads");
        assert!(
            !one_hidden.is_mcp_exposed("a"),
            "explicit false hides only a"
        );
        assert!(
            one_hidden.is_mcp_exposed("b"),
            "b stays exposed — one profile's flag never changes another's"
        );
    }

    #[test]
    fn mcp_exposed_inherits_through_base() {
        // E5: the exposure flag participates in base inheritance like other scalar
        // fields. A base that hides (`= false`) propagates to a child that does
        // not override it; an explicit child `= true` un-hides.
        let cfg = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "hidden_base"
            connect_string = "host:1521/svc"
            mcp_exposed = false

            [[profiles]]
            name = "inherits_hidden"
            base = "hidden_base"

            [[profiles]]
            name = "overrides_exposed"
            base = "hidden_base"
            mcp_exposed = true
            "#,
        )
        .expect("loads");
        assert!(
            cfg.mcp_profile("inherits_hidden").is_none(),
            "child inherits the base's hidden flag"
        );
        assert!(
            cfg.mcp_profile("overrides_exposed").is_some(),
            "child override re-exposes"
        );
    }

    fn reload_decision<'a>(plan: &'a ConfigReloadPlan, profile: &str) -> &'a ReloadProfileDecision {
        plan.profiles
            .iter()
            .find(|decision| decision.profile == profile)
            .unwrap_or_else(|| panic!("missing reload decision for {profile}"))
    }

    #[test]
    fn safe_config_reload_retains_cosmetic_profile_changes() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod_ro"
            description = "old label"
            connect_string = "prod:1521/svc"
            username = "APP"
            credential_ref = "env:APP_PASSWORD"
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod_ro"
            description = "new label"
            connect_string = "prod:1521/svc"
            username = "APP"
            credential_ref = "env:APP_PASSWORD"
            "#,
        )
        .expect("after config");

        let plan = ConfigReloadPlan::between(&before, &after);

        assert!(plan.hot_reloadable);
        assert!(plan.draining_profiles().is_empty());
        let decision = reload_decision(&plan, "prod_ro");
        assert_eq!(decision.action, ReloadProfileAction::Retain);
        assert_eq!(
            decision.reason,
            ReloadProfileReason::CompatibleMetadataChanged
        );
    }

    #[test]
    fn safe_config_reload_drains_removed_or_incompatible_profiles_only() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "kept"
            connect_string = "kept:1521/svc"

            [[profiles]]
            name = "changed"
            connect_string = "old:1521/svc"
            credential_ref = "env:OLD_PASSWORD"

            [[profiles]]
            name = "removed"
            connect_string = "removed:1521/svc"
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "kept"
            connect_string = "kept:1521/svc"

            [[profiles]]
            name = "changed"
            connect_string = "new:1521/svc"
            credential_ref = "env:NEW_PASSWORD"

            [[profiles]]
            name = "added"
            connect_string = "added:1521/svc"
            "#,
        )
        .expect("after config");

        let plan = ConfigReloadPlan::between(&before, &after);

        assert!(plan.hot_reloadable);
        assert_eq!(
            plan.draining_profiles(),
            vec!["changed".to_owned(), "removed".to_owned()]
        );
        assert_eq!(
            reload_decision(&plan, "kept").action,
            ReloadProfileAction::Retain
        );
        assert_eq!(
            reload_decision(&plan, "changed").reason,
            ReloadProfileReason::IncompatibleChange
        );
        assert_eq!(
            reload_decision(&plan, "removed").reason,
            ReloadProfileReason::Removed
        );
        assert_eq!(
            reload_decision(&plan, "added").action,
            ReloadProfileAction::Add
        );
    }

    #[test]
    fn every_connection_session_and_security_field_forces_a_drain() {
        type Mutate = fn(&mut ConnectionProfile);
        let cases: &[(&str, Mutate, Mutate)] = &[
            (
                "connect_string",
                |_| {},
                |p| p.connect_string = Some("other:1521/svc".into()),
            ),
            ("username", |_| {}, |p| p.username = Some("APP".into())),
            (
                "metadata_read_only_transaction",
                |_| {},
                |p| p.metadata_read_only_transaction = Some(true),
            ),
            (
                "edition_change_requests",
                |_| {},
                |p| p.edition_change_requests = Some(true),
            ),
            (
                "edition_change_request_ttl_days",
                |_| {},
                |p| p.edition_change_request_ttl_days = Some(8),
            ),
            (
                "credential_ref",
                |_| {},
                |p| p.credential_ref = Some("env:APP_PASSWORD".into()),
            ),
            (
                "login_script",
                |_| {},
                |p| p.login_script = Some(PathBuf::from("/operator/login.sql")),
            ),
            (
                "login_statements",
                |_| {},
                |p| {
                    p.login_statements =
                        Some(vec!["ALTER SESSION SET NLS_LANGUAGE = english".into()])
                },
            ),
            (
                "trusted_session_statements",
                |_| {},
                |p| p.trusted_session_statements = Some(vec!["BEGIN NULL; END;".into()]),
            ),
            (
                "call_timeout_seconds",
                |_| {},
                |p| p.call_timeout_seconds = Some(7),
            ),
            (
                "impact_dependency_timeout_ms",
                |_| {},
                |p| p.impact_dependency_timeout_ms = std::num::NonZeroU16::new(5),
            ),
            ("max_query_cost", |_| {}, |p| p.max_query_cost = Some(42)),
            (
                "cumulative_query_cost_budget",
                |_| {},
                |p| {
                    p.cumulative_query_cost_budget = Some(CumulativeQueryCostBudgetConfig {
                        max_cost: 42,
                        window_seconds: 60,
                    });
                },
            ),
            (
                "connect_timeout_seconds",
                |_| {},
                |p| p.connect_timeout_seconds = Some(8),
            ),
            (
                "inactivity_timeout_seconds",
                |_| {},
                |p| p.inactivity_timeout_seconds = Some(9),
            ),
            (
                "keepalive_minutes",
                |_| {},
                |p| p.keepalive_minutes = Some(10),
            ),
            ("sdu", |_| {}, |p| p.sdu = Some(8192)),
            (
                "max_level",
                |_| {},
                |p| p.max_level = Some(OperatingLevel::Admin),
            ),
            (
                "default_level",
                |p| p.max_level = Some(OperatingLevel::Admin),
                |p| {
                    p.max_level = Some(OperatingLevel::Admin);
                    p.default_level = Some(OperatingLevel::Ddl);
                },
            ),
            ("protected", |_| {}, |p| p.protected = Some(true)),
            (
                "require_signed_tools",
                |_| {},
                |p| p.require_signed_tools = Some(true),
            ),
            (
                "read_only_standby",
                |_| {},
                |p| p.read_only_standby = Some(true),
            ),
            (
                "allow_change_notification",
                |_| {},
                |p| p.allow_change_notification = Some(true),
            ),
            (
                "require_fga_evidence",
                |_| {},
                |p| p.require_fga_evidence = Some(true),
            ),
            (
                "require_security_feature_evidence",
                |_| {},
                |p| p.require_security_feature_evidence = Some(true),
            ),
            (
                "require_hard_parse_evidence",
                |_| {},
                |p| p.require_hard_parse_evidence = Some(true),
            ),
            (
                "require_query_cost_estimate",
                |_| {},
                |p| p.require_query_cost_estimate = Some(true),
            ),
            ("require_impact", |_| {}, |p| p.require_impact = Some(true)),
            (
                "preview_rate_per_minute",
                |_| {},
                |p| p.preview_rate_per_minute = Some(1),
            ),
            ("mcp_exposed", |_| {}, |p| p.mcp_exposed = Some(false)),
            (
                "dashboard_ddl_workbench",
                |_| {},
                |p| p.dashboard_ddl_workbench = Some(true),
            ),
            (
                "session_identity",
                |_| {},
                |p| {
                    p.session_identity = Some(SessionIdentityConfig {
                        program: Some("oraclemcp-test".into()),
                        ..SessionIdentityConfig::default()
                    });
                },
            ),
            (
                "pool",
                |_| {},
                |p| {
                    p.pool = Some(PoolConfig {
                        max_size: 4,
                        min_idle: 1,
                        ..PoolConfig::default()
                    });
                },
            ),
            (
                "oci",
                |_| {},
                |p| {
                    p.oci = Some(OciConfig {
                        ssl_server_dn_match: Some(true),
                        ..OciConfig::default()
                    });
                },
            ),
            (
                "drcp",
                |_| {},
                |p| {
                    p.drcp = Some(DrcpRoutingConfig {
                        pooled: true,
                        connection_class: Some("ORACLEMCP".into()),
                        ..DrcpRoutingConfig::default()
                    });
                },
            ),
            (
                "proxy_auth",
                |_| {},
                |p| {
                    p.proxy_auth = Some(ProxyAuthConfig {
                        proxy_user: Some("PROXY".into()),
                        target_schema: Some("APP".into()),
                    });
                },
            ),
            (
                "app_context",
                |_| {},
                |p| {
                    p.app_context = Some(vec![AppContextConfig {
                        namespace: Some("APP_CTX".into()),
                        key: Some("TENANT".into()),
                        value: Some("A".into()),
                    }]);
                },
            ),
            (
                "masking",
                |_| {},
                |p| p.masking = Some(ResultMaskingConfig::default()),
            ),
        ];

        for (field, mutate_before, mutate_after) in cases {
            let mut before = OracleMcpConfig::from_toml_str(
                r#"
                [[profiles]]
                name = "prod"
                connect_string = "prod:1521/svc"
                "#,
            )
            .expect("base config");
            let mut after = before.clone();
            mutate_before(&mut before.profiles[0]);
            mutate_after(&mut after.profiles[0]);

            let plan = ConfigReloadPlan::between(&before, &after);
            let decision = reload_decision(&plan, "prod");
            assert_eq!(
                decision.action,
                ReloadProfileAction::Drain,
                "{field} must retire the old connection generation"
            );
            assert_eq!(
                decision.reason,
                ReloadProfileReason::IncompatibleChange,
                "{field} must not be classified as cosmetic metadata"
            );
        }
    }

    #[test]
    fn safe_config_reload_drains_profile_exposure_or_ceiling_changes() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"
            max_level = "READ_ONLY"
            mcp_exposed = true
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"
            max_level = "READ_WRITE"
            mcp_exposed = false
            "#,
        )
        .expect("after config");

        let plan = ConfigReloadPlan::between(&before, &after);

        assert_eq!(
            reload_decision(&plan, "agent_ro").action,
            ReloadProfileAction::Drain
        );
        assert_eq!(
            reload_decision(&plan, "agent_ro").next_mcp_exposed,
            Some(false)
        );
        assert!(reload_decision(&plan, "agent_ro").mcp_exposure_changed);
        assert_eq!(plan.draining_profiles(), vec!["agent_ro".to_owned()]);
        assert!(!plan.hot_reloadable);
        assert_eq!(
            plan.restart_required,
            vec!["profile writable authority or exposure expanded"]
        );
    }

    #[test]
    fn writable_authority_expansion_requires_restart_before_live_admission() {
        let assert_restart = |before: &str, after: &str| {
            let before = OracleMcpConfig::from_toml_str(before).expect("before config");
            let after = OracleMcpConfig::from_toml_str(after).expect("after config");
            let plan = ConfigReloadPlan::between(&before, &after);
            assert!(!plan.hot_reloadable, "authority expansion must restart");
            assert_eq!(
                plan.restart_required,
                vec!["profile writable authority or exposure expanded"]
            );
        };

        // A startup-hidden writable profile did not contribute to MCP-reachable
        // audit/write-intent provisioning. Exposing it cannot be hot-applied.
        assert_restart(
            r#"
                [[profiles]]
                name = "prod"
                connect_string = "prod:1521/svc"
                max_level = "ADMIN"
                mcp_exposed = false
            "#,
            r#"
                [[profiles]]
                name = "prod"
                connect_string = "prod:1521/svc"
                max_level = "ADMIN"
                mcp_exposed = true
            "#,
        );

        // Hidden profiles can still be the operator-selected active profile,
        // so raising their ceiling also requires startup prerequisite rebuild.
        assert_restart(
            r#"
                [[profiles]]
                name = "operator_only"
                connect_string = "prod:1521/svc"
                max_level = "READ_ONLY"
                mcp_exposed = false
            "#,
            r#"
                [[profiles]]
                name = "operator_only"
                connect_string = "prod:1521/svc"
                max_level = "ADMIN"
                mcp_exposed = false
            "#,
        );

        // A newly added writable MCP profile likewise exceeds a read-only
        // startup process's audit and durable-intent wiring.
        assert_restart(
            "",
            r#"
                [[profiles]]
                name = "new_writer"
                connect_string = "prod:1521/svc"
                max_level = "READ_WRITE"
                mcp_exposed = true
            "#,
        );
    }

    #[test]
    fn writable_profile_replacement_stays_hot_when_authority_is_already_provisioned() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
                [[profiles]]
                name = "prod"
                connect_string = "old:1521/svc"
                max_level = "ADMIN"
                mcp_exposed = true
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
                [[profiles]]
                name = "prod"
                connect_string = "new:1521/svc"
                max_level = "ADMIN"
                mcp_exposed = true
            "#,
        )
        .expect("after config");

        let plan = ConfigReloadPlan::between(&before, &after);
        assert!(plan.hot_reloadable);
        assert!(plan.restart_required.is_empty());
        assert_eq!(
            reload_decision(&plan, "prod").action,
            ReloadProfileAction::Drain
        );
    }

    #[test]
    fn safe_config_reload_rejects_top_level_hot_mutations() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "dev"
            connect_string = "dev:1521/svc"
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
            default_profile = "dev"

            [http]
            stateful_per_profile_cap = 4

            [[profiles]]
            name = "dev"
            connect_string = "dev:1521/svc"
            "#,
        )
        .expect("after config");

        let plan = ConfigReloadPlan::between(&before, &after);

        assert!(!plan.hot_reloadable);
        assert_eq!(
            plan.restart_required,
            vec!["http transport config changed", "default_profile changed"]
        );
        assert!(plan.draining_profiles().is_empty());
    }
}
