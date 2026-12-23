//! Configuration, strict path normalization, URI formatting/parsing, and secret redaction for SMB.

use std::fmt;
use std::time::Duration;

use ads_connector_common::uri::{sanitize_connection_string, sanitize_uri};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

/// Default SMB TCP port.
pub const DEFAULT_SMB_PORT: u16 = 445;
/// Default connect timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default I/O timeout in seconds.
pub const DEFAULT_IO_TIMEOUT_SECS: u64 = 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSmbConfig {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    share: String,
    #[serde(default)]
    base_path: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    domain: String,
    #[serde(default = "default_require_signing")]
    require_signing: bool,
    #[serde(default)]
    require_encryption: bool,
    #[serde(default)]
    include_globs: Vec<String>,
    #[serde(default)]
    exclude_globs: Vec<String>,
    #[serde(default)]
    max_file_size_bytes: u64,
    #[serde(default = "default_connect_timeout_secs")]
    connect_timeout_secs: u64,
    #[serde(default = "default_io_timeout_secs")]
    io_timeout_secs: u64,
}

const fn default_port() -> u16 {
    DEFAULT_SMB_PORT
}

const fn default_require_signing() -> bool {
    true
}

const fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

const fn default_io_timeout_secs() -> u64 {
    DEFAULT_IO_TIMEOUT_SECS
}

/// Validated runtime configuration for the SMB2/SMB3 connector plugin.
#[derive(Clone)]
pub struct SmbConfig {
    /// SMB server hostname or IP address.
    pub host: String,
    /// SMB TCP port (default `445`).
    pub port: u16,
    /// SMB share name.
    pub share: String,
    /// Optional normalized relative subdirectory under the share (canonical `/` separators).
    pub base_path: String,
    /// Optional authentication username.
    pub username: String,
    /// Optional authentication password wrapped in [`Zeroizing`].
    pub password: Zeroizing<String>,
    /// Optional Windows/AD domain or workgroup.
    pub domain: String,
    /// Require SMB2/SMB3 message signing.
    pub require_signing: bool,
    /// Require SMB3 transport encryption.
    pub require_encryption: bool,
    /// Optional include glob patterns.
    pub include_globs: Vec<String>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Vec<String>,
    /// Maximum file size in bytes (`0` = unlimited).
    pub max_file_size_bytes: u64,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Per-operation I/O timeout.
    pub io_timeout: Duration,
}

impl fmt::Debug for SmbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("share", &self.share)
            .field("base_path", &self.base_path)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("require_signing", &self.require_signing)
            .field("require_encryption", &self.require_encryption)
            .field("include_globs", &self.include_globs)
            .field("exclude_globs", &self.exclude_globs)
            .field("max_file_size_bytes", &self.max_file_size_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl SmbConfig {
    /// Parses and validates SMB connector configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawSmbConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid smb connector config: {err}"))
        })?;

        let host = raw.host.trim().to_owned();
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@'))
        {
            return Err(SdkError::invalid_argument(
                "SMB host must be a non-empty hostname or IP without slashes, '@', or whitespace",
            ));
        }

        if raw.port == 0 {
            return Err(SdkError::invalid_argument("SMB port must be in 1..=65535"));
        }

        let share = raw.share.trim().to_owned();
        if share.is_empty()
            || share == "."
            || share == ".."
            || share
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '\0'))
        {
            return Err(SdkError::invalid_argument(
                "SMB share name must be non-empty and contain no slashes, colons, or control characters",
            ));
        }

        let base_path = if raw.base_path.trim().is_empty() {
            String::new()
        } else {
            normalize_share_rel_path(raw.base_path.trim())?
        };

        if raw.connect_timeout_secs == 0 || raw.connect_timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "connect_timeout_secs must be in 1..=3600",
            ));
        }
        if raw.io_timeout_secs == 0 || raw.io_timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "io_timeout_secs must be in 1..=3600",
            ));
        }

        Ok(Self {
            host,
            port: raw.port,
            share,
            base_path,
            username: raw.username,
            password: Zeroizing::new(raw.password),
            domain: raw.domain,
            require_signing: raw.require_signing,
            require_encryption: raw.require_encryption,
            include_globs: raw.include_globs,
            exclude_globs: raw.exclude_globs,
            max_file_size_bytes: raw.max_file_size_bytes,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            io_timeout: Duration::from_secs(raw.io_timeout_secs),
        })
    }

    /// Formats the SMB username including optional `DOMAIN\user` prefix.
    #[must_use]
    pub fn formatted_username(&self) -> String {
        let user = self.username.trim();
        let dom = self.domain.trim();
        if dom.is_empty() || user.is_empty() || user.contains('\\') || user.contains('@') {
            user.to_owned()
        } else {
            format!("{dom}\\{user}")
        }
    }

    /// Returns `true` iff `rel_path` is equal to or nested inside `self.base_path`.
    #[must_use]
    pub fn is_within_base_path(&self, rel_path: &str) -> bool {
        if self.base_path.is_empty() {
            return true;
        }
        rel_path == self.base_path
            || rel_path
                .strip_prefix(self.base_path.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Formats a canonical, credential-free `smb://host[:port]/share/<rel_path>` URI.
    #[must_use]
    pub fn format_object_uri(&self, rel_path: &str) -> String {
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let port_part = if self.port == DEFAULT_SMB_PORT {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        let encoded_share = percent_encode_segment(&self.share);
        let trimmed = rel_path.trim_matches('/');
        let raw = if trimmed.is_empty() {
            format!("smb://{host_part}{port_part}/{encoded_share}")
        } else {
            let encoded_rel = percent_encode_path(trimmed);
            format!("smb://{host_part}{port_part}/{encoded_share}/{encoded_rel}")
        };
        sanitize_uri(&raw).into_owned()
    }

    /// Parses an `smb://host[:port]/share/<rel_path>` URI into a normalized share-relative key.
    pub fn resolve_uri_to_key(&self, uri: &str) -> SdkResult<String> {
        let parsed = Url::parse(uri).map_err(|err| {
            SdkError::invalid_argument(self.sanitize_error(&format!("invalid SMB URI: {err}")))
        })?;
        if !parsed.scheme().eq_ignore_ascii_case("smb") {
            return Err(SdkError::invalid_argument(format!(
                "unsupported URI scheme '{}' for smb connector",
                parsed.scheme()
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SdkError::invalid_argument(
                "SMB URI must not contain embedded credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(SdkError::invalid_argument(
                "SMB URI must not contain query parameters or fragments",
            ));
        }

        let uri_host = parsed
            .host_str()
            .ok_or_else(|| SdkError::invalid_argument("SMB URI must contain a host"))?;
        let uri_host_norm = uri_host.trim_start_matches('[').trim_end_matches(']');
        let cfg_host_norm = self.host.trim_start_matches('[').trim_end_matches(']');
        if !uri_host_norm.eq_ignore_ascii_case(cfg_host_norm) {
            return Err(SdkError::invalid_argument(
                "SMB URI host does not match configured host",
            ));
        }
        let uri_port = parsed.port().unwrap_or(DEFAULT_SMB_PORT);
        if uri_port != self.port {
            return Err(SdkError::invalid_argument(
                "SMB URI port does not match configured port",
            ));
        }

        let decoded_path = percent_decode_path(parsed.path())?;
        let trimmed = decoded_path.trim_start_matches('/');
        let (uri_share, rel_raw) = trimmed.split_once('/').ok_or_else(|| {
            SdkError::invalid_argument("SMB URI must include /<share>/<rel_path>")
        })?;
        if !uri_share.eq_ignore_ascii_case(&self.share) {
            return Err(SdkError::invalid_argument(
                "SMB URI share does not match configured share",
            ));
        }

        let rel = normalize_share_rel_path(rel_raw)?;
        if rel.is_empty() {
            return Err(SdkError::invalid_argument(
                "SMB URI must reference a file path inside the share",
            ));
        }
        if !self.is_within_base_path(&rel) {
            return Err(SdkError::permission_denied(
                "SMB URI path is outside configured base_path",
            ));
        }
        Ok(rel)
    }

    /// Redacts configured secrets from error messages.
    #[must_use]
    pub fn sanitize_error(&self, message: &str) -> String {
        let mut sanitized = sanitize_connection_string(message).into_owned();
        if !self.password.is_empty() {
            sanitized = sanitized.replace(self.password.as_str(), "[REDACTED]");
        }
        sanitized
    }
}

/// Normalizes a share-relative SMB path into canonical `/`-separated form.
///
/// Strictly rejects:
/// - NUL (`\0`) and any control characters
/// - alternate data streams / drive prefixes containing `:`
/// - absolute paths or leading `\` or `/`
/// - path traversal segments (`..`)
pub fn normalize_share_rel_path(raw: &str) -> SdkResult<String> {
    if raw.contains('\0') {
        return Err(SdkError::invalid_argument(
            "SMB path must not contain NUL bytes",
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(SdkError::invalid_argument(
            "SMB path must not contain control characters",
        ));
    }
    if raw.contains(':') {
        return Err(SdkError::invalid_argument(
            "SMB path must not contain ':' (alternate data streams and drive prefixes are forbidden)",
        ));
    }
    if raw.starts_with('\\') || raw.starts_with('/') {
        return Err(SdkError::invalid_argument(
            "SMB path must be share-relative (leading '/' or '\\' is forbidden)",
        ));
    }

    let mut parts = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(SdkError::invalid_argument(
                "SMB path must not contain '..' traversal segments",
            ));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Converts a canonical `/`-separated share-relative path into an SMB `\`-separated path.
#[must_use]
pub fn to_smb_wire_path(canonical_rel: &str) -> String {
    canonical_rel.replace('/', "\\")
}

fn percent_encode_path(path: &str) -> String {
    path.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0F));
        }
    }
    out
}

const fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn percent_decode_path(raw: &str) -> SdkResult<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(SdkError::invalid_argument(
                    "invalid percent-encoding in SMB URI path",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| SdkError::invalid_argument("invalid percent-encoding"))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| SdkError::invalid_argument("invalid percent-encoding"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| SdkError::invalid_argument("SMB URI path is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_share_rel_path_accepts_valid_and_rejects_traversal_ads_nul_absolute() {
        assert_eq!(
            normalize_share_rel_path("finance/2026/report.xlsx").expect("valid"),
            "finance/2026/report.xlsx"
        );
        assert_eq!(
            normalize_share_rel_path(r"finance\2026\report.xlsx").expect("backslash"),
            "finance/2026/report.xlsx"
        );
        assert_eq!(normalize_share_rel_path("a/./b/").expect("dot"), "a/b");
        assert_eq!(normalize_share_rel_path("").expect("empty"), "");

        // Traversal
        assert!(normalize_share_rel_path("../etc/passwd").is_err());
        assert!(normalize_share_rel_path("a/../../b").is_err());
        assert!(normalize_share_rel_path(r"a\..\b").is_err());

        // Absolute / leading slash or backslash
        assert!(normalize_share_rel_path(r"\windows\system32").is_err());
        assert!(normalize_share_rel_path("/etc/shadow").is_err());
        assert!(normalize_share_rel_path(r"\\server\share\file.txt").is_err());

        // Alternate Data Streams & drive letters
        assert!(normalize_share_rel_path("secret.txt:Zone.Identifier").is_err());
        assert!(normalize_share_rel_path("dir/file.txt:$DATA").is_err());
        assert!(normalize_share_rel_path(r"C:\Users\admin\file.txt").is_err());

        // NUL and control chars
        assert!(normalize_share_rel_path("file\0.txt").is_err());
        assert!(normalize_share_rel_path("file\nname.txt").is_err());
    }

    #[test]
    fn config_redacts_password_and_round_trips_smb_uri() {
        let cfg = SmbConfig::from_json(
            br#"{
                "host": "files.corp.local",
                "port": 445,
                "share": "finance",
                "base_path": "q4/reports",
                "username": "scanner",
                "password": "smb-top-secret-password",
                "domain": "CORP"
            }"#,
        )
        .expect("cfg");

        assert!(cfg.require_signing);
        assert!(!cfg.require_encryption);
        assert_eq!(cfg.formatted_username(), r"CORP\scanner");

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("smb-top-secret-password"));
        assert!(dbg.contains("[REDACTED]"));

        let sanitized = cfg.sanitize_error("auth error with smb-top-secret-password");
        assert!(!sanitized.contains("smb-top-secret-password"));

        let uri = cfg.format_object_uri("q4/reports/my file.csv");
        assert_eq!(
            uri,
            "smb://files.corp.local/finance/q4/reports/my%20file.csv"
        );
        assert!(!uri.contains("smb-top-secret-password"));
        assert!(!uri.contains("scanner"));

        let resolved = cfg.resolve_uri_to_key(&uri).expect("resolve");
        assert_eq!(resolved, "q4/reports/my file.csv");

        // Rejects mismatched host/port/share, embedded creds, query, traversal
        assert!(
            cfg.resolve_uri_to_key("smb://other.local/finance/a.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("smb://files.corp.local:4445/finance/a.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("smb://files.corp.local/other/a.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("smb://user:pass@files.corp.local/finance/a.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("smb://files.corp.local/finance/a.txt?x=1")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("smb://files.corp.local/finance/..%2Fsecret.txt")
                .is_err()
        );
    }

    #[test]
    fn non_default_port_is_included_in_uri() {
        let cfg = SmbConfig::from_json(
            br#"{
                "host": "127.0.0.1",
                "port": 4445,
                "share": "data"
            }"#,
        )
        .expect("cfg");
        let uri = cfg.format_object_uri("sub/doc.txt");
        assert_eq!(uri, "smb://127.0.0.1:4445/data/sub/doc.txt");
        assert_eq!(
            cfg.resolve_uri_to_key(&uri).expect("resolve"),
            "sub/doc.txt"
        );
    }
}
