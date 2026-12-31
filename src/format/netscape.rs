//! Netscape / Mozilla HTTP Cookie File (`cookies.txt`) reader and writer.
//!
//! Compatible with the 7-column tab-separated format used by `curl`, `wget`,
//! `yt-dlp`, and major browsers, including the `#HttpOnly_` domain prefix convention.

use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use crate::cookie::{Cookie, CookiePriority};
use crate::error::CookieError;
use crate::jar::{CookieJar, StoreOutcome};
use crate::matcher::{normalize_domain, normalize_host};
use crate::timestamp::Timestamp;

const HTTP_ONLY_PREFIX: &str = "#HttpOnly_";

/// Errors returned while reading a Netscape `cookies.txt` stream or file.
#[derive(Debug)]
pub enum NetscapeError {
    /// Underlying I/O error while reading from the stream or file.
    Io(io::Error),
    /// A line did not conform to the 7-column Netscape `cookies.txt` format.
    InvalidFormat {
        /// 1-based line number where the syntax error occurred.
        line: usize,
        /// Human-readable description of the problem.
        message: &'static str,
    },
    /// A parsed cookie failed jar validation.
    Cookie {
        /// 1-based line number of the rejected cookie.
        line: usize,
        /// Validation error returned by the jar.
        source: CookieError,
    },
}

impl fmt::Display for NetscapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error reading Netscape cookies: {err}"),
            Self::InvalidFormat { line, message } => {
                write!(f, "invalid Netscape cookie format at line {line}: {message}")
            }
            Self::Cookie { line, source } => {
                write!(f, "invalid cookie at line {line}: {source}")
            }
        }
    }
}

impl Error for NetscapeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Cookie { source, .. } => Some(source),
            Self::InvalidFormat { .. } => None,
        }
    }
}

impl From<io::Error> for NetscapeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Options controlling which cookies are emitted by [`write_netscape`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetscapeExportOptions {
    /// Reference timestamp used to filter expired cookies.
    pub now: Timestamp,
    /// When `true`, session cookies (without `Expires`) are exported with expiry `0`.
    pub include_session_cookies: bool,
    /// When `true`, cookies already expired at `now` are also exported.
    pub include_expired: bool,
}

impl Default for NetscapeExportOptions {
    fn default() -> Self {
        Self::new(Timestamp::now())
    }
}

impl NetscapeExportOptions {
    /// Create export options at `now` (persistent, non-expired cookies only).
    #[must_use]
    pub const fn new(now: Timestamp) -> Self {
        Self {
            now,
            include_session_cookies: false,
            include_expired: false,
        }
    }

    /// Include or exclude session cookies (written with expiry `0`).
    #[must_use]
    pub const fn with_session_cookies(mut self, include: bool) -> Self {
        self.include_session_cookies = include;
        self
    }

    /// Include or exclude cookies expired at `now`.
    #[must_use]
    pub const fn with_expired(mut self, include: bool) -> Self {
        self.include_expired = include;
        self
    }
}

/// Parse a Netscape `cookies.txt` stream and insert non-expired cookies into `jar`.
///
/// Returns the number of cookies stored or updated (expired entries are skipped/deleted).
pub fn read_netscape<R: BufRead>(
    reader: R,
    jar: &mut CookieJar,
    now: Timestamp,
) -> Result<usize, NetscapeError> {
    let mut loaded = 0usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res?;
        let trimmed = line.trim_end_matches(['\r', '\n']);

        if trimmed.trim().is_empty() {
            continue;
        }

        let (http_only, body) = if let Some(rest) = strip_http_only_prefix(trimmed) {
            (true, rest)
        } else if trimmed.starts_with('#') {
            continue;
        } else {
            (false, trimmed)
        };

        let mut cols = body.split('\t');
        let raw_domain = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing domain column",
        })?;
        let raw_include_subdomains = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing include_subdomains column",
        })?;
        let raw_path = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing path column",
        })?;
        let raw_secure = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing secure column",
        })?;
        let raw_expires = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing expires column",
        })?;
        let name = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing name column",
        })?;
        let value = cols.next().ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "missing value column",
        })?;
        if cols.next().is_some() {
            return Err(NetscapeError::InvalidFormat {
                line: line_no,
                message: "expected exactly 7 tab-separated columns",
            });
        }

        let include_subdomains = parse_netscape_bool(raw_include_subdomains).ok_or(
            NetscapeError::InvalidFormat {
                line: line_no,
                message: "include_subdomains must be TRUE or FALSE",
            },
        )?;
        let secure = parse_netscape_bool(raw_secure).ok_or(NetscapeError::InvalidFormat {
            line: line_no,
            message: "secure flag must be TRUE or FALSE",
        })?;
        let expires_secs = raw_expires
            .trim()
            .parse::<i64>()
            .map_err(|_| NetscapeError::InvalidFormat {
                line: line_no,
                message: "expires must be an integer Unix timestamp",
            })?;

        let host_only = !include_subdomains;
        let domain = if host_only {
            normalize_host(raw_domain)
        } else {
            normalize_domain(raw_domain)
        }
        .map_err(|source| NetscapeError::Cookie {
            line: line_no,
            source,
        })?;

        let path = if raw_path.starts_with('/') {
            raw_path.to_string()
        } else {
            "/".to_string()
        };

        let expires = if expires_secs == 0 {
            None
        } else {
            Some(Timestamp::from_unix_secs(expires_secs))
        };

        let cookie = Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            host_only,
            path,
            expires,
            secure,
            http_only,
            same_site: None,
            partitioned: false,
            partition_key: None,
            priority: CookiePriority::Medium,
            created_at: now,
            last_access_at: now,
        };

        match jar.insert(cookie, now) {
            Ok(StoreOutcome::Stored | StoreOutcome::Updated) => loaded += 1,
            Ok(StoreOutcome::Deleted) => {}
            Err(source) => {
                return Err(NetscapeError::Cookie {
                    line: line_no,
                    source,
                });
            }
        }
    }

    Ok(loaded)
}

/// Write cookies from `jar` in Netscape `cookies.txt` format in deterministic order.
///
/// Returns the number of cookies written.
pub fn write_netscape<W: Write>(
    mut writer: W,
    jar: &CookieJar,
    options: NetscapeExportOptions,
) -> io::Result<usize> {
    writeln!(writer, "# Netscape HTTP Cookie File")?;
    writeln!(writer, "# https://curl.se/docs/http-cookies.html")?;
    writeln!(writer, "# This file was generated by cookiejar.")?;
    writeln!(writer)?;

    let mut cookies: Vec<&Cookie> = jar
        .iter()
        .filter(|c| {
            if c.is_session() && !options.include_session_cookies {
                return false;
            }
            if c.is_expired_at(options.now) && !options.include_expired {
                return false;
            }
            // Guarantee well-formed tab-separated output.
            !contains_netscape_forbidden(&c.domain)
                && !contains_netscape_forbidden(&c.path)
                && !contains_netscape_forbidden(&c.name)
                && !contains_netscape_forbidden(&c.value)
        })
        .collect();

    cookies.sort_by(|a, b| {
        a.domain
            .cmp(&b.domain)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.partition_key.cmp(&b.partition_key))
    });

    for c in &cookies {
        let prefix = if c.http_only { HTTP_ONLY_PREFIX } else { "" };
        let leading_dot = if c.host_only { "" } else { "." };
        let include_subdomains = if c.host_only { "FALSE" } else { "TRUE" };
        let secure = if c.secure { "TRUE" } else { "FALSE" };
        let expires = c.expires.map_or(0, Timestamp::as_unix_secs);
        writeln!(
            writer,
            "{prefix}{leading_dot}{domain}\t{include_subdomains}\t{path}\t{secure}\t{expires}\t{name}\t{value}",
            domain = c.domain,
            path = c.path,
            name = c.name,
            value = c.value,
        )?;
    }

    Ok(cookies.len())
}

impl CookieJar {
    /// Load cookies from a Netscape `cookies.txt` [`BufRead`] stream at `now`.
    pub fn load_netscape<R: BufRead>(
        &mut self,
        reader: R,
        now: Timestamp,
    ) -> Result<usize, NetscapeError> {
        read_netscape(reader, self, now)
    }

    /// Save cookies to a Netscape `cookies.txt` [`Write`] stream.
    pub fn save_netscape<W: Write>(
        &self,
        writer: W,
        options: NetscapeExportOptions,
    ) -> io::Result<usize> {
        write_netscape(writer, self, options)
    }

    /// Load cookies from a Netscape `cookies.txt` file on disk at `now`.
    pub fn load_netscape_file(
        &mut self,
        path: impl AsRef<Path>,
        now: Timestamp,
    ) -> Result<usize, NetscapeError> {
        let file = File::open(path)?;
        self.load_netscape(BufReader::new(file), now)
    }

    /// Save cookies to a Netscape `cookies.txt` file on disk.
    pub fn save_netscape_file(
        &self,
        path: impl AsRef<Path>,
        options: NetscapeExportOptions,
    ) -> io::Result<usize> {
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        let written = self.save_netscape(&mut writer, options)?;
        writer.flush()?;
        Ok(written)
    }
}

fn strip_http_only_prefix(line: &str) -> Option<&str> {
    let prefix = line.get(..HTTP_ONLY_PREFIX.len())?;
    if prefix.eq_ignore_ascii_case(HTTP_ONLY_PREFIX) {
        Some(&line[HTTP_ONLY_PREFIX.len()..])
    } else {
        None
    }
}

fn parse_netscape_bool(s: &str) -> Option<bool> {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn contains_netscape_forbidden(s: &str) -> bool {
    s.bytes().any(|b| b == b'\t' || b == b'\r' || b == b'\n')
}
