//! Core cookie model, key, eviction priority, builder, and `Set-Cookie` formatting.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use crate::error::CookieError;
use crate::matcher::{normalize_domain, normalize_host, validate_cookie_prefix};
use crate::parse::{validate_cookie_name, validate_cookie_value};
use crate::policy::ParseMode;
use crate::samesite::SameSite;
use crate::timestamp::Timestamp;

/// Eviction priority hint (`Priority=Low | Medium | High`).
///
/// Ordering is `Low < Medium < High`, so lower-priority cookies are evicted first
/// when jar capacity limits are reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CookiePriority {
    /// Evicted before `Medium` and `High` cookies.
    Low,
    /// Default priority when the `Priority` attribute is omitted.
    #[default]
    Medium,
    /// Retained longest under storage pressure.
    High,
}

impl CookiePriority {
    /// Canonical attribute string (`"Low"`, `"Medium"`, or `"High"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

impl fmt::Display for CookiePriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CookiePriority {
    type Err = CookieError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("low") {
            Ok(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Ok(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Ok(Self::High)
        } else {
            Err(CookieError::BadValue)
        }
    }
}

/// Map key uniquely identifying a cookie by `(name, domain, path, partition_key)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CookieKey {
    /// Cookie name.
    pub name: String,
    /// Normalized lowercase domain (without leading dot).
    pub domain: String,
    /// Cookie path (always starts with `/`).
    pub path: String,
    /// Optional CHIPS top-level partition key (`None` for unpartitioned cookies).
    #[cfg_attr(feature = "serde", serde(default))]
    pub partition_key: Option<String>,
}

impl CookieKey {
    /// Create a key for an unpartitioned cookie.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        domain: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            domain: domain.into(),
            path: path.into(),
            partition_key: None,
        }
    }

    /// Create a key for a CHIPS partitioned cookie.
    #[must_use]
    pub fn partitioned(
        name: impl Into<String>,
        domain: impl Into<String>,
        path: impl Into<String>,
        partition_key: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            domain: domain.into(),
            path: path.into(),
            partition_key: Some(partition_key.into()),
        }
    }
}

/// A stored HTTP cookie with its normalized domain, path, attributes, and timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Cookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value.
    pub value: String,
    /// Normalized lowercase domain (without leading dot).
    pub domain: String,
    /// `true` if scoped strictly to `domain`; `false` if subdomains also match.
    pub host_only: bool,
    /// Cookie path scope.
    pub path: String,
    /// Expiration timestamp, or `None` for a session cookie.
    pub expires: Option<Timestamp>,
    /// `true` if the cookie may only be transmitted over HTTPS.
    pub secure: bool,
    /// `true` if the cookie should be hidden from non-HTTP APIs (such as JavaScript).
    pub http_only: bool,
    /// Explicit `SameSite` attribute, if present.
    pub same_site: Option<SameSite>,
    /// `true` if this cookie uses CHIPS partitioned state (`Partitioned`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub partitioned: bool,
    /// Top-level site partition key for `Partitioned` cookies.
    #[cfg_attr(feature = "serde", serde(default))]
    pub partition_key: Option<String>,
    /// Eviction priority hint.
    #[cfg_attr(feature = "serde", serde(default))]
    pub priority: CookiePriority,
    /// Creation timestamp (preserved across updates per RFC 6265 §5.3).
    pub created_at: Timestamp,
    /// Most recent creation, update, or access timestamp (used for LRU eviction).
    pub last_access_at: Timestamp,
}

impl Cookie {
    /// Start building a new [`Cookie`] with a fluent [`CookieBuilder`].
    #[must_use]
    pub fn builder(name: impl Into<String>, value: impl Into<String>) -> CookieBuilder {
        CookieBuilder::new(name, value)
    }

    /// Return the unique [`CookieKey`] identifying this cookie inside a jar.
    #[must_use]
    pub fn key(&self) -> CookieKey {
        CookieKey {
            name: self.name.clone(),
            domain: self.domain.clone(),
            path: self.path.clone(),
            partition_key: self.partition_key.clone(),
        }
    }

    /// Returns `true` if this cookie has an expiry timestamp at or before `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expires.is_some_and(|e| e <= now)
    }

    /// Returns `true` if this cookie has an explicit expiration timestamp.
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        self.expires.is_some()
    }

    /// Returns `true` if this cookie is a session cookie (no expiration timestamp).
    #[must_use]
    pub const fn is_session(&self) -> bool {
        self.expires.is_none()
    }

    /// Total byte length of `name` + `value` (used for RFC 6265 §6.1 size checks).
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.name.len() + self.value.len()
    }

    /// Format as a `Cookie` request-header pair (`"name=value"`).
    #[must_use]
    pub fn to_cookie_pair(&self) -> String {
        format!("{}={}", self.name, self.value)
    }

    /// Serialize this cookie into a valid `Set-Cookie` header value.
    #[must_use]
    pub fn to_set_cookie_header(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.value)?;
        if !self.host_only {
            write!(f, "; Domain={}", self.domain)?;
        }
        if !self.path.is_empty() {
            write!(f, "; Path={}", self.path)?;
        }
        if let Some(exp) = self.expires
            && let Some(date) = exp.to_http_date()
        {
            write!(f, "; Expires={date}")?;
        }
        if self.secure {
            f.write_str("; Secure")?;
        }
        if self.http_only {
            f.write_str("; HttpOnly")?;
        }
        if let Some(ss) = self.same_site {
            write!(f, "; SameSite={ss}")?;
        }
        if self.partitioned {
            f.write_str("; Partitioned")?;
        }
        if self.priority != CookiePriority::Medium {
            write!(f, "; Priority={}", self.priority)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) enum DomainSpec {
    Unset,
    HostOnly(String),
    Domain(String),
}

/// Fluent builder for constructing validated [`Cookie`] values.
#[derive(Debug, Clone)]
pub struct CookieBuilder {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) domain: DomainSpec,
    pub(crate) path: Option<String>,
    pub(crate) expires: Option<Timestamp>,
    pub(crate) max_age_secs: Option<i64>,
    pub(crate) secure: bool,
    pub(crate) http_only: bool,
    pub(crate) same_site: Option<SameSite>,
    pub(crate) partitioned: bool,
    pub(crate) partition_key: Option<String>,
    pub(crate) priority: CookiePriority,
    pub(crate) created_at: Option<Timestamp>,
    pub(crate) last_access_at: Option<Timestamp>,
}

impl CookieBuilder {
    /// Create a new builder with the given cookie `name` and `value`.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            domain: DomainSpec::Unset,
            path: None,
            expires: None,
            max_age_secs: None,
            secure: false,
            http_only: false,
            same_site: None,
            partitioned: false,
            partition_key: None,
            priority: CookiePriority::Medium,
            created_at: None,
            last_access_at: None,
        }
    }

    /// Set a domain-wide cookie (matches subdomains; sets `host_only = false`).
    #[must_use]
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = DomainSpec::Domain(domain.into());
        self
    }

    /// Set a host-only cookie (matches only this exact host; sets `host_only = true`).
    #[must_use]
    pub fn host_only(mut self, host: impl Into<String>) -> Self {
        self.domain = DomainSpec::HostOnly(host.into());
        self
    }

    /// Set an explicit cookie `Path`.
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Set an explicit expiration [`Timestamp`].
    #[must_use]
    pub fn expires(mut self, expires: Timestamp) -> Self {
        self.expires = Some(expires);
        self
    }

    /// Set a relative `Max-Age` in seconds (takes precedence over `expires`).
    #[must_use]
    pub fn max_age_secs(mut self, secs: i64) -> Self {
        self.max_age_secs = Some(secs);
        self
    }

    /// Set a relative `Max-Age` using a [`Duration`] (takes precedence over `expires`).
    #[must_use]
    pub fn max_age(mut self, duration: Duration) -> Self {
        let secs = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
        self.max_age_secs = Some(secs);
        self
    }

    /// Set the `Secure` attribute.
    #[must_use]
    pub fn secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// Set the `HttpOnly` attribute.
    #[must_use]
    pub fn http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }

    /// Set the `SameSite` attribute.
    #[must_use]
    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = Some(same_site);
        self
    }

    /// Set the CHIPS `Partitioned` attribute.
    #[must_use]
    pub fn partitioned(mut self, partitioned: bool) -> Self {
        self.partitioned = partitioned;
        self
    }

    /// Set the CHIPS top-level site partition key (also sets `partitioned = true`).
    #[must_use]
    pub fn partition_key(mut self, key: impl Into<String>) -> Self {
        self.partitioned = true;
        self.partition_key = Some(key.into());
        self
    }

    /// Set the eviction [`CookiePriority`].
    #[must_use]
    pub fn priority(mut self, priority: CookiePriority) -> Self {
        self.priority = priority;
        self
    }

    /// Override the cookie creation timestamp.
    #[must_use]
    pub fn created_at(mut self, ts: Timestamp) -> Self {
        self.created_at = Some(ts);
        self
    }

    /// Override the cookie last-access timestamp.
    #[must_use]
    pub fn last_access_at(mut self, ts: Timestamp) -> Self {
        self.last_access_at = Some(ts);
        self
    }

    /// Build and validate a standalone [`Cookie`] using [`Timestamp::now`].
    ///
    /// Requires either [`CookieBuilder::domain`] or [`CookieBuilder::host_only`] to be set.
    /// Defaults `path` to `"/"` if unset.
    pub fn build(self) -> Result<Cookie, CookieError> {
        self.build_at(Timestamp::now())
    }

    /// Build and validate a standalone [`Cookie`] at the supplied timestamp `now`.
    ///
    /// Requires either [`CookieBuilder::domain`] or [`CookieBuilder::host_only`] to be set.
    /// Defaults `path` to `"/"` if unset.
    pub fn build_at(self, now: Timestamp) -> Result<Cookie, CookieError> {
        validate_cookie_name(&self.name)?;
        validate_cookie_value(&self.value, ParseMode::Lenient)?;

        let (domain, host_only) = match self.domain {
            DomainSpec::Unset => return Err(CookieError::BadHost),
            DomainSpec::HostOnly(h) => (normalize_host(&h)?, true),
            DomainSpec::Domain(d) => (normalize_domain(&d)?, false),
        };

        let path = match self.path {
            Some(p) if p.starts_with('/') => p,
            _ => "/".to_string(),
        };

        validate_cookie_prefix(&self.name, self.secure, self.secure, !host_only, &path)?;

        if self.same_site == Some(SameSite::None) && !self.secure {
            return Err(CookieError::SameSiteNoneRequiresSecure);
        }
        if self.partitioned && !self.secure {
            return Err(CookieError::PartitionedRequiresSecure);
        }

        let expires = if let Some(max_age) = self.max_age_secs {
            if max_age <= 0 {
                Some(Timestamp::MIN)
            } else {
                Some(now.saturating_add_secs(max_age))
            }
        } else {
            self.expires
        };

        let partition_key = if self.partitioned {
            Some(self.partition_key.unwrap_or_else(|| {
                let scheme = if self.secure { "https" } else { "http" };
                format!("{scheme}://{domain}")
            }))
        } else {
            None
        };

        let created_at = self.created_at.unwrap_or(now);
        let last_access_at = self.last_access_at.unwrap_or(created_at);

        Ok(Cookie {
            name: self.name,
            value: self.value,
            domain,
            host_only,
            path,
            expires,
            secure: self.secure,
            http_only: self.http_only,
            same_site: self.same_site,
            partitioned: self.partitioned,
            partition_key,
            priority: self.priority,
            created_at,
            last_access_at,
        })
    }
}
