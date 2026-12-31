//! Cookie ingestion from `Set-Cookie` headers, header iterators, URLs, and builders.

use crate::cookie::{Cookie, CookieBuilder, CookieKey, CookiePriority, DomainSpec};
use crate::error::CookieError;
use crate::jar::CookieJar;
use crate::matcher::{
    default_path, domain_matches, is_ip_address, normalize_domain, normalize_host,
    validate_cookie_prefix,
};
use crate::parse::{parse_set_cookie, validate_cookie_name, validate_cookie_value};
use crate::request::Origin;
use crate::samesite::SameSite;
use crate::timestamp::Timestamp;

/// Result of storing a single cookie into a [`CookieJar`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoreOutcome {
    /// A new cookie entry was added to the jar.
    Stored,
    /// An existing cookie with the same key was updated (preserving its `created_at`).
    Updated,
    /// The cookie expired immediately (`Max-Age <= 0` or past `Expires`) and any existing entry was removed.
    Deleted,
}

/// Failure record for a single `Set-Cookie` header during bulk ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreFailure {
    /// Zero-based index among the processed `Set-Cookie` values.
    pub index: usize,
    /// Validation or parsing error returned for this header.
    pub error: CookieError,
}

/// Summary report returned by bulk cookie-ingestion methods.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StoreReport {
    /// Count of newly stored cookies.
    pub stored: usize,
    /// Count of updated existing cookies.
    pub updated: usize,
    /// Count of deleted cookies (`Max-Age <= 0` or past `Expires`).
    pub deleted: usize,
    /// Individual header failures recorded during ingestion.
    pub failures: Vec<StoreFailure>,
}

impl StoreReport {
    /// Total number of headers processed without error (`stored + updated + deleted`).
    #[must_use]
    pub const fn accepted(&self) -> usize {
        self.stored + self.updated + self.deleted
    }

    /// Number of headers rejected due to parse or policy errors.
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failures.len()
    }

    /// Returns `true` if every `Set-Cookie` header succeeded with no failures.
    #[must_use]
    pub const fn is_all_ok(&self) -> bool {
        self.failures.is_empty()
    }

    pub(crate) fn record(&mut self, index: usize, res: Result<StoreOutcome, CookieError>) {
        match res {
            Ok(StoreOutcome::Stored) => self.stored += 1,
            Ok(StoreOutcome::Updated) => self.updated += 1,
            Ok(StoreOutcome::Deleted) => self.deleted += 1,
            Err(error) => self.failures.push(StoreFailure { index, error }),
        }
    }
}

struct CookieCandidate {
    name: String,
    value: String,
    raw_domain: Option<String>,
    force_host_only: bool,
    path: Option<String>,
    expires: Option<Timestamp>,
    max_age: Option<i64>,
    secure: bool,
    http_only: bool,
    same_site: Option<SameSite>,
    partitioned: bool,
    explicit_partition_key: Option<String>,
    priority: CookiePriority,
    created_at_override: Option<Timestamp>,
    last_access_override: Option<Timestamp>,
}

impl CookieJar {
    /// Parse and store (or delete) a cookie from a single `Set-Cookie` header value.
    pub fn store_set_cookie(
        &mut self,
        set_cookie: &str,
        origin: &Origin,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        let parsed = parse_set_cookie(set_cookie, self.config.parse_mode)?;
        self.store_candidate(
            CookieCandidate {
                name: parsed.name,
                value: parsed.value,
                raw_domain: parsed.domain,
                force_host_only: false,
                path: parsed.path,
                expires: parsed.expires,
                max_age: parsed.max_age,
                secure: parsed.secure,
                http_only: parsed.http_only,
                same_site: parsed.same_site,
                partitioned: parsed.partitioned,
                explicit_partition_key: None,
                priority: parsed.priority,
                created_at_override: None,
                last_access_override: None,
            },
            origin,
            now,
        )
    }

    /// Convenience wrapper around [`CookieJar::store_set_cookie`] using [`Timestamp::now`].
    pub fn store_set_cookie_now(
        &mut self,
        set_cookie: &str,
        origin: &Origin,
    ) -> Result<StoreOutcome, CookieError> {
        self.store_set_cookie(set_cookie, origin, Timestamp::now())
    }

    /// Parse `url` and store a `Set-Cookie` header for that origin at `now`.
    pub fn store_set_cookie_for_url(
        &mut self,
        set_cookie: &str,
        url: &str,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        let origin = Origin::from_url(url)?;
        self.store_set_cookie(set_cookie, &origin, now)
    }

    /// Parse `url` and store a `Set-Cookie` header at [`Timestamp::now`].
    pub fn store_set_cookie_for_url_now(
        &mut self,
        set_cookie: &str,
        url: &str,
    ) -> Result<StoreOutcome, CookieError> {
        self.store_set_cookie_for_url(set_cookie, url, Timestamp::now())
    }

    /// Store cookies from an iterator of raw `Set-Cookie` header values.
    pub fn store_from_set_cookie_headers<'a, I>(
        &mut self,
        values: I,
        origin: &Origin,
        now: Timestamp,
    ) -> StoreReport
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut report = StoreReport::default();
        for (index, value) in values.into_iter().enumerate() {
            let res = self.store_set_cookie(value, origin, now);
            report.record(index, res);
        }
        report
    }

    /// Convenience wrapper around [`CookieJar::store_from_set_cookie_headers`] using [`Timestamp::now`].
    pub fn store_from_set_cookie_headers_now<'a, I>(
        &mut self,
        values: I,
        origin: &Origin,
    ) -> StoreReport
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.store_from_set_cookie_headers(values, origin, Timestamp::now())
    }

    /// Store cookies from an iterator of `(header_name, header_value)` pairs.
    ///
    /// Header names are matched ASCII case-insensitively against `"set-cookie"`.
    pub fn store_from_headers<'a, I>(
        &mut self,
        headers: I,
        origin: &Origin,
        now: Timestamp,
    ) -> StoreReport
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let values = headers
            .into_iter()
            .filter_map(|(name, value)| name.eq_ignore_ascii_case("set-cookie").then_some(value));
        self.store_from_set_cookie_headers(values, origin, now)
    }

    /// Convenience wrapper around [`CookieJar::store_from_headers`] using [`Timestamp::now`].
    pub fn store_from_headers_now<'a, I>(
        &mut self,
        headers: I,
        origin: &Origin,
    ) -> StoreReport
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        self.store_from_headers(headers, origin, Timestamp::now())
    }

    /// Parse `url` and store all `Set-Cookie` headers from `(name, value)` pairs.
    pub fn store_from_headers_for_url<'a, I>(
        &mut self,
        headers: I,
        url: &str,
        now: Timestamp,
    ) -> Result<StoreReport, CookieError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let origin = Origin::from_url(url)?;
        Ok(self.store_from_headers(headers, &origin, now))
    }

    /// Insert a cookie constructed via [`CookieBuilder`] validated against `origin` and jar policy.
    pub fn insert_for_origin(
        &mut self,
        origin: &Origin,
        builder: CookieBuilder,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        validate_cookie_name(&builder.name)?;
        validate_cookie_value(&builder.value, self.config.parse_mode)?;

        let (raw_domain, force_host_only) = match builder.domain {
            DomainSpec::Unset => (None, true),
            DomainSpec::HostOnly(h) => (Some(h), true),
            DomainSpec::Domain(d) => (Some(d), false),
        };

        let path = builder.path.filter(|p| p.starts_with('/'));

        self.store_candidate(
            CookieCandidate {
                name: builder.name,
                value: builder.value,
                raw_domain,
                force_host_only,
                path,
                expires: builder.expires,
                max_age: builder.max_age_secs,
                secure: builder.secure,
                http_only: builder.http_only,
                same_site: builder.same_site,
                partitioned: builder.partitioned,
                explicit_partition_key: builder.partition_key,
                priority: builder.priority,
                created_at_override: builder.created_at,
                last_access_override: builder.last_access_at,
            },
            origin,
            now,
        )
    }

    /// Directly insert a pre-built [`Cookie`] into the jar.
    ///
    /// Validates name, value, domain, byte-size limit, lifetime cap, deletion on expiry,
    /// creation-time preservation on update, and storage quotas.
    pub fn insert(&mut self, mut cookie: Cookie, now: Timestamp) -> Result<StoreOutcome, CookieError> {
        validate_cookie_name(&cookie.name)?;
        validate_cookie_value(&cookie.value, self.config.parse_mode)?;
        cookie.domain = if cookie.host_only {
            normalize_host(&cookie.domain)?
        } else {
            normalize_domain(&cookie.domain)?
        };
        if !cookie.path.starts_with('/') {
            cookie.path = "/".to_string();
        }
        if cookie.byte_len() > self.config.limits.max_cookie_bytes {
            return Err(CookieError::CookieTooLarge);
        }
        if self.config.require_secure_for_samesite_none
            && cookie.same_site == Some(SameSite::None)
            && !cookie.secure
        {
            return Err(CookieError::SameSiteNoneRequiresSecure);
        }
        if self.config.require_secure_for_partitioned && cookie.partitioned && !cookie.secure {
            return Err(CookieError::PartitionedRequiresSecure);
        }
        if cookie.partitioned && cookie.partition_key.is_none() {
            let scheme = if cookie.secure { "https" } else { "http" };
            cookie.partition_key = Some(format!("{scheme}://{}", cookie.domain));
        }

        let key = cookie.key();
        if cookie.is_expired_at(now) {
            self.cookies.remove(&key);
            return Ok(StoreOutcome::Deleted);
        }

        if let Some(cap) = self.config.limits.max_lifetime_secs
            && let Some(exp) = cookie.expires
        {
            let max_exp = now.saturating_add_secs(cap);
            if exp > max_exp {
                cookie.expires = Some(max_exp);
            }
        }

        if let Some(existing) = self.cookies.get(&key) {
            cookie.created_at = existing.created_at;
            self.cookies.insert(key, cookie);
            Ok(StoreOutcome::Updated)
        } else {
            if !self.enforce_limits_for_insert(&cookie.domain, &key, now) {
                return Ok(StoreOutcome::Deleted);
            }
            self.cookies.insert(key, cookie);
            Ok(StoreOutcome::Stored)
        }
    }

    /// Convenience helper to store a host-only session cookie for `origin` at `now`.
    pub fn add_session_cookie(
        &mut self,
        origin: &Origin,
        name: impl Into<String>,
        value: impl Into<String>,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        self.insert_for_origin(origin, CookieBuilder::new(name, value), now)
    }

    /// Convenience helper to store a host-only session cookie for `origin` at [`Timestamp::now`].
    pub fn add_session_cookie_now(
        &mut self,
        origin: &Origin,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<StoreOutcome, CookieError> {
        self.add_session_cookie(origin, name, value, Timestamp::now())
    }

    fn store_candidate(
        &mut self,
        cand: CookieCandidate,
        origin: &Origin,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        let origin_host = normalize_host(&origin.host)?;
        let default_p = default_path(&origin.path);

        if cand.name.len() + cand.value.len() > self.config.limits.max_cookie_bytes {
            return Err(CookieError::CookieTooLarge);
        }

        // Domain resolution + Public Suffix check (RFC 6265 §5.3 Steps 5–6).
        let (domain, host_only, has_domain_attr) = match cand.raw_domain {
            None => (origin_host.clone(), true, false),
            Some(raw_d) if cand.force_host_only => {
                let h = normalize_host(&raw_d)?;
                if h != origin_host {
                    return Err(CookieError::InvalidDomainAttribute);
                }
                (h, true, false)
            }
            Some(raw_d) => {
                let d = normalize_domain(&raw_d)?;
                if self.config.reject_public_suffix_domains && self.psl.is_public_suffix(&d) {
                    if d == origin_host {
                        (origin_host.clone(), true, true)
                    } else {
                        return Err(CookieError::PublicSuffixDomain);
                    }
                } else {
                    if !domain_matches(&origin_host, &d) {
                        return Err(CookieError::InvalidDomainAttribute);
                    }
                    let host_only = is_ip_address(&origin_host);
                    (d, host_only, true)
                }
            }
        };

        let path = cand.path.unwrap_or(default_p);

        // RFC 6265bis §4.1.3 prefix validation.
        if self.config.enforce_cookie_prefixes {
            validate_cookie_prefix(&cand.name, cand.secure, origin.is_https, has_domain_attr, &path)?;
        }

        // RFC 6265bis §5.7 SameSite=None requires Secure.
        if self.config.require_secure_for_samesite_none
            && cand.same_site == Some(SameSite::None)
            && !cand.secure
        {
            return Err(CookieError::SameSiteNoneRequiresSecure);
        }

        // CHIPS: Partitioned requires Secure.
        if self.config.require_secure_for_partitioned && cand.partitioned && !cand.secure {
            return Err(CookieError::PartitionedRequiresSecure);
        }

        let partition_key = if cand.partitioned {
            Some(
                cand.explicit_partition_key
                    .unwrap_or_else(|| origin.effective_partition_key(&origin_host)),
            )
        } else {
            None
        };

        let key = CookieKey {
            name: cand.name.clone(),
            domain: domain.clone(),
            path: path.clone(),
            partition_key: partition_key.clone(),
        };

        // Secure-origin protection (RFC 6265bis): insecure origins cannot set or overwrite Secure cookies.
        if self.config.protect_secure_cookies_from_insecure_origins
            && !origin.is_https
            && (cand.secure || self.cookies.get(&key).is_some_and(|c| c.secure))
        {
            return Err(CookieError::SecureOriginRequired);
        }

        // HttpOnly protection (RFC 6265 §5.3 Step 11.2): non-HTTP APIs cannot set or overwrite HttpOnly cookies.
        if !origin.is_http_api
            && (cand.http_only || self.cookies.get(&key).is_some_and(|c| c.http_only))
        {
            return Err(CookieError::HttpOnlyOverwriteDenied);
        }

        // Expiry calculation: Max-Age wins over Expires; Max-Age <= 0 deletes immediately.
        let mut expires = if let Some(max_age) = cand.max_age {
            if max_age <= 0 {
                self.cookies.remove(&key);
                return Ok(StoreOutcome::Deleted);
            }
            Some(now.saturating_add_secs(max_age))
        } else {
            cand.expires
        };

        if expires.is_some_and(|e| e <= now) {
            self.cookies.remove(&key);
            return Ok(StoreOutcome::Deleted);
        }

        // RFC 6265bis §5.5 maximum cookie lifetime cap (default 400 days).
        if let Some(cap) = self.config.limits.max_lifetime_secs
            && let Some(exp) = expires
        {
            let max_exp = now.saturating_add_secs(cap);
            if exp > max_exp {
                expires = Some(max_exp);
            }
        }

        // Creation-time preservation & eviction.
        let (created_at, outcome) = if let Some(existing) = self.cookies.get(&key) {
            (existing.created_at, StoreOutcome::Updated)
        } else {
            if !self.enforce_limits_for_insert(&domain, &key, now) {
                return Ok(StoreOutcome::Deleted);
            }
            (cand.created_at_override.unwrap_or(now), StoreOutcome::Stored)
        };

        let cookie = Cookie {
            name: cand.name,
            value: cand.value,
            domain,
            host_only,
            path,
            expires,
            secure: cand.secure,
            http_only: cand.http_only,
            same_site: cand.same_site,
            partitioned: cand.partitioned,
            partition_key,
            priority: cand.priority,
            created_at,
            last_access_at: cand.last_access_override.unwrap_or(now),
        };

        self.cookies.insert(key, cookie);
        Ok(outcome)
    }
}
