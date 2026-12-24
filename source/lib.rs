//! `cookiejar` — Zero-dependency RFC 6265/9110 HTTP cookie jar.
//!
//! By default (`default = []`), `cookiejar` has **zero external dependencies**.
//! Optional features:
//! - `serde`: derives `Serialize` and `Deserialize` on `CookieJar`, `Cookie`, `CookieKey`,
//!   `SameSite`, and `Timestamp`.
//! - `http`: adds `store_from_http_headers` / `store_from_http_headers_now` for `&http::HeaderMap`.

use std::collections::HashMap;

use crate::{
    cookie::Cookie,
    error::CookieError,
    matcher::{
        CookieKey, default_path, domain_matches, normalize_domain, normalize_host, path_matches,
    },
    parse::parse_set_cookie,
    samesite::{RequestContext, SameSite, SiteContext, samesite_allows},
};

pub mod cookie;
pub mod error;
pub(crate) mod http_date;
pub mod matcher;
pub(crate) mod parse;
pub mod samesite;
pub mod timestamp;

pub use timestamp::Timestamp;

/// In-memory HTTP cookie jar implementing RFC 6265 storage, matching, expiry, and `SameSite` rules.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CookieJar {
    cookies: HashMap<CookieKey, Cookie>,
}

impl CookieJar {
    /// Create an empty cookie jar.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cookies: HashMap::new(),
        }
    }

    /// Remove all cookies from the jar.
    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Remove all cookies whose `Expires` or `Max-Age` deadline is at or before `now`.
    pub fn cleanup_expired(&mut self, now: Timestamp) {
        self.cookies.retain(|_, c| !c.is_expired_at(now));
    }

    /// Store or delete a cookie from a single `Set-Cookie` header value.
    ///
    /// - `origin_host`: host of the response (e.g. `"auth.example.com"`)
    /// - `origin_path`: request path of the response (e.g. `"/account/"`)
    /// - `now`: current UTC timestamp
    pub fn store_set_cookie(
        &mut self,
        set_cookie: &str,
        origin_host: &str,
        origin_path: &str,
        now: Timestamp,
    ) -> Result<(), CookieError> {
        let origin_host = normalize_host(origin_host)?;
        let default_path = default_path(origin_path);

        let parsed = parse_set_cookie(set_cookie)?;

        // Apply Domain rules
        let (domain, host_only) = match parsed.domain {
            None => (origin_host.clone(), true),
            Some(mut d) => {
                d = normalize_domain(&d)?;
                if !domain_matches(&origin_host, &d) {
                    return Err(CookieError::InvalidDomainAttribute);
                }
                (d, false)
            }
        };

        // Apply Path rules
        let path = parsed.path.unwrap_or(default_path);

        // Apply expiry: Max-Age wins over Expires. If Max-Age <= 0 => delete cookie.
        let expires = if let Some(max_age) = parsed.max_age {
            if max_age <= 0 {
                let key = CookieKey {
                    name: parsed.name,
                    domain,
                    path,
                };
                self.cookies.remove(&key);
                return Ok(());
            }
            Some(now.saturating_add_secs(max_age))
        } else {
            parsed.expires
        };

        // If Expires exists and is already in the past => delete.
        if expires.is_some_and(|e| e <= now) {
            let key = CookieKey {
                name: parsed.name,
                domain,
                path,
            };
            self.cookies.remove(&key);
            return Ok(());
        }

        let cookie = Cookie {
            name: parsed.name.clone(),
            value: parsed.value,
            domain: domain.clone(),
            host_only,
            path: path.clone(),
            expires,
            secure: parsed.secure,
            http_only: parsed.http_only,
            same_site: parsed.same_site,
            created_at: now,
        };

        let key = CookieKey {
            name: parsed.name,
            domain,
            path,
        };
        self.cookies.insert(key, cookie);
        Ok(())
    }

    /// Build the `Cookie` header value for an outgoing request.
    ///
    /// Matched cookies are ordered deterministically per RFC 6265 §5.4:
    /// longest `path` first, then earliest `created_at`, then `name`.
    #[allow(clippy::too_many_arguments)]
    pub fn cookie_header_value(
        &mut self,
        req_host: &str,
        req_path: &str,
        is_https: bool,
        site_ctx: SiteContext,
        ctx: RequestContext,
        method: &str,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        let req_host = normalize_host(req_host)?;
        self.cleanup_expired(now);

        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| {
                if c.secure && !is_https {
                    return false;
                }
                let host_ok = if c.host_only {
                    req_host == c.domain
                } else {
                    domain_matches(&req_host, &c.domain)
                };
                host_ok
                    && path_matches(req_path, &c.path)
                    && samesite_allows(c.same_site, site_ctx, ctx, method)
            })
            .collect();

        Ok(format_sorted_cookie_header(&mut matched))
    }

    /// Store cookies from an iterator of raw `Set-Cookie` header values.
    ///
    /// Returns the number of `Set-Cookie` headers successfully parsed and stored.
    pub fn store_from_set_cookie_headers<'a, I>(
        &mut self,
        values: I,
        origin_host: &str,
        origin_path: &str,
        now: Timestamp,
    ) -> usize
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut ok = 0usize;
        for value in values {
            if self
                .store_set_cookie(value, origin_host, origin_path, now)
                .is_ok()
            {
                ok += 1;
            }
        }
        ok
    }

    /// Convenience wrapper around [`CookieJar::store_from_set_cookie_headers`] using [`Timestamp::now`].
    pub fn store_from_set_cookie_headers_now<'a, I>(
        &mut self,
        values: I,
        origin_host: &str,
        origin_path: &str,
    ) -> usize
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.store_from_set_cookie_headers(values, origin_host, origin_path, Timestamp::now())
    }

    /// Store cookies from an iterator of `(header_name, header_value)` pairs.
    ///
    /// Header names are matched case-insensitively against `"set-cookie"`.
    /// Returns the number of `Set-Cookie` headers successfully parsed and stored.
    pub fn store_from_headers<'a, I>(
        &mut self,
        headers: I,
        origin_host: &str,
        origin_path: &str,
        now: Timestamp,
    ) -> usize
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let values = headers
            .into_iter()
            .filter_map(|(name, value)| name.eq_ignore_ascii_case("set-cookie").then_some(value));
        self.store_from_set_cookie_headers(values, origin_host, origin_path, now)
    }

    /// Convenience wrapper around [`CookieJar::store_from_headers`] using [`Timestamp::now`].
    pub fn store_from_headers_now<'a, I>(
        &mut self,
        headers: I,
        origin_host: &str,
        origin_path: &str,
    ) -> usize
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        self.store_from_headers(headers, origin_host, origin_path, Timestamp::now())
    }

    /// Store/update cookies from an `http::HeaderMap` (requires the `http` feature).
    ///
    /// Non-UTF-8 `Set-Cookie` header values are skipped.
    /// Returns the number of `Set-Cookie` headers successfully parsed and stored.
    #[cfg(feature = "http")]
    pub fn store_from_http_headers(
        &mut self,
        headers: &http::HeaderMap,
        origin_host: &str,
        origin_path: &str,
        now: Timestamp,
    ) -> usize {
        let values = headers
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok());
        self.store_from_set_cookie_headers(values, origin_host, origin_path, now)
    }

    /// Convenience wrapper around [`CookieJar::store_from_http_headers`] using [`Timestamp::now`].
    #[cfg(feature = "http")]
    pub fn store_from_http_headers_now(
        &mut self,
        headers: &http::HeaderMap,
        origin_host: &str,
        origin_path: &str,
    ) -> usize {
        self.store_from_http_headers(headers, origin_host, origin_path, Timestamp::now())
    }

    /// Returns `true` if any cookie in the jar matches `host`.
    pub fn has_any_for_host(&self, host: &str) -> Result<bool, CookieError> {
        let host = normalize_host(host)?;
        Ok(self.cookies.values().any(|c| host_matches(&host, c)))
    }

    /// Returns `true` if a cookie with `name` matches `host`.
    pub fn has_cookie_name_for_host(&self, host: &str, name: &str) -> Result<bool, CookieError> {
        let host = normalize_host(host)?;
        Ok(self
            .cookies
            .values()
            .any(|c| c.name == name && host_matches(&host, c)))
    }

    /// Remove all cookies matching `host` and return the count removed.
    pub fn clear_for_host(&mut self, host: &str) -> Result<usize, CookieError> {
        let host = normalize_host(host)?;
        let before = self.cookies.len();
        self.cookies.retain(|_, c| !host_matches(&host, c));
        Ok(before - self.cookies.len())
    }

    /// Get all cookies matching `host` (ignoring path, `Secure`, `SameSite`, and expiry).
    pub fn get_for_host(&self, host: &str) -> Result<Vec<Cookie>, CookieError> {
        let host = normalize_host(host)?;
        Ok(self
            .cookies
            .values()
            .filter(|c| host_matches(&host, c))
            .cloned()
            .collect())
    }

    /// Get all cookies with `name` matching `host` (ignoring path, `Secure`, `SameSite`, and expiry).
    pub fn get_for_host_and_name(
        &self,
        host: &str,
        name: &str,
    ) -> Result<Vec<Cookie>, CookieError> {
        let host = normalize_host(host)?;
        Ok(self
            .cookies
            .values()
            .filter(|c| c.name == name && host_matches(&host, c))
            .cloned()
            .collect())
    }

    /// Build a `Cookie` header value for `host` including all host-matching cookies
    /// (without expiry, path, `Secure`, or `SameSite` filtering).
    pub fn cookie_header_for_host(&self, host: &str) -> Result<Option<String>, CookieError> {
        let host = normalize_host(host)?;
        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| host_matches(&host, c))
            .collect();
        Ok(format_sorted_cookie_header(&mut matched))
    }

    /// Build a `Cookie` header value for `host` filtered to cookie names in `names`
    /// (without expiry, path, `Secure`, or `SameSite` filtering).
    pub fn cookie_header_for_host_names(
        &self,
        host: &str,
        names: &[&str],
    ) -> Result<Option<String>, CookieError> {
        let host = normalize_host(host)?;
        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| names.contains(&c.name.as_str()) && host_matches(&host, c))
            .collect();
        Ok(format_sorted_cookie_header(&mut matched))
    }

    /// Manually insert a cookie by parts, validating `Domain` rules against `origin_host`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_cookie(
        &mut self,
        origin_host: &str,
        origin_path: &str,
        name: impl Into<String>,
        value: impl Into<String>,
        domain: Option<&str>,
        path: Option<&str>,
        expires: Option<Timestamp>,
        secure: bool,
        http_only: bool,
        same_site: Option<SameSite>,
        now: Timestamp,
    ) -> Result<(), CookieError> {
        let origin_host = normalize_host(origin_host)?;
        let default_path = default_path(origin_path);

        let (domain_final, host_only) = match domain {
            None => (origin_host.clone(), true),
            Some(d) => {
                let d = normalize_domain(d)?;
                if !domain_matches(&origin_host, &d) {
                    return Err(CookieError::InvalidDomainAttribute);
                }
                (d, false)
            }
        };

        let path_final = path.unwrap_or(&default_path).to_string();
        let name = name.into();

        if expires.is_some_and(|e| e <= now) {
            let key = CookieKey {
                name,
                domain: domain_final,
                path: path_final,
            };
            self.cookies.remove(&key);
            return Ok(());
        }

        let cookie = Cookie {
            name: name.clone(),
            value: value.into(),
            domain: domain_final.clone(),
            host_only,
            path: path_final.clone(),
            expires,
            secure,
            http_only,
            same_site,
            created_at: now,
        };

        let key = CookieKey {
            name,
            domain: domain_final,
            path: path_final,
        };
        self.cookies.insert(key, cookie);
        Ok(())
    }

    /// Convenience helper to add a host-only session cookie at [`Timestamp::now`].
    pub fn add_session_cookie_now(
        &mut self,
        origin_host: &str,
        origin_path: &str,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), CookieError> {
        self.add_cookie(
            origin_host,
            origin_path,
            name,
            value,
            None,
            None,
            None,
            false,
            false,
            None,
            Timestamp::now(),
        )
    }
}

fn host_matches(host: &str, cookie: &Cookie) -> bool {
    if cookie.host_only {
        host == cookie.domain
    } else {
        domain_matches(host, &cookie.domain)
    }
}

fn format_sorted_cookie_header(matched: &mut Vec<&Cookie>) -> Option<String> {
    if matched.is_empty() {
        return None;
    }

    matched.sort_by(|a, b| {
        b.path
            .len()
            .cmp(&a.path.len())
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.name.cmp(&b.name))
    });

    let header = matched
        .iter()
        .map(|c| format!("{}={}", c.name, c.value))
        .collect::<Vec<_>>()
        .join("; ");
    Some(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn cookie_error_and_timestamp_traits() {
        fn assert_error<T: Error + Send + Sync + Copy + Clone + PartialEq + Eq + 'static>() {}
        assert_error::<CookieError>();

        assert_eq!(CookieError::Empty.to_string(), "empty Set-Cookie header");
        assert_eq!(CookieError::BadName.to_string(), "invalid cookie name");

        let ts = Timestamp::from_unix_secs(100);
        assert_eq!(ts.as_unix_secs(), 100);
        assert_eq!(ts.saturating_add_secs(i64::MAX).as_unix_secs(), i64::MAX);
        assert_eq!(ts.checked_add_secs(i64::MAX), None);
        assert_eq!(Timestamp::from(i64::from(ts)), ts);
    }

    #[test]
    fn http_date_parses_imf_rfc850_asctime_and_leap_years() {
        let expected = Timestamp::from_unix_secs(784_111_777); // 1994-11-06T08:49:37Z
        assert_eq!(
            http_date::parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Ok(expected)
        );
        assert_eq!(
            http_date::parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Ok(expected)
        );
        assert_eq!(
            http_date::parse_http_date("Sun Nov  6 08:49:37 1994"),
            Ok(expected)
        );

        // 2-digit year 00..=69 pivots to 2000..=2069
        assert_eq!(
            http_date::parse_http_date("Monday, 01-Jan-24 00:00:00 GMT"),
            Ok(Timestamp::from_unix_secs(1_704_067_200))
        );

        // Leap year validation
        assert!(http_date::parse_http_date("Thu, 29 Feb 2024 12:00:00 GMT").is_ok());
        assert!(http_date::parse_http_date("Wed, 29 Feb 2023 12:00:00 GMT").is_err());
        assert!(http_date::parse_http_date("not a date").is_err());
    }

    #[test]
    fn parse_rejects_missing_equals_and_empty() {
        let now = Timestamp::from_unix_secs(1_000);
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store_set_cookie("", "example.com", "/", now),
            Err(CookieError::Empty)
        );
        assert_eq!(
            jar.store_set_cookie("missing_equals", "example.com", "/", now),
            Err(CookieError::BadName)
        );
        assert_eq!(
            jar.store_set_cookie("=noname", "example.com", "/", now),
            Err(CookieError::BadName)
        );
    }

    #[test]
    fn max_age_overflow_saturates_without_panicking() {
        let mut jar = CookieJar::new();
        let now = Timestamp::from_unix_secs(1_700_000_000);
        jar.store_set_cookie("s=1; Max-Age=9223372036854775807", "example.com", "/", now)
            .unwrap();
        let cookies = jar.get_for_host("example.com").unwrap();
        assert_eq!(cookies[0].expires, Some(Timestamp::from_unix_secs(i64::MAX)));
    }

    #[test]
    fn domain_path_secure_samesite_and_expiry_rules() {
        let mut jar = CookieJar::new();
        let now = Timestamp::from_unix_secs(1_700_000_000);

        // Reject mismatched Domain attribute.
        assert_eq!(
            jar.store_set_cookie("a=1; Domain=other.com", "app.example.com", "/", now),
            Err(CookieError::InvalidDomainAttribute)
        );

        jar.store_set_cookie(
            "sid=xyz; Domain=.example.com; Path=/app; Secure; SameSite=Lax; Max-Age=60",
            "auth.example.com",
            "/app/login",
            now,
        )
        .unwrap();

        // Not sent over plain HTTP due to Secure.
        assert_eq!(
            jar.cookie_header_value(
                "api.example.com",
                "/app/profile",
                false,
                SiteContext::SameSite,
                RequestContext::TopLevelNavigation,
                "GET",
                now,
            )
            .unwrap(),
            None
        );

        // Not sent on cross-site subresource due to SameSite=Lax.
        assert_eq!(
            jar.cookie_header_value(
                "api.example.com",
                "/app/profile",
                true,
                SiteContext::CrossSite,
                RequestContext::Subresource,
                "GET",
                now,
            )
            .unwrap(),
            None
        );

        // Sent on HTTPS cross-site top-level GET.
        assert_eq!(
            jar.cookie_header_value(
                "api.example.com",
                "/app/profile",
                true,
                SiteContext::CrossSite,
                RequestContext::TopLevelNavigation,
                "GET",
                now,
            )
            .unwrap()
            .as_deref(),
            Some("sid=xyz")
        );

        // Expired after 60s.
        assert_eq!(
            jar.cookie_header_value(
                "api.example.com",
                "/app/profile",
                true,
                SiteContext::SameSite,
                RequestContext::TopLevelNavigation,
                "GET",
                now.saturating_add_secs(60),
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn cookie_header_ordering_is_deterministic_rfc6265() {
        let mut jar = CookieJar::new();
        let t1 = Timestamp::from_unix_secs(100);
        let t2 = Timestamp::from_unix_secs(200);

        jar.store_set_cookie("root_late=1; Path=/", "example.com", "/", t2)
            .unwrap();
        jar.store_set_cookie("root_early=2; Path=/", "example.com", "/", t1)
            .unwrap();
        jar.store_set_cookie("deep=3; Path=/app/v1", "example.com", "/", t2)
            .unwrap();

        let header = jar
            .cookie_header_value(
                "example.com",
                "/app/v1/items",
                true,
                SiteContext::SameSite,
                RequestContext::TopLevelNavigation,
                "GET",
                t2,
            )
            .unwrap();
        assert_eq!(
            header.as_deref(),
            Some("deep=3; root_early=2; root_late=1")
        );
    }

    #[test]
    fn store_from_set_cookie_headers_and_generic_headers() {
        let mut jar = CookieJar::new();
        let now = Timestamp::from_unix_secs(1_000);

        let count = jar.store_from_headers(
            [
                ("Content-Type", "application/json"),
                ("Set-Cookie", "a=1; Path=/"),
                ("set-cookie", "b=2; Path=/"),
                ("Set-Cookie", "invalid_no_eq"),
            ],
            "example.com",
            "/",
            now,
        );
        assert_eq!(count, 2);
        assert_eq!(
            jar.cookie_header_for_host("example.com")
                .unwrap()
                .as_deref(),
            Some("a=1; b=2")
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn store_from_http_headers_works() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::SET_COOKIE,
            http::HeaderValue::from_static("locale=en; Path=/"),
        );
        headers.append(
            http::header::SET_COOKIE,
            http::HeaderValue::from_static("theme=dark; Path=/"),
        );

        let mut jar = CookieJar::new();
        let stored = jar.store_from_http_headers(
            &headers,
            "example.com",
            "/",
            Timestamp::from_unix_secs(1_000),
        );
        assert_eq!(stored, 2);
        assert_eq!(
            jar.cookie_header_for_host("example.com")
                .unwrap()
                .as_deref(),
            Some("locale=en; theme=dark")
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_traits_implemented() {
        fn assert_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
        assert_serde::<Timestamp>();
        assert_serde::<SameSite>();
        assert_serde::<CookieKey>();
        assert_serde::<Cookie>();
        assert_serde::<CookieJar>();
    }
}
