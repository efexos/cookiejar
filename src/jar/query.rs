//! Request matching, deterministic RFC 6265 §5.4 sorting, and `Cookie` header generation.

use crate::cookie::Cookie;
use crate::error::CookieError;
use crate::jar::CookieJar;
use crate::matcher::{host_matches, normalize_host, path_matches};
use crate::policy::JarConfig;
use crate::request::RequestInfo;
use crate::samesite::samesite_allows;
use crate::timestamp::Timestamp;

impl CookieJar {
    /// Return all cookies matching `req` at `now`, ordered per RFC 6265 §5.4,
    /// without mutating the jar.
    ///
    /// Useful for inspecting matched cookies, building split HTTP/2 `Cookie` headers,
    /// or querying behind a shared read lock.
    pub fn matching_cookies(
        &self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Vec<&Cookie>, CookieError> {
        let req_host = normalize_host(&req.origin.host)?;
        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| matches_request(c, req, &req_host, now, &self.config))
            .collect();
        sort_cookies_rfc6265(&mut matched);
        Ok(matched)
    }

    /// Build the `Cookie` header value for `req` at `now` without mutating the jar
    /// (does not purge expired cookies or update `last_access_at`).
    pub fn cookie_header_value_at(
        &self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        let matched = self.matching_cookies(req, now)?;
        Ok(format_cookie_header(&matched))
    }

    /// Build the `Cookie` header value for `req` at `now`, purging expired cookies and
    /// updating `last_access_at` on matched cookies per RFC 6265 §5.4.
    pub fn cookie_header_value(
        &mut self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        let req_host = normalize_host(&req.origin.host)?;
        self.cleanup_expired(now);

        let mut matched: Vec<&Cookie> = self
            .cookies
            .values_mut()
            .filter_map(|c| {
                if matches_request(c, req, &req_host, now, &self.config) {
                    c.last_access_at = now;
                    Some(&*c)
                } else {
                    None
                }
            })
            .collect();
        sort_cookies_rfc6265(&mut matched);
        Ok(format_cookie_header(&matched))
    }

    /// Convenience wrapper around [`CookieJar::cookie_header_value`] using [`Timestamp::now`].
    pub fn cookie_header_value_now(
        &mut self,
        req: &RequestInfo,
    ) -> Result<Option<String>, CookieError> {
        self.cookie_header_value(req, Timestamp::now())
    }

    /// Parse `url` as a same-site top-level `GET` request and build the `Cookie` header
    /// without mutating the jar.
    pub fn cookie_header_for_url_at(
        &self,
        url: &str,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        let req = RequestInfo::from_url(url)?;
        self.cookie_header_value_at(&req, now)
    }

    /// Parse `url` as a same-site top-level `GET` request, purge expired cookies,
    /// update `last_access_at`, and build the `Cookie` header.
    pub fn cookie_header_for_url(
        &mut self,
        url: &str,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        let req = RequestInfo::from_url(url)?;
        self.cookie_header_value(&req, now)
    }

    /// Convenience wrapper around [`CookieJar::cookie_header_for_url`] using [`Timestamp::now`].
    pub fn cookie_header_for_url_now(&mut self, url: &str) -> Result<Option<String>, CookieError> {
        self.cookie_header_for_url(url, Timestamp::now())
    }

    /// Returns `true` if any cookie in the jar domain-matches `host`.
    pub fn has_any_for_host(&self, host: &str) -> Result<bool, CookieError> {
        let host = normalize_host(host)?;
        Ok(self.cookies.values().any(|c| host_matches(&host, c)))
    }

    /// Returns `true` if a cookie with `name` domain-matches `host`.
    pub fn has_cookie_name_for_host(&self, host: &str, name: &str) -> Result<bool, CookieError> {
        let host = normalize_host(host)?;
        Ok(self
            .cookies
            .values()
            .any(|c| c.name == name && host_matches(&host, c)))
    }

    /// Return all cookies domain-matching `host` in deterministic RFC 6265 order
    /// (ignoring path, `Secure`, `SameSite`, `Partitioned`, and expiry).
    pub fn get_for_host(&self, host: &str) -> Result<Vec<&Cookie>, CookieError> {
        let host = normalize_host(host)?;
        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| host_matches(&host, c))
            .collect();
        sort_cookies_rfc6265(&mut matched);
        Ok(matched)
    }

    /// Return all cookies with `name` domain-matching `host` in deterministic RFC 6265 order
    /// (ignoring path, `Secure`, `SameSite`, `Partitioned`, and expiry).
    pub fn get_for_host_and_name(
        &self,
        host: &str,
        name: &str,
    ) -> Result<Vec<&Cookie>, CookieError> {
        let host = normalize_host(host)?;
        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| c.name == name && host_matches(&host, c))
            .collect();
        sort_cookies_rfc6265(&mut matched);
        Ok(matched)
    }

    /// Build a `Cookie` header value for all cookies domain-matching `host`
    /// (without expiry, path, `Secure`, `Partitioned`, or `SameSite` filtering).
    pub fn cookie_header_for_host(&self, host: &str) -> Result<Option<String>, CookieError> {
        let matched = self.get_for_host(host)?;
        Ok(format_cookie_header(&matched))
    }

    /// Build a `Cookie` header value for `host` filtered to cookie names in `names`
    /// (without expiry, path, `Secure`, `Partitioned`, or `SameSite` filtering).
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
        sort_cookies_rfc6265(&mut matched);
        Ok(format_cookie_header(&matched))
    }
}

fn matches_request(
    cookie: &Cookie,
    req: &RequestInfo,
    normalized_host: &str,
    now: Timestamp,
    config: &JarConfig,
) -> bool {
    if cookie.is_expired_at(now) {
        return false;
    }
    if cookie.secure && !req.origin.is_https {
        return false;
    }
    if cookie.http_only && !req.origin.is_http_api {
        return false;
    }
    if !host_matches(normalized_host, cookie) {
        return false;
    }
    if !path_matches(&req.origin.path, &cookie.path) {
        return false;
    }
    if cookie.partitioned {
        let expected_partition = req.origin.effective_partition_key(normalized_host);
        if cookie.partition_key.as_deref() != Some(expected_partition.as_str()) {
            return false;
        }
    }
    samesite_allows(
        cookie.same_site,
        config.default_same_site,
        req.site_context,
        req.request_context,
        &req.method,
    )
}

fn sort_cookies_rfc6265(matched: &mut [&Cookie]) {
    matched.sort_by(|a, b| {
        b.path
            .len()
            .cmp(&a.path.len())
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.partition_key.cmp(&b.partition_key))
    });
}

fn format_cookie_header(matched: &[&Cookie]) -> Option<String> {
    if matched.is_empty() {
        return None;
    }
    let total_len: usize = matched
        .iter()
        .map(|c| c.name.len() + 1 + c.value.len())
        .sum::<usize>()
        + matched.len().saturating_sub(1) * 2;
    let mut out = String::with_capacity(total_len);
    for (idx, c) in matched.iter().enumerate() {
        if idx > 0 {
            out.push_str("; ");
        }
        out.push_str(&c.name);
        out.push('=');
        out.push_str(&c.value);
    }
    Some(out)
}
