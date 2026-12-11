use reqkit::{header::SET_COOKIE, HeaderMap};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use time::{Duration, OffsetDateTime};

use crate::{
    cookie::Cookie,
    error::CookieError,
    matcher::{
        default_path, domain_matches, normalize_domain, normalize_host, path_matches, CookieKey,
    },
    parse::parse_set_cookie,
    samesite::{samesite_allows, RequestContext, SameSite, SiteContext},
};

pub mod cookie;
pub mod error;
pub(crate) mod http_date;
pub mod matcher;
pub(crate) mod parse;
pub mod samesite;

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CookieJar {
    cookies: HashMap<CookieKey, Cookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self {
            cookies: HashMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    pub fn cleanup_expired(&mut self, now: OffsetDateTime) {
        self.cookies.retain(|_, c| !c.is_expired_at(now));
    }

    /// Store cookies from a single Set-Cookie header value.
    ///
    /// - `origin_host`: host of the response (e.g. "auth.example.com")
    /// - `origin_path`: request path of the response (e.g. "/account/")
    /// - `now`: current time
    pub fn store_set_cookie(
        &mut self,
        set_cookie: &str,
        origin_host: &str,
        origin_path: &str,
        now: OffsetDateTime,
    ) -> Result<(), CookieError> {
        let origin_host = normalize_host(origin_host)?;
        let default_path = default_path(origin_path);

        let parsed = parse_set_cookie(set_cookie)?;

        // Apply Domain rules
        let (domain, host_only) = match parsed.domain {
            None => (origin_host.clone(), true),
            Some(mut d) => {
                d = normalize_domain(&d)?;
                // Domain attribute must domain-match the origin host
                if !domain_matches(&origin_host, &d) {
                    return Err(CookieError::InvalidDomainAttribute);
                }
                (d, false)
            }
        };

        // Apply Path rules
        let path = parsed.path.unwrap_or(default_path);

        // Apply expiry: Max-Age wins over Expires.
        // If Max-Age <= 0 => delete cookie.
        let expires = if let Some(max_age) = parsed.max_age {
            if max_age <= 0 {
                // Delete existing cookie, if any
                let key = CookieKey {
                    name: parsed.name.clone(),
                    domain: domain.clone(),
                    path: path.clone(),
                };
                self.cookies.remove(&key);
                return Ok(());
            }
            Some(now + Duration::seconds(max_age as i64))
        } else {
            parsed.expires
        };

        // If Expires exists and is already in the past => delete.
        if expires.is_some_and(|e| e <= now) {
            let key = CookieKey {
                name: parsed.name.clone(),
                domain: domain.clone(),
                path: path.clone(),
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

    /// Build the Cookie header value for an outgoing request.
    ///
    /// - `req_host`: request host (e.g. "auth.example.com")
    /// - `req_path`: request path (e.g. "/account/login")
    /// - `is_https`: true if scheme is https
    /// - `site_ctx`: whether the request is same-site or cross-site
    /// - `ctx`: navigation vs subresource (affects SameSite=Lax)
    /// - `method`: e.g. "GET", "POST"
    pub fn cookie_header_value(
        &mut self,
        req_host: &str,
        req_path: &str,
        is_https: bool,
        site_ctx: SiteContext,
        ctx: RequestContext,
        method: &str,
        now: OffsetDateTime,
    ) -> Result<Option<String>, CookieError> {
        let req_host = normalize_host(req_host)?;
        self.cleanup_expired(now);

        let mut out: Vec<(String, String)> = Vec::new();

        for c in self.cookies.values() {
            // Secure
            if c.secure && !is_https {
                continue;
            }

            // Domain match
            if c.host_only {
                if req_host != c.domain {
                    continue;
                }
            } else if !domain_matches(&req_host, &c.domain) {
                continue;
            }

            // Path match
            if !path_matches(req_path, &c.path) {
                continue;
            }

            // SameSite
            if !samesite_allows(c.same_site, site_ctx, ctx, method) {
                continue;
            }

            out.push((c.name.clone(), c.value.clone()));
        }

        if out.is_empty() {
            Ok(None)
        } else {
            // Typical browser order is by path length desc, then creation time,
            // but that's optional. You can add sorting later.
            let v = out
                .into_iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            Ok(Some(v))
        }
    }

    /// Store/update cookies from a Hyper/HTTP response HeaderMap.
    ///
    /// - `origin_host`: host of the response (e.g. "auth.example.com")
    /// - `origin_path`: request path used (e.g. "/account/")
    /// - `now`: current time (UTC)
    ///
    /// Returns number of Set-Cookie headers successfully processed.
    pub fn store_from_hyper_response_headers(
        &mut self,
        headers: &HeaderMap,
        origin_host: &str,
        origin_path: &str,
        now: OffsetDateTime,
    ) -> usize {
        let mut ok = 0usize;

        // Hyper responses can include multiple Set-Cookie headers.
        for value in headers.get_all(SET_COOKIE).iter() {
            // If a header is not valid UTF-8, we skip it (browser-y behavior).
            let s = match value.to_str() {
                Ok(s) => s,
                Err(_) => continue,
            };

            if self
                .store_set_cookie(s, origin_host, origin_path, now)
                .is_ok()
            {
                ok += 1;
            }
        }

        ok
    }

    /// Convenience: store cookies using "now = OffsetDateTime::now_utc()".
    pub fn store_from_hyper_response_headers_now(
        &mut self,
        headers: &HeaderMap,
        origin_host: &str,
        origin_path: &str,
    ) -> usize {
        self.store_from_hyper_response_headers(
            headers,
            origin_host,
            origin_path,
            OffsetDateTime::now_utc(),
        )
    }

    /// Returns true if there exists any cookie that would match `host`
    /// (domain-match or host-only match).
    pub fn has_any_for_host(&self, host: &str) -> Result<bool, CookieError> {
        let host = normalize_host(host)?;
        Ok(self.cookies.values().any(|c| {
            if c.host_only {
                host == c.domain
            } else {
                domain_matches(&host, &c.domain)
            }
        }))
    }

    /// Returns true if there exists a cookie with `name` that matches `host`.
    pub fn has_cookie_name_for_host(&self, host: &str, name: &str) -> Result<bool, CookieError> {
        let host = normalize_host(host)?;
        Ok(self.cookies.values().any(|c| {
            if c.name != name {
                return false;
            }

            if c.host_only {
                host == c.domain
            } else {
                domain_matches(&host, &c.domain)
            }
        }))
    }

    /// Remove all cookies that match a given request host.
    ///
    /// This clears:
    /// - host-only cookies for exactly `host`
    /// - domain cookies whose domain would match `host`
    pub fn clear_for_host(&mut self, host: &str) -> Result<usize, CookieError> {
        let host = normalize_host(host)?;

        let before = self.cookies.len();
        self.cookies.retain(|_, c| {
            // keep cookie if it does NOT match host
            if c.host_only {
                c.domain != host
            } else {
                !domain_matches(&host, &c.domain)
            }
        });

        Ok(before - self.cookies.len())
    }

    /// Get all cookies that would match `host` (ignores path/secure/samesite/expiry).
    /// If you want it to also ignore expired cookies, pass `now` and filter.
    pub fn get_for_host(&self, host: &str) -> Result<Vec<Cookie>, CookieError> {
        let host = normalize_host(host)?;
        Ok(self
            .cookies
            .values()
            .filter(|c| {
                if c.host_only {
                    host == c.domain
                } else {
                    domain_matches(&host, &c.domain)
                }
            })
            .cloned()
            .collect())
    }

    /// Get all cookies with `name` that would match `host` (ignores path/secure/samesite/expiry).
    /// Multiple results are possible (different paths/domains).
    pub fn get_for_host_and_name(
        &self,
        host: &str,
        name: &str,
    ) -> Result<Vec<Cookie>, CookieError> {
        let host = normalize_host(host)?;
        Ok(self
            .cookies
            .values()
            .filter(|c| {
                c.name == name
                    && if c.host_only {
                        host == c.domain
                    } else {
                        domain_matches(&host, &c.domain)
                    }
            })
            .cloned()
            .collect())
    }

    /// Build Cookie header value for a host, including ALL cookies that match that host.
    /// Super simple: no expiry/path/secure/samesite checks.
    pub fn cookie_header_for_host(&self, host: &str) -> Result<Option<String>, CookieError> {
        let host = normalize_host(host)?;

        let mut parts = Vec::new();

        for c in self.cookies.values() {
            // host/domain match
            let host_ok = if c.host_only {
                host == c.domain
            } else {
                domain_matches(&host, &c.domain)
            };

            if !host_ok {
                continue;
            }

            parts.push(format!("{}={}", c.name, c.value));
        }

        if parts.is_empty() {
            Ok(None)
        } else {
            Ok(Some(parts.join("; ")))
        }
    }

    /// Build Cookie header value for a host, including ONLY cookies whose names are in `names`.
    /// Super simple: no expiry/path/secure/samesite checks.
    pub fn cookie_header_for_host_names(
        &self,
        host: &str,
        names: &[&str],
    ) -> Result<Option<String>, CookieError> {
        let host = normalize_host(host)?;

        let mut parts = Vec::new();

        for c in self.cookies.values() {
            // filter by cookie name
            if !names.iter().any(|n| *n == c.name) {
                continue;
            }

            // host/domain match
            let host_ok = if c.host_only {
                host == c.domain
            } else {
                domain_matches(&host, &c.domain)
            };

            if !host_ok {
                continue;
            }

            parts.push(format!("{}={}", c.name, c.value));
        }

        if parts.is_empty() {
            Ok(None)
        } else {
            Ok(Some(parts.join("; ")))
        }
    }

    /// Manually insert a cookie by parts.
    ///
    /// Rules:
    /// - `origin_host` is required so we can validate Domain rules (like a browser).
    /// - If `domain` is None => host-only cookie for origin_host.
    /// - If `path` is None => default_path(origin_path).
    pub fn add_cookie(
        &mut self,
        origin_host: &str,
        origin_path: &str,
        name: impl Into<String>,
        value: impl Into<String>,
        domain: Option<&str>,
        path: Option<&str>,
        expires: Option<OffsetDateTime>,
        secure: bool,
        http_only: bool,
        same_site: Option<SameSite>,
        now: OffsetDateTime,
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

        // If expiry is in the past => remove any existing cookie (browser-y)
        if expires.is_some_and(|e| e <= now) {
            let key = CookieKey {
                name: name.into(),
                domain: domain_final,
                path: path_final,
            };
            self.cookies.remove(&key);
            return Ok(());
        }

        let name = name.into();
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

    /// Convenience: session cookie, host-only, default path, now_utc.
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
            OffsetDateTime::now_utc(),
        )
    }
}
