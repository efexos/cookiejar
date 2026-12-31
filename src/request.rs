//! HTTP origin, request metadata, and zero-dependency HTTP(S) URL parsing.

use crate::error::CookieError;
use crate::matcher::{normalize_host, strip_query_and_fragment};
use crate::samesite::{RequestContext, SiteContext};

/// Origin and path context for storing or querying cookies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Target host (hostname, IPv4, or IPv6 literal).
    pub host: String,
    /// Target request URI path (e.g. `"/account/settings"`).
    pub path: String,
    /// `true` if the scheme is `https`.
    pub is_https: bool,
    /// Optional top-level site partition key for CHIPS (`Partitioned`) cookies.
    pub partition_key: Option<String>,
    /// `true` for HTTP requests/responses; `false` for non-HTTP APIs (e.g. `document.cookie`).
    pub is_http_api: bool,
}

impl Origin {
    /// Construct an [`Origin`] with explicit scheme flag.
    #[must_use]
    pub fn new(host: impl Into<String>, path: impl Into<String>, is_https: bool) -> Self {
        Self {
            host: host.into(),
            path: path.into(),
            is_https,
            partition_key: None,
            is_http_api: true,
        }
    }

    /// Construct an HTTPS [`Origin`].
    #[must_use]
    pub fn https(host: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(host, path, true)
    }

    /// Construct a plain HTTP [`Origin`].
    #[must_use]
    pub fn http(host: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(host, path, false)
    }

    /// Parse an `http://` or `https://` URL string into an [`Origin`].
    ///
    /// Supports IPv4, bracketed IPv6, optional ports, and strips query/fragment components.
    pub fn from_url(url: &str) -> Result<Self, CookieError> {
        parse_http_url(url)
    }

    /// Convert an [`http::Uri`] into an [`Origin`] (requires the `http` feature).
    #[cfg(feature = "http")]
    pub fn from_http_uri(uri: &http::Uri) -> Result<Self, CookieError> {
        let is_https = match uri.scheme_str() {
            Some(s) if s.eq_ignore_ascii_case("https") => true,
            Some(s) if s.eq_ignore_ascii_case("http") => false,
            _ => return Err(CookieError::InvalidUrl),
        };
        let raw_host = uri.host().ok_or(CookieError::InvalidUrl)?;
        let host = normalize_host(raw_host).map_err(|_| CookieError::InvalidUrl)?;
        let path = uri.path();
        let path = if path.is_empty() { "/" } else { path };
        Ok(Self::new(host, path, is_https))
    }

    /// Attach a CHIPS top-level partition key (e.g. `"https://top.example"`).
    #[must_use]
    pub fn with_partition_key(mut self, key: impl Into<String>) -> Self {
        self.partition_key = Some(key.into());
        self
    }

    /// Mark whether this origin represents an HTTP API (`true`) or a non-HTTP API (`false`).
    #[must_use]
    pub const fn with_http_api(mut self, is_http_api: bool) -> Self {
        self.is_http_api = is_http_api;
        self
    }

    /// Compute the effective partition key for a `Partitioned` cookie.
    pub(crate) fn effective_partition_key(&self, normalized_host: &str) -> String {
        if let Some(ref key) = self.partition_key {
            key.clone()
        } else {
            let scheme = if self.is_https { "https" } else { "http" };
            format!("{scheme}://{normalized_host}")
        }
    }
}

/// Outgoing request context used to match cookies and build `Cookie` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestInfo {
    /// Target origin, path, scheme, partition key, and API type.
    pub origin: Origin,
    /// Same-site vs. cross-site relationship with the request initiator.
    pub site_context: SiteContext,
    /// Top-level navigation vs. subresource classification.
    pub request_context: RequestContext,
    /// HTTP request method (e.g. `"GET"`, `"POST"`).
    pub method: String,
}

impl RequestInfo {
    /// Create a [`RequestInfo`] with a specific origin and HTTP method.
    ///
    /// Defaults to [`SiteContext::SameSite`] and [`RequestContext::TopLevelNavigation`].
    #[must_use]
    pub fn new(origin: Origin, method: impl Into<String>) -> Self {
        Self {
            origin,
            site_context: SiteContext::SameSite,
            request_context: RequestContext::TopLevelNavigation,
            method: method.into(),
        }
    }

    /// Create a same-site top-level `GET` request for `origin`.
    #[must_use]
    pub fn get(origin: Origin) -> Self {
        Self::new(origin, "GET")
    }

    /// Create a same-site top-level `POST` request for `origin`.
    #[must_use]
    pub fn post(origin: Origin) -> Self {
        Self::new(origin, "POST")
    }

    /// Parse an `http://` or `https://` URL into a default same-site top-level `GET` [`RequestInfo`].
    pub fn from_url(url: &str) -> Result<Self, CookieError> {
        Ok(Self::get(Origin::from_url(url)?))
    }

    /// Convert an [`http::Uri`] into a default same-site top-level `GET` [`RequestInfo`]
    /// (requires the `http` feature).
    #[cfg(feature = "http")]
    pub fn from_http_uri(uri: &http::Uri) -> Result<Self, CookieError> {
        Ok(Self::get(Origin::from_http_uri(uri)?))
    }

    /// Set the HTTP method (e.g. `"GET"`, `"HEAD"`, `"POST"`).
    #[must_use]
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }

    /// Set the [`SiteContext`].
    #[must_use]
    pub const fn site_context(mut self, site_context: SiteContext) -> Self {
        self.site_context = site_context;
        self
    }

    /// Mark the request as [`SiteContext::SameSite`].
    #[must_use]
    pub const fn same_site(self) -> Self {
        self.site_context(SiteContext::SameSite)
    }

    /// Mark the request as [`SiteContext::CrossSite`].
    #[must_use]
    pub const fn cross_site(self) -> Self {
        self.site_context(SiteContext::CrossSite)
    }

    /// Set the [`RequestContext`].
    #[must_use]
    pub const fn request_context(mut self, request_context: RequestContext) -> Self {
        self.request_context = request_context;
        self
    }

    /// Mark the request as [`RequestContext::TopLevelNavigation`].
    #[must_use]
    pub const fn top_level(self) -> Self {
        self.request_context(RequestContext::TopLevelNavigation)
    }

    /// Mark the request as [`RequestContext::Subresource`].
    #[must_use]
    pub const fn subresource(self) -> Self {
        self.request_context(RequestContext::Subresource)
    }

    /// Set the CHIPS top-level partition key.
    #[must_use]
    pub fn partition_key(mut self, key: impl Into<String>) -> Self {
        self.origin.partition_key = Some(key.into());
        self
    }

    /// Mark whether this request comes from an HTTP API (`true`) or non-HTTP API (`false`).
    #[must_use]
    pub const fn http_api(mut self, is_http_api: bool) -> Self {
        self.origin.is_http_api = is_http_api;
        self
    }

    /// Mark this request as coming from a non-HTTP API (hides `HttpOnly` cookies).
    #[must_use]
    pub const fn non_http_api(self) -> Self {
        self.http_api(false)
    }
}

/// Lightweight zero-dependency parser for `http://` and `https://` URLs.
pub(crate) fn parse_http_url(url: &str) -> Result<Origin, CookieError> {
    let trimmed = url.trim();
    let (is_https, rest) = if let Some(prefix) = trimmed.get(..8)
        && prefix.eq_ignore_ascii_case("https://")
    {
        (true, &trimmed[8..])
    } else if let Some(prefix) = trimmed.get(..7)
        && prefix.eq_ignore_ascii_case("http://")
    {
        (false, &trimmed[7..])
    } else {
        return Err(CookieError::InvalidUrl);
    };

    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(CookieError::InvalidUrl);
    }

    let raw_host = extract_host_from_authority(authority)?;
    let host = normalize_host(raw_host).map_err(|_| CookieError::InvalidUrl)?;

    let tail = &rest[auth_end..];
    let path_clean = strip_query_and_fragment(tail);
    let path = if path_clean.is_empty() {
        "/".to_string()
    } else if path_clean.starts_with('/') {
        path_clean.to_string()
    } else {
        return Err(CookieError::InvalidUrl);
    };

    Ok(Origin::new(host, path, is_https))
}

fn extract_host_from_authority(authority: &str) -> Result<&str, CookieError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']').ok_or(CookieError::InvalidUrl)?;
        let bracketed = &authority[..=close_idx + 1];
        let remainder = &after_open[close_idx + 1..];
        if !remainder.is_empty() {
            let port_str = remainder.strip_prefix(':').ok_or(CookieError::InvalidUrl)?;
            validate_port(port_str)?;
        }
        Ok(bracketed)
    } else if let Some((host, port_str)) = authority.split_once(':') {
        validate_port(port_str)?;
        Ok(host)
    } else {
        Ok(authority)
    }
}

fn validate_port(port_str: &str) -> Result<(), CookieError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CookieError::InvalidUrl);
    }
    port_str
        .parse::<u16>()
        .map(|_| ())
        .map_err(|_| CookieError::InvalidUrl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_and_https_urls() {
        let o = Origin::from_url("HTTPS://App.Example.COM:8443/account/login?next=/#top").unwrap();
        assert!(o.is_https);
        assert_eq!(o.host, "app.example.com");
        assert_eq!(o.path, "/account/login");

        let o2 = Origin::from_url("http://[::1]:8080").unwrap();
        assert!(!o2.is_https);
        assert_eq!(o2.host, "::1");
        assert_eq!(o2.path, "/");

        let o3 = Origin::from_url("https://127.0.0.1?q=1").unwrap();
        assert_eq!(o3.host, "127.0.0.1");
        assert_eq!(o3.path, "/");

        assert_eq!(Origin::from_url("ftp://example.com"), Err(CookieError::InvalidUrl));
        assert_eq!(Origin::from_url("https://"), Err(CookieError::InvalidUrl));
        assert_eq!(
            Origin::from_url("https://example.com:99999/"),
            Err(CookieError::InvalidUrl)
        );
        assert_eq!(
            Origin::from_url("https://user@example.com/"),
            Err(CookieError::InvalidUrl)
        );
    }
}
