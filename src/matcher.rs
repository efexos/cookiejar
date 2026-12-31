//! Host, IP address, domain, path, and cookie-prefix normalization and matching (RFC 6265 / 6265bis).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cookie::Cookie;
use crate::error::CookieError;

/// Returns `true` if `host` parses as an IPv4 or IPv6 literal (with or without `[...]` brackets).
#[must_use]
pub fn is_ip_address(host: &str) -> bool {
    let trimmed = host.trim();
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unwrapped.parse::<IpAddr>().is_ok()
}

/// Normalize a request or origin host (lowercase ASCII, canonical IPv4/IPv6, single trailing dot stripped).
pub fn normalize_host(host: &str) -> Result<String, CookieError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(CookieError::BadHost);
    }

    // Handle bracketed IPv6 literal, e.g. "[::1]".
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let addr = inner.parse::<Ipv6Addr>().map_err(|_| CookieError::BadHost)?;
        return Ok(addr.to_string());
    }

    // Handle unbracketed IPv6 literal (and reject stray colons such as `host:port`).
    if trimmed.contains(':') {
        let addr = trimmed
            .parse::<Ipv6Addr>()
            .map_err(|_| CookieError::BadHost)?;
        return Ok(addr.to_string());
    }

    // Canonicalize IPv4 literals.
    if let Ok(addr) = trimmed.parse::<Ipv4Addr>() {
        return Ok(addr.to_string());
    }

    // DNS hostname: allow a single optional trailing dot (FQDN root).
    let without_trailing = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_trailing.is_empty()
        || without_trailing.starts_with('.')
        || without_trailing.ends_with('.')
        || without_trailing.contains("..")
    {
        return Err(CookieError::BadHost);
    }

    if !without_trailing.bytes().all(is_valid_host_byte) {
        return Err(CookieError::BadHost);
    }

    Ok(without_trailing.to_ascii_lowercase())
}

/// Normalize a `Domain` attribute value per RFC 6265 §5.2.3 (strips at most one leading `.`).
pub fn normalize_domain(domain: &str) -> Result<String, CookieError> {
    let trimmed = domain.trim();
    let without_leading = trimmed.strip_prefix('.').unwrap_or(trimmed);
    normalize_host(without_leading)
}

/// RFC 6265 §5.1.3 domain-matching.
///
/// IP addresses match only on exact equality and never as domain suffixes.
#[must_use]
pub fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    if is_ip_address(host) || is_ip_address(domain) {
        return false;
    }
    host.ends_with(domain)
        && host.len() > domain.len()
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// Check whether `cookie` matches a normalized `host`, respecting `host_only`.
#[must_use]
pub(crate) fn host_matches(normalized_host: &str, cookie: &Cookie) -> bool {
    if cookie.host_only {
        normalized_host == cookie.domain
    } else {
        domain_matches(normalized_host, &cookie.domain)
    }
}

/// RFC 6265 §5.1.4 path-matching (query strings and fragments on `request_path` are ignored).
#[must_use]
pub fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let req_path = strip_query_and_fragment(request_path);
    let req_path = if req_path.is_empty() { "/" } else { req_path };

    if cookie_path == "/" {
        return true;
    }
    if !req_path.starts_with(cookie_path) {
        return false;
    }
    if req_path.len() == cookie_path.len() {
        return true;
    }
    cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// Compute the RFC 6265 §5.1.4 default-path for a request URI path.
#[must_use]
pub fn default_path(origin_path: &str) -> String {
    let clean = strip_query_and_fragment(origin_path);
    if !clean.starts_with('/') || clean == "/" {
        return "/".to_string();
    }
    match clean.rfind('/') {
        Some(idx) if idx > 0 => clean[..idx].to_string(),
        _ => "/".to_string(),
    }
}

/// Validate RFC 6265bis §4.1.3 `__Secure-` and `__Host-` cookie prefixes (ASCII case-insensitive).
pub(crate) fn validate_cookie_prefix(
    name: &str,
    secure: bool,
    is_https: bool,
    has_domain_attr: bool,
    path: &str,
) -> Result<(), CookieError> {
    if name
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("__secure-"))
        && !(secure && is_https)
    {
        return Err(CookieError::InvalidPrefix);
    }

    if name
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("__host-"))
        && !(secure && is_https && !has_domain_attr && path == "/")
    {
        return Err(CookieError::InvalidPrefix);
    }

    Ok(())
}

pub(crate) fn strip_query_and_fragment(path: &str) -> &str {
    let end = path.find(['?', '#']).unwrap_or(path.len());
    &path[..end]
}

fn is_valid_host_byte(b: u8) -> bool {
    if !b.is_ascii() {
        return true;
    }
    !b.is_ascii_control()
        && !b.is_ascii_whitespace()
        && !matches!(
            b,
            b'/' | b'\\' | b'?' | b'#' | b'@' | b':' | b';' | b'[' | b']' | b'<' | b'>' | b'"'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_addresses_never_suffix_match() {
        assert!(is_ip_address("127.0.0.1"));
        assert!(is_ip_address("::1"));
        assert!(is_ip_address("[::1]"));
        assert!(!is_ip_address("example.com"));

        assert!(domain_matches("127.0.0.1", "127.0.0.1"));
        assert!(!domain_matches("127.0.0.1", "0.1"));
        assert!(!domain_matches("192.168.1.10", "1.10"));
        assert!(domain_matches("::1", "::1"));
    }

    #[test]
    fn host_and_domain_normalization() {
        assert_eq!(normalize_host("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_host("[0:0:0:0:0:0:0:1]").unwrap(), "::1");
        assert_eq!(normalize_domain(".Example.COM").unwrap(), "example.com");
        assert_eq!(normalize_domain("..example.com"), Err(CookieError::BadHost));
        assert_eq!(normalize_host("example.com:8080"), Err(CookieError::BadHost));
        assert_eq!(normalize_host("a..b.com"), Err(CookieError::BadHost));
        assert_eq!(normalize_host("bad host"), Err(CookieError::BadHost));
    }

    #[test]
    fn path_matching_and_default_path_strip_query() {
        assert_eq!(default_path("/app/login?next=/"), "/app");
        assert_eq!(default_path("/login?a=1"), "/");
        assert_eq!(default_path("/app/v1/"), "/app/v1");
        assert!(path_matches("/app?foo=1", "/app"));
        assert!(!path_matches("/apple", "/app"));
        assert!(path_matches("/app/sub", "/app"));
        assert!(path_matches("/app/sub", "/app/"));
    }

    #[test]
    fn cookie_prefix_validation() {
        assert!(validate_cookie_prefix("__Secure-id", true, true, true, "/app").is_ok());
        assert_eq!(
            validate_cookie_prefix("__secure-id", true, false, false, "/"),
            Err(CookieError::InvalidPrefix)
        );
        assert!(validate_cookie_prefix("__Host-id", true, true, false, "/").is_ok());
        assert_eq!(
            validate_cookie_prefix("__Host-id", true, true, true, "/"),
            Err(CookieError::InvalidPrefix)
        );
        assert_eq!(
            validate_cookie_prefix("__Host-id", true, true, false, "/app"),
            Err(CookieError::InvalidPrefix)
        );
    }
}
