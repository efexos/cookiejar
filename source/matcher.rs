use crate::error::CookieError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CookieKey {
    pub name: String,
    pub domain: String,
    pub path: String,
}

pub(crate) fn normalize_host(h: &str) -> Result<String, CookieError> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return Err(CookieError::BadHost);
    }
    Ok(h)
}

pub(crate) fn normalize_domain(d: &str) -> Result<String, CookieError> {
    let d = d
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty() {
        return Err(CookieError::BadHost);
    }
    Ok(d)
}

pub(crate) fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        true
    } else {
        host.ends_with(domain)
            && host.len() > domain.len()
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
    }
}

pub(crate) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if cookie_path == "/" {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    if request_path.len() == cookie_path.len() {
        return true;
    }
    cookie_path.ends_with('/') || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

pub(crate) fn default_path(origin_path: &str) -> String {
    if !origin_path.starts_with('/') {
        return "/".to_string();
    }
    if origin_path == "/" {
        return "/".to_string();
    }
    if let Some(idx) = origin_path.rfind('/') {
        if idx == 0 {
            "/".to_string()
        } else {
            origin_path[..idx].to_string()
        }
    } else {
        "/".to_string()
    }
}
