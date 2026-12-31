//! `SameSite` cookie attribute and cross-site transmission rules (RFC 6265bis).

use std::fmt;
use std::str::FromStr;

use crate::error::CookieError;

/// `SameSite` cookie attribute controlling cross-site transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SameSite {
    /// Cookie is sent on same-site requests and cross-site top-level safe navigations.
    Lax,
    /// Cookie is sent only on same-site requests.
    Strict,
    /// Cookie is sent on both same-site and cross-site requests (requires `Secure`).
    None,
}

impl SameSite {
    /// Canonical attribute string representation (`"Lax"`, `"Strict"`, or `"None"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
            Self::None => "None",
        }
    }
}

impl fmt::Display for SameSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SameSite {
    type Err = CookieError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("lax") {
            Ok(Self::Lax)
        } else if trimmed.eq_ignore_ascii_case("strict") {
            Ok(Self::Strict)
        } else if trimmed.eq_ignore_ascii_case("none") {
            Ok(Self::None)
        } else {
            Err(CookieError::BadValue)
        }
    }
}

/// Request classification used for `SameSite=Lax` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RequestContext {
    /// Top-level document navigation (e.g. clicking a link or entering a URL).
    #[default]
    TopLevelNavigation,
    /// Subresource request (e.g. `fetch`, `<img>`, XHR, iframe).
    Subresource,
}

/// Origin relationship between the request initiator and target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SiteContext {
    /// Request initiated from the same registrable site as the target.
    #[default]
    SameSite,
    /// Request initiated from a different site than the target.
    CrossSite,
}

/// Returns `true` if `method` is an RFC 9110 §9.2.1 safe HTTP method
/// (`GET`, `HEAD`, `OPTIONS`, or `TRACE`, matched ASCII case-insensitively).
#[must_use]
pub fn is_safe_http_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("TRACE")
}

pub(crate) fn samesite_allows(
    ss: Option<SameSite>,
    default_same_site: SameSite,
    site_ctx: SiteContext,
    req_ctx: RequestContext,
    method: &str,
) -> bool {
    let effective = ss.unwrap_or(default_same_site);
    match effective {
        SameSite::None => true,
        SameSite::Strict => site_ctx == SiteContext::SameSite,
        SameSite::Lax => {
            site_ctx == SiteContext::SameSite
                || (req_ctx == RequestContext::TopLevelNavigation && is_safe_http_method(method))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lax_allows_all_safe_methods_on_cross_site_top_level() {
        for safe in ["GET", "get", "HEAD", "OPTIONS", "TRACE"] {
            assert!(samesite_allows(
                Some(SameSite::Lax),
                SameSite::Lax,
                SiteContext::CrossSite,
                RequestContext::TopLevelNavigation,
                safe,
            ));
        }
        for unsafe_m in ["POST", "PUT", "DELETE", "PATCH"] {
            assert!(!samesite_allows(
                Some(SameSite::Lax),
                SameSite::Lax,
                SiteContext::CrossSite,
                RequestContext::TopLevelNavigation,
                unsafe_m,
            ));
        }
    }

    #[test]
    fn default_same_site_applies_when_omitted() {
        assert!(!samesite_allows(
            None,
            SameSite::Lax,
            SiteContext::CrossSite,
            RequestContext::Subresource,
            "GET",
        ));
        assert!(samesite_allows(
            None,
            SameSite::None,
            SiteContext::CrossSite,
            RequestContext::Subresource,
            "GET",
        ));
    }
}
