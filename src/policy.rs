//! Jar configuration, storage quotas, parsing modes, and pluggable public-suffix checks.

use std::fmt;
use std::sync::Arc;

use crate::matcher::{is_ip_address, normalize_domain};
use crate::samesite::SameSite;

/// 400 days in seconds (RFC 6265bis §5.5 maximum cookie lifetime cap).
pub const RFC6265BIS_MAX_LIFETIME_SECS: i64 = 400 * 86_400;

/// Strictness mode for parsing `Set-Cookie` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ParseMode {
    /// Browser-compatible RFC 6265 §5.2 parsing: uses the flexible §5.1.1 date parser
    /// and ignores malformed `Expires` / `Max-Age` attributes instead of failing the cookie.
    #[default]
    Lenient,
    /// Strict RFC 6265 §4.1.1 / RFC 9110 parsing: enforces `cookie-octet` value syntax
    /// and returns errors on invalid `Expires` or `Max-Age` attributes.
    Strict,
}

/// Capacity and lifetime limits enforced by a [`CookieJar`](crate::CookieJar).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct JarLimits {
    /// Maximum total cookies retained in the jar (RFC 6265 §6.1 recommends at least 3,000).
    pub max_cookies: usize,
    /// Maximum cookies retained for a single normalized domain (RFC 6265 §6.1 recommends at least 50).
    pub max_cookies_per_domain: usize,
    /// Maximum `name.len() + value.len()` in bytes (RFC 6265 §6.1 recommends 4,096).
    pub max_cookie_bytes: usize,
    /// Optional upper bound in seconds for `Expires` / `Max-Age` relative to `now`
    /// (defaults to 400 days per RFC 6265bis §5.5).
    pub max_lifetime_secs: Option<i64>,
}

impl Default for JarLimits {
    fn default() -> Self {
        Self {
            max_cookies: 3_000,
            max_cookies_per_domain: 50,
            max_cookie_bytes: 4_096,
            max_lifetime_secs: Some(RFC6265BIS_MAX_LIFETIME_SECS),
        }
    }
}

impl JarLimits {
    /// Disable all capacity, byte-length, and lifetime limits.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            max_cookies: usize::MAX,
            max_cookies_per_domain: usize::MAX,
            max_cookie_bytes: usize::MAX,
            max_lifetime_secs: None,
        }
    }
}

/// Policy configuration governing parsing, security enforcement, and quotas for a jar.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct JarConfig {
    /// Header parsing mode (`Lenient` vs. `Strict`).
    pub parse_mode: ParseMode,
    /// Effective `SameSite` policy when a cookie omits the `SameSite` attribute.
    pub default_same_site: SameSite,
    /// Reject `SameSite=None` cookies that do not set `Secure` (RFC 6265bis §5.7).
    pub require_secure_for_samesite_none: bool,
    /// Reject `Partitioned` cookies that do not set `Secure` (CHIPS).
    pub require_secure_for_partitioned: bool,
    /// Enforce `__Secure-` and `__Host-` prefix rules (RFC 6265bis §4.1.3).
    pub enforce_cookie_prefixes: bool,
    /// Prevent non-HTTPS origins from setting, overwriting, or deleting `Secure` cookies.
    pub protect_secure_cookies_from_insecure_origins: bool,
    /// Reject `Domain` attributes matching a public suffix (unless exact host match).
    pub reject_public_suffix_domains: bool,
    /// Storage quotas and expiry clamping.
    pub limits: JarLimits,
}

impl Default for JarConfig {
    fn default() -> Self {
        Self::modern()
    }
}

impl JarConfig {
    /// Modern RFC 6265bis browser-aligned defaults:
    /// - `Lenient` attribute parsing
    /// - `SameSite=Lax` default when omitted
    /// - `Secure` required for `SameSite=None` and `Partitioned`
    /// - `__Secure-` / `__Host-` prefix enforcement
    /// - Secure-cookie overwrite protection from HTTP origins
    /// - Public-suffix domain rejection
    /// - Standard RFC 6265 / 6265bis storage and 400-day lifetime limits
    #[must_use]
    pub fn modern() -> Self {
        Self {
            parse_mode: ParseMode::Lenient,
            default_same_site: SameSite::Lax,
            require_secure_for_samesite_none: true,
            require_secure_for_partitioned: true,
            enforce_cookie_prefixes: true,
            protect_secure_cookies_from_insecure_origins: true,
            reject_public_suffix_domains: true,
            limits: JarLimits::default(),
        }
    }

    /// Strict RFC validation preset (same security rules as [`JarConfig::modern`] plus [`ParseMode::Strict`]).
    #[must_use]
    pub fn strict() -> Self {
        Self {
            parse_mode: ParseMode::Strict,
            ..Self::modern()
        }
    }

    /// Permissive / legacy preset (disables modern RFC 6265bis restrictions and quotas).
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            parse_mode: ParseMode::Lenient,
            default_same_site: SameSite::None,
            require_secure_for_samesite_none: false,
            require_secure_for_partitioned: false,
            enforce_cookie_prefixes: false,
            protect_secure_cookies_from_insecure_origins: false,
            reject_public_suffix_domains: false,
            limits: JarLimits::unlimited(),
        }
    }

    /// Set the parsing mode.
    #[must_use]
    pub const fn with_parse_mode(mut self, mode: ParseMode) -> Self {
        self.parse_mode = mode;
        self
    }

    /// Set the default `SameSite` policy applied when a cookie omits `SameSite`.
    #[must_use]
    pub const fn with_default_same_site(mut self, same_site: SameSite) -> Self {
        self.default_same_site = same_site;
        self
    }

    /// Set jar storage and lifetime limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: JarLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Configure whether `SameSite=None` requires `Secure`.
    #[must_use]
    pub const fn with_require_secure_for_samesite_none(mut self, enabled: bool) -> Self {
        self.require_secure_for_samesite_none = enabled;
        self
    }

    /// Configure whether `Partitioned` requires `Secure`.
    #[must_use]
    pub const fn with_require_secure_for_partitioned(mut self, enabled: bool) -> Self {
        self.require_secure_for_partitioned = enabled;
        self
    }

    /// Configure whether `__Secure-` and `__Host-` prefixes are enforced.
    #[must_use]
    pub const fn with_enforce_cookie_prefixes(mut self, enabled: bool) -> Self {
        self.enforce_cookie_prefixes = enabled;
        self
    }

    /// Configure whether non-HTTPS origins are blocked from modifying `Secure` cookies.
    #[must_use]
    pub const fn with_protect_secure_cookies(mut self, enabled: bool) -> Self {
        self.protect_secure_cookies_from_insecure_origins = enabled;
        self
    }

    /// Configure whether public-suffix `Domain` attributes are rejected.
    #[must_use]
    pub const fn with_reject_public_suffix_domains(mut self, enabled: bool) -> Self {
        self.reject_public_suffix_domains = enabled;
        self
    }
}

/// Pluggable public-suffix checker for blocking supercookies (e.g. `Domain=com` or `Domain=co.uk`).
///
/// Downstream callers who need the complete Mozilla Public Suffix List can implement
/// this trait and attach it via [`CookieJar::with_public_suffix_checker`](crate::CookieJar::with_public_suffix_checker)
/// without adding any dependency to `cookiejar`.
pub trait PublicSuffixChecker: Send + Sync {
    /// Returns `true` if `normalized_domain` (lowercase, no leading/trailing dot) is a public suffix.
    fn is_public_suffix(&self, normalized_domain: &str) -> bool;
}

/// Zero-dependency default public-suffix checker.
///
/// Rejects:
/// - All single-label domains (top-level domains like `com`, `org`, `net`, `localhost`)
/// - Common multi-label public suffixes (e.g. `co.uk`, `com.au`, `co.jp`, `github.io`, `vercel.app`)
///
/// Note: per RFC 6265 §5.3 Step 5, if `Domain` equals the request origin host itself
/// (such as `localhost`), the cookie is still accepted as a host-only cookie.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultPublicSuffixChecker;

// Sorted ASCII lexicographically for O(log n) binary search.
const COMMON_MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.jp",
    "ac.uk",
    "amazonaws.com",
    "appspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.th",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.co",
    "com.hk",
    "com.mx",
    "com.my",
    "com.pe",
    "com.ph",
    "com.pl",
    "com.ru",
    "com.sa",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.vn",
    "edu.au",
    "edu.cn",
    "edu.uk",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "go.jp",
    "gov.au",
    "gov.br",
    "gov.uk",
    "herokuapp.com",
    "ne.jp",
    "net.au",
    "net.br",
    "net.cn",
    "net.nz",
    "net.uk",
    "netlify.app",
    "or.jp",
    "org.au",
    "org.br",
    "org.cn",
    "org.nz",
    "org.uk",
    "pages.dev",
    "render.com",
    "s3.amazonaws.com",
    "vercel.app",
    "web.app",
    "workers.dev",
];

impl PublicSuffixChecker for DefaultPublicSuffixChecker {
    fn is_public_suffix(&self, normalized_domain: &str) -> bool {
        if is_ip_address(normalized_domain) {
            return false;
        }
        if !normalized_domain.contains('.') {
            return true;
        }
        COMMON_MULTI_LABEL_PUBLIC_SUFFIXES
            .binary_search(&normalized_domain)
            .is_ok()
    }
}

/// Public-suffix checker that allows every domain (useful for tests or isolated intranets).
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllSuffixes;

impl PublicSuffixChecker for AllowAllSuffixes {
    fn is_public_suffix(&self, _normalized_domain: &str) -> bool {
        false
    }
}

/// Public-suffix checker backed by a caller-supplied list of suffixes.
#[derive(Debug, Clone, Default)]
pub struct StaticSuffixList {
    suffixes: Vec<String>,
}

impl StaticSuffixList {
    /// Build a checker from an iterator of suffix strings (each normalized to lowercase).
    #[must_use]
    pub fn new<I, S>(iter: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut suffixes: Vec<String> = iter
            .into_iter()
            .filter_map(|s| normalize_domain(s.as_ref()).ok())
            .collect();
        suffixes.sort();
        suffixes.dedup();
        Self { suffixes }
    }
}

impl PublicSuffixChecker for StaticSuffixList {
    fn is_public_suffix(&self, normalized_domain: &str) -> bool {
        self.suffixes
            .binary_search_by(|s| s.as_str().cmp(normalized_domain))
            .is_ok()
    }
}

/// Adapter allowing any `Fn(&str) -> bool + Send + Sync` closure to act as a [`PublicSuffixChecker`].
pub struct FnSuffixChecker<F>(pub F);

impl<F> PublicSuffixChecker for FnSuffixChecker<F>
where
    F: Fn(&str) -> bool + Send + Sync,
{
    fn is_public_suffix(&self, normalized_domain: &str) -> bool {
        (self.0)(normalized_domain)
    }
}

#[derive(Clone)]
pub(crate) struct PslHandle(Arc<dyn PublicSuffixChecker>);

impl PslHandle {
    pub(crate) fn new(checker: impl PublicSuffixChecker + 'static) -> Self {
        Self(Arc::new(checker))
    }

    pub(crate) fn is_public_suffix(&self, normalized_domain: &str) -> bool {
        self.0.is_public_suffix(normalized_domain)
    }
}

impl Default for PslHandle {
    fn default() -> Self {
        Self::new(DefaultPublicSuffixChecker)
    }
}

impl fmt::Debug for PslHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicSuffixChecker(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_psl_table_is_strictly_sorted() {
        for pair in COMMON_MULTI_LABEL_PUBLIC_SUFFIXES.windows(2) {
            assert!(
                pair[0] < pair[1],
                "PSL table out of order: {} >= {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn psl_checkers_work() {
        let default = DefaultPublicSuffixChecker;
        assert!(default.is_public_suffix("com"));
        assert!(default.is_public_suffix("co.uk"));
        assert!(default.is_public_suffix("github.io"));
        assert!(!default.is_public_suffix("example.com"));
        assert!(!default.is_public_suffix("app.co.uk"));

        let custom = StaticSuffixList::new(["corp.internal", ".staging.local"]);
        assert!(custom.is_public_suffix("corp.internal"));
        assert!(custom.is_public_suffix("staging.local"));
        assert!(!custom.is_public_suffix("app.corp.internal"));

        let closure = FnSuffixChecker(|d: &str| d == "blocked.test");
        assert!(closure.is_public_suffix("blocked.test"));
        assert!(!closure.is_public_suffix("ok.test"));
    }
}
