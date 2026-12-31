//! Error types for cookie parsing, validation, and jar operations.

use std::error::Error;
use std::fmt;

/// Errors returned by cookie parsing, validation, URL parsing, and jar operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieError {
    /// The `Set-Cookie` or `Cookie` header was empty or whitespace-only.
    Empty,
    /// The cookie name was missing or contained invalid RFC 9110 token characters.
    BadName,
    /// The cookie value contained invalid characters (such as control characters or `;`).
    BadValue,
    /// The host or domain was empty or syntactically invalid after normalization.
    BadHost,
    /// The `Domain` attribute did not domain-match the response origin host.
    InvalidDomainAttribute,
    /// The `Domain` attribute matched a rejected public suffix (e.g. a top-level domain).
    PublicSuffixDomain,
    /// The `Expires` attribute could not be parsed as a valid date.
    BadExpires,
    /// The `Max-Age` attribute was syntactically invalid.
    BadMaxAge,
    /// The cookie violated `__Secure-` or `__Host-` prefix requirements (RFC 6265bis §4.1.3).
    InvalidPrefix,
    /// `SameSite=None` was specified without the `Secure` attribute (RFC 6265bis §5.7).
    SameSiteNoneRequiresSecure,
    /// `Partitioned` was specified without the `Secure` attribute (CHIPS).
    PartitionedRequiresSecure,
    /// A non-HTTPS origin attempted to set, overwrite, or delete a `Secure` cookie.
    SecureOriginRequired,
    /// A non-HTTP API attempted to set, overwrite, or delete an `HttpOnly` cookie.
    HttpOnlyOverwriteDenied,
    /// The cookie exceeded the configured maximum byte length.
    CookieTooLarge,
    /// A URL string could not be parsed into an HTTP or HTTPS origin and path.
    InvalidUrl,
    /// A formatted `Cookie` header value could not be converted into an HTTP header value.
    InvalidHeaderValue,
}

impl fmt::Display for CookieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty cookie header"),
            Self::BadName => f.write_str("invalid cookie name"),
            Self::BadValue => f.write_str("invalid cookie value"),
            Self::BadHost => f.write_str("invalid host or domain"),
            Self::InvalidDomainAttribute => {
                f.write_str("invalid Domain attribute for origin host")
            }
            Self::PublicSuffixDomain => {
                f.write_str("Domain attribute matches a public suffix")
            }
            Self::BadExpires => f.write_str("invalid Expires attribute"),
            Self::BadMaxAge => f.write_str("invalid Max-Age attribute"),
            Self::InvalidPrefix => {
                f.write_str("cookie violates __Secure- or __Host- prefix requirements")
            }
            Self::SameSiteNoneRequiresSecure => {
                f.write_str("SameSite=None cookies must include the Secure attribute")
            }
            Self::PartitionedRequiresSecure => {
                f.write_str("Partitioned cookies must include the Secure attribute")
            }
            Self::SecureOriginRequired => {
                f.write_str("non-HTTPS origin cannot set or modify a Secure cookie")
            }
            Self::HttpOnlyOverwriteDenied => {
                f.write_str("non-HTTP API cannot set or modify an HttpOnly cookie")
            }
            Self::CookieTooLarge => f.write_str("cookie exceeds maximum configured byte size"),
            Self::InvalidUrl => f.write_str("invalid HTTP/HTTPS URL"),
            Self::InvalidHeaderValue => f.write_str("invalid HTTP header value"),
        }
    }
}

impl Error for CookieError {}
