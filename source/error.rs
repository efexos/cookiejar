use std::error::Error;
use std::fmt;

/// Errors returned by cookie parsing, validation, and jar operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieError {
    /// The `Set-Cookie` header was empty.
    Empty,
    /// The cookie name or `name=value` pair was missing or invalid.
    BadName,
    /// The host or domain was empty after normalization.
    BadHost,
    /// The `Domain` attribute did not domain-match the response origin host.
    InvalidDomainAttribute,
    /// The `Expires` attribute could not be parsed as a valid HTTP-date.
    BadExpires,
}

impl fmt::Display for CookieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty Set-Cookie header"),
            Self::BadName => f.write_str("invalid cookie name"),
            Self::BadHost => f.write_str("invalid host"),
            Self::InvalidDomainAttribute => f.write_str("invalid Domain attribute for origin host"),
            Self::BadExpires => f.write_str("invalid Expires attribute"),
        }
    }
}

impl Error for CookieError {}
