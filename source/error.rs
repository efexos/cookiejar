use thiserror::Error;

#[derive(Debug, Error)]
pub enum CookieError {
    #[error("empty Set-Cookie header")]
    Empty,

    #[error("invalid cookie name")]
    BadName,

    #[error("invalid host")]
    BadHost,

    #[error("invalid Domain attribute for origin host")]
    InvalidDomainAttribute,

    #[error("invalid Expires attribute")]
    BadExpires,
}
