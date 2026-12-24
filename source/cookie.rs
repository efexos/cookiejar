use crate::samesite::SameSite;
use crate::timestamp::Timestamp;

/// A stored HTTP cookie with its normalized domain, path, and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub expires: Option<Timestamp>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<SameSite>,
    pub created_at: Timestamp,
}

impl Cookie {
    /// Returns `true` if this cookie has an expiry timestamp at or before `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expires.is_some_and(|e| e <= now)
    }
}
