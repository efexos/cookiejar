//! Modular HTTP cookie jar implementation.

mod eviction;
#[cfg(feature = "http")]
pub mod http_ext;
pub mod ingest;
pub mod query;
pub mod shared;

use std::collections::HashMap;
use std::collections::hash_map::{IntoValues, Values};

use crate::cookie::{Cookie, CookieKey};
use crate::error::CookieError;
use crate::matcher::{host_matches, normalize_host};
use crate::policy::{JarConfig, PslHandle, PublicSuffixChecker};
use crate::timestamp::Timestamp;

pub use ingest::{StoreFailure, StoreOutcome, StoreReport};
pub use shared::SharedCookieJar;

/// In-memory HTTP cookie jar implementing RFC 6265 / RFC 6265bis storage,
/// matching, expiry, eviction, CHIPS partitioning, and `SameSite` rules.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CookieJar {
    #[cfg_attr(feature = "serde", serde(with = "serde_cookies"))]
    pub(crate) cookies: HashMap<CookieKey, Cookie>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub(crate) config: JarConfig,
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) psl: PslHandle,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for CookieJar {
    fn eq(&self, other: &Self) -> bool {
        self.cookies == other.cookies && self.config == other.config
    }
}

impl Eq for CookieJar {}

impl CookieJar {
    /// Create an empty cookie jar with default modern RFC 6265bis configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(JarConfig::default())
    }

    /// Create an empty cookie jar with an explicit [`JarConfig`].
    #[must_use]
    pub fn with_config(config: JarConfig) -> Self {
        Self {
            cookies: HashMap::new(),
            config,
            psl: PslHandle::default(),
        }
    }

    /// Attach a custom [`PublicSuffixChecker`] (builder-style).
    #[must_use]
    pub fn with_public_suffix_checker(
        mut self,
        checker: impl PublicSuffixChecker + 'static,
    ) -> Self {
        self.psl = PslHandle::new(checker);
        self
    }

    /// Replace the jar's [`PublicSuffixChecker`].
    pub fn set_public_suffix_checker(&mut self, checker: impl PublicSuffixChecker + 'static) {
        self.psl = PslHandle::new(checker);
    }

    /// Borrow the jar's current [`JarConfig`].
    #[must_use]
    pub const fn config(&self) -> &JarConfig {
        &self.config
    }

    /// Mutably borrow the jar's [`JarConfig`].
    pub fn config_mut(&mut self) -> &mut JarConfig {
        &mut self.config
    }

    /// Return the total number of cookies currently stored (including any not yet purged as expired).
    #[must_use]
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Return `true` if the jar contains no cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Remove all cookies from the jar.
    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Remove all cookies whose expiry timestamp is at or before `now`,
    /// returning the number of cookies removed.
    pub fn cleanup_expired(&mut self, now: Timestamp) -> usize {
        let before = self.cookies.len();
        self.cookies.retain(|_, c| !c.is_expired_at(now));
        before - self.cookies.len()
    }

    /// Remove all session cookies (those without an explicit `Expires` / `Max-Age`),
    /// returning the number of cookies removed.
    pub fn clear_session_cookies(&mut self) -> usize {
        let before = self.cookies.len();
        self.cookies.retain(|_, c| c.is_persistent());
        before - self.cookies.len()
    }

    /// Remove all cookies matching `host` and return the number of cookies removed.
    pub fn clear_for_host(&mut self, host: &str) -> Result<usize, CookieError> {
        let host = normalize_host(host)?;
        let before = self.cookies.len();
        self.cookies.retain(|_, c| !host_matches(&host, c));
        Ok(before - self.cookies.len())
    }

    /// Look up a cookie by its exact [`CookieKey`].
    #[must_use]
    pub fn get(&self, key: &CookieKey) -> Option<&Cookie> {
        self.cookies.get(key)
    }

    /// Return `true` if a cookie with `key` is stored in the jar.
    #[must_use]
    pub fn contains_key(&self, key: &CookieKey) -> bool {
        self.cookies.contains_key(key)
    }

    /// Remove and return the cookie matching `key`, if present.
    pub fn remove(&mut self, key: &CookieKey) -> Option<Cookie> {
        self.cookies.remove(key)
    }

    /// Retain only cookies for which `predicate` returns `true`.
    pub fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&Cookie) -> bool,
    {
        self.cookies.retain(|_, c| predicate(c));
    }

    /// Iterate over all cookies currently stored in the jar.
    pub fn iter(&self) -> Values<'_, CookieKey, Cookie> {
        self.cookies.values()
    }

    /// Iterate over all persistent (non-session) cookies that are not expired at `now`.
    pub fn persistent_cookies(&self, now: Timestamp) -> impl Iterator<Item = &Cookie> {
        self.cookies
            .values()
            .filter(move |c| c.is_persistent() && !c.is_expired_at(now))
    }

    /// Merge non-expired cookies from `other` into `self` at `now`,
    /// enforcing this jar's quotas and creation-time rules.
    ///
    /// Returns the number of cookies stored or updated.
    pub fn merge(&mut self, other: &CookieJar, now: Timestamp) -> usize {
        let mut merged = 0usize;
        for cookie in other.iter() {
            if cookie.is_expired_at(now) {
                continue;
            }
            if matches!(
                self.insert(cookie.clone(), now),
                Ok(StoreOutcome::Stored | StoreOutcome::Updated)
            ) {
                merged += 1;
            }
        }
        merged
    }

    /// Wrap this jar in a thread-safe [`SharedCookieJar`].
    #[must_use]
    pub fn into_shared(self) -> SharedCookieJar {
        SharedCookieJar::from_jar(self)
    }
}

impl IntoIterator for CookieJar {
    type Item = Cookie;
    type IntoIter = IntoValues<CookieKey, Cookie>;

    fn into_iter(self) -> Self::IntoIter {
        self.cookies.into_values()
    }
}

impl<'a> IntoIterator for &'a CookieJar {
    type Item = &'a Cookie;
    type IntoIter = Values<'a, CookieKey, Cookie>;

    fn into_iter(self) -> Self::IntoIter {
        self.cookies.values()
    }
}

impl Extend<Cookie> for CookieJar {
    fn extend<T: IntoIterator<Item = Cookie>>(&mut self, iter: T) {
        for cookie in iter {
            let key = cookie.key();
            self.cookies.insert(key, cookie);
        }
    }
}

impl FromIterator<Cookie> for CookieJar {
    fn from_iter<T: IntoIterator<Item = Cookie>>(iter: T) -> Self {
        let mut jar = Self::new();
        jar.extend(iter);
        jar
    }
}

/// Custom serde adapter that encodes the jar's cookie map as a deterministically sorted
/// sequence of [`Cookie`] objects, ensuring compatibility with JSON, TOML, YAML, and binary formats.
#[cfg(feature = "serde")]
mod serde_cookies {
    use std::collections::HashMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::cookie::{Cookie, CookieKey};

    pub(super) fn serialize<S>(
        cookies: &HashMap<CookieKey, Cookie>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut list: Vec<&Cookie> = cookies.values().collect();
        list.sort_by(|a, b| {
            a.domain
                .cmp(&b.domain)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.partition_key.cmp(&b.partition_key))
        });
        list.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<HashMap<CookieKey, Cookie>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let list = Vec::<Cookie>::deserialize(deserializer)?;
        let mut map = HashMap::with_capacity(list.len());
        for cookie in list {
            map.insert(cookie.key(), cookie);
        }
        Ok(map)
    }
}
