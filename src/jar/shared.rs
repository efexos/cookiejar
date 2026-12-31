//! Thread-safe [`SharedCookieJar`] built on `std::sync::{Arc, RwLock}`.

use std::sync::{Arc, PoisonError, RwLock};

use crate::cookie::{Cookie, CookieBuilder};
use crate::error::CookieError;
use crate::jar::{CookieJar, StoreOutcome, StoreReport};
use crate::policy::JarConfig;
use crate::request::{Origin, RequestInfo};
use crate::timestamp::Timestamp;

/// Concurrency-safe, cheaply cloneable wrapper around [`CookieJar`].
///
/// Non-mutating queries (`*_at` methods and [`SharedCookieJar::read`]) take a shared
/// read lock so concurrent outgoing requests do not block one another.
#[derive(Debug, Default, Clone)]
pub struct SharedCookieJar {
    inner: Arc<RwLock<CookieJar>>,
}

impl SharedCookieJar {
    /// Create an empty [`SharedCookieJar`] with default [`JarConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::from_jar(CookieJar::new())
    }

    /// Create an empty [`SharedCookieJar`] with a custom [`JarConfig`].
    #[must_use]
    pub fn with_config(config: JarConfig) -> Self {
        Self::from_jar(CookieJar::with_config(config))
    }

    /// Wrap an existing [`CookieJar`].
    #[must_use]
    pub fn from_jar(jar: CookieJar) -> Self {
        Self {
            inner: Arc::new(RwLock::new(jar)),
        }
    }

    /// Run a closure with shared read access to the underlying [`CookieJar`].
    pub fn read<R>(&self, f: impl FnOnce(&CookieJar) -> R) -> R {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        f(&guard)
    }

    /// Run a closure with exclusive write access to the underlying [`CookieJar`].
    pub fn write<R>(&self, f: impl FnOnce(&mut CookieJar) -> R) -> R {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    /// Return a cloned [`CookieJar`] snapshot.
    #[must_use]
    pub fn snapshot(&self) -> CookieJar {
        self.read(Clone::clone)
    }

    /// Return the number of cookies currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read(CookieJar::len)
    }

    /// Return `true` if the jar contains no cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read(CookieJar::is_empty)
    }

    /// Remove all cookies from the jar.
    pub fn clear(&self) {
        self.write(CookieJar::clear);
    }

    /// Remove all cookies expired at or before `now`, returning the count removed.
    pub fn cleanup_expired(&self, now: Timestamp) -> usize {
        self.write(|jar| jar.cleanup_expired(now))
    }

    /// Remove all session cookies, returning the count removed.
    pub fn clear_session_cookies(&self) -> usize {
        self.write(CookieJar::clear_session_cookies)
    }

    /// Store a single `Set-Cookie` header at `now`.
    pub fn store_set_cookie(
        &self,
        set_cookie: &str,
        origin: &Origin,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        self.write(|jar| jar.store_set_cookie(set_cookie, origin, now))
    }

    /// Store a single `Set-Cookie` header at [`Timestamp::now`].
    pub fn store_set_cookie_now(
        &self,
        set_cookie: &str,
        origin: &Origin,
    ) -> Result<StoreOutcome, CookieError> {
        self.store_set_cookie(set_cookie, origin, Timestamp::now())
    }

    /// Store a single `Set-Cookie` header for `url` at `now`.
    pub fn store_set_cookie_for_url(
        &self,
        set_cookie: &str,
        url: &str,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        self.write(|jar| jar.store_set_cookie_for_url(set_cookie, url, now))
    }

    /// Store a single `Set-Cookie` header for `url` at [`Timestamp::now`].
    pub fn store_set_cookie_for_url_now(
        &self,
        set_cookie: &str,
        url: &str,
    ) -> Result<StoreOutcome, CookieError> {
        self.store_set_cookie_for_url(set_cookie, url, Timestamp::now())
    }

    /// Store multiple `Set-Cookie` header values at `now`.
    pub fn store_from_set_cookie_headers<'a, I>(
        &self,
        values: I,
        origin: &Origin,
        now: Timestamp,
    ) -> StoreReport
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.write(|jar| jar.store_from_set_cookie_headers(values, origin, now))
    }

    /// Store cookies from `(header_name, header_value)` pairs at `now`.
    pub fn store_from_headers<'a, I>(
        &self,
        headers: I,
        origin: &Origin,
        now: Timestamp,
    ) -> StoreReport
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        self.write(|jar| jar.store_from_headers(headers, origin, now))
    }

    /// Directly insert a pre-built [`Cookie`] at `now`.
    pub fn insert(&self, cookie: Cookie, now: Timestamp) -> Result<StoreOutcome, CookieError> {
        self.write(|jar| jar.insert(cookie, now))
    }

    /// Insert a cookie built via [`CookieBuilder`] for `origin` at `now`.
    pub fn insert_for_origin(
        &self,
        origin: &Origin,
        builder: CookieBuilder,
        now: Timestamp,
    ) -> Result<StoreOutcome, CookieError> {
        self.write(|jar| jar.insert_for_origin(origin, builder, now))
    }

    /// Build a `Cookie` header using a **shared read lock** (does not update `last_access_at`).
    pub fn cookie_header_value_at(
        &self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        self.read(|jar| jar.cookie_header_value_at(req, now))
    }

    /// Build a `Cookie` header using a write lock (purges expired cookies and updates `last_access_at`).
    pub fn cookie_header_value(
        &self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        self.write(|jar| jar.cookie_header_value(req, now))
    }

    /// Build a `Cookie` header at [`Timestamp::now`] using a write lock.
    pub fn cookie_header_value_now(
        &self,
        req: &RequestInfo,
    ) -> Result<Option<String>, CookieError> {
        self.cookie_header_value(req, Timestamp::now())
    }

    /// Build a `Cookie` header for `url` using a **shared read lock**.
    pub fn cookie_header_for_url_at(
        &self,
        url: &str,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        self.read(|jar| jar.cookie_header_for_url_at(url, now))
    }

    /// Build a `Cookie` header for `url` using a write lock (purges expired cookies and updates `last_access_at`).
    pub fn cookie_header_for_url(
        &self,
        url: &str,
        now: Timestamp,
    ) -> Result<Option<String>, CookieError> {
        self.write(|jar| jar.cookie_header_for_url(url, now))
    }

    /// Build a `Cookie` header for `url` at [`Timestamp::now`] using a write lock.
    pub fn cookie_header_for_url_now(&self, url: &str) -> Result<Option<String>, CookieError> {
        self.cookie_header_for_url(url, Timestamp::now())
    }

    /// Store cookies from an [`http::HeaderMap`] (requires the `http` feature).
    #[cfg(feature = "http")]
    pub fn store_from_http_headers(
        &self,
        headers: &http::HeaderMap,
        origin: &Origin,
        now: Timestamp,
    ) -> StoreReport {
        self.write(|jar| jar.store_from_http_headers(headers, origin, now))
    }

    /// Build an [`http::HeaderValue`] using a **shared read lock** (requires the `http` feature).
    #[cfg(feature = "http")]
    pub fn cookie_header_http_value_at(
        &self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<http::HeaderValue>, CookieError> {
        self.read(|jar| jar.cookie_header_http_value_at(req, now))
    }

    /// Apply matching cookies to an [`http::HeaderMap`] using a **shared read lock**
    /// (requires the `http` feature).
    #[cfg(feature = "http")]
    pub fn apply_to_http_headers_at(
        &self,
        headers: &mut http::HeaderMap,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<bool, CookieError> {
        self.read(|jar| jar.apply_to_http_headers_at(headers, req, now))
    }
}

impl From<CookieJar> for SharedCookieJar {
    fn from(jar: CookieJar) -> Self {
        Self::from_jar(jar)
    }
}
