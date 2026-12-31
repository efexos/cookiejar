//! Integrations with the `http` crate (`HeaderMap`, `HeaderValue`, and `Uri`).

use http::header::{COOKIE, HeaderMap, HeaderValue, SET_COOKIE};
use http::Uri;

use crate::error::CookieError;
use crate::jar::{CookieJar, StoreReport};
use crate::request::{Origin, RequestInfo};
use crate::timestamp::Timestamp;

impl CookieJar {
    /// Store or update cookies from an [`http::HeaderMap`].
    ///
    /// Non-UTF-8 `Set-Cookie` header values are recorded as [`CookieError::BadValue`] failures.
    pub fn store_from_http_headers(
        &mut self,
        headers: &HeaderMap,
        origin: &Origin,
        now: Timestamp,
    ) -> StoreReport {
        let mut report = StoreReport::default();
        for (index, raw) in headers.get_all(SET_COOKIE).iter().enumerate() {
            match raw.to_str() {
                Ok(s) => {
                    let res = self.store_set_cookie(s, origin, now);
                    report.record(index, res);
                }
                Err(_) => report.record(index, Err(CookieError::BadValue)),
            }
        }
        report
    }

    /// Convenience wrapper around [`CookieJar::store_from_http_headers`] using [`Timestamp::now`].
    pub fn store_from_http_headers_now(
        &mut self,
        headers: &HeaderMap,
        origin: &Origin,
    ) -> StoreReport {
        self.store_from_http_headers(headers, origin, Timestamp::now())
    }

    /// Store cookies from `headers` using an [`http::Uri`] to derive the [`Origin`].
    pub fn store_from_http_uri(
        &mut self,
        headers: &HeaderMap,
        uri: &Uri,
        now: Timestamp,
    ) -> Result<StoreReport, CookieError> {
        let origin = Origin::from_http_uri(uri)?;
        Ok(self.store_from_http_headers(headers, &origin, now))
    }

    /// Convenience wrapper around [`CookieJar::store_from_http_uri`] using [`Timestamp::now`].
    pub fn store_from_http_uri_now(
        &mut self,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> Result<StoreReport, CookieError> {
        self.store_from_http_uri(headers, uri, Timestamp::now())
    }

    /// Build a `Cookie` [`http::HeaderValue`] for `req` at `now` without mutating the jar.
    pub fn cookie_header_http_value_at(
        &self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<HeaderValue>, CookieError> {
        let Some(header) = self.cookie_header_value_at(req, now)? else {
            return Ok(None);
        };
        HeaderValue::from_str(&header)
            .map(Some)
            .map_err(|_| CookieError::InvalidHeaderValue)
    }

    /// Build a `Cookie` [`http::HeaderValue`] for `req` at `now`, purging expired cookies
    /// and updating `last_access_at`.
    pub fn cookie_header_http_value(
        &mut self,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<Option<HeaderValue>, CookieError> {
        let Some(header) = self.cookie_header_value(req, now)? else {
            return Ok(None);
        };
        HeaderValue::from_str(&header)
            .map(Some)
            .map_err(|_| CookieError::InvalidHeaderValue)
    }

    /// Attach matching cookies as the `Cookie` header on `headers` without mutating the jar.
    ///
    /// Returns `Ok(true)` if a `Cookie` header was inserted, or `Ok(false)` if no cookies matched.
    pub fn apply_to_http_headers_at(
        &self,
        headers: &mut HeaderMap,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<bool, CookieError> {
        if let Some(value) = self.cookie_header_http_value_at(req, now)? {
            headers.insert(COOKIE, value);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Attach matching cookies as the `Cookie` header on `headers`, purging expired cookies
    /// and updating `last_access_at`.
    ///
    /// Returns `Ok(true)` if a `Cookie` header was inserted, or `Ok(false)` if no cookies matched.
    pub fn apply_to_http_headers(
        &mut self,
        headers: &mut HeaderMap,
        req: &RequestInfo,
        now: Timestamp,
    ) -> Result<bool, CookieError> {
        if let Some(value) = self.cookie_header_http_value(req, now)? {
            headers.insert(COOKIE, value);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Attach matching cookies for `uri` (as a same-site top-level `GET` request) onto `headers`.
    pub fn apply_to_http_headers_for_uri(
        &mut self,
        headers: &mut HeaderMap,
        uri: &Uri,
        now: Timestamp,
    ) -> Result<bool, CookieError> {
        let req = RequestInfo::from_http_uri(uri)?;
        self.apply_to_http_headers(headers, &req, now)
    }
}
