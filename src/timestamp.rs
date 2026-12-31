//! UTC timestamp representation and arithmetic.

use std::fmt;
use std::ops::{Add, Sub};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::CookieError;
use crate::http_date::{format_imf_fixdate, format_rfc3339, parse_cookie_date, parse_http_date};

/// UTC timestamp represented as signed seconds since the Unix epoch (`1970-01-01T00:00:00Z`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct Timestamp(i64);

impl Timestamp {
    /// Unix epoch (`1970-01-01T00:00:00Z`).
    pub const UNIX_EPOCH: Self = Self(0);

    /// Minimum representable [`Timestamp`].
    pub const MIN: Self = Self(i64::MIN);

    /// Maximum representable [`Timestamp`].
    pub const MAX: Self = Self(i64::MAX);

    /// Construct a [`Timestamp`] from signed seconds since the Unix epoch.
    #[must_use]
    pub const fn from_unix_secs(secs: i64) -> Self {
        Self(secs)
    }

    /// Return the signed seconds since the Unix epoch.
    #[must_use]
    pub const fn as_unix_secs(self) -> i64 {
        self.0
    }

    /// Return the current UTC timestamp from [`SystemTime::now`].
    #[must_use]
    pub fn now() -> Self {
        Self::from(SystemTime::now())
    }

    /// Add `secs` seconds, saturating at [`Timestamp::MIN`] / [`Timestamp::MAX`].
    #[must_use]
    pub const fn saturating_add_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Add `secs` seconds, returning `None` on overflow.
    #[must_use]
    pub const fn checked_add_secs(self, secs: i64) -> Option<Self> {
        match self.0.checked_add(secs) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Subtract `secs` seconds, saturating at [`Timestamp::MIN`] / [`Timestamp::MAX`].
    #[must_use]
    pub const fn saturating_sub_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_sub(secs))
    }

    /// Subtract `secs` seconds, returning `None` on overflow.
    #[must_use]
    pub const fn checked_sub_secs(self, secs: i64) -> Option<Self> {
        match self.0.checked_sub(secs) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Add a [`Duration`] (truncated to whole seconds), returning `None` on overflow.
    #[must_use]
    pub fn checked_add_duration(self, duration: Duration) -> Option<Self> {
        let secs = i64::try_from(duration.as_secs()).ok()?;
        self.checked_add_secs(secs)
    }

    /// Subtract a [`Duration`] (truncated to whole seconds), returning `None` on overflow.
    #[must_use]
    pub fn checked_sub_duration(self, duration: Duration) -> Option<Self> {
        let secs = i64::try_from(duration.as_secs()).ok()?;
        self.checked_sub_secs(secs)
    }

    /// Return the non-negative [`Duration`] elapsed from `earlier` to `self`,
    /// or `None` if `earlier > self`.
    #[must_use]
    pub const fn duration_since(self, earlier: Self) -> Option<Duration> {
        if self.0 < earlier.0 {
            None
        } else {
            Some(Duration::from_secs(self.0.abs_diff(earlier.0)))
        }
    }

    /// Return `true` if `self` is strictly before `other`.
    #[must_use]
    pub const fn is_before(self, other: Self) -> bool {
        self.0 < other.0
    }

    /// Return `true` if `self` is strictly after `other`.
    #[must_use]
    pub const fn is_after(self, other: Self) -> bool {
        self.0 > other.0
    }

    /// Parse a strict RFC 9110 HTTP-date (IMF-fixdate, RFC 850, or asctime).
    pub fn from_http_date(s: &str) -> Result<Self, CookieError> {
        parse_http_date(s).map_err(|()| CookieError::BadExpires)
    }

    /// Parse a flexible RFC 6265 §5.1.1 cookie-date string.
    pub fn from_cookie_date(s: &str) -> Result<Self, CookieError> {
        parse_cookie_date(s).map_err(|()| CookieError::BadExpires)
    }

    /// Format this timestamp as an RFC 9110 IMF-fixdate (e.g. `"Sun, 06 Nov 1994 08:49:37 GMT"`).
    ///
    /// Returns `None` if the year falls outside `0000..=9999`.
    #[must_use]
    pub fn to_http_date(self) -> Option<String> {
        format_imf_fixdate(self)
    }

    /// Format this timestamp as an RFC 3339 UTC string (e.g. `"1994-11-06T08:49:37Z"`).
    ///
    /// Returns `None` if the year falls outside `0000..=9999`.
    #[must_use]
    pub fn to_rfc3339(self) -> Option<String> {
        format_rfc3339(self)
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self::Output {
        let secs = i64::try_from(rhs.as_secs()).unwrap_or(i64::MAX);
        self.saturating_add_secs(secs)
    }
}

impl Sub<Duration> for Timestamp {
    type Output = Self;

    fn sub(self, rhs: Duration) -> Self::Output {
        let secs = i64::try_from(rhs.as_secs()).unwrap_or(i64::MAX);
        self.saturating_sub_secs(secs)
    }
}

impl From<i64> for Timestamp {
    fn from(secs: i64) -> Self {
        Self(secs)
    }
}

impl From<Timestamp> for i64 {
    fn from(ts: Timestamp) -> Self {
        ts.0
    }
}

impl From<SystemTime> for Timestamp {
    fn from(st: SystemTime) -> Self {
        match st.duration_since(UNIX_EPOCH) {
            Ok(d) => Self(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
            Err(e) => {
                let secs = i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX);
                Self(secs.saturating_neg())
            }
        }
    }
}

impl TryFrom<Timestamp> for SystemTime {
    type Error = CookieError;

    fn try_from(ts: Timestamp) -> Result<Self, Self::Error> {
        if ts.0 >= 0 {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(ts.0 as u64))
                .ok_or(CookieError::BadExpires)
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(ts.0.unsigned_abs()))
                .ok_or(CookieError::BadExpires)
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_and_conversions() {
        let t0 = Timestamp::from_unix_secs(1_000);
        let t1 = t0 + Duration::from_secs(60);
        assert_eq!(t1.as_unix_secs(), 1_060);
        assert_eq!(t1 - Duration::from_secs(60), t0);
        assert_eq!(t1.duration_since(t0), Some(Duration::from_secs(60)));
        assert_eq!(t0.duration_since(t1), None);
        assert!(t0.is_before(t1));
        assert!(t1.is_after(t0));

        let st = SystemTime::try_from(t0).unwrap();
        assert_eq!(Timestamp::from(st), t0);
    }
}
