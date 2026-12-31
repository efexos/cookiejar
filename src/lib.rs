//! `cookiejar` — Zero-dependency RFC 6265 / RFC 6265bis / RFC 9110 HTTP cookie jar.
//!
//! By default (`default = []`), `cookiejar` has **zero external dependencies**.
//!
//! ## Optional features
//!
//! - `serde`: derives `Serialize` / `Deserialize` on jar, cookie, policy, and timestamp types
//!   (serializing `CookieJar` as a sorted sequence so JSON, TOML, YAML, and binary formats all work).
//! - `http`: adds `HeaderMap`, `HeaderValue`, and `Uri` helpers for the `http` crate.
//!
//! ## Quick start
//!
//! ```rust
//! use cookiejar::{CookieJar, Origin, RequestInfo, Timestamp};
//!
//! let mut jar = CookieJar::new();
//! let now = Timestamp::from_unix_secs(1_700_000_000);
//!
//! let origin = Origin::https("app.example.com", "/login");
//! jar.store_set_cookie(
//!     "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
//!     &origin,
//!     now,
//! )?;
//!
//! let req = RequestInfo::get(Origin::https("app.example.com", "/account"));
//! let header = jar.cookie_header_value(&req, now)?;
//! assert_eq!(header.as_deref(), Some("session=abc123"));
//! # Ok::<_, cookiejar::CookieError>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cookie;
pub mod error;
pub mod format;
pub(crate) mod http_date;
pub mod jar;
pub mod matcher;
pub mod parse;
pub mod policy;
pub mod request;
pub mod samesite;
pub mod timestamp;

pub use cookie::{Cookie, CookieBuilder, CookieKey, CookiePriority};
pub use error::CookieError;
pub use format::netscape::{NetscapeError, NetscapeExportOptions};
pub use jar::{CookieJar, SharedCookieJar, StoreFailure, StoreOutcome, StoreReport};
pub use parse::{parse_cookie_header, parse_cookie_header_lenient};
pub use policy::{
    AllowAllSuffixes, DefaultPublicSuffixChecker, FnSuffixChecker, JarConfig, JarLimits, ParseMode,
    PublicSuffixChecker, StaticSuffixList,
};
pub use request::{Origin, RequestInfo};
pub use samesite::{RequestContext, SameSite, SiteContext, is_safe_http_method};
pub use timestamp::Timestamp;

/// Commonly used types re-exported for convenience.
pub mod prelude {
    pub use crate::cookie::{Cookie, CookieBuilder, CookieKey, CookiePriority};
    pub use crate::error::CookieError;
    pub use crate::jar::{CookieJar, SharedCookieJar, StoreOutcome, StoreReport};
    pub use crate::policy::{JarConfig, JarLimits, ParseMode, PublicSuffixChecker};
    pub use crate::request::{Origin, RequestInfo};
    pub use crate::samesite::{RequestContext, SameSite, SiteContext};
    pub use crate::timestamp::Timestamp;
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
