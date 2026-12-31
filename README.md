# cookiejar

[![Crates.io](https://img.shields.io/crates/v/cookiejar.svg)](https://crates.io/crates/cookiejar)
[![Documentation](https://docs.rs/cookiejar/badge.svg)](https://docs.rs/cookiejar)
[![License](https://img.shields.io/crates/l/cookiejar.svg)](#license)

A zero-dependency, cross-platform RFC 6265 / RFC 6265bis / RFC 9110 HTTP cookie jar for Rust.

`cookiejar` parses and serializes `Set-Cookie` and `Cookie` headers, enforces
modern browser security policies (prefixes, `SameSite`, IP isolation, CHIPS
partitioning, public-suffix checks, secure-origin and `HttpOnly` protection),
manages storage quotas with deterministic LRU/priority eviction, supports
Netscape `cookies.txt` import/export, and provides a thread-safe
`SharedCookieJar`. By default (`default = []`), it has **zero external
dependencies** and `#![forbid(unsafe_code)]`.

## Installation

```toml
[dependencies]
cookiejar = "2.0.0"
```

### Optional Features

| Feature | Default | Description |
| :--- | :--- | :--- |
| `serde` | No | Derives `Serialize` / `Deserialize` on `CookieJar`, `Cookie`, `CookieKey`, `CookiePriority`, `SameSite`, `JarConfig`, `JarLimits`, `ParseMode`, and `Timestamp` (JSON/TOML/YAML/binary compatible) |
| `http` | No | Adds `HeaderMap`, `HeaderValue`, and `Uri` helpers (`store_from_http_headers`, `store_from_http_uri`, `cookie_header_http_value`, `apply_to_http_headers`, etc.) |

## Quick start

```rust
use cookiejar::{CookieJar, Origin, RequestInfo, Timestamp};

fn main() -> Result<(), cookiejar::CookieError> {
    let mut jar = CookieJar::new();
    let now = Timestamp::now();

    let origin = Origin::https("app.example.com", "/login");
    jar.store_set_cookie(
        "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
        &origin,
        now,
    )?;

    let req = RequestInfo::get(Origin::https("app.example.com", "/account"));
    let cookie = jar.cookie_header_value(&req, now)?;
    assert_eq!(cookie.as_deref(), Some("session=abc123"));
    Ok(())
}
```

Or use the zero-dependency URL shortcuts directly:

```rust
use cookiejar::{CookieJar, Timestamp};

let mut jar = CookieJar::new();
let now = Timestamp::now();

jar.store_set_cookie_for_url(
    "session=abc123; Path=/; Secure; HttpOnly",
    "https://app.example.com/login",
    now,
)?;

let header = jar.cookie_header_for_url("https://app.example.com/account", now)?;
assert_eq!(header.as_deref(), Some("session=abc123"));
# Ok::<_, cookiejar::CookieError>(())
```

## Features

- **Zero dependencies by default** (`default = []`) and `#![forbid(unsafe_code)]`
- **RFC 6265 / 6265bis security rules**:
  - `__Secure-` and `__Host-` cookie prefix validation (case-insensitive)
  - `SameSite=Strict | Lax | None` with RFC 9110 safe-method checks (`GET`, `HEAD`, `OPTIONS`, `TRACE`), configurable default `SameSite`, and `Secure` enforcement for `SameSite=None`
  - Exact-only IPv4/IPv6 matching (IP addresses never match as domain suffixes)
  - Non-HTTPS origins blocked from setting, overwriting, or deleting `Secure` cookies
  - Non-HTTP API mode (`Origin::with_http_api(false)`) hiding and protecting `HttpOnly` cookies
  - CHIPS `Partitioned` cookie isolation by top-level partition key
  - Pluggable `PublicSuffixChecker` with built-in zero-dependency TLD & common public-suffix protection
- **Parsing & formatting**:
  - `Lenient` (RFC 6265 §5.1.1 / §5.2 browser-compatible) and `Strict` (RFC 6265 §4.1.1 / RFC 9110) modes
  - Built-in `Timestamp` with `Duration` arithmetic, RFC 9110 IMF-fixdate and RFC 3339 formatting
  - `Cookie::to_set_cookie_header()` / `Display` serialization and `parse_cookie_header()` for incoming `Cookie` headers
- **Storage, quotas & concurrency**:
  - Preserves `created_at` on updates and tracks `last_access_at` per RFC 6265 §5.3–5.4
  - Configurable `JarLimits` (max total cookies, per-domain cap, max byte size, 400-day RFC 6265bis lifetime cap) with deterministic expired → `Priority` → non-secure → LRU eviction
  - Thread-safe `SharedCookieJar` (`Arc<RwLock<CookieJar>>`) with shared read-lock queries (`*_at` methods)
  - Netscape `cookies.txt` import/export (`#HttpOnly_` convention supported)
- **Rich ecosystem interop**:
  - Bulk ingestion returning structured `StoreReport` (`stored`, `updated`, `deleted`, `failures`)
  - Optional `http` crate `HeaderMap` / `HeaderValue` / `Uri` helpers
  - Optional `serde` support serializing `CookieJar` as a sorted cookie list for full JSON/TOML/YAML compatibility

## Bulk headers & `http` crate integration

```rust
use cookiejar::{CookieJar, Origin, Timestamp};

let mut jar = CookieJar::new();
let now = Timestamp::now();
let origin = Origin::https("www.example.com", "/settings");

let report = jar.store_from_headers(
    [
        ("Content-Type", "application/json"),
        ("Set-Cookie", "locale=en; Path=/"),
        ("Set-Cookie", "theme=dark; Domain=example.com; Path=/"),
    ],
    &origin,
    now,
);

assert_eq!(report.stored, 2);
assert!(report.is_all_ok());
```

With the `http` feature enabled:

```rust,ignore
let report = jar.store_from_http_uri(&response_headers, &uri, now)?;
jar.apply_to_http_headers_for_uri(&mut request_headers, &next_uri, now)?;
```

## Fluent `CookieBuilder`

```rust
use std::time::Duration;
use cookiejar::{Cookie, CookieJar, CookiePriority, SameSite, Timestamp};

let mut jar = CookieJar::new();
let now = Timestamp::now();

let cookie = Cookie::builder("token", "secret")
    .host_only("auth.example.com")
    .path("/account")
    .max_age(Duration::from_secs(3600))
    .secure(true)
    .http_only(true)
    .same_site(SameSite::Strict)
    .priority(CookiePriority::High)
    .build_at(now)?;

jar.insert(cookie, now)?;
# Ok::<_, cookiejar::CookieError>(())
```

## Policy, limits & custom public suffixes

```rust
use cookiejar::{CookieJar, JarConfig, JarLimits, StaticSuffixList};

let config = JarConfig::strict().with_limits(JarLimits {
    max_cookies: 1_000,
    max_cookies_per_domain: 30,
    max_cookie_bytes: 4_096,
    max_lifetime_secs: Some(30 * 86_400),
});

let jar = CookieJar::with_config(config)
    .with_public_suffix_checker(StaticSuffixList::new(["apps.internal"]));
```

## Thread-safe `SharedCookieJar`

```rust
use cookiejar::{SharedCookieJar, Timestamp};

let shared = SharedCookieJar::new();
let now = Timestamp::now();

shared.store_set_cookie_for_url("sid=1; Path=/; Secure", "https://api.example.com/", now)?;
// Non-mutating `*_at` queries take a shared read lock.
let header = shared.cookie_header_for_url_at("https://api.example.com/v1", now)?;
assert_eq!(header.as_deref(), Some("sid=1"));
# Ok::<_, cookiejar::CookieError>(())
```

## Netscape `cookies.txt` persistence

```rust
use std::io::Cursor;
use cookiejar::{CookieJar, NetscapeExportOptions, Timestamp};

let mut jar = CookieJar::new();
let now = Timestamp::from_unix_secs(1_700_000_000);
jar.store_set_cookie_for_url(
    "sid=abc; Path=/; Secure; HttpOnly; Max-Age=3600",
    "https://example.com/",
    now,
)?;

let mut buf = Vec::new();
jar.save_netscape(&mut buf, NetscapeExportOptions::new(now))?;

let mut restored = CookieJar::new();
restored.load_netscape(Cursor::new(buf), now)?;
assert_eq!(restored.len(), 1);
# Ok::<_, Box<dyn std::error::Error>>(())
```

## Error handling

`CookieError` is `#[non_exhaustive]` and implements `Copy`, `Clone`, `PartialEq`, `Eq`, `Display`, and `std::error::Error`:

| Variant | Meaning |
| :--- | :--- |
| `Empty` | The cookie header is empty or whitespace-only |
| `BadName` | Missing or invalid RFC 9110 cookie name token |
| `BadValue` | Cookie value contains control characters, `;`, or invalid strict `cookie-octet`s |
| `BadHost` | Host or domain is empty or invalid after normalization |
| `InvalidDomainAttribute` | `Domain` does not domain-match the response origin |
| `PublicSuffixDomain` | `Domain` matches a rejected public suffix |
| `BadExpires` | `Expires` cannot be parsed as a valid date (strict mode / `Timestamp::from_*`) |
| `BadMaxAge` | `Max-Age` is syntactically invalid (strict mode) |
| `InvalidPrefix` | Cookie violates `__Secure-` or `__Host-` prefix rules |
| `SameSiteNoneRequiresSecure` | `SameSite=None` set without `Secure` |
| `PartitionedRequiresSecure` | `Partitioned` set without `Secure` |
| `SecureOriginRequired` | Non-HTTPS origin attempted to set or modify a `Secure` cookie |
| `HttpOnlyOverwriteDenied` | Non-HTTP API attempted to set or modify an `HttpOnly` cookie |
| `CookieTooLarge` | Cookie exceeds configured `max_cookie_bytes` |
| `InvalidUrl` | URL could not be parsed as `http://` or `https://` |
| `InvalidHeaderValue` | Formatted `Cookie` header could not be converted to an `http::HeaderValue` |

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
