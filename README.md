# cookiejar

[![Crates.io](https://img.shields.io/crates/v/cookiejar.svg)](https://crates.io/crates/cookiejar)
[![Documentation](https://docs.rs/cookiejar/badge.svg)](https://docs.rs/cookiejar)
[![License](https://img.shields.io/crates/l/cookiejar.svg)](#license)

A small, cross-platform HTTP cookie jar for Rust.

`cookiejar` parses and stores `Set-Cookie` headers, applies domain, path,
Secure, expiry, and SameSite rules, and builds `Cookie` header values for
outgoing requests. It is framework-independent and can be paired with a
`reqkit::HeaderMap` response.

## Installation

Add the crate and its public `time` dependency to your project:

```sh
cargo add cookiejar time
```

The jar API uses `time::OffsetDateTime` for deterministic expiry handling.

## Quick start

```rust
use cookiejar::CookieJar;
use cookiejar::samesite::{RequestContext, SiteContext};
use time::OffsetDateTime;

fn main() -> Result<(), cookiejar::error::CookieError> {
    let mut jar = CookieJar::new();
    let now = OffsetDateTime::now_utc();

    // Store a host-only, path-matched session cookie.
    jar.store_set_cookie(
        "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax",
        "app.example.com",
        "/login",
        now,
    )?;

    let cookie = jar.cookie_header_value(
        "app.example.com",
        "/account",
        true,
        SiteContext::SameSite,
        RequestContext::TopLevelNavigation,
        "GET",
        now,
    )?;

    assert_eq!(cookie.as_deref(), Some("session=abc123"));
    Ok(())
}
```

Pass the actual URL host, URL path, and request scheme context when using the
jar. The `now` value is supplied explicitly so parsing, expiry, cleanup, and
tests remain deterministic.

## Features

- Parses `Set-Cookie` headers
- Supports `Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, `HttpOnly`,
  and `SameSite`
- Host-only and domain cookie matching
- `Secure` cookie enforcement
- Default-path calculation
- `Max-Age=0` and past `Expires` cookie deletion
- SameSite enforcement for `Strict`, `Lax`, and `None`
- Host-wide lookup and removal helpers
- Serde serialization/deserialization for `CookieJar` and `Cookie`
- Multiple `Set-Cookie` handling for `reqkit::HeaderMap`

## Store cookies from response headers

`store_from_hyper_response_headers` is a convenience method for processing all
`Set-Cookie` header values in a `reqkit::HeaderMap`. It returns the number of
headers that were parsed and stored successfully.

```rust
use cookiejar::CookieJar;
use reqkit::HeaderMap;
use reqkit::header::SET_COOKIE;
use time::OffsetDateTime;

let mut headers = HeaderMap::new();
headers.append(SET_COOKIE, "locale=en; Path=/".parse().unwrap());
headers.append(SET_COOKIE, "theme=dark; Domain=example.com; Path=/".parse().unwrap());

let mut jar = CookieJar::new();
let now = OffsetDateTime::now_utc();

let stored = jar.store_from_hyper_response_headers(
    &headers,
    "www.example.com",
    "/settings",
    now,
);

assert_eq!(stored, 2);
```

For the common current-time case, use:

```rust
# use cookiejar::CookieJar;
# use reqkit::HeaderMap;
let mut jar = CookieJar::new();
let stored = jar.store_from_hyper_response_headers_now(
    &HeaderMap::new(),
    "app.example.com",
    "/",
);
# let _ = stored;
```

Malformed or invalid headers are skipped by the bulk response-header method.
Individual storage attempts use `store_set_cookie` and return
`CookieError`.

## Manually add or remove cookies

Use `add_cookie` when constructing cookie state directly:

```rust
use cookiejar::CookieJar;
use cookiejar::samesite::SameSite;
use time::{Duration, OffsetDateTime};

let mut jar = CookieJar::new();
let now = OffsetDateTime::now_utc();

jar.add_cookie(
    "auth.example.com",
    "/account",
    "token",
    "secret",
    None,                         // host-only
    Some("/account"),             // explicit path
    Some(now + Duration::hours(1)),
    true,
    true,
    Some(SameSite::Strict),
    now,
)?;
```

For a host-only session cookie, this convenience method is shorter:

```rust
use cookiejar::CookieJar;

let mut jar = CookieJar::new();
jar.add_session_cookie_now(
    "app.example.com",
    "/",
    "session",
    "abc123",
)?;
```

Useful maintenance methods include:

```rust
use cookiejar::CookieJar;
use time::OffsetDateTime;

let mut jar = CookieJar::new();

jar.cleanup_expired(OffsetDateTime::now_utc());
let removed = jar.clear_for_host("app.example.com")?;
jar.clear();

# let _ = removed;
```

## Cookie lookup

The jar provides both host-aware and host-and-name lookups:

```rust
use cookiejar::CookieJar;

let jar = CookieJar::new();

let has_cookies = jar.has_any_for_host("app.example.com")?;
let has_session = jar.has_cookie_name_for_host("app.example.com", "session")?;

let cookies = jar.get_for_host("app.example.com")?;
let matching = jar.get_for_host_and_name("app.example.com", "session")?;

# let _ = (has_cookies, has_session, cookies, matching);
```

For simple integrations, host-only cookie header helpers are also available:

```rust
use cookiejar::CookieJar;

let jar = CookieJar::new();

let all = jar.cookie_header_for_host("app.example.com")?;
let selected = jar.cookie_header_for_host_names(
    "app.example.com",
    &["session", "token"],
)?;

# let _ = (all, selected);
```

The `cookie_header_for_host` helpers intentionally do not perform full
expiry, path, Secure, or SameSite filtering. Use
`CookieJar::cookie_header_value` for the browser-like outgoing-request rules.

## Domain and path matching

Cookie domain matching follows suffix and label-boundary rules:

- `app.example.com` matches a cookie for `example.com`
- `badexample.com` does not match a cookie for `example.com`
- A host-only cookie matches only its exact host
- `Domain=example.com` does not become a valid domain for
  `app.invalid`

The jar strips leading dots and trailing dots from domain values and
normalizes hosts to lowercase.

Path matching uses the standard cookie path rules:

- `/` matches every path
- `/account` matches `/account` and `/account/settings`
- `/account` does not match `/accounting`

If no `Path` is present in `Set-Cookie`, the default path is calculated from
the response request path.

## SameSite behavior

The outgoing cookie header method requires explicit request context:

```rust
use cookiejar::samesite::{RequestContext, SiteContext};

let site = SiteContext::SameSite;
let request = RequestContext::TopLevelNavigation;
```

| `SameSite` | Cross-site subresource | Cross-site top-level GET | Same-site request |
| --- | --- | --- | --- |
| `Strict` | Not sent | Not sent | Sent |
| `Lax` | Not sent | Sent | Sent |
| `None` | Sent | Sent | Sent |

Cookies without a `SameSite` attribute are currently sent whenever the other
applicable rules match.

## Expiry and deletion

```rust
use cookiejar::CookieJar;
use time::OffsetDateTime;

let mut jar = CookieJar::new();
let now = OffsetDateTime::now_utc();

// Deletion
jar.store_set_cookie("session=; Max-Age=0; Path=/", "example.com", "/", now)?;

// Expiry
jar.store_set_cookie(
    "session=abc; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Path=/",
    "example.com",
    "/",
    now,
)?;

# Ok::<_, cookiejar::error::CookieError>(())
```

- `Max-Age` takes precedence over `Expires`
- `Max-Age <= 0` removes the matching cookie
- A past `Expires` value removes the matching cookie
- `cleanup_expired(now)` removes cookies whose `Expires` value is at or before
  `now`

Session cookies have no `Expires` or `Max-Age` value. They remain in the jar
until explicitly removed or until the application discards the jar.

## Serialization

`CookieJar` and `Cookie` derive Serde `Serialize` and `Deserialize`:

```rust
use cookiejar::CookieJar;

let jar = CookieJar::new();
let bytes = postcard::to_allocvec(&jar)?;
let restored: CookieJar = postcard::from_bytes(&bytes)?;

# let _ = restored;
```

Note that `CookieJar` uses a struct key (`CookieKey`) in its internal map, so
formats that require string map keys (such as `serde_json`) cannot serialize
non-empty `CookieJar` values directly. Use a binary or non-string-key Serde
format (such as `postcard` or `bincode`), or serialize individual `Cookie`
entries (e.g., via `get_for_host`) if JSON output is needed.

## Error handling

```rust
use cookiejar::error::CookieError;
```

The public `CookieError` variants are:

| Variant | Meaning |
| --- | --- |
| `Empty` | The `Set-Cookie` header is empty |
| `BadName` | The cookie name is missing or invalid |
| `BadHost` | The host or domain is empty after normalization |
| `InvalidDomainAttribute` | The domain does not match the response origin |
| `BadExpires` | The `Expires` attribute cannot be parsed |

## Public modules

- `cookiejar::CookieJar` - the cookie jar
- `cookiejar::cookie::Cookie` - a stored cookie
- `cookiejar::error::CookieError` - parsing and validation errors
- `cookiejar::matcher::CookieKey` - domain, path, and name key
- `cookiejar::samesite::{SameSite, RequestContext, SiteContext}` - SameSite types

## Platform support

The crate has no platform-specific storage or OS integration. Use the in-memory
`CookieJar` directly, or serialize it with Serde to persist it in your
application's preferred format.

## Contributing

Contributions are welcome. Before submitting a change:

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
