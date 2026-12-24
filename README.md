# cookiejar

[![Crates.io](https://img.shields.io/crates/v/cookiejar.svg)](https://crates.io/crates/cookiejar)
[![Documentation](https://docs.rs/cookiejar/badge.svg)](https://docs.rs/cookiejar)
[![License](https://img.shields.io/crates/l/cookiejar.svg)](#license)

A zero-dependency, cross-platform HTTP cookie jar for Rust.

`cookiejar` parses and stores `Set-Cookie` headers, applies domain, path,
`Secure`, expiry, and `SameSite` rules, and builds deterministic `Cookie` header
values per RFC 6265 / RFC 9110. By default (`default = []`), it has **zero
external dependencies**.

## Installation

```toml
[dependencies]
cookiejar = "1.0.0"
```

### Optional Features

| Feature | Default | Description |
| :--- | :--- | :--- |
| `serde` | No | Derives `Serialize` / `Deserialize` on `CookieJar`, `Cookie`, `CookieKey`, `SameSite`, and `Timestamp` |
| `http` | No | Adds `store_from_http_headers` and `store_from_http_headers_now` for `&http::HeaderMap` |

## Quick start

```rust
use cookiejar::samesite::{RequestContext, SiteContext};
use cookiejar::{CookieJar, Timestamp};

fn main() -> Result<(), cookiejar::error::CookieError> {
    let mut jar = CookieJar::new();
    let now = Timestamp::now();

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
jar. The `now` [`Timestamp`] is supplied explicitly so parsing, expiry, cleanup,
and tests remain deterministic.

## Features

- **Zero dependencies by default** (`default = []`)
- Built-in [`Timestamp`] (Unix seconds `i64`) and RFC 6265 / RFC 9110 HTTP-date parser (IMF-fixdate, RFC 850, and asctime)
- Parses `Set-Cookie` headers with `Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, `HttpOnly`, and `SameSite`
- Host-only and domain cookie matching, default-path calculation, and `Secure` enforcement
- `Max-Age <= 0` and past `Expires` cookie deletion
- Deterministic RFC 6265 §5.4 `Cookie` header ordering (longest path first, then creation time, then name)
- Framework-agnostic bulk header helpers (`store_from_set_cookie_headers`, `store_from_headers`), plus optional `http::HeaderMap` support (`http` feature)
- Optional Serde support (`serde` feature)

## Store cookies from response headers

Use `store_from_set_cookie_headers` or `store_from_headers` with any HTTP client:

```rust
use cookiejar::{CookieJar, Timestamp};

let mut jar = CookieJar::new();
let now = Timestamp::now();

let stored = jar.store_from_headers(
    [
        ("Content-Type", "application/json"),
        ("Set-Cookie", "locale=en; Path=/"),
        ("Set-Cookie", "theme=dark; Domain=example.com; Path=/"),
    ],
    "www.example.com",
    "/settings",
    now,
);

assert_eq!(stored, 2);
```

When the `http` feature is enabled, you can pass `&http::HeaderMap` directly (compatible with `reqkit`, `hyper`, `axum`, and `reqwest`):

```rust,ignore
let stored = jar.store_from_http_headers_now(&headers, "www.example.com", "/settings");
```

Malformed or invalid headers are skipped by the bulk response-header methods.
Individual storage attempts use `store_set_cookie` and return `CookieError`.

## Manually add or remove cookies

```rust
use cookiejar::samesite::SameSite;
use cookiejar::{CookieJar, Timestamp};

let mut jar = CookieJar::new();
let now = Timestamp::now();

jar.add_cookie(
    "auth.example.com",
    "/account",
    "token",
    "secret",
    None,                             // host-only
    Some("/account"),                 // explicit path
    Some(now.saturating_add_secs(3600)),
    true,
    true,
    Some(SameSite::Strict),
    now,
)?;

# Ok::<_, cookiejar::error::CookieError>(())
```

For a host-only session cookie at the current time:

```rust
use cookiejar::CookieJar;

let mut jar = CookieJar::new();
jar.add_session_cookie_now("app.example.com", "/", "session", "abc123")?;
# Ok::<_, cookiejar::error::CookieError>(())
```

## Error handling

The public `CookieError` variants are:

| Variant | Meaning |
| --- | --- |
| `Empty` | The `Set-Cookie` header is empty |
| `BadName` | The cookie name is missing or invalid |
| `BadHost` | The host or domain is empty after normalization |
| `InvalidDomainAttribute` | The domain does not match the response origin |
| `BadExpires` | The `Expires` attribute cannot be parsed |

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
