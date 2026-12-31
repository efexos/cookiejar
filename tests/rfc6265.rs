use std::time::Duration;

use cookiejar::{
    Cookie, CookieBuilder, CookieError, CookieJar, CookieKey, CookiePriority, JarConfig, JarLimits,
    Origin, RequestInfo, SameSite, StoreOutcome, Timestamp, parse_cookie_header,
    parse_cookie_header_lenient,
};

#[test]
fn domain_path_and_ip_rules() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // Mismatched domain rejected.
    assert_eq!(
        jar.store_set_cookie(
            "a=1; Domain=other.com",
            &Origin::https("app.example.com", "/"),
            now
        ),
        Err(CookieError::InvalidDomainAttribute)
    );

    // Subdomain cookie works on sibling subdomains; host-only stays pinned to origin host.
    assert_eq!(
        jar.store_set_cookie(
            "wide=1; Domain=.example.com; Path=/app; Secure",
            &Origin::https("auth.example.com", "/app/login"),
            now
        ),
        Ok(StoreOutcome::Stored)
    );
    assert_eq!(
        jar.store_set_cookie(
            "local=2; Secure",
            &Origin::https("auth.example.com", "/app/login"),
            now
        ),
        Ok(StoreOutcome::Stored)
    );

    // Non-slash Path falls back to default-path (/app).
    assert_eq!(
        jar.store_set_cookie(
            "rel=3; Path=not_leading_slash",
            &Origin::https("auth.example.com", "/app/login"),
            now
        ),
        Ok(StoreOutcome::Stored)
    );

    let auth_req = RequestInfo::get(Origin::https("auth.example.com", "/app/profile?tab=1"));
    assert_eq!(
        jar.cookie_header_value(&auth_req, now).unwrap().as_deref(),
        Some("local=2; rel=3; wide=1")
    );

    // Sibling subdomain receives only the domain cookie, not host-only cookies.
    let api_req = RequestInfo::get(Origin::https("api.example.com", "/app/data"));
    assert_eq!(
        jar.cookie_header_value(&api_req, now).unwrap().as_deref(),
        Some("wide=1")
    );

    // Path prefix boundary: /apple must NOT match /app.
    let wrong_path = RequestInfo::get(Origin::https("api.example.com", "/apple"));
    assert_eq!(jar.cookie_header_value(&wrong_path, now).unwrap(), None);

    // IPv4 and IPv6 addresses match only exact host, never suffix.
    jar.store_set_cookie("ip4=1", &Origin::http("127.0.0.1", "/"), now)
        .unwrap();
    assert_eq!(
        jar.store_set_cookie(
            "bad=1; Domain=0.1",
            &Origin::http("127.0.0.1", "/"),
            now
        ),
        Err(CookieError::InvalidDomainAttribute)
    );
    jar.store_set_cookie("ip6=1", &Origin::http("[0:0:0:0:0:0:0:1]", "/"), now)
        .unwrap();
    assert_eq!(
        jar.cookie_header_value(&RequestInfo::get(Origin::http("::1", "/")), now)
            .unwrap()
            .as_deref(),
        Some("ip6=1")
    );
}

#[test]
fn creation_time_preserved_on_update_and_rfc6265_ordering() {
    let mut jar = CookieJar::new();
    let origin = Origin::https("example.com", "/");
    let t1 = Timestamp::from_unix_secs(1_700_000_100);
    let t2 = Timestamp::from_unix_secs(1_700_000_200);
    let t3 = Timestamp::from_unix_secs(1_700_000_300);

    assert_eq!(
        jar.store_set_cookie("early=v1; Path=/", &origin, t1),
        Ok(StoreOutcome::Stored)
    );
    assert_eq!(
        jar.store_set_cookie("late=v1; Path=/", &origin, t2),
        Ok(StoreOutcome::Stored)
    );
    assert_eq!(
        jar.store_set_cookie("deep=v1; Path=/app/v1", &origin, t3),
        Ok(StoreOutcome::Stored)
    );

    // Updating `early` at t3 must preserve its original t1 creation timestamp.
    assert_eq!(
        jar.store_set_cookie("early=v2; Path=/", &origin, t3),
        Ok(StoreOutcome::Updated)
    );
    let early_cookie = jar
        .get(&CookieKey::new("early", "example.com", "/"))
        .unwrap();
    assert_eq!(early_cookie.created_at, t1);
    assert_eq!(early_cookie.last_access_at, t3);

    // Longest path first, then earliest creation time (so `early` stays before `late`).
    let req = RequestInfo::get(Origin::https("example.com", "/app/v1/items"));
    assert_eq!(
        jar.cookie_header_value(&req, t3).unwrap().as_deref(),
        Some("deep=v1; early=v2; late=v1")
    );
}

#[test]
fn expiry_max_age_deletion_and_400_day_cap() {
    let mut jar = CookieJar::new();
    let origin = Origin::https("example.com", "/");
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // Huge Max-Age saturates and is clamped to the default 400-day RFC 6265bis cap.
    jar.store_set_cookie(
        "long=1; Max-Age=9999999999999999999999999",
        &origin,
        now,
    )
    .unwrap();
    let long_c = jar.get(&CookieKey::new("long", "example.com", "/")).unwrap();
    assert_eq!(
        long_c.expires,
        Some(now.saturating_add_secs(400 * 86_400))
    );

    // Max-Age wins over past Expires.
    jar.store_set_cookie(
        "wins=1; Expires=Sun, 06 Nov 1994 08:49:37 GMT; Max-Age=120",
        &origin,
        now,
    )
    .unwrap();
    assert_eq!(
        jar.get(&CookieKey::new("wins", "example.com", "/"))
            .unwrap()
            .expires,
        Some(now.saturating_add_secs(120))
    );

    // Max-Age=0 deletes existing cookie.
    assert_eq!(
        jar.store_set_cookie("wins=gone; Max-Age=0", &origin, now),
        Ok(StoreOutcome::Deleted)
    );
    assert!(jar.get(&CookieKey::new("wins", "example.com", "/")).is_none());

    // Past Expires deletes existing cookie.
    assert_eq!(
        jar.store_set_cookie(
            "long=gone; Expires=Sun, 06 Nov 1994 08:49:37 GMT",
            &origin,
            now
        ),
        Ok(StoreOutcome::Deleted)
    );
    assert!(jar.is_empty());
}

#[test]
fn strict_vs_lenient_parsing_modes() {
    let origin = Origin::https("example.com", "/");
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // Lenient mode ignores bad Expires when Max-Age is valid and allows spaces in values.
    let mut lenient = CookieJar::new();
    lenient
        .store_set_cookie("msg=hello world; Expires=not-a-date; Max-Age=60", &origin, now)
        .unwrap();
    let c = lenient
        .get(&CookieKey::new("msg", "example.com", "/"))
        .unwrap();
    assert_eq!(c.value, "hello world");
    assert_eq!(c.expires, Some(now.saturating_add_secs(60)));

    // Strict mode rejects invalid Expires, invalid Max-Age, and unquoted spaces in value.
    let mut strict = CookieJar::with_config(JarConfig::strict());
    assert_eq!(
        strict.store_set_cookie("a=1; Expires=not-a-date", &origin, now),
        Err(CookieError::BadExpires)
    );
    assert_eq!(
        strict.store_set_cookie("a=1; Max-Age=+60", &origin, now),
        Err(CookieError::BadMaxAge)
    );
    assert_eq!(
        strict.store_set_cookie("a=hello world", &origin, now),
        Err(CookieError::BadValue)
    );
    assert!(strict.store_set_cookie("a=\"token_123\"", &origin, now).is_ok());
}

#[test]
fn url_helpers_bulk_report_builder_and_serialization_roundtrip() {
    let mut jar = CookieJar::with_config(
        JarConfig::modern().with_limits(JarLimits::unlimited()),
    );
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // Bulk ingestion report tracks stored, updated, deleted, and failures.
    let report = jar
        .store_from_headers_for_url(
            [
                ("Content-Type", "text/html"),
                ("Set-Cookie", "a=1; Path=/"),
                ("set-cookie", "a=2; Path=/"),
                ("Set-Cookie", "b=3; Path=/; Max-Age=0"),
                ("Set-Cookie", "bad_no_equals"),
            ],
            "https://shop.example.com/checkout?step=2",
            now,
        )
        .unwrap();
    assert_eq!(report.stored, 1);
    assert_eq!(report.updated, 1);
    assert_eq!(report.deleted, 1);
    assert_eq!(report.accepted(), 3);
    assert_eq!(report.failed(), 1);
    assert!(!report.is_all_ok());
    assert_eq!(report.failures[0].index, 3);
    assert_eq!(report.failures[0].error, CookieError::BadName);

    assert_eq!(
        jar.cookie_header_for_url("https://shop.example.com/cart", now)
            .unwrap()
            .as_deref(),
        Some("a=2")
    );

    // Fluent CookieBuilder + Set-Cookie roundtrip.
    let built = Cookie::builder("pref", "dark")
        .domain("example.com")
        .path("/settings")
        .max_age(Duration::from_secs(7200))
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .priority(CookiePriority::High)
        .build_at(now)
        .unwrap();
    let header_str = built.to_set_cookie_header();
    assert!(header_str.contains("pref=dark"));
    assert!(header_str.contains("Domain=example.com"));
    assert!(header_str.contains("Path=/settings"));
    assert!(header_str.contains("Expires="));
    assert!(header_str.contains("Secure"));
    assert!(header_str.contains("HttpOnly"));
    assert!(header_str.contains("SameSite=Strict"));
    assert!(header_str.contains("Priority=High"));

    // Re-parsing the emitted Set-Cookie header reproduces identical cookie metadata.
    let mut jar2 = CookieJar::new();
    jar2.store_set_cookie(
        &header_str,
        &Origin::https("app.example.com", "/settings"),
        now,
    )
    .unwrap();
    let parsed_back = jar2
        .get(&CookieKey::new("pref", "example.com", "/settings"))
        .unwrap();
    assert_eq!(parsed_back.value, built.value);
    assert_eq!(parsed_back.domain, built.domain);
    assert_eq!(parsed_back.host_only, built.host_only);
    assert_eq!(parsed_back.path, built.path);
    assert_eq!(parsed_back.expires, built.expires);
    assert_eq!(parsed_back.secure, built.secure);
    assert_eq!(parsed_back.http_only, built.http_only);
    assert_eq!(parsed_back.same_site, built.same_site);
    assert_eq!(parsed_back.priority, built.priority);

    // Collection operations: session cleanup, merge, iter, retain, Cookie header parser.
    jar.insert(built, now).unwrap();
    assert_eq!(jar.len(), 2);
    assert_eq!(jar.persistent_cookies(now).count(), 1);
    assert_eq!(jar.clear_session_cookies(), 1);
    assert_eq!(jar.len(), 1);

    let mut target = CookieJar::new();
    assert_eq!(target.merge(&jar, now), 1);
    target.insert_for_origin(
        &Origin::https("shop.example.com", "/"),
        CookieBuilder::new("temp", "xyz"),
        now,
    )
    .unwrap();
    target.retain(|c| c.name == "pref");
    assert_eq!(target.len(), 1);

    assert_eq!(
        parse_cookie_header("a=1; pref=dark").unwrap(),
        vec![
            ("a".to_string(), "1".to_string()),
            ("pref".to_string(), "dark".to_string()),
        ]
    );
    assert_eq!(parse_cookie_header_lenient("bad; ok=yes").len(), 1);
    assert_eq!(
        CookieJar::from_iter(target.into_iter()).len(),
        1
    );
}
