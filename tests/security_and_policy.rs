use cookiejar::{
    AllowAllSuffixes, CookieError, CookieJar, FnSuffixChecker, JarConfig, Origin, RequestContext,
    RequestInfo, SameSite, SiteContext, StaticSuffixList, StoreOutcome, Timestamp,
};

#[test]
fn cookie_prefixes_enforced_case_insensitively() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);
    let https = Origin::https("app.example.com", "/sub/page");
    let http = Origin::http("app.example.com", "/");

    // __Secure- requires Secure attribute AND HTTPS origin.
    assert_eq!(
        jar.store_set_cookie("__Secure-sid=1", &https, now),
        Err(CookieError::InvalidPrefix)
    );
    assert_eq!(
        jar.store_set_cookie("__secure-sid=1; Secure", &http, now),
        Err(CookieError::InvalidPrefix)
    );
    assert_eq!(
        jar.store_set_cookie("__Secure-sid=1; Domain=example.com; Secure", &https, now),
        Ok(StoreOutcome::Stored)
    );

    // __Host- requires Secure, HTTPS, NO Domain attribute, and Path=/.
    assert_eq!(
        jar.store_set_cookie("__Host-id=1; Secure; Path=/; Domain=app.example.com", &https, now),
        Err(CookieError::InvalidPrefix)
    );
    assert_eq!(
        jar.store_set_cookie("__Host-id=1; Secure; Path=/sub", &https, now),
        Err(CookieError::InvalidPrefix)
    );
    assert_eq!(
        jar.store_set_cookie("__host-id=1; Secure; Path=/", &http, now),
        Err(CookieError::InvalidPrefix)
    );
    assert_eq!(
        jar.store_set_cookie("__Host-id=1; Secure; Path=/", &https, now),
        Ok(StoreOutcome::Stored)
    );
}

#[test]
fn samesite_rules_and_secure_requirement_for_none() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);
    let origin = Origin::https("app.example.com", "/");

    // SameSite=None without Secure is rejected by default.
    assert_eq!(
        jar.store_set_cookie("cross=1; SameSite=None", &origin, now),
        Err(CookieError::SameSiteNoneRequiresSecure)
    );

    jar.store_set_cookie("strict=1; SameSite=Strict; Secure", &origin, now)
        .unwrap();
    jar.store_set_cookie("lax=1; SameSite=Lax; Secure", &origin, now)
        .unwrap();
    jar.store_set_cookie("omitted=1; Secure", &origin, now)
        .unwrap(); // defaults to Lax in modern mode
    jar.store_set_cookie("none=1; SameSite=None; Secure", &origin, now)
        .unwrap();

    // Same-site request sends all four.
    let same_site = RequestInfo::get(origin.clone());
    assert_eq!(
        jar.cookie_header_value_at(&same_site, now).unwrap().as_deref(),
        Some("lax=1; none=1; omitted=1; strict=1")
    );

    // Cross-site top-level safe methods (GET, HEAD, OPTIONS, TRACE) send Lax + default-Lax + None.
    for method in ["GET", "HEAD", "OPTIONS", "TRACE"] {
        let req = RequestInfo::new(origin.clone(), method)
            .cross_site()
            .top_level();
        assert_eq!(
            jar.cookie_header_value_at(&req, now).unwrap().as_deref(),
            Some("lax=1; none=1; omitted=1")
        );
    }

    // Cross-site top-level POST sends only SameSite=None.
    let cross_post = RequestInfo::post(origin.clone())
        .site_context(SiteContext::CrossSite)
        .request_context(RequestContext::TopLevelNavigation);
    assert_eq!(
        jar.cookie_header_value_at(&cross_post, now).unwrap().as_deref(),
        Some("none=1")
    );

    // Cross-site subresource GET sends only SameSite=None.
    let cross_sub = RequestInfo::get(origin).cross_site().subresource();
    assert_eq!(
        jar.cookie_header_value_at(&cross_sub, now).unwrap().as_deref(),
        Some("none=1")
    );

    // Configurable default_same_site = None.
    let mut legacy = CookieJar::with_config(JarConfig::modern().with_default_same_site(SameSite::None));
    legacy
        .store_set_cookie("legacy=1; Secure", &Origin::https("app.example.com", "/"), now)
        .unwrap();
    assert_eq!(
        legacy
            .cookie_header_value_at(&cross_sub, now)
            .unwrap()
            .as_deref(),
        Some("legacy=1")
    );
}

#[test]
fn secure_origin_and_httponly_protection() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);
    let https = Origin::https("app.example.com", "/");
    let http = Origin::http("app.example.com", "/");

    // Non-HTTPS cannot set a Secure cookie.
    assert_eq!(
        jar.store_set_cookie("s=1; Secure", &http, now),
        Err(CookieError::SecureOriginRequired)
    );

    // HTTPS sets Secure + HttpOnly cookie.
    jar.store_set_cookie("auth=secret; Secure; HttpOnly", &https, now)
        .unwrap();

    // Non-HTTPS cannot overwrite or delete the Secure cookie.
    assert_eq!(
        jar.store_set_cookie("auth=hijacked", &http, now),
        Err(CookieError::SecureOriginRequired)
    );
    assert_eq!(
        jar.store_set_cookie("auth=gone; Max-Age=0", &http, now),
        Err(CookieError::SecureOriginRequired)
    );

    // Non-HTTP API (e.g. document.cookie) cannot see, set, overwrite, or delete HttpOnly cookies.
    let js_origin = Origin::https("app.example.com", "/").with_http_api(false);
    assert_eq!(
        jar.store_set_cookie("auth=js", &js_origin, now),
        Err(CookieError::HttpOnlyOverwriteDenied)
    );
    assert_eq!(
        jar.store_set_cookie("new_ho=1; HttpOnly", &js_origin, now),
        Err(CookieError::HttpOnlyOverwriteDenied)
    );
    let js_req = RequestInfo::get(https.clone()).non_http_api();
    assert_eq!(jar.cookie_header_value_at(&js_req, now).unwrap(), None);

    // Normal HTTP API sees it.
    let http_api_req = RequestInfo::get(https);
    assert_eq!(
        jar.cookie_header_value_at(&http_api_req, now).unwrap().as_deref(),
        Some("auth=secret")
    );
}

#[test]
fn chips_partitioned_cookies_are_isolated_by_top_level_site() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // Partitioned requires Secure.
    let embed_a = Origin::https("embed.thirdparty.example", "/")
        .with_partition_key("https://site-a.example");
    assert_eq!(
        jar.store_set_cookie("p=1; Partitioned; SameSite=None", &embed_a, now),
        Err(CookieError::SameSiteNoneRequiresSecure)
    );
    assert_eq!(
        jar.store_set_cookie("p=1; Partitioned", &embed_a, now),
        Err(CookieError::PartitionedRequiresSecure)
    );

    // Same (name, domain, path) stored under two different top-level sites coexist independently.
    let embed_b = Origin::https("embed.thirdparty.example", "/")
        .with_partition_key("https://site-b.example");
    jar.store_set_cookie("p=from_a; Secure; SameSite=None; Partitioned", &embed_a, now)
        .unwrap();
    jar.store_set_cookie("p=from_b; Secure; SameSite=None; Partitioned", &embed_b, now)
        .unwrap();
    assert_eq!(jar.len(), 2);

    let req_a = RequestInfo::get(Origin::https("embed.thirdparty.example", "/"))
        .cross_site()
        .subresource()
        .partition_key("https://site-a.example");
    let req_b = RequestInfo::get(Origin::https("embed.thirdparty.example", "/"))
        .cross_site()
        .subresource()
        .partition_key("https://site-b.example");
    let req_c = RequestInfo::get(Origin::https("embed.thirdparty.example", "/"))
        .cross_site()
        .subresource()
        .partition_key("https://site-c.example");

    assert_eq!(
        jar.cookie_header_value_at(&req_a, now).unwrap().as_deref(),
        Some("p=from_a")
    );
    assert_eq!(
        jar.cookie_header_value_at(&req_b, now).unwrap().as_deref(),
        Some("p=from_b")
    );
    assert_eq!(jar.cookie_header_value_at(&req_c, now).unwrap(), None);
}

#[test]
fn public_suffix_protection_and_pluggable_checkers() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // Default PSL blocks TLDs and common multi-label public suffixes.
    assert_eq!(
        jar.store_set_cookie(
            "super=1; Domain=com",
            &Origin::https("app.example.com", "/"),
            now
        ),
        Err(CookieError::PublicSuffixDomain)
    );
    assert_eq!(
        jar.store_set_cookie(
            "super=1; Domain=co.uk",
            &Origin::https("shop.co.uk", "/"),
            now
        ),
        Err(CookieError::PublicSuffixDomain)
    );
    assert_eq!(
        jar.store_set_cookie(
            "super=1; Domain=github.io",
            &Origin::https("myuser.github.io", "/"),
            now
        ),
        Err(CookieError::PublicSuffixDomain)
    );

    // RFC 6265 §5.3 Step 5: exact match on a single-label host (localhost) degrades to host-only.
    jar.store_set_cookie(
        "dev=1; Domain=localhost",
        &Origin::http("localhost", "/"),
        now,
    )
    .unwrap();
    let local_cookies = jar.get_for_host("localhost").unwrap();
    assert_eq!(local_cookies.len(), 1);
    assert!(local_cookies[0].host_only);

    // Custom StaticSuffixList blocks internal shared suffixes.
    let mut custom_jar =
        CookieJar::new().with_public_suffix_checker(StaticSuffixList::new(["apps.corp.internal"]));
    assert_eq!(
        custom_jar.store_set_cookie(
            "x=1; Domain=apps.corp.internal",
            &Origin::https("team.apps.corp.internal", "/"),
            now
        ),
        Err(CookieError::PublicSuffixDomain)
    );

    // Closure-based checker.
    custom_jar.set_public_suffix_checker(FnSuffixChecker(|d: &str| d.ends_with(".blocked")));
    assert_eq!(
        custom_jar.store_set_cookie(
            "x=1; Domain=sub.blocked",
            &Origin::https("a.sub.blocked", "/"),
            now
        ),
        Err(CookieError::PublicSuffixDomain)
    );

    // AllowAllSuffixes permits arbitrary domain attributes.
    let mut open_jar = CookieJar::new().with_public_suffix_checker(AllowAllSuffixes);
    assert!(open_jar
        .store_set_cookie(
            "x=1; Domain=co.uk",
            &Origin::https("shop.co.uk", "/"),
            now
        )
        .is_ok());
}

#[test]
fn rejects_header_injection_and_control_characters() {
    let mut jar = CookieJar::new();
    let origin = Origin::https("example.com", "/");
    let now = Timestamp::from_unix_secs(1_700_000_000);

    assert_eq!(
        jar.store_set_cookie("bad\r\nname=1", &origin, now),
        Err(CookieError::BadName)
    );
    assert_eq!(
        jar.store_set_cookie("ok=val\r\nX-Injected: 1", &origin, now),
        Err(CookieError::BadValue)
    );
    assert_eq!(
        jar.store_set_cookie("ok=val\0null", &origin, now),
        Err(CookieError::BadValue)
    );
}
