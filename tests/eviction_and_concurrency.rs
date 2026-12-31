use std::thread;

use cookiejar::{
    CookieError, CookieJar, CookieKey, JarConfig, JarLimits, Origin, RequestInfo, SharedCookieJar,
    Timestamp,
};

#[test]
fn enforces_cookie_byte_size_limit() {
    let config = JarConfig::modern().with_limits(JarLimits {
        max_cookie_bytes: 16,
        ..JarLimits::default()
    });
    let mut jar = CookieJar::with_config(config);
    let origin = Origin::https("example.com", "/");
    let now = Timestamp::from_unix_secs(1_700_000_000);

    // "name" (4) + "123456789012" (12) = 16 -> OK
    assert!(jar.store_set_cookie("name=123456789012", &origin, now).is_ok());
    // "name" (4) + "1234567890123" (13) = 17 -> CookieTooLarge
    assert_eq!(
        jar.store_set_cookie("name=1234567890123", &origin, now),
        Err(CookieError::CookieTooLarge)
    );
}

#[test]
fn evicts_expired_then_low_priority_then_non_secure_then_lru() {
    let config = JarConfig::modern().with_limits(JarLimits {
        max_cookies: 10,
        max_cookies_per_domain: 3,
        max_cookie_bytes: 4096,
        max_lifetime_secs: None,
    });
    let mut jar = CookieJar::with_config(config);
    let origin = Origin::https("example.com", "/");
    let t0 = Timestamp::from_unix_secs(1_000);
    let t1 = Timestamp::from_unix_secs(1_010);
    let t2 = Timestamp::from_unix_secs(1_020);
    let t3 = Timestamp::from_unix_secs(1_030);

    // Fill per-domain quota (3 cookies):
    // 1. short_lived: expires at t0 + 5 (expired by t1)
    // 2. low_prio: Priority=Low
    // 3. high_prio: Priority=High; Secure
    jar.store_set_cookie("short_lived=1; Max-Age=5", &origin, t0)
        .unwrap();
    jar.store_set_cookie("low_prio=1; Priority=Low", &origin, t0)
        .unwrap();
    jar.store_set_cookie("high_prio=1; Priority=High; Secure", &origin, t0)
        .unwrap();
    assert_eq!(jar.len(), 3);

    // Inserting at t1 first purges expired `short_lived`, keeping `low_prio` and `high_prio`.
    jar.store_set_cookie("med_nonsec=1; Priority=Medium", &origin, t1)
        .unwrap();
    assert_eq!(jar.len(), 3);
    assert!(jar.get(&CookieKey::new("short_lived", "example.com", "/")).is_none());
    assert!(jar.get(&CookieKey::new("low_prio", "example.com", "/")).is_some());

    // Inserting a 4th live cookie evicts `low_prio` first (lowest priority).
    jar.store_set_cookie("med_sec=1; Priority=Medium; Secure", &origin, t2)
        .unwrap();
    assert_eq!(jar.len(), 3);
    assert!(jar.get(&CookieKey::new("low_prio", "example.com", "/")).is_none());
    assert!(jar.get(&CookieKey::new("med_nonsec", "example.com", "/")).is_some());
    assert!(jar.get(&CookieKey::new("med_sec", "example.com", "/")).is_some());
    assert!(jar.get(&CookieKey::new("high_prio", "example.com", "/")).is_some());

    // Inserting another cookie evicts `med_nonsec` (same Medium priority, non-Secure before Secure).
    jar.store_set_cookie("med_sec_2=1; Priority=Medium; Secure", &origin, t3)
        .unwrap();
    assert_eq!(jar.len(), 3);
    assert!(jar.get(&CookieKey::new("med_nonsec", "example.com", "/")).is_none());
    assert!(jar.get(&CookieKey::new("med_sec", "example.com", "/")).is_some());
    assert!(jar.get(&CookieKey::new("med_sec_2", "example.com", "/")).is_some());
    assert!(jar.get(&CookieKey::new("high_prio", "example.com", "/")).is_some());

    // Updating an existing cookie at capacity must NOT evict anything.
    jar.store_set_cookie("med_sec=updated; Priority=Medium; Secure", &origin, t3)
        .unwrap();
    assert_eq!(jar.len(), 3);
}

#[test]
fn lru_access_updates_protect_hot_cookies_from_global_eviction() {
    let config = JarConfig::modern().with_limits(JarLimits {
        max_cookies: 2,
        max_cookies_per_domain: 10,
        max_cookie_bytes: 4096,
        max_lifetime_secs: None,
    });
    let mut jar = CookieJar::with_config(config);
    let t1 = Timestamp::from_unix_secs(1_000);
    let t2 = Timestamp::from_unix_secs(2_000);
    let t3 = Timestamp::from_unix_secs(3_000);
    let t4 = Timestamp::from_unix_secs(4_000);

    jar.store_set_cookie("a=1", &Origin::https("a.example", "/"), t1)
        .unwrap();
    jar.store_set_cookie("b=1", &Origin::https("b.example", "/"), t2)
        .unwrap();

    // Access `a` at t3 via mutating `cookie_header_value`, making `b` the least-recently-used.
    assert_eq!(
        jar.cookie_header_value(&RequestInfo::get(Origin::https("a.example", "/")), t3)
            .unwrap()
            .as_deref(),
        Some("a=1")
    );

    // Insert `c` at t4 -> `b` is evicted, `a` and `c` survive.
    jar.store_set_cookie("c=1", &Origin::https("c.example", "/"), t4)
        .unwrap();
    assert_eq!(jar.len(), 2);
    assert!(jar.has_any_for_host("a.example").unwrap());
    assert!(!jar.has_any_for_host("b.example").unwrap());
    assert!(jar.has_any_for_host("c.example").unwrap());
}

#[test]
fn zero_quota_does_not_hang_or_store() {
    let config = JarConfig::modern().with_limits(JarLimits {
        max_cookies: 0,
        ..JarLimits::default()
    });
    let mut jar = CookieJar::with_config(config);
    let res = jar.store_set_cookie(
        "a=1",
        &Origin::https("example.com", "/"),
        Timestamp::from_unix_secs(1_000),
    );
    assert!(res.is_ok());
    assert!(jar.is_empty());
}

#[test]
fn shared_cookie_jar_concurrent_reads_and_writes() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SharedCookieJar>();

    let shared = SharedCookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);

    thread::scope(|s| {
        for idx in 0..8 {
            let jar = shared.clone();
            s.spawn(move || {
                let url = format!("https://svc{idx}.example.com/api");
                jar.store_set_cookie_for_url(&format!("tok=v{idx}; Path=/; Secure"), &url, now)
                    .unwrap();
                let header = jar.cookie_header_for_url_at(&url, now).unwrap();
                assert_eq!(header.as_deref(), Some(format!("tok=v{idx}").as_str()));
            });
        }
    });

    assert_eq!(shared.len(), 8);
    let snap = shared.snapshot();
    assert_eq!(snap.len(), 8);
}
