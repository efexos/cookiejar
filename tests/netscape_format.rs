use std::io::Cursor;

use cookiejar::{
    CookieJar, CookieKey, NetscapeError, NetscapeExportOptions, Origin, RequestInfo, Timestamp,
};

#[test]
fn netscape_roundtrip_including_httponly_domain_hostonly_and_session() {
    let mut jar = CookieJar::new();
    let now = Timestamp::from_unix_secs(1_700_000_000);

    jar.store_set_cookie(
        "sid=abc123; Domain=.example.com; Path=/; Secure; HttpOnly; Max-Age=3600",
        &Origin::https("app.example.com", "/"),
        now,
    )
    .unwrap();
    jar.store_set_cookie(
        "prefs=theme light; Path=/app; Max-Age=7200",
        &Origin::https("app.example.com", "/app"),
        now,
    )
    .unwrap();
    jar.store_set_cookie(
        "sess=temp; Path=/",
        &Origin::https("app.example.com", "/"),
        now,
    )
    .unwrap();

    // Default export excludes session cookies.
    let mut buf = Vec::new();
    let written = jar
        .save_netscape(&mut buf, NetscapeExportOptions::new(now))
        .unwrap();
    assert_eq!(written, 2);

    let text = String::from_utf8(buf).unwrap();
    assert!(text.contains("# Netscape HTTP Cookie File"));
    assert!(text.contains("#HttpOnly_.example.com\tTRUE\t/\tTRUE\t1700003600\tsid\tabc123"));
    assert!(text.contains("app.example.com\tFALSE\t/app\tFALSE\t1700007200\tprefs\ttheme light"));
    assert!(!text.contains("sess\ttemp"));

    // Load back into a fresh jar and verify metadata preserved.
    let mut restored = CookieJar::new();
    let loaded = restored
        .load_netscape(Cursor::new(text.as_bytes()), now)
        .unwrap();
    assert_eq!(loaded, 2);

    let sid = restored
        .get(&CookieKey::new("sid", "example.com", "/"))
        .unwrap();
    assert!(sid.http_only);
    assert!(sid.secure);
    assert!(!sid.host_only);
    assert_eq!(sid.expires, Some(Timestamp::from_unix_secs(1_700_003_600)));

    let prefs = restored
        .get(&CookieKey::new("prefs", "app.example.com", "/app"))
        .unwrap();
    assert!(!prefs.http_only);
    assert!(!prefs.secure);
    assert!(prefs.host_only);
    assert_eq!(prefs.value, "theme light");

    // Export with session cookies enabled.
    let mut with_sess = Vec::new();
    let count = jar
        .save_netscape(
            &mut with_sess,
            NetscapeExportOptions::new(now).with_session_cookies(true),
        )
        .unwrap();
    assert_eq!(count, 3);
    let mut restored_all = CookieJar::new();
    restored_all
        .load_netscape(Cursor::new(with_sess), now)
        .unwrap();
    assert_eq!(restored_all.len(), 3);
    assert!(
        restored_all
            .get(&CookieKey::new("sess", "app.example.com", "/"))
            .unwrap()
            .is_session()
    );
}

#[test]
fn netscape_parses_curl_file_and_skips_expired() {
    let input = "\
# Netscape HTTP Cookie File
# Comment line

#HttpOnly_.example.com\tTRUE\t/\tTRUE\t1700005000\tauth\tsecret_tok
example.com\tFALSE\t/\tFALSE\t1600000000\texpired\told
api.example.com\tFALSE\t/v1\tTRUE\t0\tempty_val\t
";
    let now = Timestamp::from_unix_secs(1_700_000_000);
    let mut jar = CookieJar::new();
    let loaded = jar.load_netscape(Cursor::new(input.as_bytes()), now).unwrap();
    assert_eq!(loaded, 2);
    assert!(jar.get(&CookieKey::new("expired", "example.com", "/")).is_none());

    let header = jar
        .cookie_header_value_at(&RequestInfo::get(Origin::https("api.example.com", "/v1")), now)
        .unwrap();
    assert_eq!(header.as_deref(), Some("empty_val=; auth=secret_tok"));
}

#[test]
fn netscape_reports_accurate_line_numbers_on_errors() {
    let bad = "\
# header
example.com\tFALSE\t/\tFALSE\t0\tok\t1
bad_line_missing_tabs
";
    let mut jar = CookieJar::new();
    let err = jar
        .load_netscape(Cursor::new(bad.as_bytes()), Timestamp::from_unix_secs(100))
        .unwrap_err();
    match err {
        NetscapeError::InvalidFormat { line, .. } => assert_eq!(line, 3),
        other => panic!("expected InvalidFormat at line 3, got {other:?}"),
    }
}

#[test]
fn netscape_file_roundtrip_on_disk() {
    let now = Timestamp::from_unix_secs(1_700_000_000);
    let mut jar = CookieJar::new();
    jar.store_set_cookie(
        "disk=yes; Path=/; Secure; Max-Age=600",
        &Origin::https("disk.example", "/"),
        now,
    )
    .unwrap();

    let path = std::env::temp_dir().join(format!(
        "cookiejar_netscape_test_{}.txt",
        std::process::id()
    ));
    let written = jar
        .save_netscape_file(&path, NetscapeExportOptions::new(now))
        .unwrap();
    assert_eq!(written, 1);

    let mut reloaded = CookieJar::new();
    let read = reloaded.load_netscape_file(&path, now).unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(read, 1);
    assert_eq!(
        reloaded
            .cookie_header_for_url_at("https://disk.example/", now)
            .unwrap()
            .as_deref(),
        Some("disk=yes")
    );
}
