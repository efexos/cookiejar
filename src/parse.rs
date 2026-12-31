//! `Set-Cookie` and `Cookie` header parsing and RFC 6265 / 9110 validation.

use std::str::FromStr;

use crate::cookie::CookiePriority;
use crate::error::CookieError;
use crate::http_date::{parse_cookie_date, parse_http_date};
use crate::policy::ParseMode;
use crate::samesite::SameSite;
use crate::timestamp::Timestamp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSetCookie {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) domain: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) expires: Option<Timestamp>,
    pub(crate) max_age: Option<i64>,
    pub(crate) secure: bool,
    pub(crate) http_only: bool,
    pub(crate) same_site: Option<SameSite>,
    pub(crate) partitioned: bool,
    pub(crate) priority: CookiePriority,
}

/// Returns `true` if `b` is a valid HTTP token character (`tchar`, RFC 9110 §5.6.2).
#[must_use]
pub fn is_valid_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Returns `true` if `b` is a valid RFC 6265 §4.1.1 `cookie-octet`.
#[must_use]
pub fn is_cookie_octet(b: u8) -> bool {
    b == 0x21
        || (0x23..=0x2B).contains(&b)
        || (0x2D..=0x3A).contains(&b)
        || (0x3C..=0x5B).contains(&b)
        || (0x5D..=0x7E).contains(&b)
}

/// Validate a cookie name as a non-empty RFC 9110 token.
pub fn validate_cookie_name(name: &str) -> Result<(), CookieError> {
    if name.is_empty() || !name.bytes().all(is_valid_token_byte) {
        return Err(CookieError::BadName);
    }
    Ok(())
}

/// Validate a cookie value according to `mode`.
///
/// Both modes reject ASCII control characters (including CR, LF, NUL, and TAB) and `;`.
/// [`ParseMode::Strict`] additionally enforces RFC 6265 §4.1.1 `cookie-value` syntax
/// (raw `cookie-octet`s or a balanced double-quoted sequence of `cookie-octet`s).
pub fn validate_cookie_value(value: &str, mode: ParseMode) -> Result<(), CookieError> {
    if value
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b';')
    {
        return Err(CookieError::BadValue);
    }

    if mode == ParseMode::Strict {
        let inner = if let Some(rest) = value.strip_prefix('"') {
            rest.strip_suffix('"').ok_or(CookieError::BadValue)?
        } else {
            value
        };
        if !inner.bytes().all(is_cookie_octet) {
            return Err(CookieError::BadValue);
        }
    }

    Ok(())
}

/// Parse an incoming HTTP `Cookie` request header (`"a=1; b=2"`) into `(name, value)` pairs.
///
/// Returns an error if the header is empty or contains any invalid cookie pair.
pub fn parse_cookie_header(header: &str) -> Result<Vec<(String, String)>, CookieError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(CookieError::Empty);
    }

    let mut pairs = Vec::new();
    for segment in trimmed.split(';') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        let (name, value) = split_name_value(seg, ParseMode::Lenient)?;
        pairs.push((name, value));
    }

    if pairs.is_empty() {
        return Err(CookieError::Empty);
    }
    Ok(pairs)
}

/// Parse an incoming HTTP `Cookie` request header leniently, skipping malformed segments.
#[must_use]
pub fn parse_cookie_header_lenient(header: &str) -> Vec<(String, String)> {
    header
        .split(';')
        .filter_map(|seg| {
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                return None;
            }
            split_name_value(trimmed, ParseMode::Lenient).ok()
        })
        .collect()
}

pub(crate) fn parse_set_cookie(s: &str, mode: ParseMode) -> Result<ParsedSetCookie, CookieError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(CookieError::Empty);
    }

    let mut parts = s.split(';').map(str::trim);
    let first = parts.next().ok_or(CookieError::Empty)?;
    let (name, value) = split_name_value(first, mode)?;

    let mut out = ParsedSetCookie {
        name,
        value,
        domain: None,
        path: None,
        expires: None,
        max_age: None,
        secure: false,
        http_only: false,
        same_site: None,
        partitioned: false,
        priority: CookiePriority::Medium,
    };

    for attr in parts {
        if attr.is_empty() {
            continue;
        }

        let (k, v_opt) = split_attr(attr);
        if k.eq_ignore_ascii_case("domain") {
            if let Some(v) = v_opt
                && !v.is_empty()
            {
                out.domain = Some(v.to_string());
            }
        } else if k.eq_ignore_ascii_case("path") {
            // RFC 6265 §5.2.4: ignore Path if empty or not starting with '/'.
            if let Some(v) = v_opt
                && v.starts_with('/')
            {
                out.path = Some(v.to_string());
            }
        } else if k.eq_ignore_ascii_case("expires") {
            if let Some(v) = v_opt {
                let parsed = match mode {
                    ParseMode::Strict => parse_http_date(v),
                    ParseMode::Lenient => parse_cookie_date(v),
                };
                match parsed {
                    Ok(ts) => out.expires = Some(ts),
                    Err(()) if mode == ParseMode::Strict => return Err(CookieError::BadExpires),
                    // RFC 6265 §5.2.1: ignore unparseable Expires in browser-lenient mode.
                    Err(()) => {}
                }
            } else if mode == ParseMode::Strict {
                return Err(CookieError::BadExpires);
            }
        } else if k.eq_ignore_ascii_case("max-age") {
            if let Some(v) = v_opt {
                match parse_max_age(v) {
                    Ok(n) => out.max_age = Some(n),
                    Err(e) if mode == ParseMode::Strict => return Err(e),
                    // RFC 6265 §5.2.2: ignore invalid Max-Age in lenient mode.
                    Err(_) => {}
                }
            } else if mode == ParseMode::Strict {
                return Err(CookieError::BadMaxAge);
            }
        } else if k.eq_ignore_ascii_case("secure") {
            out.secure = true;
        } else if k.eq_ignore_ascii_case("httponly") {
            out.http_only = true;
        } else if k.eq_ignore_ascii_case("partitioned") {
            out.partitioned = true;
        } else if k.eq_ignore_ascii_case("samesite") {
            if let Some(v) = v_opt {
                out.same_site = SameSite::from_str(v).ok();
            }
        } else if k.eq_ignore_ascii_case("priority")
            && let Some(v) = v_opt
            && let Ok(p) = CookiePriority::from_str(v)
        {
            out.priority = p;
        }
    }

    Ok(out)
}

fn parse_max_age(raw: &str) -> Result<i64, CookieError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CookieError::BadMaxAge);
    }
    let (negative, digits) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else {
        (false, s)
    };
    // RFC 6265 §5.2.2 forbids leading '+' or non-digit characters.
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CookieError::BadMaxAge);
    }
    match s.parse::<i64>() {
        Ok(v) => Ok(v),
        Err(_) => Ok(if negative { i64::MIN } else { i64::MAX }),
    }
}

fn split_name_value(s: &str, mode: ParseMode) -> Result<(String, String), CookieError> {
    let (raw_name, raw_value) = s.split_once('=').ok_or(CookieError::BadName)?;
    let name = raw_name.trim();
    validate_cookie_name(name)?;
    let value = raw_value.trim();
    validate_cookie_value(value, mode)?;
    Ok((name.to_string(), value.to_string()))
}

fn split_attr(s: &str) -> (&str, Option<&str>) {
    match s.split_once('=') {
        Some((k, v)) => (k.trim(), Some(v.trim())),
        None => (s.trim(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_names_and_values() {
        assert!(validate_cookie_name("session_id-1.2").is_ok());
        assert_eq!(validate_cookie_name("bad name"), Err(CookieError::BadName));
        assert_eq!(validate_cookie_name("bad\r\n"), Err(CookieError::BadName));
        assert_eq!(validate_cookie_name("a/b"), Err(CookieError::BadName));

        assert!(validate_cookie_value("abc123", ParseMode::Strict).is_ok());
        assert!(validate_cookie_value("\"abc123\"", ParseMode::Strict).is_ok());
        assert_eq!(
            validate_cookie_value("a b", ParseMode::Strict),
            Err(CookieError::BadValue)
        );
        assert!(validate_cookie_value("a b", ParseMode::Lenient).is_ok());
        assert_eq!(
            validate_cookie_value("val\r\nEvil: 1", ParseMode::Lenient),
            Err(CookieError::BadValue)
        );
    }

    #[test]
    fn parses_max_age_strictly_per_rfc6265() {
        assert_eq!(parse_max_age("0"), Ok(0));
        assert_eq!(parse_max_age("-10"), Ok(-10));
        assert_eq!(
            parse_max_age("99999999999999999999999999"),
            Ok(i64::MAX)
        );
        assert_eq!(
            parse_max_age("-99999999999999999999999999"),
            Ok(i64::MIN)
        );
        assert_eq!(parse_max_age("+10"), Err(CookieError::BadMaxAge));
        assert_eq!(parse_max_age("10s"), Err(CookieError::BadMaxAge));
        assert_eq!(parse_max_age("-"), Err(CookieError::BadMaxAge));
    }

    #[test]
    fn parses_cookie_request_headers() {
        let pairs = parse_cookie_header("a=1; b=hello world; c=x=y").unwrap();
        assert_eq!(
            pairs,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "hello world".to_string()),
                ("c".to_string(), "x=y".to_string()),
            ]
        );
        assert_eq!(parse_cookie_header("  "), Err(CookieError::Empty));
        assert_eq!(
            parse_cookie_header_lenient("a=1; invalid; b=2"),
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string()),
            ]
        );
    }

    #[test]
    fn ignores_non_slash_path_and_parses_modern_attributes() {
        let parsed = parse_set_cookie(
            "sid=1; Path=relative; Partitioned; Priority=High; Secure; HttpOnly; SameSite=Strict",
            ParseMode::Lenient,
        )
        .unwrap();
        assert_eq!(parsed.path, None);
        assert!(parsed.partitioned);
        assert_eq!(parsed.priority, CookiePriority::High);
        assert!(parsed.secure);
        assert!(parsed.http_only);
        assert_eq!(parsed.same_site, Some(SameSite::Strict));
    }
}
