use crate::{error::CookieError, http_date::parse_http_date, samesite::SameSite, timestamp::Timestamp};

#[derive(Debug)]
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
}

pub(crate) fn parse_set_cookie(s: &str) -> Result<ParsedSetCookie, CookieError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(CookieError::Empty);
    }

    let mut parts = s.split(';').map(str::trim);
    let first = parts.next().ok_or(CookieError::Empty)?;
    let (name, value) = split_name_value(first)?;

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
    };

    for attr in parts {
        if attr.is_empty() {
            continue;
        }

        let (k, v_opt) = split_attr(attr);
        if k.eq_ignore_ascii_case("domain") {
            if let Some(v) = v_opt {
                out.domain = Some(v.to_string());
            }
        } else if k.eq_ignore_ascii_case("path") {
            if let Some(v) = v_opt {
                out.path = Some(v.to_string());
            }
        } else if k.eq_ignore_ascii_case("expires") {
            if let Some(v) = v_opt {
                out.expires = Some(parse_http_date(v).map_err(|()| CookieError::BadExpires)?);
            }
        } else if k.eq_ignore_ascii_case("max-age") {
            if let Some(v) = v_opt
                && let Ok(n) = v.trim().parse::<i64>()
            {
                out.max_age = Some(n);
            }
        } else if k.eq_ignore_ascii_case("secure") {
            out.secure = true;
        } else if k.eq_ignore_ascii_case("httponly") {
            out.http_only = true;
        } else if k.eq_ignore_ascii_case("samesite")
            && let Some(v) = v_opt
        {
            let v_trimmed = v.trim();
            out.same_site = if v_trimmed.eq_ignore_ascii_case("lax") {
                Some(SameSite::Lax)
            } else if v_trimmed.eq_ignore_ascii_case("strict") {
                Some(SameSite::Strict)
            } else if v_trimmed.eq_ignore_ascii_case("none") {
                Some(SameSite::None)
            } else {
                None
            };
        }
    }

    Ok(out)
}

pub(crate) fn split_name_value(s: &str) -> Result<(String, String), CookieError> {
    let (raw_name, raw_value) = s.split_once('=').ok_or(CookieError::BadName)?;
    let name = raw_name.trim();
    if name.is_empty() {
        return Err(CookieError::BadName);
    }
    let value = raw_value.trim();
    Ok((name.to_string(), value.to_string()))
}

pub(crate) fn split_attr(s: &str) -> (&str, Option<&str>) {
    match s.split_once('=') {
        Some((k, v)) => (k.trim(), Some(v.trim())),
        None => (s.trim(), None),
    }
}
