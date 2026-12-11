use crate::{error::CookieError, http_date::parse_http_date, samesite::SameSite};
use time::OffsetDateTime;

#[derive(Debug)]
pub(crate) struct ParsedSetCookie {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) domain: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) expires: Option<OffsetDateTime>,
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

    let mut parts = s.split(';').map(|p| p.trim());

    let first = parts.next().ok_or(CookieError::Empty)?;
    let (name, value) = split_name_value(first)?;
    if name.is_empty() {
        return Err(CookieError::BadName);
    }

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
        let k_lc = k.to_ascii_lowercase();

        match k_lc.as_str() {
            "domain" => {
                if let Some(v) = v_opt {
                    out.domain = Some(v.to_string());
                }
            }
            "path" => {
                if let Some(v) = v_opt {
                    out.path = Some(v.to_string());
                }
            }
            "expires" => {
                if let Some(v) = v_opt {
                    out.expires = Some(parse_http_date(v).map_err(|_| CookieError::BadExpires)?);
                }
            }
            "max-age" => {
                if let Some(v) = v_opt {
                    if let Ok(n) = v.trim().parse::<i64>() {
                        out.max_age = Some(n);
                    }
                }
            }
            "secure" => out.secure = true,
            "httponly" => out.http_only = true,
            "samesite" => {
                if let Some(v) = v_opt {
                    let v_lc = v.trim().to_ascii_lowercase();
                    out.same_site = match v_lc.as_str() {
                        "lax" => Some(SameSite::Lax),
                        "strict" => Some(SameSite::Strict),
                        "none" => Some(SameSite::None),
                        _ => None,
                    };
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

pub(crate) fn split_name_value(s: &str) -> Result<(String, String), CookieError> {
    let mut it = s.splitn(2, '=');
    let name = it.next().unwrap_or("").trim();
    let value = it.next().unwrap_or("").trim();
    if name.is_empty() {
        return Err(CookieError::BadName);
    }
    Ok((name.to_string(), value.to_string()))
}

pub(crate) fn split_attr(s: &str) -> (&str, Option<&str>) {
    let mut it = s.splitn(2, '=');
    let k = it.next().unwrap_or("").trim();
    let v = it.next().map(|x| x.trim());
    (k, v)
}
