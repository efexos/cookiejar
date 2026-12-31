//! RFC 9110 HTTP-date and RFC 6265 §5.1.1 cookie-date parsing and formatting.

use crate::timestamp::Timestamp;

const SHORT_WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parse an HTTP-date in any of the three RFC 9110 formats into a UTC [`Timestamp`]:
/// - IMF-fixdate: `"Sun, 06 Nov 1994 08:49:37 GMT"`
/// - RFC 850: `"Sunday, 06-Nov-94 08:49:37 GMT"`
/// - asctime: `"Sun Nov  6 08:49:37 1994"`
pub(crate) fn parse_http_date(s: &str) -> Result<Timestamp, ()> {
    let s = s.trim();
    if let Ok(ts) = parse_imf_fixdate(s) {
        return Ok(ts);
    }
    if let Ok(ts) = parse_rfc850(s) {
        return Ok(ts);
    }
    parse_asctime(s)
}

/// Parse a date string using the flexible RFC 6265 §5.1.1 cookie-date algorithm.
///
/// Supports IMF-fixdate, RFC 850, asctime, single-digit day/hour values,
/// case-insensitive month names, arbitrary field ordering, and non-GMT delimiters.
pub(crate) fn parse_cookie_date(s: &str) -> Result<Timestamp, ()> {
    let mut found_time = false;
    let mut found_day = false;
    let mut found_month = false;
    let mut found_year = false;

    let mut hour = 0u32;
    let mut minute = 0u32;
    let mut second = 0u32;
    let mut day = 0u32;
    let mut month = 0u32;
    let mut year = 0i32;

    for token in split_cookie_date_tokens(s) {
        if !found_time
            && let Some((h, m, sec)) = parse_cookie_time_token(token)
        {
            hour = h;
            minute = m;
            second = sec;
            found_time = true;
            continue;
        }

        if !found_day
            && let Some(d) = parse_leading_digits(token, 1, 2)
        {
            day = d;
            found_day = true;
            continue;
        }

        if !found_month
            && let Some(mon) = parse_cookie_month_token(token)
        {
            month = mon;
            found_month = true;
            continue;
        }

        if !found_year
            && let Some(y) = parse_leading_digits(token, 2, 4)
        {
            year = y as i32;
            found_year = true;
        }
    }

    if !(found_time && found_day && found_month && found_year) {
        return Err(());
    }

    // RFC 6265 §5.1.1 steps 3–4: 2-digit year pivot.
    if (70..=99).contains(&year) {
        year += 1900;
    } else if (0..=69).contains(&year) {
        year += 2000;
    }

    if hour > 23 || minute > 59 || second > 59 {
        return Err(());
    }

    to_timestamp(year, month, day, hour, minute, second)
}

/// Format a [`Timestamp`] as an RFC 9110 IMF-fixdate (e.g. `"Sun, 06 Nov 1994 08:49:37 GMT"`).
///
/// Returns `None` if the timestamp's Gregorian year is outside `0000..=9999`.
pub(crate) fn format_imf_fixdate(ts: Timestamp) -> Option<String> {
    let dt = DateTimeParts::from_timestamp(ts)?;
    let wkday = SHORT_WEEKDAYS[dt.weekday];
    let mon = SHORT_MONTHS[(dt.month - 1) as usize];
    Some(format!(
        "{wkday}, {:02} {mon} {:04} {:02}:{:02}:{:02} GMT",
        dt.day, dt.year, dt.hour, dt.minute, dt.second
    ))
}

/// Format a [`Timestamp`] as an RFC 3339 / ISO-8601 UTC timestamp (e.g. `"1994-11-06T08:49:37Z"`).
///
/// Returns `None` if the timestamp's Gregorian year is outside `0000..=9999`.
pub(crate) fn format_rfc3339(ts: Timestamp) -> Option<String> {
    let dt = DateTimeParts::from_timestamp(ts)?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    ))
}

struct DateTimeParts {
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    weekday: usize,
}

impl DateTimeParts {
    fn from_timestamp(ts: Timestamp) -> Option<Self> {
        let secs = ts.as_unix_secs();
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400) as u32;
        let (year, month, day) = civil_from_days(days)?;
        if !(0..=9999).contains(&year) {
            return None;
        }
        // 1970-01-01 was a Thursday (index 4 in Sun=0..Sat=6).
        let weekday = (days.rem_euclid(7) + 4).rem_euclid(7) as usize;
        Some(Self {
            year: year as u32,
            month,
            day,
            hour: sod / 3_600,
            minute: (sod % 3_600) / 60,
            second: sod % 60,
            weekday,
        })
    }
}

fn is_cookie_date_delimiter(b: u8) -> bool {
    b == 0x09
        || (0x20..=0x2F).contains(&b)
        || (0x3B..=0x40).contains(&b)
        || (0x5B..=0x60).contains(&b)
        || (0x7B..=0x7E).contains(&b)
}

fn split_cookie_date_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c.is_ascii() && is_cookie_date_delimiter(c as u8))
        .filter(|tok| !tok.is_empty())
}

fn parse_leading_digits(token: &str, min_len: usize, max_len: usize) -> Option<u32> {
    let bytes = token.as_bytes();
    let mut count = 0usize;
    while count < bytes.len() && bytes[count].is_ascii_digit() {
        count += 1;
    }
    if count < min_len || count > max_len {
        return None;
    }
    token[..count].parse::<u32>().ok()
}

fn parse_cookie_time_token(token: &str) -> Option<(u32, u32, u32)> {
    let bytes = token.as_bytes();
    let (h, idx) = take_1_or_2_digits(bytes, 0)?;
    if bytes.get(idx) != Some(&b':') {
        return None;
    }
    let (m, idx) = take_1_or_2_digits(bytes, idx + 1)?;
    if bytes.get(idx) != Some(&b':') {
        return None;
    }
    let (s, idx) = take_1_or_2_digits(bytes, idx + 1)?;
    // RFC 6265 §5.1.1: if characters follow `hms-time`, the next byte must not be a digit.
    if bytes.get(idx).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((h, m, s))
}

fn take_1_or_2_digits(bytes: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() && end - start < 2 {
        end += 1;
    }
    if end == start {
        return None;
    }
    let mut val = 0u32;
    for &b in &bytes[start..end] {
        val = val * 10 + u32::from(b - b'0');
    }
    Some((val, end))
}

fn parse_cookie_month_token(token: &str) -> Option<u32> {
    let prefix = token.get(..3)?;
    parse_month_case_insensitive(prefix)
}

fn parse_month_case_insensitive(s: &str) -> Option<u32> {
    if s.eq_ignore_ascii_case("jan") {
        Some(1)
    } else if s.eq_ignore_ascii_case("feb") {
        Some(2)
    } else if s.eq_ignore_ascii_case("mar") {
        Some(3)
    } else if s.eq_ignore_ascii_case("apr") {
        Some(4)
    } else if s.eq_ignore_ascii_case("may") {
        Some(5)
    } else if s.eq_ignore_ascii_case("jun") {
        Some(6)
    } else if s.eq_ignore_ascii_case("jul") {
        Some(7)
    } else if s.eq_ignore_ascii_case("aug") {
        Some(8)
    } else if s.eq_ignore_ascii_case("sep") {
        Some(9)
    } else if s.eq_ignore_ascii_case("oct") {
        Some(10)
    } else if s.eq_ignore_ascii_case("nov") {
        Some(11)
    } else if s.eq_ignore_ascii_case("dec") {
        Some(12)
    } else {
        None
    }
}

fn parse_imf_fixdate(s: &str) -> Result<Timestamp, ()> {
    let (wkday, rest) = s.split_once(", ").ok_or(())?;
    if !is_short_weekday(wkday) {
        return Err(());
    }
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return Err(());
    }
    let day = parse_u32_exact(parts[0], 2)?;
    let month = parse_month_exact(parts[1])?;
    let year = parse_i32_exact(parts[2], 4)?;
    let (hour, minute, second) = parse_hms(parts[3])?;
    to_timestamp(year, month, day, hour, minute, second)
}

fn parse_rfc850(s: &str) -> Result<Timestamp, ()> {
    let (wkday, rest) = s.split_once(", ").ok_or(())?;
    if !is_long_weekday(wkday) {
        return Err(());
    }
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 3 || parts[2] != "GMT" {
        return Err(());
    }
    let mut date_parts = parts[0].split('-');
    let day_s = date_parts.next().ok_or(())?;
    let mon_s = date_parts.next().ok_or(())?;
    let year_s = date_parts.next().ok_or(())?;
    if date_parts.next().is_some() {
        return Err(());
    }

    let day = parse_u32_exact(day_s, 2)?;
    let month = parse_month_exact(mon_s)?;
    let yy = parse_i32_exact(year_s, 2)?;
    let year = if yy <= 69 { 2000 + yy } else { 1900 + yy };
    let (hour, minute, second) = parse_hms(parts[1])?;
    to_timestamp(year, month, day, hour, minute, second)
}

fn parse_asctime(s: &str) -> Result<Timestamp, ()> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(());
    }
    if !is_short_weekday(parts[0]) {
        return Err(());
    }
    let month = parse_month_exact(parts[1])?;
    let day = parse_u32_1_or_2(parts[2])?;
    let (hour, minute, second) = parse_hms(parts[3])?;
    let year = parse_i32_exact(parts[4], 4)?;
    to_timestamp(year, month, day, hour, minute, second)
}

fn is_short_weekday(s: &str) -> bool {
    SHORT_WEEKDAYS.contains(&s)
}

fn is_long_weekday(s: &str) -> bool {
    matches!(
        s,
        "Monday" | "Tuesday" | "Wednesday" | "Thursday" | "Friday" | "Saturday" | "Sunday"
    )
}

fn parse_month_exact(s: &str) -> Result<u32, ()> {
    SHORT_MONTHS
        .iter()
        .position(|&m| m == s)
        .map(|i| (i + 1) as u32)
        .ok_or(())
}

fn parse_u32_exact(s: &str, len: usize) -> Result<u32, ()> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<u32>().map_err(|_| ())
}

fn parse_u32_1_or_2(s: &str) -> Result<u32, ()> {
    if !(1..=2).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<u32>().map_err(|_| ())
}

fn parse_i32_exact(s: &str, len: usize) -> Result<i32, ()> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<i32>().map_err(|_| ())
}

fn parse_hms(s: &str) -> Result<(u32, u32, u32), ()> {
    let mut parts = s.split(':');
    let h = parse_u32_exact(parts.next().ok_or(())?, 2)?;
    let m = parse_u32_exact(parts.next().ok_or(())?, 2)?;
    let sec = parse_u32_exact(parts.next().ok_or(())?, 2)?;
    if parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
        return Err(());
    }
    Ok((h, m, sec))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert a proleptic Gregorian date `(y, m, d)` into days since `1970-01-01`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Convert days since `1970-01-01` back into a proleptic Gregorian date `(y, m, d)`.
fn civil_from_days(z: i64) -> Option<(i64, u32, u32)> {
    let z = z.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = y + i64::from(m <= 2);
    Some((y, m, d))
}

fn to_timestamp(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<Timestamp, ()> {
    if year < 1601 || day == 0 || day > days_in_month(year, month) {
        return Err(());
    }
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let secs = days * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    Ok(Timestamp::from_unix_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_rfc9110_formats() {
        let expected = Timestamp::from_unix_secs(784_111_777); // 1994-11-06T08:49:37Z
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Ok(expected)
        );
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Ok(expected)
        );
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Ok(expected));
    }

    #[test]
    fn parses_flexible_rfc6265_cookie_dates() {
        let expected = Timestamp::from_unix_secs(784_111_777);
        assert_eq!(
            parse_cookie_date("sun, 6-nov-1994 8:49:37 UTC"),
            Ok(expected)
        );
        assert_eq!(parse_cookie_date("1994 nov 6 08:49:37"), Ok(expected));
        assert_eq!(
            parse_cookie_date("Thu, 29 Feb 2024 12:00:00 GMT"),
            Ok(Timestamp::from_unix_secs(1_709_208_000))
        );
        assert!(parse_cookie_date("Wed, 29 Feb 2023 12:00:00 GMT").is_err());
        assert!(parse_cookie_date("Sun, 06 Nov 1994 08:49:379 GMT").is_err());
    }

    #[test]
    fn formats_imf_fixdate_and_rfc3339_roundtrip() {
        let ts = Timestamp::from_unix_secs(784_111_777);
        let imf = format_imf_fixdate(ts).unwrap();
        assert_eq!(imf, "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(parse_http_date(&imf), Ok(ts));
        assert_eq!(
            format_rfc3339(ts).as_deref(),
            Some("1994-11-06T08:49:37Z")
        );

        assert_eq!(
            format_imf_fixdate(Timestamp::UNIX_EPOCH).as_deref(),
            Some("Thu, 01 Jan 1970 00:00:00 GMT")
        );
        // Pre-epoch date: 1969-12-31T23:59:59Z
        assert_eq!(
            format_rfc3339(Timestamp::from_unix_secs(-1)).as_deref(),
            Some("1969-12-31T23:59:59Z")
        );
        assert_eq!(format_imf_fixdate(Timestamp::MAX), None);
        assert_eq!(format_imf_fixdate(Timestamp::MIN), None);
    }
}
