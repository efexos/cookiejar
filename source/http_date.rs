use crate::timestamp::Timestamp;

/// Parse an HTTP-date in any of the three RFC 9110 / RFC 6265 formats into UTC [`Timestamp`]:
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
    let month = parse_month(parts[1])?;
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
    let month = parse_month(mon_s)?;
    let yy = parse_i32_exact(year_s, 2)?;
    // RFC 6265 / RFC 9110 2-digit year pivot: 00..=69 -> 2000..=2069, 70..=99 -> 1970..=1999.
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
    let month = parse_month(parts[1])?;
    let day = parse_u32_1_or_2(parts[2])?;
    let (hour, minute, second) = parse_hms(parts[3])?;
    let year = parse_i32_exact(parts[4], 4)?;
    to_timestamp(year, month, day, hour, minute, second)
}

fn is_short_weekday(s: &str) -> bool {
    matches!(s, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
}

fn is_long_weekday(s: &str) -> bool {
    matches!(
        s,
        "Monday" | "Tuesday" | "Wednesday" | "Thursday" | "Friday" | "Saturday" | "Sunday"
    )
}

fn parse_month(s: &str) -> Result<u32, ()> {
    match s {
        "Jan" => Ok(1),
        "Feb" => Ok(2),
        "Mar" => Ok(3),
        "Apr" => Ok(4),
        "May" => Ok(5),
        "Jun" => Ok(6),
        "Jul" => Ok(7),
        "Aug" => Ok(8),
        "Sep" => Ok(9),
        "Oct" => Ok(10),
        "Nov" => Ok(11),
        "Dec" => Ok(12),
        _ => Err(()),
    }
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
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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
