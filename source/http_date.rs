use time::OffsetDateTime;

pub(crate) fn parse_http_date(s: &str) -> Result<OffsetDateTime, ()> {
    // Try IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    // Try RFC850:      "Sunday, 06-Nov-94 08:49:37 GMT"
    // Try asctime:     "Sun Nov  6 08:49:37 1994"
    //
    // We parse into primitive datetime then assume UTC.
    use time::format_description::FormatItem;
    use time::macros::format_description;

    // IMF-fixdate
    const IMF: &[FormatItem<'static>] =
        format_description!("[weekday repr:short], [day padding:zero] [month repr:short] [year] [hour padding:zero]:[minute padding:zero]:[second padding:zero] GMT");
    if let Ok(dt) = time::PrimitiveDateTime::parse(s, IMF) {
        return Ok(dt.assume_utc());
    }

    // RFC850
    const RFC850: &[FormatItem<'static>] =
        format_description!("[weekday], [day padding:zero]-[month repr:short]-[year repr:last_two] [hour padding:zero]:[minute padding:zero]:[second padding:zero] GMT");
    if let Ok(dt) = time::PrimitiveDateTime::parse(s, RFC850) {
        // Heuristic for 2-digit year: 70-99 => 1970-1999, 00-69 => 2000-2069
        let year = dt.year();
        let corrected = if (0..=69).contains(&(year % 100)) && year < 1970 {
            dt.replace_year(year + 2000).unwrap_or(dt)
        } else if (70..=99).contains(&(year % 100)) && year < 1970 {
            dt.replace_year(year + 1900).unwrap_or(dt)
        } else {
            dt
        };
        return Ok(corrected.assume_utc());
    }

    // asctime (note: day can be space-padded)
    const ASCTIME: &[FormatItem<'static>] =
        format_description!("[weekday repr:short] [month repr:short] [day padding:space] [hour padding:zero]:[minute padding:zero]:[second padding:zero] [year]");
    if let Ok(dt) = time::PrimitiveDateTime::parse(s, ASCTIME) {
        return Ok(dt.assume_utc());
    }

    Err(())
}
