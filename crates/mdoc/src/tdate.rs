//! `tdate` (RFC 8949 §3.4.1) in the form ISO/IEC 18013-5 uses: `YYYY-MM-DDThh:mm:ssZ`.

use komainu_cose::cbor::Value;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

use crate::MdocError;

/// Truncates to whole seconds in UTC.
pub(crate) fn truncate(time: OffsetDateTime) -> OffsetDateTime {
    let utc = time.to_offset(UtcOffset::UTC);
    utc.replace_nanosecond(0).unwrap_or(utc)
}

/// `0("YYYY-MM-DDThh:mm:ssZ")`, the seconds truncated.
pub(crate) fn to_value(time: OffsetDateTime) -> Result<Value, MdocError> {
    let t = truncate(time);
    if !(0..=9999).contains(&t.year()) {
        return Err(MdocError::Malformed("date out of range"));
    }
    let text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    Ok(Value::Tag(0, Box::new(Value::Text(text))))
}

/// The inverse of `to_value`. Only the exact form `YYYY-MM-DDThh:mm:ssZ` is accepted.
pub(crate) fn from_value(value: &Value) -> Result<OffsetDateTime, MdocError> {
    const BAD: MdocError = MdocError::Malformed("tdate");
    let Value::Tag(0, inner) = value else {
        return Err(BAD);
    };
    let text = inner.as_text().ok_or(BAD)?.as_bytes();
    if text.len() != 20 {
        return Err(BAD);
    }
    for (i, sep) in [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'Z'),
    ] {
        if text[i] != sep {
            return Err(BAD);
        }
    }
    let num = |from: usize, to: usize| -> Result<u32, MdocError> {
        let digits = &text[from..to];
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(BAD);
        }
        Ok(digits.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
    };
    let month = u8::try_from(num(5, 7)?)
        .ok()
        .and_then(|m| Month::try_from(m).ok());
    let date = Date::from_calendar_date(
        i32::try_from(num(0, 4)?).map_err(|_| BAD)?,
        month.ok_or(BAD)?,
        u8::try_from(num(8, 10)?).map_err(|_| BAD)?,
    )
    .map_err(|_| BAD)?;
    let time = Time::from_hms(
        u8::try_from(num(11, 13)?).map_err(|_| BAD)?,
        u8::try_from(num(14, 16)?).map_err(|_| BAD)?,
        u8::try_from(num(17, 19)?).map_err(|_| BAD)?,
    )
    .map_err(|_| BAD)?;
    Ok(PrimitiveDateTime::new(date, time).assume_utc())
}
