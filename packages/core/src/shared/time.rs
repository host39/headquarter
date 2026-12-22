//! Times as text: RFC 3339, as the API, the activity log details and the log store exchange them.

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::Offset;

/// `2026-12-19T12:00:00+00:00`, with 3, 6 or 9 fraction digits when the time has them.
pub fn rfc3339(time: Timestamp) -> String {
    let civil = Offset::UTC.to_datetime(time);
    let nanos = civil.subsec_nanosecond();
    let digits = if nanos == 0 {
        0
    } else if nanos % 1_000_000 == 0 {
        3
    } else if nanos % 1_000 == 0 {
        6
    } else {
        9
    };
    format!("{civil:.digits$}+00:00")
}

/// The calendar day of a time in UTC.
pub fn utc_date(time: Timestamp) -> Date {
    Offset::UTC.to_datetime(time).date()
}

/// Reads an RFC 3339 time: a full date and time with seconds and an offset, nothing looser.
pub fn parse_rfc3339(value: &str) -> Option<Timestamp> {
    const SHAPE: &[u8] = b"0000-00-00T00:00:00";
    let (head, tail) = value.as_bytes().split_at_checked(SHAPE.len())?;
    let dated = head.iter().zip(SHAPE).all(|(byte, shape)| match shape {
        b'0' => byte.is_ascii_digit(),
        b'T' => matches!(byte, b'T' | b't' | b' '),
        _ => byte == shape,
    });
    let fraction = match tail {
        [b'.', rest @ ..] => match rest.iter().take_while(|byte| byte.is_ascii_digit()).count() {
            0 => return None,
            digits => digits + 1,
        },
        _ => 0,
    };
    let zoned = match &tail[fraction..] {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            [h1, h2, m1, m2].iter().all(|byte| byte.is_ascii_digit())
                && [*h1, *h2] <= *b"23"
                && *m1 <= b'5'
        }
        _ => false,
    };
    if !(dated && zoned) {
        return None;
    }
    // jiff reads at most nine fraction digits; further ones say nothing.
    let kept = SHAPE.len() + fraction.min(10);
    format!("{}{}", &value[..kept], &value[SHAPE.len() + fraction..])
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_the_wire_format() {
        for (nanos, text) in [
            (0, "2026-12-19T12:00:00+00:00"),
            (500_000_000, "2026-12-19T12:00:00.500+00:00"),
            (123_000_000, "2026-12-19T12:00:00.123+00:00"),
            (120_000, "2026-12-19T12:00:00.000120+00:00"),
            (123_456_000, "2026-12-19T12:00:00.123456+00:00"),
            (123_456_789, "2026-12-19T12:00:00.123456789+00:00"),
        ] {
            let time = Timestamp::new(1_797_681_600, nanos).expect("in range");
            assert_eq!(rfc3339(time), text);
        }
        let early = Timestamp::new(-1, -500_000_000).expect("in range");
        assert_eq!(rfc3339(early), "1969-12-31T23:59:58.500+00:00");
    }

    #[test]
    fn reads_only_rfc3339() {
        let noon = Timestamp::new(1_797_681_600, 0).expect("in range");
        for value in [
            "2026-12-19T12:00:00Z",
            "2026-12-19t12:00:00z",
            "2026-12-19 12:00:00+00:00",
            "2026-12-19T13:30:00+01:30",
            "2026-12-19T12:00:00.000000000123Z",
        ] {
            assert_eq!(parse_rfc3339(value), Some(noon), "{value}");
        }
        for value in [
            "yesterday",
            "2026-12-19",
            "2026-12-19T12:00Z",
            "2026-12-19T12:00:00",
            "2026-12-19T12:00:00.Z",
            "2026-12-19T12:00:00+0000",
            "2026-12-19T12:00:00+24:00",
            "2026-12-19T12:00:00Z[UTC]",
            "20261219T120000Z",
            "2026-13-19T12:00:00Z",
        ] {
            assert_eq!(parse_rfc3339(value), None, "{value}");
        }
    }
}
