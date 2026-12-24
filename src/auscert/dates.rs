//! Parse AusCert RSS published dates and order stored bulletins.
//!
//! Dates arrive as RSS text such as `Wed, 23 Dec 2026 00:31:08 +0000`.
//! Bulletins with a missing or unparseable date sort last. Ties, including
//! two undated bulletins, keep a stable order by bulletin ID.

use super::db::Bulletin;

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// Unix seconds for an RSS pubDate, or None when the text cannot be parsed.
pub fn parse_rss_date(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let rest = s.split_once(',').map(|(_, r)| r.trim()).unwrap_or(s);
    let mut parts = rest.split_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let month = month_num(parts.next()?)?;
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let zone = parts.next().unwrap_or("+0000");
    if parts.next().is_some() {
        return None;
    }
    let mut hms = time.split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let minute: i64 = hms.next()?.parse().ok()?;
    let second: i64 = hms.next().unwrap_or("0").parse().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let offset = parse_zone(zone)?;
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

fn month_num(name: &str) -> Option<i64> {
    let key = name.get(..3)?.to_ascii_lowercase();
    MONTHS.iter().position(|m| *m == key).map(|i| i as i64 + 1)
}

fn parse_zone(zone: &str) -> Option<i64> {
    let z = zone.trim();
    if z.eq_ignore_ascii_case("GMT")
        || z.eq_ignore_ascii_case("UT")
        || z.eq_ignore_ascii_case("UTC")
        || z.eq_ignore_ascii_case("Z")
    {
        return Some(0);
    }
    let (sign, digits) = if let Some(rest) = z.strip_prefix('+') {
        (1, rest)
    } else {
        let rest = z.strip_prefix('-')?;
        (-1, rest)
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hour: i64 = digits[..2].parse().ok()?;
    let minute: i64 = digits[2..].parse().ok()?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(sign * (hour * 3600 + minute * 60))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Newest parsed date first. Undated bulletins last. Bulletin ID breaks ties.
pub fn sort_newest_first(bulletins: &mut [Bulletin]) {
    bulletins.sort_by(|a, b| {
        match (
            parse_rss_date(&a.published_at),
            parse_rss_date(&b.published_at),
        ) {
            (Some(ta), Some(tb)) => tb.cmp(&ta).then_with(|| a.bulletin_id.cmp(&b.bulletin_id)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.bulletin_id.cmp(&b.bulletin_id),
        }
    });
}

/// Split repeatable comma separated bulletin IDs. Matching is case insensitive.
pub fn parse_bulletin_ids(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in raw {
        if item.trim().is_empty() {
            return Err("empty --bulletin: give an AusCert bulletin ID".into());
        }
        for part in item.split(',') {
            let id = part.trim();
            if id.is_empty() {
                return Err("empty bulletin ID in --bulletin: IDs are comma separated".into());
            }
            if id.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!("invalid bulletin ID '{id}'"));
            }
            if !out.iter().any(|e: &String| e.eq_ignore_ascii_case(id)) {
                out.push(id.to_string());
            }
        }
    }
    Ok(out)
}

pub fn id_eq(stored: &str, want: &str) -> bool {
    stored.eq_ignore_ascii_case(want)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bull(id: &str, date: &str) -> Bulletin {
        Bulletin {
            bulletin_id: id.into(),
            published_at: date.into(),
            ..Bulletin::default()
        }
    }

    #[test]
    fn parses_rss_dates_and_sorts_undated_last() {
        assert!(parse_rss_date("Wed, 23 Dec 2026 00:31:08 +0000").is_some());
        assert!(parse_rss_date("not a date").is_none());
        let mut rows = vec![
            bull("ESB-2099.0001", "Tue, 01 Dec 2026 00:00:00 +0000"),
            bull("ESB-2099.0003", ""),
            bull("ESB-2099.0002", "Wed, 23 Dec 2026 00:31:08 +0000"),
            bull("ESB-2099.0004", "bad"),
        ];
        sort_newest_first(&mut rows);
        let ids: Vec<_> = rows.iter().map(|b| b.bulletin_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "ESB-2099.0002",
                "ESB-2099.0001",
                "ESB-2099.0003",
                "ESB-2099.0004"
            ]
        );
    }
}
