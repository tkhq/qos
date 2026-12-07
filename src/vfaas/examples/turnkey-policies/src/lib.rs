//! Support for independently compiled Turnkey policy examples.

use std::str::FromStr;

use chrono::{DateTime, TimeDelta, Utc};
use chrono_tz::Tz;
use cron::Schedule;

/// Short-circuiting quantifiers that preserve a missing-input error.
///
/// Missing data must not become `false` before a deny predicate is inverted.
pub trait PolicyIterator: Iterator + Sized {
	fn try_any(
		mut self,
		mut predicate: impl FnMut(Self::Item) -> Option<bool>,
	) -> Option<bool> {
		for item in &mut self {
			if predicate(item)? {
				return Some(true);
			}
		}

		Some(false)
	}

	fn try_all(
		mut self,
		mut predicate: impl FnMut(Self::Item) -> Option<bool>,
	) -> Option<bool> {
		for item in &mut self {
			if !predicate(item)? {
				return Some(false);
			}
		}

		Some(true)
	}

	fn try_filter(
		self,
		mut predicate: impl FnMut(Self::Item) -> Option<bool>,
	) -> Option<Vec<Self::Item>>
	where
		Self::Item: Copy,
	{
		self.map(|item| predicate(item).map(|matched| matched.then_some(item)))
			.collect::<Option<Vec<_>>>()
			.map(|items| items.into_iter().flatten().collect())
	}
}

impl<I: Iterator> PolicyIterator for I {}

/// A cron start time and a duration, interpreted in a named timezone.
pub struct TimeWindow {
	schedule: Schedule,
	duration: TimeDelta,
	timezone: Tz,
}

impl TimeWindow {
	pub fn parse(cron: &str, duration: &str, timezone: &str) -> Option<Self> {
		let fields = cron.split_whitespace().collect::<Vec<_>>();
		let [minute, hour, day, month, weekday] = fields.as_slice() else {
			return None;
		};

		// Turnkey uses POSIX weekdays (Sunday = 0); this cron crate uses Sunday = 1.
		let weekday = match *weekday {
			"*" => "*".to_owned(),
			values => values
				.split(',')
				.map(|range| {
					range
						.split('-')
						.map(|value| {
							value
								.parse::<u8>()
								.ok()
								.filter(|value| *value < 7)
								.map(|value| (value + 1).to_string())
						})
						.collect::<Option<Vec<_>>>()
						.map(|values| values.join("-"))
				})
				.collect::<Option<Vec<_>>>()?
				.join(","),
		};
		let (amount, unit) =
			duration.split_at_checked(duration.len().checked_sub(1)?)?;
		let multiplier = match unit {
			"s" => 1,
			"m" => 60,
			"h" => 3_600,
			"d" => 86_400,
			_ => return None,
		};
		let seconds = amount.parse::<i64>().ok()?.checked_mul(multiplier)?;

		if seconds <= 0 {
			return None;
		}

		Some(Self {
			schedule: Schedule::from_str(&format!(
				"0 {minute} {hour} {day} {month} {weekday} *"
			))
			.ok()?,
			duration: TimeDelta::try_seconds(seconds)?,
			timezone: timezone.parse().ok()?,
		})
	}

	/// Evaluate the supplied Unix time; this does not read a trusted clock.
	pub fn contains(&self, unix_seconds: u128) -> Option<bool> {
		let now = DateTime::<Utc>::from_timestamp(
			i64::try_from(unix_seconds).ok()?,
			0,
		)?;
		let earliest = now.checked_sub_signed(self.duration)?;
		let start = self
			.schedule
			.after(&earliest.with_timezone(&self.timezone))
			.next()?;
		Some(start <= now)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn missing_values_propagate_until_a_quantifier_short_circuits() {
		assert_eq!([Some(false), None].into_iter().try_any(|x| x), None);
		assert_eq!([Some(true), None].into_iter().try_any(|x| x), Some(true));
		assert_eq!([Some(true), None].into_iter().try_all(|x| x), None);
		assert_eq!([Some(false), None].into_iter().try_all(|x| x), Some(false));
		assert_eq!(std::iter::empty::<bool>().try_all(Some), Some(true));
		assert_eq!(std::iter::empty::<bool>().try_any(Some), Some(false));
	}

	#[test]
	fn window_includes_start_and_excludes_end_across_daylight_saving_time() {
		let window =
			TimeWindow::parse("0 9 * * 1-5", "8h", "America/New_York").unwrap();

		for (start, end) in [
			("2026-03-06T14:00:00Z", "2026-03-06T22:00:00Z"),
			("2026-03-09T13:00:00Z", "2026-03-09T21:00:00Z"),
		] {
			let start = DateTime::parse_from_rfc3339(start).unwrap().timestamp()
				as u128;
			let end =
				DateTime::parse_from_rfc3339(end).unwrap().timestamp() as u128;
			assert_eq!(window.contains(start - 1), Some(false));
			assert_eq!(window.contains(start), Some(true));
			assert_eq!(window.contains(end - 1), Some(true));
			assert_eq!(window.contains(end), Some(false));
		}
	}
}
