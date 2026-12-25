//! Row and byte budget limiter and tabular row construction helpers for `FastScan` sampling.

use ads_plugin_sdk::traits::{OwnedLocatorSegment, OwnedRecordField, OwnedRecordRow};

/// Tracks row and byte consumption against optional `FastScan` ceilings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastScanLimiter {
    /// Maximum number of rows permitted (unlimited when `None`).
    pub max_rows: Option<u64>,
    /// Maximum number of bytes permitted (unlimited when `None`).
    pub max_bytes: Option<u64>,
    /// Rows consumed so far.
    pub rows: u64,
    /// Bytes consumed so far.
    pub bytes: u64,
}

impl FastScanLimiter {
    /// Creates a new limiter with optional `max_rows` and `max_bytes` ceilings.
    #[must_use]
    pub const fn new(max_rows: Option<u64>, max_bytes: Option<u64>) -> Self {
        Self {
            max_rows,
            max_bytes,
            rows: 0,
            bytes: 0,
        }
    }

    /// Attempts to reserve budget for a row of `estimated_bytes`.
    pub fn allow_row(&mut self, estimated_bytes: u64) -> bool {
        if self.is_exhausted() {
            return false;
        }
        if let Some(max_rows) = self.max_rows
            && self.rows.checked_add(1).is_none_or(|next| next > max_rows)
        {
            return false;
        }
        if let Some(max_bytes) = self.max_bytes
            && self
                .bytes
                .checked_add(estimated_bytes)
                .is_none_or(|next| next > max_bytes)
        {
            return false;
        }
        self.rows = self.rows.saturating_add(1);
        self.bytes = self.bytes.saturating_add(estimated_bytes);
        true
    }

    /// Records additional observed bytes (e.g., after reading an object chunk).
    pub fn record_bytes(&mut self, n: u64) {
        self.bytes = self.bytes.saturating_add(n);
    }

    /// Returns `true` when either the row or byte ceiling has been reached.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        let rows_done = match self.max_rows {
            Some(max) => self.rows >= max,
            None => false,
        };
        let bytes_done = match self.max_bytes {
            Some(max) => self.bytes >= max,
            None => false,
        };
        rows_done || bytes_done
    }
}

/// Computes the effective row batch limit clamped against the remaining [`FastScanLimiter`] row budget.
#[must_use]
pub fn effective_batch_limit(batch_size: usize, limiter: &FastScanLimiter) -> u64 {
    let base = u64::try_from(batch_size).unwrap_or(500);
    match limiter.max_rows {
        Some(max_rows) => base.min(max_rows.saturating_sub(limiter.rows)),
        None => base,
    }
}

/// Estimates row byte size, reserves budget against `limiter`, and constructs an
/// [`OwnedRecordRow`] skipping `None` (`NULL`) cell values.
pub fn build_record_row(
    schema: Option<&str>,
    table: &str,
    col_names: &[String],
    values: Vec<Option<String>>,
    row_locator: Option<&str>,
    limiter: &mut FastScanLimiter,
) -> Option<OwnedRecordRow> {
    let estimated_bytes: u64 = values
        .iter()
        .filter_map(|v| {
            v.as_ref()
                .map(|s| u64::try_from(s.len()).unwrap_or(u64::MAX))
        })
        .fold(0_u64, u64::saturating_add);

    if !limiter.allow_row(estimated_bytes) {
        return None;
    }

    let mut fields = Vec::with_capacity(col_names.len());
    for (col_name, maybe_val) in col_names.iter().zip(values) {
        let Some(value) = maybe_val else {
            continue;
        };
        let locator_segments = match row_locator {
            Some(loc) => vec![OwnedLocatorSegment::DbRecord {
                schema: schema.map(str::to_owned),
                table: table.to_owned(),
                row_locator: loc.to_owned(),
                column: col_name.clone(),
                byte_range: None,
            }],
            None => Vec::new(),
        };
        fields.push(OwnedRecordField {
            name: col_name.clone(),
            value,
            locator_segments,
        });
    }

    Some(OwnedRecordRow { fields })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_row_and_byte_limits() {
        let mut limiter = FastScanLimiter::new(Some(3), Some(100));
        assert!(!limiter.is_exhausted());

        assert!(limiter.allow_row(40));
        assert!(limiter.allow_row(40));
        assert!(!limiter.is_exhausted());

        // Adding 30 bytes would exceed max_bytes (80 + 30 > 100)
        assert!(!limiter.allow_row(30));

        // Adding 20 bytes reaches exact max_bytes (80 + 20 == 100)
        assert!(limiter.allow_row(20));
        assert!(limiter.is_exhausted());
        assert_eq!(limiter.rows, 3);
        assert_eq!(limiter.bytes, 100);
        assert!(!limiter.allow_row(0));
    }

    #[test]
    fn record_bytes_exhausts_byte_budget() {
        let mut limiter = FastScanLimiter::new(None, Some(50));
        limiter.record_bytes(30);
        assert!(!limiter.is_exhausted());
        limiter.record_bytes(20);
        assert!(limiter.is_exhausted());
        assert!(!limiter.allow_row(1));
    }

    #[test]
    fn zero_limits_start_exhausted() {
        let mut limiter = FastScanLimiter::new(Some(0), None);
        assert!(limiter.is_exhausted());
        assert!(!limiter.allow_row(0));
    }

    #[test]
    fn rejects_byte_addition_overflow_against_u64_max_limit() {
        let mut limiter = FastScanLimiter::new(None, Some(u64::MAX));
        assert!(limiter.allow_row(10));
        assert!(!limiter.allow_row(u64::MAX));
        assert_eq!(limiter.rows, 1);
        assert_eq!(limiter.bytes, 10);
    }

    #[test]
    fn effective_batch_limit_and_build_record_row_skip_nulls_and_attach_locators() {
        let mut limiter = FastScanLimiter::new(Some(2), Some(15));
        assert_eq!(effective_batch_limit(500, &limiter), 2);
        assert_eq!(
            effective_batch_limit(100, &FastScanLimiter::new(None, None)),
            100
        );

        let cols = vec![String::from("id"), String::from("email")];
        let row1 = build_record_row(
            Some("public"),
            "users",
            &cols,
            vec![Some(String::from("1")), None],
            Some("loc1"),
            &mut limiter,
        )
        .expect("row1 allowed");
        assert_eq!(row1.fields.len(), 1);
        assert_eq!(row1.fields[0].name, "id");
        assert_eq!(row1.fields[0].value, "1");
        assert_eq!(
            row1.fields[0].locator_segments,
            vec![OwnedLocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("loc1"),
                column: String::from("id"),
                byte_range: None,
            }]
        );
        assert_eq!(effective_batch_limit(500, &limiter), 1);

        // Exceeds byte budget (1 + 17 > 15)
        assert!(
            build_record_row(
                None,
                "users",
                &cols,
                vec![
                    Some(String::from("2")),
                    Some(String::from("0123456789abcdef"))
                ],
                None,
                &mut limiter,
            )
            .is_none()
        );

        // Fits remaining budget without row_locator
        let row2 = build_record_row(
            None,
            "users",
            &cols,
            vec![Some(String::from("2")), Some(String::from("ok"))],
            None,
            &mut limiter,
        )
        .expect("row2 allowed");
        assert_eq!(row2.fields.len(), 2);
        assert_eq!(row2.fields[0].locator_segments, Vec::new());
        assert_eq!(effective_batch_limit(500, &limiter), 0);
    }
}
