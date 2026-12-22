//! Row and byte budget limiter for `FastScan` database/object sampling.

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
}
