//! Timeout, exponential backoff retry, and cancellation helpers.

use std::future::Future;
use std::time::Duration;

use ads_plugin_sdk::SdkError;

use crate::runtime::CANCEL_POLL_INTERVAL;

/// Policy governing per-attempt timeouts and exponential backoff retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum number of retry attempts after the initial attempt.
    pub max_retries: u32,
    /// Initial backoff delay before the first retry.
    pub base_delay: Duration,
    /// Upper bound for exponential backoff delay.
    pub max_delay: Duration,
    /// Per-attempt timeout.
    pub timeout: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(5),
            timeout: Duration::from_secs(30),
        }
    }
}

/// Returns `true` for transient HTTP status codes eligible for retry.
#[must_use]
pub const fn is_transient_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

async fn sleep_cancellable<C: Fn() -> bool>(
    delay: Duration,
    check_cancelled: &C,
) -> Result<(), SdkError> {
    let mut remaining = delay;
    while !remaining.is_zero() {
        if check_cancelled() {
            return Err(SdkError::cancelled(
                "operation cancelled during retry backoff",
            ));
        }
        let step = remaining.min(CANCEL_POLL_INTERVAL);
        tokio::time::sleep(step).await;
        remaining = remaining.saturating_sub(step);
    }
    if check_cancelled() {
        return Err(SdkError::cancelled(
            "operation cancelled during retry backoff",
        ));
    }
    Ok(())
}

/// Runs `op` with per-attempt timeout, exponential backoff, and cancellation polling.
pub async fn run_with_retry<T, F, Fut, R, C>(
    policy: &RetryPolicy,
    mut op: F,
    is_retryable: R,
    check_cancelled: C,
) -> Result<T, SdkError>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, SdkError>>,
    R: Fn(&SdkError) -> bool,
    C: Fn() -> bool,
{
    let mut attempt: u32 = 0;

    loop {
        if check_cancelled() {
            return Err(SdkError::cancelled("operation cancelled"));
        }

        let outcome = match tokio::time::timeout(policy.timeout, op(attempt)).await {
            Ok(res) => res,
            Err(_) => Err(SdkError::io("operation timed out")),
        };

        match outcome {
            Ok(value) => return Ok(value),
            Err(err) => {
                if attempt >= policy.max_retries || !is_retryable(&err) {
                    return Err(err);
                }

                let shift = attempt.min(16);
                let factor = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
                let delay = policy
                    .base_delay
                    .saturating_mul(factor)
                    .min(policy.max_delay);

                sleep_cancellable(delay, &check_cancelled).await?;
                attempt += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    use super::*;

    #[test]
    fn transient_status_classification() {
        for code in [408, 429, 500, 502, 503, 504] {
            assert!(is_transient_status(code), "expected {code} to be transient");
        }
        for code in [200, 204, 400, 401, 403, 404, 422] {
            assert!(
                !is_transient_status(code),
                "expected {code} not to be transient"
            );
        }
    }

    #[tokio::test]
    async fn retries_transient_errors_until_success() {
        let attempts = Arc::new(AtomicU32::new(0));
        let policy = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
            timeout: Duration::from_secs(1),
        };

        let attempts_ref = Arc::clone(&attempts);
        let value = run_with_retry(
            &policy,
            move |_attempt| {
                let attempts_inner = Arc::clone(&attempts_ref);
                async move {
                    let count = attempts_inner.fetch_add(1, Ordering::SeqCst) + 1;
                    if count < 3 {
                        Err(SdkError::io("temporary failure"))
                    } else {
                        Ok(42_u32)
                    }
                }
            },
            |_| true,
            || false,
        )
        .await
        .expect("should succeed on third attempt");

        assert_eq!(value, 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn cancels_mid_backoff() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancelled);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.store(true, Ordering::SeqCst);
        });

        let policy = RetryPolicy {
            max_retries: 5,
            base_delay: Duration::from_secs(5),
            max_delay: Duration::from_secs(10),
            timeout: Duration::from_secs(1),
        };

        let started = Instant::now();
        let err = run_with_retry(
            &policy,
            |_attempt| async { Err::<(), SdkError>(SdkError::io("transient")) },
            |_| true,
            || cancelled.load(Ordering::SeqCst),
        )
        .await
        .expect_err("must cancel mid-backoff");

        assert!(
            started.elapsed() < Duration::from_secs(1),
            "backoff did not cancel promptly: {:?}",
            started.elapsed()
        );
        assert!(format!("{err:?}").to_lowercase().contains("cancel"));
    }

    #[tokio::test]
    async fn stops_after_max_retries_exhausted() {
        let attempts = Arc::new(AtomicU32::new(0));
        let policy = RetryPolicy {
            max_retries: 2,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            timeout: Duration::from_secs(1),
        };

        let attempts_ref = Arc::clone(&attempts);
        let err = run_with_retry(
            &policy,
            move |_| {
                let inner = Arc::clone(&attempts_ref);
                async move {
                    inner.fetch_add(1, Ordering::SeqCst);
                    Err::<(), SdkError>(SdkError::io("always fails"))
                }
            },
            |_| true,
            || false,
        )
        .await
        .expect_err("must fail after exhausting retries");

        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(format!("{err:?}").contains("always fails"));
    }

    #[tokio::test]
    async fn returns_immediately_on_non_retryable_error() {
        let attempts = Arc::new(AtomicU32::new(0));
        let policy = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(50),
            timeout: Duration::from_secs(1),
        };

        let attempts_ref = Arc::clone(&attempts);
        let _err = run_with_retry(
            &policy,
            move |_| {
                let inner = Arc::clone(&attempts_ref);
                async move {
                    inner.fetch_add(1, Ordering::SeqCst);
                    Err::<(), SdkError>(SdkError::auth_failed("bad credentials"))
                }
            },
            |_| false,
            || false,
        )
        .await
        .expect_err("must not retry non-retryable error");

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn times_out_hung_attempt_and_cancels_before_first_attempt() {
        let timeout_policy = RetryPolicy {
            max_retries: 0,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            timeout: Duration::from_millis(25),
        };
        let err = run_with_retry(
            &timeout_policy,
            |_| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok::<(), SdkError>(())
            },
            |_| true,
            || false,
        )
        .await
        .expect_err("must time out");
        assert!(format!("{err:?}").to_lowercase().contains("timed out"));

        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_ref = Arc::clone(&attempts);
        let cancel_err = run_with_retry(
            &timeout_policy,
            move |_| {
                let inner = Arc::clone(&attempts_ref);
                async move {
                    inner.fetch_add(1, Ordering::SeqCst);
                    Ok::<(), SdkError>(())
                }
            },
            |_| true,
            || true,
        )
        .await
        .expect_err("must cancel before first attempt");
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        assert!(format!("{cancel_err:?}").to_lowercase().contains("cancel"));
    }
}
