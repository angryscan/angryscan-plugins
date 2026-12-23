//! Multi-threaded Tokio runtime wrapper with deterministic cancellation and bounded drop shutdown.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ads_plugin_sdk::SdkError;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

/// Minimum allowed worker thread count per connector runtime.
pub const MIN_WORKER_THREADS: usize = 2;
/// Maximum allowed worker thread count per connector runtime.
pub const MAX_WORKER_THREADS: usize = 4;
/// Default worker thread count per connector runtime.
pub const DEFAULT_WORKER_THREADS: usize = 2;
/// Maximum time [`PluginTokioRuntime::drop`] waits for worker tasks to drain before `dlclose`.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll interval for C-ABI cancellation callbacks inside [`PluginTokioRuntime::block_on_cancellable`].
pub const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Per-plugin Tokio runtime with a root [`CancellationToken`] and bounded synchronous shutdown.
pub struct PluginTokioRuntime {
    runtime: Option<tokio::runtime::Runtime>,
    root_cancel: CancellationToken,
    worker_threads: usize,
}

impl fmt::Debug for PluginTokioRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginTokioRuntime")
            .field("worker_threads", &self.worker_threads)
            .field("cancelled", &self.root_cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl PluginTokioRuntime {
    /// Creates a multi-thread Tokio runtime with `worker_threads` clamped to `2..=4`.
    pub fn new(thread_prefix: &str, worker_threads: usize) -> Result<Self, SdkError> {
        let clamped = worker_threads.clamp(MIN_WORKER_THREADS, MAX_WORKER_THREADS);
        let prefix = if thread_prefix.trim().is_empty() {
            String::from("ads-conn")
        } else {
            format!("ads-conn-{}", thread_prefix.trim())
        };
        let next_id = AtomicUsize::new(0);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(clamped)
            .enable_all()
            .thread_name_fn(move || {
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                format!("{prefix}-{id}")
            })
            .build()
            .map_err(|err| SdkError::io(format!("failed to create tokio runtime: {err}")))?;

        Ok(Self {
            runtime: Some(runtime),
            root_cancel: CancellationToken::new(),
            worker_threads: clamped,
        })
    }

    /// Returns the effective worker thread count (`2..=4`).
    #[must_use]
    pub const fn worker_threads(&self) -> usize {
        self.worker_threads
    }

    /// Returns a handle to the underlying Tokio runtime.
    #[must_use]
    pub fn handle(&self) -> &Handle {
        self.runtime
            .as_ref()
            .expect("runtime is active until Drop")
            .handle()
    }

    /// Returns the root [`CancellationToken`] cancelled on shutdown.
    #[must_use]
    pub const fn root_cancel(&self) -> &CancellationToken {
        &self.root_cancel
    }

    /// Creates a child [`CancellationToken`] linked to the root token.
    #[must_use]
    pub fn child_cancel(&self) -> CancellationToken {
        self.root_cancel.child_token()
    }

    /// Runs `future` to completion on this runtime.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime
            .as_ref()
            .expect("runtime is active until Drop")
            .block_on(future)
    }

    /// Runs `future` to completion while periodically polling `check_cancelled`.
    ///
    /// On cancellation, `future` is dropped immediately; to propagate cancellation to spawned
    /// child tasks as well, pass a shared child token via
    /// [`Self::block_on_cancellable_with_token`].
    pub fn block_on_cancellable<T, F, C>(
        &self,
        future: F,
        check_cancelled: C,
    ) -> Result<T, SdkError>
    where
        F: Future<Output = Result<T, SdkError>>,
        C: Fn() -> bool,
    {
        self.block_on_cancellable_with_token(self.child_cancel(), future, check_cancelled)
    }

    /// Runs `future` to completion while periodically polling `check_cancelled`, cancelling
    /// `token` when `check_cancelled` returns `true` so spawned child tasks observe cancellation.
    pub fn block_on_cancellable_with_token<T, F, C>(
        &self,
        token: CancellationToken,
        future: F,
        check_cancelled: C,
    ) -> Result<T, SdkError>
    where
        F: Future<Output = Result<T, SdkError>>,
        C: Fn() -> bool,
    {
        if self.root_cancel.is_cancelled() || token.is_cancelled() || check_cancelled() {
            token.cancel();
            return Err(SdkError::cancelled("operation cancelled"));
        }

        self.block_on(async move {
            let start = tokio::time::Instant::now() + CANCEL_POLL_INTERVAL;
            let mut poll_timer = tokio::time::interval_at(start, CANCEL_POLL_INTERVAL);
            poll_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tokio::pin!(future);

            loop {
                tokio::select! {
                    biased;
                    () = token.cancelled() => {
                        return Err(SdkError::cancelled("operation cancelled"));
                    }
                    result = &mut future => {
                        return result;
                    }
                    _ = poll_timer.tick() => {
                        if check_cancelled() {
                            token.cancel();
                            return Err(SdkError::cancelled("operation cancelled"));
                        }
                    }
                }
            }
        })
    }
}

impl Drop for PluginTokioRuntime {
    fn drop(&mut self) {
        self.root_cancel.cancel();
        if let Some(rt) = self.runtime.take() {
            // Bounded synchronous shutdown is mandatory before `dlclose` unmaps the plugin.
            rt.shutdown_timeout(SHUTDOWN_TIMEOUT);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::*;

    #[test]
    fn clamps_worker_threads_to_two_through_four() {
        let rt_low = PluginTokioRuntime::new("test-low", 0).expect("runtime low");
        assert_eq!(rt_low.worker_threads(), 2);

        let rt_mid = PluginTokioRuntime::new("test-mid", 3).expect("runtime mid");
        assert_eq!(rt_mid.worker_threads(), 3);

        let rt_high = PluginTokioRuntime::new("test-high", 16).expect("runtime high");
        assert_eq!(rt_high.worker_threads(), 4);
    }

    #[test]
    fn block_on_cancellable_aborts_when_callback_returns_true() {
        let rt = PluginTokioRuntime::new("cancel", DEFAULT_WORKER_THREADS).expect("runtime");
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);

        rt.handle().spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            flag.store(true, Ordering::SeqCst);
        });

        let started = Instant::now();
        let err = rt
            .block_on_cancellable(
                async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok::<(), SdkError>(())
                },
                || cancelled.load(Ordering::SeqCst),
            )
            .expect_err("must cancel");

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
        assert!(format!("{err:?}").to_lowercase().contains("cancel"));
    }

    #[test]
    fn block_on_cancellable_with_token_propagates_cancel_to_token() {
        let rt = PluginTokioRuntime::new("cancel-tok", DEFAULT_WORKER_THREADS).expect("runtime");
        let token = rt.child_cancel();
        let observed_token = token.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);

        rt.handle().spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            flag.store(true, Ordering::SeqCst);
        });

        let err = rt
            .block_on_cancellable_with_token(
                token,
                async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok::<(), SdkError>(())
                },
                || cancelled.load(Ordering::SeqCst),
            )
            .expect_err("must cancel");

        assert!(observed_token.is_cancelled());
        assert!(format!("{err:?}").to_lowercase().contains("cancel"));
    }

    #[test]
    fn drop_cancels_active_task_and_exits_within_timeout() {
        let rt = PluginTokioRuntime::new("drop", DEFAULT_WORKER_THREADS).expect("runtime");
        let token = rt.child_cancel();
        let token_check = token.clone();
        let observed_cancel = Arc::new(AtomicBool::new(false));
        let observed_clone = Arc::clone(&observed_cancel);
        let (started_tx, started_rx) = std::sync::mpsc::channel();

        rt.handle().spawn_blocking(move || {
            let _ = started_tx.send(());
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
            observed_clone.store(true, Ordering::SeqCst);
        });

        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("blocking task must start before drop");

        let started = Instant::now();
        drop(rt);

        assert!(token_check.is_cancelled());
        assert!(observed_cancel.load(Ordering::SeqCst));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "drop took too long: {:?}",
            started.elapsed()
        );
    }
}
