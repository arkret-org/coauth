use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::new_queue::QueueRunnerError;

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const STALE_AFTER: Duration = Duration::from_secs(30);

/// Observes the currently running queue worker without querying PostgreSQL.
#[derive(Clone, Default)]
pub struct QueueHealth(Arc<Mutex<Option<Instant>>>);

impl QueueHealth {
    /// True once the worker has completed a recent polling cycle.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.0
            .lock()
            .expect("queue health lock")
            .is_some_and(|tick| tick.elapsed() < STALE_AFTER)
    }

    pub(crate) fn record_tick(&self) {
        *self.0.lock().expect("queue health lock") = Some(Instant::now());
    }

    fn clear(&self) {
        *self.0.lock().expect("queue health lock") = None;
    }
}

pub(super) async fn run<F, Fut>(shutdown: CancellationToken, health: QueueHealth, mut start: F)
where
    F: FnMut(CancellationToken, QueueHealth) -> Fut,
    Fut: Future<Output = Result<(), QueueRunnerError>> + Send + 'static,
{
    let mut backoff = INITIAL_BACKOFF;
    while !shutdown.is_cancelled() {
        let started = Instant::now();
        // An isolated task turns a panic into a JoinError and lets the worker's
        // drop guard cancel its own work without cancelling its siblings.
        let result = tokio::spawn(start(shutdown.child_token(), health.clone())).await;
        health.clear();

        if shutdown.is_cancelled() {
            break;
        }

        match result {
            Ok(Err(error)) => tracing::error!(
                error = &error as &dyn std::error::Error,
                "Queue worker failed"
            ),
            Err(error) => tracing::error!(%error, "Queue worker task failed"),
            Ok(Ok(())) => tracing::warn!("Queue worker stopped unexpectedly"),
        }

        if started.elapsed() >= MAX_BACKOFF {
            backoff = INITIAL_BACKOFF;
        }
        tracing::info!(delay_ms = backoff.as_millis(), "Restarting queue worker");
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn restarts_after_error_and_panic_without_cancelling_the_server() {
        let shutdown = CancellationToken::new();
        let health = QueueHealth::default();
        let starts = Arc::new(AtomicUsize::new(0));
        let (ready, recovered) = tokio::sync::oneshot::channel();
        let mut ready = Some(ready);
        let task = tokio::spawn(run(shutdown.clone(), health.clone(), {
            let starts = starts.clone();
            move |token, health| {
                let attempt = starts.fetch_add(1, Ordering::Relaxed);
                let ready = if attempt == 2 { ready.take() } else { None };
                async move {
                    let _guard = token.clone().drop_guard();
                    match attempt {
                        0 => return Err(QueueRunnerError::NotLeader),
                        1 => panic!("simulate a queue worker panic"),
                        _ => {}
                    }
                    health.record_tick();
                    ready.unwrap().send(()).unwrap();
                    token.cancelled().await;
                    Ok(())
                }
            }
        }));

        tokio::time::timeout(Duration::from_secs(12), recovered)
            .await
            .unwrap()
            .unwrap();
        assert!(health.is_healthy());
        assert!(!shutdown.is_cancelled());

        shutdown.cancel();
        task.await.unwrap();
        assert_eq!(starts.load(Ordering::Relaxed), 3);
        assert!(!health.is_healthy());
    }
}
