use std::time::Duration;

use coauth_storage_postgres::pg_tls::{PgTarget, PgTlsStream};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram};
use rand_core::RngCore;
use tokio_postgres::{Client, Connection, Notification, Socket};
use tokio_util::sync::CancellationToken;

use super::shared::{MAX_SLEEP_DURATION, MIN_SLEEP_DURATION};
use super::tracker::JobTracker;
use super::{JobContext, QueueRunnerError};
use crate::{METER, State};

const LISTEN_CHANNELS: [&str; 2] = ["queue_leader_stepdown", "queue_available"];
const RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(5);

pub(super) enum ListenerWakeup {
    Notification(Notification),
    Reconnected,
}

pub(super) struct ListenerRuntime {
    pub(super) notifications: tokio::sync::mpsc::UnboundedReceiver<ListenerWakeup>,
    pub(super) listener_task: tokio::task::JoinHandle<()>,
}

impl Drop for ListenerRuntime {
    fn drop(&mut self) {
        self.listener_task.abort();
    }
}

pub(super) struct WorkerMetrics {
    pub(super) wakeups: Counter<u64>,
    pub(super) notifications: Counter<u64>,
    pub(super) listener_reconnects: Counter<u64>,
    pub(super) listener_connected: Gauge<u64>,
    pub(super) tick_time: Histogram<u64>,
}

pub(super) fn build_worker_metrics() -> WorkerMetrics {
    let wakeups = METER
        .u64_counter("job.worker.wakeups")
        .with_description("Counts how many times the worker has been woken up, by reason")
        .build();

    for reason in ["sleep", "task", "notification", "reconnect"] {
        wakeups.add(0, &[KeyValue::new("reason", reason)]);
    }

    let notifications = METER
        .u64_counter("job.worker.notifications")
        .with_description("Counts real PostgreSQL LISTEN/NOTIFY wakeups received by channel")
        .build();

    for channel in LISTEN_CHANNELS {
        notifications.add(0, &[KeyValue::new("channel", channel)]);
    }

    let listener_reconnects = METER
        .u64_counter("job.worker.listener_reconnects")
        .with_description("Counts PostgreSQL queue listener disconnect and reconnect events")
        .build();

    for outcome in ["disconnected", "error", "connected"] {
        listener_reconnects.add(0, &[KeyValue::new("outcome", outcome)]);
    }

    let listener_connected = METER
        .u64_gauge("job.worker.listener_connected")
        .with_description("Whether the PostgreSQL queue LISTEN connection is currently active")
        .build();

    let tick_time = METER
        .u64_histogram("job.worker.tick_duration")
        .with_description(
            "How much time the worker took to tick, including performing leader duties",
        )
        .build();

    WorkerMetrics {
        wakeups,
        notifications,
        listener_reconnects,
        listener_connected,
        tick_time,
    }
}

async fn open_listener_connection(
    target: &PgTarget,
) -> Result<(Client, Connection<Socket, PgTlsStream<Socket>>), QueueRunnerError> {
    let (client, connection) = target
        .connect_raw()
        .await
        .map_err(QueueRunnerError::SetupListener)?;
    Ok((client, connection))
}

async fn subscribe_channels(
    client: &Client,
    connection: &mut Connection<Socket, PgTlsStream<Socket>>,
    notification_tx: &tokio::sync::mpsc::UnboundedSender<ListenerWakeup>,
) -> Result<(), QueueRunnerError> {
    // Poll the underlying connection concurrently with `LISTEN` so TLS and
    // query I/O can make progress without deadlocking.
    let listen_fut = async {
        for channel in LISTEN_CHANNELS {
            Client::execute(client, &format!("LISTEN {channel}"), &[])
                .await
                .map_err(QueueRunnerError::SetupListener)?;
        }
        Ok::<(), QueueRunnerError>(())
    };
    let mut listen_fut = std::pin::pin!(listen_fut);
    loop {
        tokio::select! {
            res = &mut listen_fut => {
                res?;
                return Ok(());
            }
            msg = std::future::poll_fn(|cx| connection.poll_message(cx)) => {
                match msg {
                    Some(Ok(tokio_postgres::AsyncMessage::Notification(notification))) => {
                        let _ = notification_tx.send(ListenerWakeup::Notification(notification));
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(QueueRunnerError::SetupListener(error)),
                    None => {
                        tracing::warn!("PostgreSQL notification connection closed during LISTEN setup");
                        return Ok(());
                    }
                }
            }
        }
    }
}

pub(super) async fn connect_listener(
    state: &State,
    cancellation_token: CancellationToken,
    metrics: &WorkerMetrics,
) -> Result<ListenerRuntime, QueueRunnerError> {
    let target = PgTarget::parse_with_overrides(state.database_url(), state.pg_tls_overrides())
        .map_err(QueueRunnerError::ListenerTlsConfig)?;

    let (client, mut connection) = open_listener_connection(&target).await?;
    let (notification_tx, notifications) = tokio::sync::mpsc::unbounded_channel();
    subscribe_channels(&client, &mut connection, &notification_tx).await?;
    metrics.listener_connected.record(1, &[]);

    let reconnect_counter = metrics.listener_reconnects.clone();
    let connected_gauge = metrics.listener_connected.clone();
    let listener_task = tokio::spawn(async move {
        let mut active = Some((client, connection));
        let mut backoff = RECONNECT_INITIAL_BACKOFF;
        let mut attempt: u64 = 0;

        loop {
            if let Some((_client, mut conn)) = active.take() {
                loop {
                    tokio::select! {
                        () = cancellation_token.cancelled() => {
                            connected_gauge.record(0, &[]);
                            return;
                        }
                        message = std::future::poll_fn(|cx| conn.poll_message(cx)) => {
                            match message {
                                Some(Ok(tokio_postgres::AsyncMessage::Notification(notification))) => {
                                    let _ = notification_tx.send(ListenerWakeup::Notification(notification));
                                }
                                Some(Ok(_)) => {}
                                Some(Err(error)) => {
                                    tracing::warn!(
                                        event = "queue_listener_disconnected",
                                        error = %error,
                                        "PostgreSQL notification connection error; keeping polling active and reconnecting"
                                    );
                                    break;
                                }
                                None => {
                                    tracing::warn!(
                                        event = "queue_listener_disconnected",
                                        "PostgreSQL notification connection closed; keeping polling active and reconnecting"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
                connected_gauge.record(0, &[]);
                reconnect_counter.add(1, &[KeyValue::new("outcome", "disconnected")]);
            }

            if cancellation_token.is_cancelled() {
                return;
            }

            tokio::select! {
                () = cancellation_token.cancelled() => return,
                () = tokio::time::sleep(backoff) => {}
            }

            attempt = attempt.saturating_add(1);
            match open_listener_connection(&target).await {
                Ok((new_client, mut new_conn)) => {
                    if let Err(error) =
                        subscribe_channels(&new_client, &mut new_conn, &notification_tx).await
                    {
                        tracing::warn!(
                            event = "queue_listener_reconnect_failed",
                            attempt,
                            error = %error,
                            "PostgreSQL notification LISTEN resubscribe failed"
                        );
                        reconnect_counter.add(1, &[KeyValue::new("outcome", "error")]);
                        backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                        continue;
                    }
                    connected_gauge.record(1, &[]);
                    reconnect_counter.add(1, &[KeyValue::new("outcome", "connected")]);
                    tracing::info!(
                        event = "queue_listener_reconnected",
                        attempt,
                        "PostgreSQL notification listener reconnected"
                    );
                    backoff = RECONNECT_INITIAL_BACKOFF;
                    attempt = 0;
                    let _ = notification_tx.send(ListenerWakeup::Reconnected);
                    active = Some((new_client, new_conn));
                }
                Err(error) => {
                    tracing::warn!(
                        event = "queue_listener_reconnect_failed",
                        attempt,
                        error = %error,
                        "PostgreSQL notification reconnect failed"
                    );
                    reconnect_counter.add(1, &[KeyValue::new("outcome", "error")]);
                    backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                }
            }
        }
    });

    Ok(ListenerRuntime {
        notifications,
        listener_task,
    })
}

pub(super) async fn wait_until_wakeup(
    state: &State,
    cancellation_token: &tokio_util::sync::CancellationToken,
    tracker: &mut JobTracker,
    notifications: &mut tokio::sync::mpsc::UnboundedReceiver<ListenerWakeup>,
    metrics: &WorkerMetrics,
) {
    let mut rng = state.rng();
    let jitter_ms = (rng.next_u64()
        % (MAX_SLEEP_DURATION.as_millis() as u64 - MIN_SLEEP_DURATION.as_millis() as u64))
        + MIN_SLEEP_DURATION.as_millis() as u64;
    let sleep_duration = std::time::Duration::from_millis(jitter_ms);
    let wakeup_sleep = tokio::time::sleep(sleep_duration);

    tokio::select! {
        () = cancellation_token.cancelled() => {
            tracing::debug!("Woke up from cancellation");
        },

        () = wakeup_sleep => {
            tracing::debug!(wakeup.reason = "sleep", "Woke up from polling sleep");
            metrics.wakeups.add(1, &[KeyValue::new("reason", "sleep")]);
        },

        () = tracker.collect_next_job(), if tracker.has_jobs() => {
            tracing::debug!(wakeup.reason = "task", "Joined job task");
            metrics.wakeups.add(1, &[KeyValue::new("reason", "task")]);
        },

        wakeup = next_notification(notifications) => {
            match wakeup {
                ListenerWakeup::Notification(notification) => {
                    let channel = notification.channel().to_owned();
                    metrics.wakeups.add(1, &[KeyValue::new("reason", "notification")]);
                    metrics.notifications.add(1, &[KeyValue::new("channel", channel.clone())]);
                    tracing::debug!(
                        wakeup.reason = "notification",
                        notification.channel = %channel,
                        "Woke up from notification"
                    );
                }
                ListenerWakeup::Reconnected => {
                    metrics.wakeups.add(1, &[KeyValue::new("reason", "reconnect")]);
                    tracing::debug!(
                        wakeup.reason = "reconnect",
                        "Woke up after PostgreSQL notification listener reconnected"
                    );
                }
            }
        },
    }
}

/// A disconnected LISTEN session must not turn its closed receiver into an
/// always-ready wakeup. The normal polling timer remains active, so jobs and
/// leader duties continue without requiring notifications to be reliable.
async fn next_notification(
    notifications: &mut tokio::sync::mpsc::UnboundedReceiver<ListenerWakeup>,
) -> ListenerWakeup {
    match notifications.recv().await {
        Some(wakeup) => wakeup,
        None => std::future::pending().await,
    }
}

pub(super) fn spawn_reserved_jobs(
    tracker: &mut JobTracker,
    state: &State,
    cancellation_token: &tokio_util::sync::CancellationToken,
    jobs: impl IntoIterator<Item = coauth_data::queue::Job>,
) {
    for job in jobs {
        let context = build_context(cancellation_token, &job);
        tracker.spawn_job(state.clone(), context, job.payload);
    }
}

fn build_context(
    cancellation_token: &tokio_util::sync::CancellationToken,
    job: &coauth_data::queue::Job,
) -> JobContext {
    JobContext {
        id: job.id,
        metadata: job.metadata.clone(),
        queue_name: job.queue_name.clone(),
        attempt: job.attempt,
        start: tokio::time::Instant::now(),
        cancellation_token: cancellation_token.child_token(),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn disconnected_listener_preserves_polling_backoff() {
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        drop(sender);
        // Repeat to cover subsequent worker ticks, not only the first EOF.
        for _ in 0..3 {
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(20),
                    super::next_notification(&mut receiver),
                )
                .await
                .is_err()
            );
        }
    }
}
