use std::collections::HashMap;
use std::sync::Arc;

use coauth_data::queue::InsertableJob;
use coauth_data::{Clock, RepositoryAccess};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Histogram, UpDownCounter};
use rand_core::RngCore;
use tokio::task::JoinSet;
use tracing::Instrument as _;

use super::job_types::{JobPayload, box_runnable_job};
use super::{
    FromJob, JobCompletion, JobContext, JobError, JobErrorDecision, MAX_ATTEMPTS, RunnableJob,
    retry_delay,
};
use crate::{METER, State};

type JobResult = (std::time::Duration, Result<JobCompletion, JobError>);
type JobFactory = Arc<dyn Fn(JobPayload) -> Box<dyn RunnableJob> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Settlement {
    Retry,
    Fail,
    Abandon,
}

impl Settlement {
    fn as_str(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Fail => "fail",
            Self::Abandon => "abandon",
        }
    }
}

struct PendingResult {
    task: tokio::task::Id,
    elapsed: std::time::Duration,
    result: Result<JobCompletion, String>,
    decision: Option<Settlement>,
    crashed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    Publication,
    Local,
    Notification,
}

impl Lane {
    const ALL: [Self; 3] = [Self::Publication, Self::Local, Self::Notification];

    // Non-preemptible jobs must never borrow another lane's last slots.
    fn minimum(self) -> usize {
        match self {
            Self::Publication => 2,
            Self::Local | Self::Notification => 1,
        }
    }

    fn for_queue(name: &str) -> Self {
        use coauth_data::queue::{
            AccountStatusPublicationJob, DispatchNotificationJob, ProcessNotificationDeliveriesJob,
        };
        match name {
            AccountStatusPublicationJob::QUEUE_NAME => Self::Publication,
            DispatchNotificationJob::QUEUE_NAME | ProcessNotificationDeliveriesJob::QUEUE_NAME => {
                Self::Notification
            }
            _ => Self::Local,
        }
    }
}

/// Manages running job tasks and records their outcomes.
pub(super) struct JobTracker {
    /// Maps queue names to the factory that can produce a boxed
    /// [`RunnableJob`].
    factories: HashMap<&'static str, JobFactory>,
    /// All currently-executing Tokio tasks.
    running_jobs: JoinSet<JobResult>,
    /// Maps Tokio task IDs back to their [`JobContext`] so we can record
    /// metrics and update the database when they finish.
    job_contexts: HashMap<tokio::task::Id, JobContext>,
    /// Holds the most recent `join_next_with_id` result that has not yet been
    /// processed.
    last_join_result: Option<Result<(tokio::task::Id, JobResult), tokio::task::JoinError>>,
    pending: Vec<PendingResult>,
    first_lane: usize,
    /// Records how long each job takes to run.
    job_processing_time: Histogram<u64>,
    /// Gauge for the number of jobs currently executing.
    in_flight_jobs: UpDownCounter<i64>,
}

impl JobTracker {
    pub(super) fn new() -> Self {
        let job_processing_time = METER
            .u64_histogram("job.process.duration")
            .with_description("The time it takes to process a job in milliseconds")
            .with_unit("ms")
            .build();

        let in_flight_jobs = METER
            .i64_up_down_counter("job.active_tasks")
            .with_description("The number of jobs currently in flight")
            .with_unit("{job}")
            .build();

        Self {
            factories: HashMap::new(),
            running_jobs: JoinSet::new(),
            job_contexts: HashMap::new(),
            last_join_result: None,
            pending: Vec::new(),
            first_lane: 0,
            job_processing_time,
            in_flight_jobs,
        }
    }

    pub(super) fn register_handler<T>(&mut self)
    where
        T: RunnableJob + InsertableJob + FromJob,
    {
        let factory = |payload: JobPayload| {
            box_runnable_job(T::from_job(payload).expect("Failed to deserialize job"))
        };

        self.factories.insert(T::QUEUE_NAME, Arc::new(factory));
    }

    pub(super) fn next_lanes(&self) -> [Lane; 3] {
        let mut lanes = Lane::ALL;
        lanes.rotate_left(self.first_lane);
        lanes
    }

    // Idle polls and empty queues must not consume a turn.
    pub(super) fn shared_granted(&mut self, lane: Lane) {
        self.first_lane = (lane as usize + 1) % Lane::ALL.len();
    }

    pub(super) fn queues(&self, lane: Lane) -> Vec<&'static str> {
        self.factories
            .keys()
            .copied()
            .filter(|name| Lane::for_queue(name) == lane)
            .collect()
    }

    pub(super) fn reserved_capacity(&self, lane: Lane) -> usize {
        let active = self
            .job_contexts
            .values()
            .filter(|ctx| Lane::for_queue(&ctx.queue_name) == lane)
            .count();
        lane.minimum().saturating_sub(active)
    }

    pub(super) fn shared_capacity(&self) -> usize {
        let protected: usize = Lane::ALL
            .into_iter()
            .map(|lane| self.reserved_capacity(lane))
            .sum();
        super::shared::MAX_CONCURRENT_JOBS.saturating_sub(self.running_jobs() + protected)
    }

    /// Spawn a job as a Tokio task and track it.
    pub(super) fn spawn_job(&mut self, state: State, context: JobContext, payload: JobPayload) {
        let factory = self.factories.get(context.queue_name.as_str()).cloned();
        let task = {
            let context = context.clone();
            let span = context.span();
            async move {
                let job = factory.expect("unknown job factory")(payload);
                tracing::info!(
                    job.id = %context.id,
                    job.queue.name = %context.queue_name,
                    job.attempt = %context.attempt,
                    "Running job"
                );
                let result = match job.timeout() {
                    Some(limit) => {
                        match tokio::time::timeout(limit, job.run(&state, context.clone())).await {
                            Ok(result) => result,
                            Err(_) => {
                                context.cancellation_token.cancel();
                                Err(JobError::retry(anyhow::anyhow!(
                                    "job exceeded its {limit:?} execution timeout"
                                )))
                            }
                        }
                    }
                    None => job.run(&state, context.clone()).await,
                };

                match &result {
                    Ok(completion) => {
                        tracing::info!(
                            job.id = %context.id,
                            job.queue.name = %context.queue_name,
                            job.attempt = %context.attempt,
                            ?completion,
                            "Job step finished"
                        );
                    }

                    Err(JobError {
                        decision: JobErrorDecision::Fail,
                        error,
                    }) => {
                        tracing::error!(
                            error = &**error as &dyn std::error::Error,
                            job.id = %context.id,
                            job.queue.name = %context.queue_name,
                            job.attempt = %context.attempt,
                            "Job failed, not retrying"
                        );
                    }

                    Err(JobError {
                        decision: JobErrorDecision::Retry,
                        error,
                    }) if context.attempt < MAX_ATTEMPTS => {
                        let delay = retry_delay(context.attempt);
                        tracing::warn!(
                            error = &**error as &dyn std::error::Error,
                            job.id = %context.id,
                            job.queue.name = %context.queue_name,
                            job.attempt = %context.attempt,
                            "Job failed, will retry in {}s",
                            delay.as_secs()
                        );
                    }

                    Err(JobError {
                        decision: JobErrorDecision::Retry,
                        error,
                    }) => {
                        tracing::error!(
                            error = &**error as &dyn std::error::Error,
                            job.id = %context.id,
                            job.queue.name = %context.queue_name,
                            job.attempt = %context.attempt,
                            "Job failed too many times, abandoning"
                        );
                    }
                }

                (context.start.elapsed(), result)
            }
            .instrument(span)
        };

        self.in_flight_jobs.add(
            1,
            &[KeyValue::new("job.queue.name", context.queue_name.clone())],
        );

        let handle = self.running_jobs.spawn(task);
        self.job_contexts.insert(handle.id(), context);
    }

    /// `true` when at least one task is executing.
    pub(super) fn has_jobs(&self) -> bool {
        !self.job_contexts.is_empty()
    }

    /// Total number of tracked jobs (running + pending result).
    pub(super) fn running_jobs(&self) -> usize {
        self.job_contexts.len()
    }

    /// Wait for any one running task to finish and stash its result for later
    /// processing.
    pub(super) async fn collect_next_job(&mut self) {
        if !self.pending.is_empty() || self.last_join_result.is_some() {
            return;
        }

        self.last_join_result = self.running_jobs.join_next_with_id().await;
    }

    /// Collect a completed task without holding a database connection.
    pub(super) fn has_ready_job(&mut self) -> bool {
        if !self.pending.is_empty() {
            return true;
        }
        if self.last_join_result.is_none() {
            self.last_join_result = self.running_jobs.try_join_next_with_id();
        }
        self.last_join_result.is_some()
    }

    /// Drain finished job results, updating the database for each one.
    ///
    /// Only process finished tasks. Never wait for a task while holding a
    /// repository: that task may need the same connection pool.
    pub(super) async fn process_jobs<E: std::error::Error + Send + Sync + 'static>(
        &mut self,
        rng: &mut (dyn RngCore + Send),
        clock: &dyn Clock,
        repo: &mut dyn RepositoryAccess<Error = E>,
    ) -> Result<(), E> {
        // Drain before the first await. Never re-run a job on SQL failure.
        while let Some(joined) = self
            .last_join_result
            .take()
            .or_else(|| self.running_jobs.try_join_next_with_id())
        {
            let (task, elapsed, result, retry, crashed) = match joined {
                Ok((task, (elapsed, Ok(done)))) => (task, elapsed, Ok(done), false, false),
                Ok((task, (elapsed, Err(err)))) => (
                    task,
                    elapsed,
                    Err(format!("{:?}", err.error)),
                    err.decision == JobErrorDecision::Retry,
                    false,
                ),
                Err(err) => (
                    err.id(),
                    self.job_contexts[&err.id()].start.elapsed(),
                    Err(err.to_string()),
                    true,
                    true,
                ),
            };
            let decision = result.is_err().then(|| {
                if !retry {
                    Settlement::Fail
                } else if self.job_contexts[&task].attempt < MAX_ATTEMPTS {
                    Settlement::Retry
                } else {
                    Settlement::Abandon
                }
            });
            self.pending.push(PendingResult {
                task,
                elapsed,
                result,
                decision,
                crashed,
            });
        }
        for pending in &self.pending {
            let context = &self.job_contexts[&pending.task];
            if !repo
                .queue_job()
                .lock_reservation(context.id, context.worker_id, context.attempt)
                .await?
            {
                continue;
            }
            match &pending.result {
                Ok(JobCompletion::Completed) => {
                    repo.queue_job()
                        .mark_as_completed(clock, context.id)
                        .await?;
                }
                Ok(JobCompletion::ContinueImmediately) => {
                    repo.queue_job()
                        .release_for_continuation(context.id, context.worker_id)
                        .await?;
                }
                Err(reason) => {
                    repo.queue_job()
                        .mark_as_failed(clock, context.id, reason)
                        .await?;
                    if pending.decision == Some(Settlement::Retry) {
                        repo.queue_job()
                            .retry(&mut *rng, clock, context.id, retry_delay(context.attempt))
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The worker must confirm this batch before reserving again. Even a
    /// continuation reusing the same row and attempt cannot race its own ACK.
    pub(super) fn confirm_commit(&mut self) {
        for pending in self.pending.drain(..) {
            let context = self
                .job_contexts
                .remove(&pending.task)
                .expect("tracked job");
            let mut labels = vec![KeyValue::new("job.queue.name", context.queue_name)];
            self.in_flight_jobs.add(-1, &labels);
            labels.push(KeyValue::new(
                "job.result",
                match pending.result {
                    Ok(JobCompletion::Completed) => "success",
                    Ok(JobCompletion::ContinueImmediately) => "continued",
                    Err(_) if pending.crashed => "crashed",
                    Err(_) => "failed",
                },
            ));
            if let Some(decision) = pending.decision {
                labels.push(KeyValue::new("job.decision", decision.as_str()));
            }
            self.job_processing_time.record(
                pending.elapsed.as_millis().try_into().unwrap_or(u64::MAX),
                &labels,
            );
        }
    }
}

#[cfg(test)]
mod pool_wait_tests {
    use std::time::Duration;

    use coauth_data::{RepositoryAccess, SystemClock};
    use coauth_storage_postgres::PgRepository;
    use diesel_async::RunQueryDsl as _;
    use rand_core::SeedableRng as _;
    use tokio_util::sync::CancellationToken;

    use super::{JobCompletion, JobContext, JobTracker};

    #[tokio::test]
    async fn slow_deliveries_leave_capacity_for_publication_and_maintenance() {
        use coauth_data::queue::{DispatchNotificationJob, InsertableJob};

        use super::Lane;
        let mut tracker = JobTracker::new();
        assert_eq!(tracker.shared_capacity(), 6);
        for i in 0_u128..7 {
            let handle = tracker.running_jobs.spawn(std::future::pending());
            tracker.job_contexts.insert(
                handle.id(),
                JobContext {
                    id: ulid::Ulid::from(i),
                    worker_id: ulid::Ulid::nil(),
                    metadata: Default::default(),
                    queue_name: DispatchNotificationJob::QUEUE_NAME.to_owned(),
                    attempt: 1,
                    start: tokio::time::Instant::now(),
                    cancellation_token: CancellationToken::new(),
                },
            );
        }
        assert_eq!(tracker.shared_capacity(), 0);
        assert_eq!(tracker.reserved_capacity(Lane::Notification), 0);
        assert_eq!(tracker.reserved_capacity(Lane::Publication), 2);
        assert_eq!(tracker.reserved_capacity(Lane::Local), 1);
        // A released borrowed slot immediately returns to the common pool.
        let key = *tracker.job_contexts.keys().next().unwrap();
        tracker.job_contexts.remove(&key);
        assert_eq!(tracker.shared_capacity(), 1);
    }

    #[test]
    fn every_lane_has_first_pick_once_per_cycle() {
        use super::Lane;
        let mut tracker = JobTracker::new();
        for expected in Lane::ALL.into_iter().cycle().take(6) {
            let lanes = tracker.next_lanes();
            assert!(lanes[0] == expected);
            for lane in Lane::ALL {
                assert!(lanes.contains(&lane));
            }
            tracker.shared_granted(expected);
        }
    }

    #[test]
    fn idle_polls_and_an_empty_lane_do_not_skew_shared_turns() {
        use super::Lane;
        let mut tracker = JobTracker::new();
        for expected in [Lane::Publication, Lane::Notification]
            .into_iter()
            .cycle()
            .take(8)
        {
            let order = tracker.next_lanes();
            assert!(tracker.next_lanes() == order);
            let winner = order.into_iter().find(|lane| *lane != Lane::Local).unwrap();
            assert!(winner == expected);
            tracker.shared_granted(winner);
        }
    }

    #[tokio::test]
    async fn publication_pages_reuse_the_reserved_row_and_attempt() {
        let Some(database) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut repo = PgRepository::new(
            coauth_storage_postgres::pool::get_connection(&*database)
                .await
                .unwrap(),
        );
        let clock = SystemClock::default();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let worker = repo
            .queue_worker()
            .register(&mut rng, &clock)
            .await
            .unwrap();
        let queue = "account-status-publication";
        let payload = serde_json::json!({
            "destination_name": "receiver",
            "record_id": "target",
            "body":{"record":{
                "account_authority_id":"issuer",
                "account_id":{"principal_id":"alice","station_id":"receiver"},
                "status_sequence":1
            }}
        });
        let mut successor = payload.clone();
        successor["record_id"] = "next".into();
        successor["body"]["record"]["status_sequence"] = 2.into();
        repo.queue_job()
            .schedule(
                &mut rng,
                &clock,
                queue,
                successor.clone(),
                serde_json::json!({}),
            )
            .await
            .unwrap();
        repo.queue_job()
            .schedule(
                &mut rng,
                &clock,
                queue,
                payload.clone(),
                serde_json::json!({}),
            )
            .await
            .unwrap();
        let mut tracker = JobTracker::new();
        let mut reservation = None;
        for completion in [
            JobCompletion::ContinueImmediately,
            JobCompletion::ContinueImmediately,
            JobCompletion::Completed,
        ] {
            let mut jobs = repo
                .queue_job()
                .reserve(&clock, &worker, &[queue], 2)
                .await
                .unwrap();
            assert_eq!(jobs.len(), 1);
            let job = jobs.pop().unwrap();
            assert_eq!(job.payload, payload);
            assert_eq!(
                *reservation.get_or_insert((job.id, job.attempt)),
                (job.id, job.attempt)
            );
            let handle = tracker
                .running_jobs
                .spawn(async move { (Duration::ZERO, Ok(completion)) });
            tracker.job_contexts.insert(
                handle.id(),
                JobContext {
                    id: job.id,
                    worker_id: worker.id,
                    metadata: job.metadata,
                    queue_name: job.queue_name,
                    attempt: job.attempt,
                    start: tokio::time::Instant::now(),
                    cancellation_token: CancellationToken::new(),
                },
            );
            tracker.collect_next_job().await;
            tracker
                .process_jobs(&mut rng, &clock, &mut repo)
                .await
                .unwrap();
            tracker.confirm_commit();
        }
        let jobs = repo
            .queue_job()
            .reserve(&clock, &worker, &[queue], 2)
            .await
            .unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].payload, successor);
    }

    #[tokio::test]
    async fn failed_batch_and_lost_commit_ack_keep_the_live_worker_consistent() {
        use coauth_data::RepositoryFactory;
        let Some(db) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let factory = coauth_storage_postgres::PgRepositoryFactory::new((*db).clone());
        let clock = SystemClock::default();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(72);
        let mut repo = factory.read().await.unwrap();
        let worker = repo
            .queue_worker()
            .register(&mut rng, &clock)
            .await
            .unwrap();
        let mut tracker = JobTracker::new();
        for _ in 0..2 {
            repo.queue_job()
                .schedule(
                    &mut rng,
                    &clock,
                    "retry-test",
                    serde_json::json!({}),
                    serde_json::json!({}),
                )
                .await
                .unwrap();
        }
        let jobs = repo
            .queue_job()
            .reserve(&clock, &worker, &["retry-test"], 2)
            .await
            .unwrap();
        assert_eq!(jobs.len(), 2);
        let mut handles = Vec::new();
        for job in jobs {
            let handle = tracker.running_jobs.spawn(async {
                (
                    Duration::ZERO,
                    Err(super::JobError::retry(anyhow::anyhow!("retry"))),
                )
            });
            tracker.job_contexts.insert(
                handle.id(),
                JobContext {
                    id: job.id,
                    worker_id: worker.id,
                    metadata: job.metadata,
                    queue_name: job.queue_name,
                    attempt: job.attempt,
                    start: tokio::time::Instant::now(),
                    cancellation_token: CancellationToken::new(),
                },
            );
            handles.push(handle);
        }
        while handles.iter().any(|handle| !handle.is_finished()) {
            tokio::task::yield_now().await;
        }
        let mut tx = factory.create().await.unwrap();
        tracker
            .process_jobs(&mut rng, &clock, &mut tx)
            .await
            .unwrap();
        tx.cancel().await.unwrap();
        assert_eq!(tracker.running_jobs(), 2);
        assert_eq!(tracker.pending.len(), 2);
        let mut conn = coauth_storage_postgres::pool::get_connection(&db)
            .await
            .unwrap();
        diesel::sql_query("CREATE UNIQUE INDEX fail_second_retry ON queue_jobs(queue_name) WHERE status='scheduled' AND queue_name='retry-test'")
            .execute(&mut *conn).await.unwrap();
        let mut tx = factory.create().await.unwrap();
        assert!(
            tracker
                .process_jobs(&mut rng, &clock, &mut tx)
                .await
                .is_err()
        );
        tx.cancel().await.unwrap();
        diesel::sql_query("DROP INDEX fail_second_retry")
            .execute(&mut *conn)
            .await
            .unwrap();
        repo.queue_worker()
            .heartbeat(&clock, &worker)
            .await
            .unwrap();
        for _ in 0..2 {
            let mut tx = factory.create().await.unwrap();
            tracker
                .process_jobs(&mut rng, &clock, &mut tx)
                .await
                .unwrap();
            tx.save().await.unwrap();
        }
        tracker.confirm_commit();
        assert_eq!(tracker.running_jobs(), 0);
        #[derive(diesel::QueryableByName)]
        struct Counts {
            #[diesel(sql_type=diesel::sql_types::BigInt)]
            running: i64,
            #[diesel(sql_type=diesel::sql_types::BigInt)]
            scheduled: i64,
        }
        let counts=diesel::sql_query("SELECT count(*) FILTER (WHERE status='running') AS running, count(*) FILTER (WHERE status='scheduled') AS scheduled FROM queue_jobs WHERE queue_name='retry-test'")
            .get_result::<Counts>(&mut *conn).await.unwrap();
        assert_eq!((counts.running, counts.scheduled), (0, 2));
    }

    #[tokio::test]
    async fn draining_jobs_leaves_the_single_pool_connection_available() {
        let database = coauth_storage_postgres::test_utils::setup_test_pool()
            .await
            .expect("test database required");
        let pool = &*database;
        pool.resize(1);
        let clock = SystemClock::default();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let mut repo = PgRepository::new(
            coauth_storage_postgres::pool::get_connection(pool)
                .await
                .unwrap(),
        );
        let worker = repo
            .queue_worker()
            .register(&mut rng, &clock)
            .await
            .unwrap();
        repo.queue_job()
            .schedule(
                &mut rng,
                &clock,
                "checkout-test",
                serde_json::json!({}),
                serde_json::json!({}),
            )
            .await
            .unwrap();
        let job = repo
            .queue_job()
            .reserve(&clock, &worker, &["checkout-test"], 1)
            .await
            .unwrap()
            .pop()
            .unwrap();
        drop(repo);

        let mut tracker = JobTracker::new();
        let job_pool = pool.clone();
        let (release, start) = tokio::sync::oneshot::channel();
        let handle = tracker.running_jobs.spawn(async move {
            start.await.unwrap();
            let mut conn = coauth_storage_postgres::pool::get_connection(&job_pool)
                .await
                .unwrap();
            diesel::sql_query("SELECT 1")
                .execute(&mut *conn)
                .await
                .unwrap();
            (Duration::ZERO, Ok(JobCompletion::Completed))
        });
        tracker.job_contexts.insert(
            handle.id(),
            JobContext {
                id: job.id,
                worker_id: worker.id,
                metadata: job.metadata,
                queue_name: job.queue_name,
                attempt: job.attempt,
                start: tokio::time::Instant::now(),
                cancellation_token: CancellationToken::new(),
            },
        );

        // Processing pending tasks with a repository must return immediately.
        let mut repo = PgRepository::new(
            coauth_storage_postgres::pool::get_connection(pool)
                .await
                .unwrap(),
        );
        tokio::time::timeout(
            Duration::from_millis(200),
            tracker.process_jobs(&mut rng, &clock, &mut repo),
        )
        .await
        .unwrap()
        .unwrap();
        drop(repo);
        release.send(()).unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            super::super::repository::drain_jobs(
                &coauth_storage_postgres::PgRepositoryFactory::new(pool.clone()),
                &mut rng,
                &clock,
                &mut tracker,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(tracker.running_jobs(), 0);
        let mut conn = coauth_storage_postgres::pool::get_connection(pool)
            .await
            .unwrap();
        #[derive(diesel::QueryableByName)]
        struct JobStatus {
            #[diesel(sql_type = diesel::sql_types::Text)]
            status: String,
        }
        let status: JobStatus =
            diesel::sql_query("SELECT status FROM queue_jobs WHERE queue_name = 'checkout-test'")
                .get_result(&mut *conn)
                .await
                .unwrap();
        assert_eq!(status.status, "completed");
    }
}
