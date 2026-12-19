use arkret_canonical::Timestamp;
use coauth_data::RepositoryAccess;
use coauth_data::queue::Worker;
use coauth_storage_postgres::PgRepository;
use tokio_util::sync::CancellationToken;

use super::leader::ScheduleDefinition;
use super::shared::{MAX_CONCURRENT_JOBS, MAX_JOBS_TO_FETCH};
use super::tracker::JobTracker;
use super::{QueueRunnerError, runtime};
use crate::State;

fn jobs_to_fetch_capacity(running_jobs: usize) -> usize {
    MAX_CONCURRENT_JOBS
        .saturating_sub(running_jobs)
        .min(MAX_JOBS_TO_FETCH)
}

pub(super) async fn register_worker(
    state: &State,
) -> Result<(Worker, Timestamp), QueueRunnerError> {
    let mut rng = state.rng();
    let clock = state.clock();

    let mut repo = PgRepository::from_pool(state.pool().clone());

    let registration = repo.queue_worker().register(&mut rng, clock).await?;
    Ok((registration, clock.now()))
}

pub(super) async fn setup_schedules(
    state: &State,
    schedules: &[ScheduleDefinition],
) -> Result<(), QueueRunnerError> {
    let schedule_names: Vec<_> = schedules
        .iter()
        .map(|schedule| schedule.schedule_name)
        .collect();

    let mut repo = PgRepository::from_pool(state.pool().clone());
    repo.queue_schedule().setup(&schedule_names).await?;
    Ok(())
}

pub(super) async fn shutdown_worker(
    state: &State,
    registration: &Worker,
    tracker: &mut JobTracker,
) -> Result<(), QueueRunnerError> {
    let clock = state.clock();

    match tracker.running_jobs() {
        0 => {}
        1 => tracing::warn!("There is one job still running, waiting for it to finish"),
        count => tracing::warn!("There are {count} jobs still running, waiting for them to finish"),
    }

    let mut rng = state.rng();
    drain_jobs(state.pool(), &mut rng, clock, tracker).await?;
    let mut repo = PgRepository::from_pool(state.pool().clone());
    repo.queue_worker().shutdown(clock, registration).await?;
    Ok(())
}

pub(super) async fn tick_worker(
    state: &State,
    registration: &Worker,
    last_heartbeat: &mut Timestamp,
    tracker: &mut JobTracker,
    cancellation_token: &CancellationToken,
) -> Result<bool, QueueRunnerError> {
    let clock = state.clock();
    let mut rng = state.rng();
    let now = clock.now();
    let heartbeat_age = now - *last_heartbeat;

    let mut repo = PgRepository::from_pool(state.pool().clone());

    if heartbeat_age >= jiff::SignedDuration::from_secs(90) {
        tracing::warn!(
            worker.id = %registration.id,
            heartbeat.age_secs = heartbeat_age.as_secs(),
            running_jobs = tracker.running_jobs(),
            "Worker heartbeat is overdue"
        );
    }

    if heartbeat_age >= jiff::SignedDuration::from_mins(1) {
        tracing::info!(
            worker.id = %registration.id,
            heartbeat.age_secs = heartbeat_age.as_secs(),
            running_jobs = tracker.running_jobs(),
            "Sending heartbeat"
        );
        repo.queue_worker().heartbeat(clock, registration).await?;
        *last_heartbeat = now;
    }

    repo.queue_worker()
        .remove_leader_lease_if_expired(clock)
        .await?;

    let leader = repo
        .queue_worker()
        .try_get_leader_lease(clock, registration)
        .await?;

    finish_ready_jobs(state.pool(), &mut rng, clock, tracker).await?;

    let running_jobs = tracker.running_jobs();
    let max_jobs_to_fetch = jobs_to_fetch_capacity(running_jobs);

    if max_jobs_to_fetch == 0 {
        tracing::warn!(
            worker.id = %registration.id,
            running_jobs,
            max_concurrent_jobs = MAX_CONCURRENT_JOBS,
            "Internal job queue is full, not fetching any new jobs"
        );
    } else {
        let queues = tracker.queues();
        let jobs = repo
            .queue_job()
            .reserve(clock, registration, &queues, max_jobs_to_fetch)
            .await?;

        if !jobs.is_empty() {
            tracing::info!(
                worker.id = %registration.id,
                running_jobs,
                reserved_jobs = jobs.len(),
                max_jobs_to_fetch,
                "Reserved jobs from the queue"
            );
        }

        runtime::spawn_reserved_jobs(tracker, state, cancellation_token, registration.id, jobs);
    }

    Ok(leader)
}

/// Keep failure and retry creation atomic: otherwise another worker can
/// reserve the successor in between these two statements.
async fn finish_ready_jobs(
    pool: &diesel_async::pooled_connection::deadpool::Pool<diesel_async::AsyncPgConnection>,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    tracker: &mut JobTracker,
) -> Result<(), QueueRunnerError> {
    if !tracker.has_ready_job() {
        return Ok(());
    }
    let conn = coauth_storage_postgres::pool::get_connection(pool).await?;
    let mut repo = PgRepository::transaction(conn).await?;
    tracker.process_jobs(rng, clock, &mut repo).await?;
    repo.boxed().save().await?;
    Ok(())
}

pub(super) async fn drain_jobs(
    pool: &diesel_async::pooled_connection::deadpool::Pool<diesel_async::AsyncPgConnection>,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    tracker: &mut JobTracker,
) -> Result<(), QueueRunnerError> {
    while tracker.running_jobs() > 0 {
        tracker.collect_next_job().await;
        finish_ready_jobs(pool, rng, clock, tracker).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::jobs_to_fetch_capacity;

    #[test]
    fn limits_fetch_to_remaining_capacity() {
        assert_eq!(jobs_to_fetch_capacity(0), 5);
        assert_eq!(jobs_to_fetch_capacity(4), 5);
        assert_eq!(jobs_to_fetch_capacity(7), 3);
        assert_eq!(jobs_to_fetch_capacity(10), 0);
        assert_eq!(jobs_to_fetch_capacity(12), 0);
    }
}
