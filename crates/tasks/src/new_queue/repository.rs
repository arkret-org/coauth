use arkret_canonical::Timestamp;
use coauth_data::queue::Worker;
use coauth_data::{RepositoryAccess, RepositoryFactory};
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

    let mut repo = state.repo_factory.read().await?;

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

    let mut repo = state.repo_factory.read().await?;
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
    drain_jobs(&state.repo_factory, &mut rng, clock, tracker).await?;
    let mut repo = state.repo_factory.read().await?;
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

    let mut repo = state.repo_factory.read().await?;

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

    finish_ready_jobs(&state.repo_factory, &mut rng, clock, tracker).await?;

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
        // Offer guaranteed slots first. Only lanes that filled their request
        // (or already hold their minimum) can use the rotating second pass.
        let mut remaining = max_jobs_to_fetch;
        let mut lanes = tracker
            .next_lanes()
            .map(|lane| (lane, tracker.queues(lane)));
        for shared in [false, true] {
            for (lane, queues) in &mut lanes {
                if remaining == 0 {
                    break;
                }
                let budget = if shared {
                    tracker.shared_capacity()
                } else {
                    tracker.reserved_capacity(*lane)
                };
                let count = budget.min(remaining);
                if count == 0 || queues.is_empty() {
                    continue;
                }
                let jobs = repo
                    .queue_job()
                    .reserve(clock, registration, queues, count)
                    .await?;
                if jobs.len() < count {
                    queues.clear();
                }
                if shared && !jobs.is_empty() {
                    tracker.shared_granted(*lane);
                }
                remaining -= jobs.len();
                // Hand each reservation to the tracker before another fallible query.
                runtime::spawn_reserved_jobs(
                    tracker,
                    state,
                    cancellation_token,
                    registration.id,
                    jobs,
                );
            }
        }
    }

    Ok(leader)
}

/// Keep failure and retry creation atomic: otherwise another worker can
/// reserve the successor in between these two statements.
async fn finish_ready_jobs(
    factory: &(dyn RepositoryFactory + Send + Sync),
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    tracker: &mut JobTracker,
) -> Result<(), QueueRunnerError> {
    if !tracker.has_ready_job() {
        return Ok(());
    }
    let mut repo = factory.create().await?;
    tracker.process_jobs(rng, clock, &mut repo).await?;
    repo.save().await?;
    tracker.confirm_commit();
    Ok(())
}

pub(super) async fn drain_jobs(
    factory: &(dyn RepositoryFactory + Send + Sync),
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    tracker: &mut JobTracker,
) -> Result<(), QueueRunnerError> {
    while tracker.running_jobs() > 0 {
        tracker.collect_next_job().await;
        finish_ready_jobs(factory, rng, clock, tracker).await?;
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
