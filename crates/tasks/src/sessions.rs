use arkret_canonical::Timestamp;
use async_trait::async_trait;
use coauth_data::oauth::OAuthSessionFilter;
use coauth_data::queue::{
    ExpireInactiveOAuthSessionsJob, ExpireInactiveSessionsJob, ExpireInactiveUserSessionsJob,
    InsertableJob, QueueJobRepositoryExt,
};
use coauth_data::user::BrowserSessionFilter;
use coauth_data::{BoxRepository, Clock};
use rand_chacha::ChaChaRng;

use crate::State;
use crate::new_queue::{JobCompletion, JobContext, JobError, RunnableJob};

const SESSION_BATCH_SIZE: usize = 100;

async fn schedule_job_now<J: InsertableJob>(
    repo: &mut BoxRepository,
    rng: &mut ChaChaRng,
    clock: &dyn Clock,
    job: J,
) -> Result<(), JobError> {
    repo.queue_job()
        .schedule_job(rng, clock, job)
        .await
        .map_err(JobError::retry)
}

async fn schedule_job_if_present<J: InsertableJob>(
    repo: &mut BoxRepository,
    rng: &mut ChaChaRng,
    clock: &dyn Clock,
    label: &'static str,
    job: Option<J>,
) -> Result<(), JobError> {
    if let Some(job) = job {
        tracing::info!(
            job.kind = label,
            "Scheduling another session maintenance batch"
        );
        schedule_job_now(repo, rng, clock, job).await?;
    }

    Ok(())
}

async fn enqueue_expiration_children(
    state: &State,
    repo: &mut BoxRepository,
    rng: &mut ChaChaRng,
    now: Timestamp,
) -> Result<bool, JobError> {
    let Some(config) = state.site_config().session_expiration.as_ref() else {
        return Ok(false);
    };

    let clock = state.clock();
    let mut scheduled_any = false;

    if let Some(ttl) = config.oauth_session_inactivity_ttl {
        schedule_job_now(
            repo,
            rng,
            clock,
            ExpireInactiveOAuthSessionsJob::new(now - ttl),
        )
        .await?;
        scheduled_any = true;
    }

    if let Some(ttl) = config.user_session_inactivity_ttl {
        schedule_job_now(
            repo,
            rng,
            clock,
            ExpireInactiveUserSessionsJob::new(now - ttl),
        )
        .await?;
        scheduled_any = true;
    }

    Ok(scheduled_any)
}

fn oauth_inactivity_filter(threshold: Timestamp) -> OAuthSessionFilter<'static> {
    OAuthSessionFilter::new()
        .with_last_active_before(threshold)
        .for_any_user()
        .only_dynamic_clients()
        .active_only()
}

fn browser_inactivity_filter(threshold: Timestamp) -> BrowserSessionFilter<'static> {
    BrowserSessionFilter::new()
        .with_last_active_before(threshold)
        .active_only()
}

#[async_trait]
impl RunnableJob for ExpireInactiveSessionsJob {
    async fn run(&self, state: &State, _context: JobContext) -> Result<JobCompletion, JobError> {
        if state.site_config().session_expiration.is_none() {
            return Ok(JobCompletion::Completed);
        }

        let clock = state.clock();
        let now = clock.now();
        let mut rng = state.rng();
        let mut repo = state.repository().await.map_err(JobError::retry)?;

        if enqueue_expiration_children(state, &mut repo, &mut rng, now).await? {
            repo.save().await.map_err(JobError::retry)?;
        }

        Ok(JobCompletion::Completed)
    }
}

#[async_trait]
impl RunnableJob for ExpireInactiveOAuthSessionsJob {
    async fn run(&self, state: &State, _context: JobContext) -> Result<JobCompletion, JobError> {
        let clock = state.clock();
        let mut rng = state.rng();
        let mut repo = state.repository().await.map_err(JobError::retry)?;

        let page = repo
            .oauth_session()
            .list(
                oauth_inactivity_filter(self.threshold()),
                self.pagination(SESSION_BATCH_SIZE),
            )
            .await
            .map_err(JobError::retry)?;

        schedule_job_if_present(
            &mut repo,
            &mut rng,
            clock,
            "expire-inactive-oauth-sessions",
            self.next(&page),
        )
        .await?;

        for edge in page.edges {
            repo.oauth_session()
                .finish(clock, edge.node)
                .await
                .map_err(JobError::retry)?;
        }

        repo.save().await.map_err(JobError::retry)?;

        Ok(JobCompletion::Completed)
    }
}

#[async_trait]
impl RunnableJob for ExpireInactiveUserSessionsJob {
    async fn run(&self, state: &State, _context: JobContext) -> Result<JobCompletion, JobError> {
        let clock = state.clock();
        let mut rng = state.rng();
        let mut repo = state.repository().await.map_err(JobError::retry)?;

        let page = repo
            .browser_session()
            .list(
                browser_inactivity_filter(self.threshold()),
                self.pagination(SESSION_BATCH_SIZE),
            )
            .await
            .map_err(JobError::retry)?;

        schedule_job_if_present(
            &mut repo,
            &mut rng,
            clock,
            "expire-inactive-user-sessions",
            self.next(&page),
        )
        .await?;

        for edge in page.edges {
            repo.browser_session()
                .finish(clock, edge.node)
                .await
                .map_err(JobError::retry)?;
        }

        repo.save().await.map_err(JobError::retry)?;

        Ok(JobCompletion::Completed)
    }
}
