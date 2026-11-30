//! Local reviewed reconciliation of already settled session outcomes.
use super::*;

/// Exact durable review target. This is metadata, not a capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionReviewSnapshot {
    pub binding: SessionBinding,
    pub original_store_boot: i64,
    pub current_store_boot: i64,
    pub jobs: Vec<JobId>,
    pub receipts: Vec<RequestId>,
}

/// Returned only by the trusted local review authority; not a wire DTO.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionReviewApproval {
    pub snapshot: SessionReviewSnapshot,
    pub operator: RequestId,
    pub review_id: RequestId,
    pub valid_until: u64,
}

/// Trusted dependency injection, not authentication of arbitrary Rust callers.
/// Bootstrap must bind the current local operator/device/boot/policy and hold
/// the authority serialization guard through commit. Never expose over wire.
/// Implementations must be bounded, synchronous and must not reenter the store.
pub trait LocalSessionReviewer {
    fn approve(&self, snapshot: &SessionReviewSnapshot) -> Result<SessionReviewApproval>;
    fn recheck(&self, approval: &SessionReviewApproval) -> Result<()>;
}

impl SqliteStoreV2 {
    fn review_snapshot(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
    ) -> Result<SessionReviewSnapshot> {
        let record = self.exact_session(tx, binding)?;
        let (boot, generation, proof, quarantined): (i64, String, bool, bool) = sql(tx.query_row(
            "SELECT boot,generation,stop_proof,quarantined FROM sessions WHERE id=?1",
            [binding.session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ))?;
        if record.state != SessionState::StoppedVerified
            || !proof
            || !quarantined
            || generation != binding.scope.generation.as_str()
            || boot <= 0
            || boot > self.boot
            || Self::bound_actor(tx)?.as_ref() != Some(&binding.actor)
            || binding.opening.request.agent_id != self.agent
        {
            return Err(E::UnknownOutcome.into());
        }
        // Opening without a durably transferred, positively acknowledged
        // result has no settled-outcome evidence in this narrow implementation.
        let opening = record.completion.ok_or(E::UnknownOutcome)?;
        binding.check_completion(&opening)?;
        let mut snapshot = SessionReviewSnapshot {
            binding: binding.clone(),
            original_store_boot: boot,
            current_store_boot: self.boot,
            jobs: Vec::new(),
            receipts: Vec::new(),
        };
        let mut stmt = sql(tx.prepare("SELECT id FROM jobs ORDER BY id"))?;
        let mut rows = sql(stmt.query([]))?;
        let mut operations = 0_i64;
        while let Some(row) = sql(rows.next())? {
            let job_id = JobId::new(sql(row.get::<_, String>(0))?)?;
            let job = self.job(tx, &job_id)?;
            let is_open = job_id == binding.opening.request.job_id;
            if !is_open && session_id(&job.intent.request.operation) != Some(&binding.session_id) {
                continue;
            }
            if job.actor != binding.actor || !job.terminal || job.scope.is_some() {
                return Err(E::UnknownOutcome.into());
            }
            let expected = if is_open {
                if job.intent != binding.opening {
                    return Err(E::Conflict.into());
                }
                None
            } else {
                binding.check_followup(&job.actor, &job.intent)?;
                operations += 1;
                let outcome: Option<Vec<u8>> = sql(tx
                    .query_row(
                        "SELECT outcome FROM session_ops WHERE job=?1 AND session=?2",
                        params![job_id.as_str(), binding.session_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional())?
                .flatten();
                let outcome: w::OperationResult = read(&outcome.ok_or(E::UnknownOutcome)?)?;
                outcome.validate_for(&job.intent.request.operation)?;
                match (&job.intent.request.operation, &outcome) {
                    (
                        w::Operation::TerminalWrite { data, .. },
                        w::OperationResult::TerminalWritten { bytes, .. },
                    ) if usize::from(*bytes) != data.byte_len()? => {
                        return Err(E::UnknownOutcome.into());
                    }
                    _ => {}
                }
                Some(outcome)
            };
            let mut outbox = sql(tx.prepare(
                "SELECT id,request,receipt,actor,attempted,quarantined FROM outbox
                 WHERE job=?1 ORDER BY ord",
            ))?;
            let mut deliveries = sql(outbox.query([job_id.as_str()]))?;
            let mut completed = false;
            while let Some(delivery) = sql(deliveries.next())? {
                let id = RequestId::new(sql(delivery.get::<_, String>(0))?)?;
                let request: Request = read(&sql(delivery.get::<_, Vec<u8>>(1))?)?;
                let raw: Option<Vec<u8>> = sql(delivery.get(2))?;
                let owner: String = sql(delivery.get(3))?;
                let attempted: bool = sql(delivery.get(4))?;
                let quarantined: bool = sql(delivery.get(5))?;
                if !attempted
                    || quarantined
                    || owner != binding.actor.as_str()
                    || request.request_id != id
                    || request.agent_id != self.agent
                    || request.payload.scope().map(|(id, _)| id) != Some(&job_id)
                {
                    return Err(E::UnknownOutcome.into());
                }
                let receipt: w::Receipt = read(&raw.ok_or(E::UnknownOutcome)?)?;
                receipt.validate_original(&request)?;
                receipt_budget(&request, &receipt.reply)?;
                if let w::Mutation::Complete(c) = &request.payload {
                    let mut bound = job.intent.clone();
                    bound.lease = job.lease.clone();
                    c.validate_for(&bound)?;
                    if completed
                        || (is_open && request != opening)
                        || (!is_open
                            && !matches!(&c.body, w::CompletionBody::Succeeded(v)
                                if Some(v) == expected.as_ref()))
                    {
                        return Err(E::Conflict.into());
                    }
                    completed = true;
                }
                snapshot.receipts.push(id);
            }
            if !completed {
                return Err(E::UnknownOutcome.into());
            }
            snapshot.jobs.push(job_id);
        }
        let count: i64 = sql(tx.query_row(
            "SELECT count(*) FROM session_ops WHERE session=?1",
            [binding.session_id.as_str()],
            |r| r.get(0),
        ))?;
        if operations != count || !snapshot.jobs.contains(&binding.opening.request.job_id) {
            return Err(E::UnknownOutcome.into());
        }
        // Claims and unscoped outbox cannot be abandoned by a session review.
        if !Self::jobs_clear(tx)? || !Self::claims_clear(tx)? || !Self::pending_clear(tx)? {
            return Err(E::UnknownOutcome.into());
        }
        Ok(snapshot)
    }

    /// Release only the exact stopped tombstone after review of already settled
    /// jobs. No ambiguous attempt or receipt is fabricated or abandoned here.
    /// No runtime reviewer is installed by this crate.
    pub fn reconcile_reviewed_session(
        &self,
        binding: &SessionBinding,
        reviewer: &dyn LocalSessionReviewer,
    ) -> Result<()> {
        self.tx_checked(
            |tx| {
                let snapshot = self.review_snapshot(tx, binding)?;
                let approval = reviewer.approve(&snapshot)?;
                let now = Self::now(tx)?;
                if approval.snapshot != snapshot
                    || approval.valid_until <= now
                    || approval.valid_until > now.saturating_add(30_000)
                    || approval.valid_until > w::MAX_SAFE
                {
                    return Err(E::Forbidden.into());
                }
                let jobs = snapshot
                    .jobs
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let receipts = snapshot
                    .receipts
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                sql(tx.execute(
                    "INSERT INTO session_reviews(session,review_id,operator,boot,reviewed_at,jobs,receipts)
                     VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        binding.session_id.as_str(),
                        approval.review_id.as_str(),
                        approval.operator.as_str(),
                        self.boot,
                        now,
                        jobs,
                        receipts
                    ],
                ))?;
                let changed = sql(tx.execute(
                    "UPDATE sessions SET quarantined=0 WHERE id=?1 AND state=6
                     AND stop_proof=1 AND quarantined=1",
                    [binding.session_id.as_str()],
                ))?;
                if changed != 1 {
                    return Err(E::Conflict.into());
                }
                reviewer.recheck(&approval)?;
                Ok(approval)
            },
            |_, approval, now| {
                if now >= approval.valid_until {
                    return Err(E::Expired.into());
                }
                Ok(())
            },
        )
        .map(|_| ())
    }
}
