//! SQLite session ownership and operation journal. All transitions use the parent transaction.
use super::*;
use llmd_agent::{
    session::{
        AttemptDecision, ScopeOwner, SessionBinding, SessionEnd, SessionLifetime, SessionRecord,
        SessionState, SessionStopEvidence, SessionStore,
    },
    v2::AuthorizedIntent,
};

mod review;
pub use review::{LocalSessionReviewer, SessionReviewApproval, SessionReviewSnapshot};

const MAX_SESSIONS: i64 = 256;
const MAX_OPERATIONS: i64 = 8192;

pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    let version: i64 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if version == 3 {
        sql(tx.execute_batch("
            CREATE TABLE sessions(
                id TEXT PRIMARY KEY, opening TEXT UNIQUE NOT NULL REFERENCES jobs(id),
                scope BLOB UNIQUE NOT NULL, generation TEXT UNIQUE NOT NULL,
                boot INTEGER NOT NULL, boot_id TEXT NOT NULL, broker TEXT NOT NULL,
                policy TEXT NOT NULL, issued INTEGER NOT NULL, mono TEXT NOT NULL,
                expires INTEGER NOT NULL, watchdog TEXT NOT NULL, open_deadline INTEGER NOT NULL,
                state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 7),
                completion BLOB, stop_proof INTEGER NOT NULL DEFAULT 0,
                quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0,1)));
            CREATE UNIQUE INDEX one_session ON sessions((1)) WHERE state<>6;
            CREATE TABLE session_ops(
                job TEXT PRIMARY KEY REFERENCES jobs(id), session TEXT NOT NULL REFERENCES sessions(id),
                write_id TEXT, bytes BLOB, outcome BLOB);
            CREATE INDEX session_writes ON session_ops(session,write_id);
            PRAGMA user_version=4;"))?;
    }
    if matches!(version, 3 | 4) {
        sql(tx.execute_batch(
            "CREATE TABLE session_reviews(
                session TEXT PRIMARY KEY REFERENCES sessions(id),
                review_id TEXT UNIQUE NOT NULL, operator TEXT NOT NULL,
                boot INTEGER NOT NULL, reviewed_at INTEGER NOT NULL,
                jobs TEXT NOT NULL, receipts TEXT NOT NULL);
             PRAGMA user_version=5;",
        ))?;
    }
    sql(tx.prepare(
        "SELECT session,review_id,operator,boot,reviewed_at,jobs,receipts FROM session_reviews",
    ))?;
    // Detect incomplete/corrupt schema rather than reconstructing authority.
    sql(tx.prepare("SELECT id,opening,scope,generation,boot,boot_id,broker,policy,issued,mono,expires,watchdog,open_deadline,state,completion,stop_proof,quarantined FROM sessions"))?;
    sql(tx.prepare("SELECT job,session,write_id,bytes,outcome FROM session_ops"))?;
    Ok(())
}

// Rebuild the three related tables in the caller's immediate transaction.
// Child rows are copied before old tables are dropped; foreign keys stay on.
pub(super) fn migrate_lifetime(tx: &Transaction<'_>) -> Result<()> {
    let version: i64 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if version == 6 {
        sql(tx.execute_batch("
            CREATE TABLE sessions_v7(
                id TEXT PRIMARY KEY, opening TEXT UNIQUE NOT NULL REFERENCES jobs(id),
                scope BLOB UNIQUE NOT NULL, generation TEXT UNIQUE NOT NULL,
                boot INTEGER NOT NULL, boot_id TEXT NOT NULL, broker TEXT NOT NULL,
                policy TEXT NOT NULL, issued INTEGER NOT NULL, mono TEXT NOT NULL,
                expires INTEGER, watchdog TEXT, open_deadline INTEGER NOT NULL,
                state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 7),
                completion BLOB, stop_proof INTEGER NOT NULL DEFAULT 0,
                quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0,1)),
                lifetime_mode INTEGER NOT NULL DEFAULT 0 CHECK(lifetime_mode IN (0,1)),
                CHECK((expires IS NULL AND watchdog IS NULL AND lifetime_mode=1)
                      OR (expires IS NOT NULL AND watchdog IS NOT NULL)));
            INSERT INTO sessions_v7(id,opening,scope,generation,boot,boot_id,broker,policy,issued,mono,expires,watchdog,open_deadline,state,completion,stop_proof,quarantined)
                SELECT id,opening,scope,generation,boot,boot_id,broker,policy,issued,mono,expires,watchdog,open_deadline,state,completion,stop_proof,quarantined FROM sessions;
            CREATE TABLE session_ops_v7(
                job TEXT PRIMARY KEY REFERENCES jobs(id), session TEXT NOT NULL REFERENCES sessions_v7(id),
                write_id TEXT, bytes BLOB, outcome BLOB);
            INSERT INTO session_ops_v7 SELECT job,session,write_id,bytes,outcome FROM session_ops;
            CREATE TABLE session_reviews_v7(
                session TEXT PRIMARY KEY REFERENCES sessions_v7(id),
                review_id TEXT UNIQUE NOT NULL, operator TEXT NOT NULL,
                boot INTEGER NOT NULL, reviewed_at INTEGER NOT NULL,
                jobs TEXT NOT NULL, receipts TEXT NOT NULL);
            INSERT INTO session_reviews_v7 SELECT session,review_id,operator,boot,reviewed_at,jobs,receipts FROM session_reviews;
            DROP TABLE session_reviews;
            DROP TABLE session_ops;
            DROP TABLE sessions;
            ALTER TABLE sessions_v7 RENAME TO sessions;
            ALTER TABLE session_ops_v7 RENAME TO session_ops;
            ALTER TABLE session_reviews_v7 RENAME TO session_reviews;
            CREATE UNIQUE INDEX one_session ON sessions((1)) WHERE state<>6;
            CREATE INDEX session_writes ON session_ops(session,write_id);
            PRAGMA user_version=7;
        "))?;
    } else if version != 7 {
        return Err(E::Unavailable.into());
    }
    sql(tx.prepare("SELECT lifetime_mode,expires,watchdog FROM sessions"))?;
    Ok(())
}

fn state(n: i64) -> Result<SessionState> {
    use SessionState::*;
    match n {
        0 => Ok(Reserved),
        1 => Ok(Prepared),
        2 => Ok(Starting),
        3 => Ok(LivePendingAck),
        4 => Ok(Live),
        5 => Ok(Stopping),
        6 => Ok(StoppedVerified),
        7 => Ok(Unknown),
        _ => Err(E::Unavailable.into()),
    }
}

pub(super) fn terminal_operation(op: &w::Operation) -> bool {
    matches!(
        op,
        w::Operation::TerminalOpen { .. }
            | w::Operation::TerminalOpenLive { .. }
            | w::Operation::TerminalWrite { .. }
            | w::Operation::TerminalRead { .. }
            | w::Operation::TerminalResize { .. }
            | w::Operation::TerminalClose { .. }
    )
}

pub(super) fn followup_operation(op: &w::Operation) -> bool {
    session_id(op).is_some()
}

fn session_id(op: &w::Operation) -> Option<&RequestId> {
    match op {
        w::Operation::TerminalWrite { session_id, .. }
        | w::Operation::TerminalRead { session_id, .. }
        | w::Operation::TerminalResize { session_id, .. }
        | w::Operation::TerminalClose { session_id } => Some(session_id),
        _ => None,
    }
}

pub(super) fn barrier(tx: &Transaction<'_>) -> Result<bool> {
    sql(tx.query_row("SELECT NOT EXISTS(SELECT 1 FROM sessions WHERE quarantined=1 OR (state<>6 AND (state<>4 OR boot<>(SELECT boot FROM identity) OR (expires IS NOT NULL AND expires<=(SELECT last_now FROM identity)))))", [], |r| r.get(0)))
}

pub(super) fn admit(tx: &Transaction<'_>, op: &w::Operation) -> Result<bool> {
    if !barrier(tx)? {
        return Ok(false);
    }
    let live: Option<String> = sql(tx
        .query_row("SELECT id FROM sessions WHERE state=4", [], |r| r.get(0))
        .optional())?;
    match live {
        Some(id) => Ok(
            matches!(op, w::Operation::Ping | w::Operation::SystemStatus)
                || session_id(op).is_some_and(|s| s.as_str() == id),
        ),
        None => Ok(session_id(op).is_none()),
    }
}

pub(super) fn scope_used(tx: &Transaction<'_>, scope: &w::ScopeIdentity) -> Result<bool> {
    sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE generation=?1)",
        [scope.generation.as_str()],
        |r| r.get(0),
    ))
}

pub(super) fn check_completion(
    tx: &Transaction<'_>,
    job: &Job,
    c: &w::Completion,
    now: u64,
) -> Result<()> {
    let op = &job.intent.request.operation;
    if !terminal_operation(op) {
        return Ok(());
    }
    if let w::CompletionBody::Succeeded(result) = &c.body {
        if matches!(
            op,
            w::Operation::TerminalOpen { .. } | w::Operation::TerminalOpenLive { .. }
        ) {
            // Only transfer may write TerminalOpened.
            return Err(E::Conflict.into());
        }
        let sid = session_id(op).ok_or(E::Conflict)?;
        let close = matches!(op, w::Operation::TerminalClose { .. });
        job.intent.request.validate_at(now)?;
        job.intent.lease.validate_at(now)?;
        let raw: Option<Vec<u8>> = sql(tx
            .query_row(
                "SELECT o.outcome FROM session_ops o JOIN sessions s ON s.id=o.session
             JOIN jobs opening ON opening.id=s.opening
             WHERE o.job=?1 AND s.id=?2 AND (s.expires IS NULL OR s.expires>?3)
             AND s.boot=(SELECT boot FROM identity) AND s.quarantined=0
             AND opening.actor=?4 AND opening.terminal=1 AND opening.scope IS NULL
             AND s.completion IS NOT NULL
             AND ((?5=0 AND s.state=4) OR (?5=1 AND s.state=6 AND s.stop_proof=1))",
                params![
                    job.intent.request.job_id.as_str(),
                    sid.as_str(),
                    now,
                    job.actor.as_str(),
                    close
                ],
                |r| r.get(0),
            )
            .optional())?
        .flatten();
        if raw
            .as_deref()
            .map(read::<w::OperationResult>)
            .transpose()?
            .as_ref()
            != Some(result)
        {
            return Err(E::UnknownOutcome.into());
        }
    } else {
        let uncertain: bool = sql(tx.query_row("SELECT EXISTS(SELECT 1 FROM session_ops o JOIN sessions s ON s.id=o.session WHERE o.job=?1 AND s.state<>6 AND o.outcome IS NULL)", [job.intent.request.job_id.as_str()], |r| r.get(0)))?;
        if uncertain {
            return Err(E::UnknownOutcome.into());
        }
    }
    Ok(())
}

// At send time a previously committed opening is permitted only by the exact
// atomic handoff journal. Generic persist still cannot create TerminalOpened.
pub(super) fn check_publication(
    tx: &Transaction<'_>,
    job: &Job,
    request: &Request,
    c: &w::Completion,
    now: u64,
) -> Result<()> {
    if matches!(
        job.intent.request.operation,
        w::Operation::TerminalOpen { .. } | w::Operation::TerminalOpenLive { .. }
    ) && matches!(c.body, w::CompletionBody::Succeeded(_))
    {
        let raw: Option<Vec<u8>> = sql(tx.query_row(
            "SELECT completion FROM sessions WHERE opening=?1 AND boot=(SELECT boot FROM identity)
             AND state=3 AND quarantined=0 AND (expires IS NULL OR expires>?2) AND open_deadline>?2",
            params![job.intent.request.job_id.as_str(), now],
            |r| r.get(0),
        ).optional())?.flatten();
        if job.scope.is_some()
            || !job.terminal
            || raw.as_deref().map(read::<Request>).transpose()?.as_ref() != Some(request)
        {
            return Err(E::UnknownOutcome.into());
        }
        return Ok(());
    }
    check_completion(tx, job, c, now)
}

impl SqliteStoreV2 {
    // Exact cleanup must remain possible even when wall-clock admission is blocked.
    fn session_recovery_tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock().map_err(|_| E::Unavailable)?;
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let boot: i64 = sql(tx.query_row(
            "SELECT boot FROM identity WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        if boot != self.boot {
            return Err(E::Forbidden.into());
        }
        let value = f(&tx)?;
        sql(tx.commit())?;
        Ok(value)
    }

    fn session_record(&self, tx: &Transaction<'_>, id: &RequestId) -> Result<SessionRecord> {
        let mut stmt = sql(tx.prepare("SELECT opening,scope,boot_id,broker,policy,issued,mono,expires,watchdog,state,completion,lifetime_mode FROM sessions WHERE id=?1"))?;
        let mut rows = sql(stmt.query([id.as_str()]))?;
        let row = sql(rows.next())?.ok_or(E::Conflict)?;
        let opening_id = JobId::new(sql(row.get::<_, String>(0))?)?;
        let job = self.job(tx, &opening_id)?;
        let scope: Vec<u8> = sql(row.get(1))?;
        let mono: String = sql(row.get(6))?;
        let expires: Option<u64> = sql(row.get(7))?;
        let watchdog: Option<String> = sql(row.get(8))?;
        let end = match (expires, watchdog) {
            (Some(wall_ms), Some(mono)) => Some(SessionEnd {
                wall_ms,
                monotonic_ms: mono.parse().map_err(|_| E::Unavailable)?,
            }),
            (None, None) => None,
            _ => return Err(E::Unavailable.into()),
        };
        let lifetime = match (sql(row.get::<_, i64>(11))?, end) {
            (0, Some(end)) => SessionLifetime::Bounded(end),
            (1, policy_end) => SessionLifetime::Live { policy_end },
            _ => return Err(E::Unavailable.into()),
        };
        let completion: Option<Vec<u8>> = sql(row.get(10))?;
        let record = SessionRecord {
            binding: SessionBinding {
                actor: job.actor,
                session_id: id.clone(),
                opening: job.intent,
                scope: read(&scope)?,
                boot: RequestId::new(sql(row.get::<_, String>(2))?)?,
                broker: RequestId::new(sql(row.get::<_, String>(3))?)?,
                policy_generation: RequestId::new(sql(row.get::<_, String>(4))?)?,
                issued_wall_ms: sql(row.get(5))?,
                issued_monotonic_ms: mono.parse().map_err(|_| E::Unavailable)?,
                lifetime,
            },
            state: state(sql(row.get(9))?)?,
            owner: if completion.is_some() {
                ScopeOwner::Session
            } else {
                ScopeOwner::OpeningJob
            },
            completion: completion.as_deref().map(read).transpose()?,
        };
        record.validate()?;
        if (record.owner == ScopeOwner::OpeningJob
            && job.scope.as_ref() != Some(&record.binding.scope))
            || (record.owner == ScopeOwner::Session && (job.scope.is_some() || !job.terminal))
        {
            return Err(E::Unavailable.into());
        }
        Ok(record)
    }

    fn exact_session(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
    ) -> Result<SessionRecord> {
        let record = self.session_record(tx, &binding.session_id)?;
        if record.binding != *binding {
            return Err(E::Conflict.into());
        }
        Ok(record)
    }

    fn current_session(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
        opening: bool,
    ) -> Result<()> {
        let (boot, deadline): (i64, u64) = sql(tx.query_row(
            "SELECT boot,open_deadline FROM sessions WHERE id=?1",
            [binding.session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        let now = Self::now(tx)?;
        if boot != self.boot
            || now < binding.issued_wall_ms
            || binding.lifetime.wall_expired(now)
            || (opening && now >= deadline)
        {
            return Err(E::Expired.into());
        }
        if opening {
            self.exact_intent(tx, &binding.actor, &binding.opening, deadline)?;
        }
        Ok(())
    }

    fn check_session_commit(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
        now: u64,
        opening: bool,
        intent_deadline: Option<u64>,
    ) -> Result<()> {
        let (boot, deadline): (i64, u64) = sql(tx.query_row(
            "SELECT boot,open_deadline FROM sessions WHERE id=?1",
            [binding.session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        if boot != self.boot
            || now < binding.issued_wall_ms
            || binding.lifetime.wall_expired(now)
            || (opening && now >= deadline)
            || intent_deadline.is_some_and(|d| now >= d)
        {
            return Err(E::Expired.into());
        }
        if opening {
            binding.opening.request.validate_at(now)?;
            binding.opening.lease.validate_at(now)?;
        }
        Ok(())
    }

    fn exact_intent(
        &self,
        tx: &Transaction<'_>,
        actor: &RequestId,
        job: &w::LeasedJob,
        deadline: u64,
    ) -> Result<Job> {
        let stored = self.job(tx, &job.request.job_id)?;
        let now = Self::now(tx)?;
        if stored.actor != *actor
            || stored.intent != *job
            || stored.recovered
            || stored.terminal
            || stored.stopped
            || stored.lease != job.lease
            || now >= deadline
        {
            return Err(E::Conflict.into());
        }
        job.request.validate_at(now)?;
        job.lease.validate_at(now)?;
        Ok(stored)
    }

    fn reserve_session(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
        deadline: u64,
    ) -> Result<()> {
        binding.validate()?;
        let job = self.exact_intent(tx, &binding.actor, &binding.opening, deadline)?;
        if !barrier(tx)?
            || job.scope.is_some()
            || binding.opening.request.agent_id != self.agent
            || binding.issued_wall_ms > Self::now(tx)?
        {
            return Err(E::Conflict.into());
        }
        let count: i64 = sql(tx.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0)))?;
        let cap = Self::capacity_in(tx)?;
        if count >= MAX_SESSIONS || cap.outbox_used > MAX_ROWS - 2 {
            return Err(E::QuotaExceeded.into());
        }
        let conflict: bool = sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 OR generation=?2 OR state<>6)",
            params![
                binding.session_id.as_str(),
                binding.scope.generation.as_str()
            ],
            |r| r.get(0),
        ))?;
        if conflict {
            return Err(E::Conflict.into());
        }
        let end = binding.lifetime.end();
        let mode = i64::from(matches!(binding.lifetime, SessionLifetime::Live { .. }));
        sql(tx.execute("INSERT INTO sessions(id,opening,scope,generation,boot,boot_id,broker,policy,issued,mono,expires,watchdog,open_deadline,state,lifetime_mode) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,0,?14)", params![
            binding.session_id.as_str(),binding.opening.request.job_id.as_str(),w::encode(&binding.scope)?,
            binding.scope.generation.as_str(),self.boot,binding.boot.as_str(),binding.broker.as_str(),binding.policy_generation.as_str(),
            binding.issued_wall_ms,binding.issued_monotonic_ms.to_string(),end.map(|e| e.wall_ms),end.map(|e| e.monotonic_ms.to_string()),deadline,mode]))?;
        sql(tx.execute(
            "UPDATE jobs SET scope=?1 WHERE id=?2",
            params![
                w::encode(&binding.scope)?,
                binding.opening.request.job_id.as_str()
            ],
        ))?;
        Ok(())
    }

    fn session_transition(
        &self,
        binding: &SessionBinding,
        next: SessionState,
        code: i64,
        opening: bool,
    ) -> Result<()> {
        let apply = |tx: &Transaction<'_>| {
            let record = self.exact_session(tx, binding)?;
            if record.state == SessionState::Unknown && next == SessionState::Unknown {
                return Ok(());
            }
            record.next_owner(next)?;
            if opening {
                self.current_session(tx, binding, true)?;
            }
            // An attempted opening or unacknowledged handoff is not settled
            // by stopping its scope. Keep the original identity quarantined.
            let uncertain = next == SessionState::Stopping
                && matches!(
                    record.state,
                    SessionState::Starting | SessionState::LivePendingAck
                );
            sql(tx.execute("UPDATE sessions SET state=?1,quarantined=CASE WHEN ?1=7 OR ?3 THEN 1 ELSE quarantined END WHERE id=?2", params![code,binding.session_id.as_str(),uncertain]))?;
            Ok(())
        };
        if opening {
            self.tx_checked(apply, |tx, _, now| {
                self.check_session_commit(tx, binding, now, true, None)
            })
        } else {
            self.session_recovery_tx(apply)
        }
    }

    fn transfer_session(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
        deadline: u64,
        completion: &Request,
    ) -> Result<()> {
        let record = self.exact_session(tx, binding)?;
        record.next_owner(SessionState::LivePendingAck)?;
        self.current_session(tx, binding, true)?;
        self.exact_intent(tx, &binding.actor, &binding.opening, deadline)?;
        binding.check_completion(completion)?;
        completion.validate_at(Self::now(tx)?)?;
        preflight(completion)?;
        if Self::original(tx, &completion.request_id)?.is_some() {
            return Err(E::Conflict.into());
        }
        if Self::capacity_in(tx)?.outbox_used >= MAX_ROWS {
            return Err(E::QuotaExceeded.into());
        }
        let raw = w::encode(completion)?;
        sql(tx.execute(
            "INSERT INTO outbox(id,job,request,actor,boot) VALUES(?1,?2,?3,?4,?5)",
            params![
                completion.request_id.as_str(),
                binding.opening.request.job_id.as_str(),
                &raw,
                binding.actor.as_str(),
                self.boot
            ],
        ))?;
        sql(tx.execute(
            "UPDATE jobs SET terminal=1,scope=NULL WHERE id=?1",
            [binding.opening.request.job_id.as_str()],
        ))?;
        sql(tx.execute(
            "UPDATE sessions SET state=3,completion=?1 WHERE id=?2",
            params![raw, binding.session_id.as_str()],
        ))?;
        Ok(())
    }

    fn acknowledge_session(&self, binding: &SessionBinding, receipt: &w::Receipt) -> Result<()> {
        self.tx_checked(
            |tx| {
                let record = self.exact_session(tx, binding)?;
                self.current_session(tx, binding, false)?;
                record.check_ack(receipt)?;
                let original = record.completion.ok_or(E::Conflict)?;
                receipt_budget(&original, &receipt.reply)?;
                let (raw, prior, actor, boot, attempted, quarantined): (
                Vec<u8>,
                Option<Vec<u8>>,
                String,
                i64,
                bool,
                bool,
            ) = sql(tx.query_row(
                "SELECT request,receipt,actor,boot,attempted,quarantined FROM outbox WHERE id=?1",
                [original.request_id.as_str()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            ))?;
                if read::<Request>(&raw)? != original
                    || actor != binding.actor.as_str()
                    || boot != self.boot
                    || !attempted
                    || quarantined
                    || prior
                        .as_deref()
                        .map(read::<w::Receipt>)
                        .transpose()?
                        .is_some_and(|p| p != *receipt)
                {
                    return Err(E::Conflict.into());
                }
                sql(tx.execute(
                    "UPDATE outbox SET receipt=?1 WHERE id=?2",
                    params![w::encode(receipt)?, original.request_id.as_str()],
                ))?;
                sql(tx.execute(
                    "UPDATE sessions SET state=4 WHERE id=?1",
                    [binding.session_id.as_str()],
                ))?;
                Ok(())
            },
            |tx, _, now| self.check_session_commit(tx, binding, now, false, None),
        )
    }

    fn operation_start(
        &self,
        tx: &Transaction<'_>,
        binding: &SessionBinding,
        actor: &RequestId,
        job: &w::LeasedJob,
        deadline: u64,
    ) -> Result<AttemptDecision> {
        let record = self.exact_session(tx, binding)?;
        self.current_session(tx, binding, false)?;
        if record.state != SessionState::Live {
            return Err(E::Conflict.into());
        }
        binding.check_followup(actor, job)?;
        self.exact_intent(tx, actor, job, deadline)?;
        let prior: Option<Option<Vec<u8>>> = sql(tx
            .query_row(
                "SELECT outcome FROM session_ops WHERE job=?1 AND session=?2",
                params![job.request.job_id.as_str(), binding.session_id.as_str()],
                |r| r.get(0),
            )
            .optional())?;
        if let Some(prior) = prior {
            if let Some(raw) = prior {
                let result: w::OperationResult = read(&raw)?;
                result.validate_for(&job.request.operation)?;
                return Ok(AttemptDecision::Replay(result));
            }
            sql(tx.execute(
                "UPDATE sessions SET state=7,quarantined=1 WHERE id=?1",
                [binding.session_id.as_str()],
            ))?;
            return Ok(AttemptDecision::Unknown);
        }
        // Live replay identity is retained in exact durable intents, not a RAM cache.
        if matches!(binding.lifetime, SessionLifetime::Live { .. }) {
            let reused: bool = sql(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_ops o JOIN jobs j ON j.id=o.job
                 WHERE o.session=?1 AND json_extract(CAST(j.intent AS TEXT),'$.request.request_id')=?2)",
                params![binding.session_id.as_str(), job.request.request_id.as_str()],
                |r| r.get(0),
            ))?;
            if reused || job.request.request_id == binding.opening.request.request_id {
                return Err(E::Conflict.into());
            }
        }
        let count: i64 = sql(tx.query_row("SELECT count(*) FROM session_ops", [], |r| r.get(0)))?;
        let closing = matches!(&job.request.operation, w::Operation::TerminalClose { .. });
        if count >= MAX_OPERATIONS
            || (!closing && count >= MAX_OPERATIONS - 1)
            || Self::capacity_in(tx)?.outbox_used > MAX_ROWS - 2
        {
            return Err(E::QuotaExceeded.into());
        }
        let (write_id, bytes) = match &job.request.operation {
            w::Operation::TerminalWrite { write_id, data, .. } => {
                data.byte_len()?;
                let bytes = match data {
                    w::Data::Utf8(s) => s.as_bytes().to_vec(),
                    w::Data::Hex(s) => s
                        .as_bytes()
                        .chunks_exact(2)
                        .map(|p| {
                            fn digit(x: u8) -> u8 {
                                if x.is_ascii_digit() {
                                    x - b'0'
                                } else {
                                    x - b'a' + 10
                                }
                            }
                            digit(p[0]) * 16 + digit(p[1])
                        })
                        .collect(),
                };
                (Some(write_id.as_str()), Some(bytes))
            }
            _ => (None, None),
        };
        let mut outcome = None;
        if let Some(write_id) = write_id {
            let prior: Option<(Vec<u8>,Option<Vec<u8>>)>=sql(tx.query_row("SELECT bytes,outcome FROM session_ops WHERE session=?1 AND write_id=?2 ORDER BY rowid LIMIT 1",
                params![binding.session_id.as_str(),write_id],|r|Ok((r.get(0)?,r.get(1)?))).optional())?;
            if let Some((old, result)) = prior {
                if bytes.as_ref() != Some(&old) {
                    return Err(E::Conflict.into());
                }
                let Some(result) = result else {
                    sql(tx.execute(
                        "UPDATE sessions SET state=7,quarantined=1 WHERE id=?1",
                        [binding.session_id.as_str()],
                    ))?;
                    return Ok(AttemptDecision::Unknown);
                };
                let decoded: w::OperationResult = read(&result)?;
                decoded.validate_for(&job.request.operation)?;
                outcome = Some(result);
            }
        }
        sql(tx.execute(
            "INSERT INTO session_ops(job,session,write_id,bytes,outcome) VALUES(?1,?2,?3,?4,?5)",
            params![
                job.request.job_id.as_str(),
                binding.session_id.as_str(),
                write_id,
                bytes,
                &outcome
            ],
        ))?;
        match outcome {
            Some(raw) => Ok(AttemptDecision::Replay(read(&raw)?)),
            None => Ok(AttemptDecision::Fresh),
        }
    }

    fn operation_finish(
        &self,
        binding: &SessionBinding,
        job: &w::LeasedJob,
        outcome: &w::OperationResult,
    ) -> Result<()> {
        let valid = self.tx(|tx| {
            let record=self.exact_session(tx,binding)?;
            binding.check_followup(&binding.actor,job)?;
            let old=self.job(tx,&job.request.job_id)?;
            if old.intent!=*job || old.actor!=binding.actor || old.recovered || old.terminal {
                return Err(E::Conflict.into());
            }
            let attempted: bool = sql(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_ops WHERE job=?1 AND session=?2 AND outcome IS NULL)",
                params![job.request.job_id.as_str(), binding.session_id.as_str()],
                |r| r.get(0),
            ))?;
            if !attempted {
                return Err(E::Conflict.into());
            }
            let valid = outcome.validate_for(&job.request.operation).is_ok();
            let full = match (&job.request.operation, outcome) {
                (w::Operation::TerminalWrite { data, .. }, w::OperationResult::TerminalWritten { bytes, .. }) => usize::from(*bytes) == data.byte_len()?,
                _ => true,
            };
            if !valid || !full {
                sql(tx.execute(
                    "UPDATE sessions SET state=CASE WHEN state=6 THEN 6 ELSE 7 END,quarantined=1 WHERE id=?1",
                    [binding.session_id.as_str()],
                ))?;
                return Ok(false);
            }
            if matches!(&job.request.operation,w::Operation::TerminalClose {..}) {
                let verified:bool=sql(tx.query_row("SELECT stop_proof FROM sessions WHERE id=?1",[binding.session_id.as_str()],|r|r.get(0)))?;
                if record.state!=SessionState::StoppedVerified || !verified || !matches!(outcome,w::OperationResult::TerminalClosed {state:w::StopState::StoppedVerified,..}) {
                    return Err(E::UnknownOutcome.into());
                }
            } else if record.state!=SessionState::Live {
                return Err(E::UnknownOutcome.into());
            }
            let changed=sql(tx.execute("UPDATE session_ops SET outcome=?1 WHERE job=?2 AND session=?3 AND outcome IS NULL",params![w::encode(outcome)?,job.request.job_id.as_str(),binding.session_id.as_str()]))?;
            if changed!=1 {
                return Err(E::Conflict.into());
            }
            Ok(true)
        })?;
        if valid {
            Ok(())
        } else {
            Err(E::UnknownOutcome.into())
        }
    }

    fn session_stop(&self, evidence: &SessionStopEvidence) -> Result<()> {
        self.session_recovery_tx(|tx| {
            let binding = &evidence.binding;
            let record = self.exact_session(tx, binding)?;
            record.next_owner(SessionState::StoppedVerified)?;
            evidence.validate_for(binding)?;
            if record.owner == ScopeOwner::OpeningJob {
                sql(tx.execute(
                    "UPDATE jobs SET stopped=1 WHERE id=?1",
                    [binding.opening.request.job_id.as_str()],
                ))?;
            }
            // Stop proof proves containment, not the outcome of a prior IO.
            // Only a pending exact close can be finished using this proof.
            let mut stmt = sql(
                tx.prepare("SELECT job FROM session_ops WHERE session=?1 AND outcome IS NULL")
            )?;
            let mut rows = sql(stmt.query([binding.session_id.as_str()]))?;
            let mut uncertain = false;
            while let Some(row) = sql(rows.next())? {
                let id = JobId::new(sql(row.get::<_, String>(0))?)?;
                let job = self.job(tx, &id)?;
                uncertain |= !matches!(
                    job.intent.request.operation,
                    w::Operation::TerminalClose { .. }
                ) || job.recovered
                    || job.terminal;
            }
            sql(tx.execute(
                "UPDATE sessions SET state=6,stop_proof=1,
                 quarantined=CASE WHEN ?2 THEN 1 ELSE quarantined END WHERE id=?1",
                params![binding.session_id.as_str(), uncertain],
            ))?;
            Ok(())
        })
    }
}

impl SessionStore for SqliteStoreV2 {
    fn reserve<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.tx_checked(
                |tx| {
                    intent.checkpoint()?;
                    if intent.actor() != &binding.actor || intent.job() != &binding.opening {
                        return Err(E::Conflict.into());
                    }
                    self.reserve_session(tx, binding, intent.deadline())?;
                    intent.checkpoint()
                },
                |tx, _, now| {
                    self.check_session_commit(tx, binding, now, true, Some(intent.deadline()))?;
                    intent.checkpoint()
                },
            )
        })
    }
    fn lookup<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, SessionRecord> {
        Box::pin(async move { self.session_recovery_tx(|tx| self.exact_session(tx, binding)) })
    }
    fn prepared<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.session_transition(binding, SessionState::Prepared, 1, true) })
    }
    fn begin_start<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.session_transition(binding, SessionState::Starting, 2, true) })
    }
    fn transfer<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
        completion: Request,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.tx_checked(
                |tx| {
                    intent.checkpoint()?;
                    if intent.actor() != &binding.actor || intent.job() != &binding.opening {
                        return Err(E::Conflict.into());
                    }
                    self.transfer_session(tx, binding, intent.deadline(), &completion)?;
                    intent.checkpoint()
                },
                |tx, _, now| {
                    self.check_session_commit(tx, binding, now, true, Some(intent.deadline()))?;
                    completion.validate_at(now)?;
                    intent.checkpoint()
                },
            )
        })
    }
    fn acknowledge<'a>(
        &'a self,
        binding: &'a SessionBinding,
        receipt: w::Receipt,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.acknowledge_session(binding, &receipt) })
    }
    fn begin_operation<'a>(
        &'a self,
        binding: &'a SessionBinding,
        intent: &'a AuthorizedIntent<'_>,
    ) -> BoxFuture<'a, AttemptDecision> {
        Box::pin(async move {
            self.tx_checked(
                |tx| {
                    intent.checkpoint()?;
                    let decision = self.operation_start(
                        tx,
                        binding,
                        intent.actor(),
                        intent.job(),
                        intent.deadline(),
                    )?;
                    intent.checkpoint()?;
                    Ok(decision)
                },
                |tx, _, now| {
                    self.check_session_commit(tx, binding, now, false, Some(intent.deadline()))?;
                    intent.checkpoint()
                },
            )
        })
    }
    fn finish_operation<'a>(
        &'a self,
        binding: &'a SessionBinding,
        job: &'a w::LeasedJob,
        outcome: w::OperationResult,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.operation_finish(binding, job, &outcome) })
    }
    fn begin_stop<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.session_transition(binding, SessionState::Stopping, 5, false) })
    }
    fn record_stop(&self, evidence: SessionStopEvidence) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.session_stop(&evidence) })
    }
    fn quarantine<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.session_transition(binding, SessionState::Unknown, 7, false) })
    }
    fn recover<'a>(&'a self, agent: &'a AgentId) -> BoxFuture<'a, Vec<SessionRecord>> {
        Box::pin(async move {
            if agent != &self.agent {
                return Err(E::Forbidden.into());
            }
            self.session_recovery_tx(|tx| {
                let mut stmt = sql(tx.prepare(
                    "SELECT id FROM sessions WHERE state<>6 OR quarantined=1 ORDER BY id",
                ))?;
                let mut rows = sql(stmt.query([]))?;
                let mut records = Vec::new();
                while let Some(row) = sql(rows.next())? {
                    records.push(
                        self.session_record(tx, &RequestId::new(sql(row.get::<_, String>(0))?)?)?,
                    );
                }
                Ok(records)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use llmd_protocol::LeaseId;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn id(s: &str) -> RequestId {
        RequestId::new(s).unwrap()
    }
    fn agent() -> AgentId {
        AgentId::new("agent").unwrap()
    }
    fn job() -> w::LeasedJob {
        w::LeasedJob {
            request: w::Request {
                protocol_version: w::VERSION,
                request_id: id("open-request"),
                agent_id: agent(),
                job_id: JobId::new("opening").unwrap(),
                deadline: 200,
                operation: w::Operation::TerminalOpen {
                    profile_id: id("ordinary"),
                    rows: 24,
                    cols: 80,
                    ttl_ms: 500,
                },
            },
            lease: w::Lease {
                lease_id: LeaseId::new("lease").unwrap(),
                fencing_token: 7,
                expires_at: 180,
            },
        }
    }
    fn request(name: &str, payload: w::Mutation) -> Request {
        Request {
            protocol_version: w::VERSION,
            request_id: id(name),
            agent_id: agent(),
            deadline: 170,
            payload,
        }
    }
    fn receipt(original: &Request, payload: w::MutationReply) -> w::Receipt {
        w::Receipt {
            original: original.clone(),
            reply: w::DeviceResponse {
                protocol_version: w::VERSION,
                request_id: original.request_id.clone(),
                agent_id: agent(),
                payload,
            },
        }
    }
    fn admit_job(store: &SqliteStoreV2, j: &w::LeasedJob, name: &str) {
        let claim = request(name, w::Mutation::Claim(w::Claim { limit: 1 }));
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        store.persist(claim.clone()).unwrap();
        assert!(store.attempt(id("actor"), claim.clone()).unwrap());
        store
            .ack_inner(
                Some(id("actor")),
                receipt(
                    &claim,
                    w::MutationReply::Claim(w::Claimed {
                        jobs: vec![j.clone()],
                    }),
                ),
            )
            .unwrap();
        assert_eq!(
            store.intent(id("actor"), j.clone()).unwrap(),
            IntentDecisionV2::Recorded
        );
    }
    fn binding() -> SessionBinding {
        let opening = job();
        SessionBinding {
            actor: id("actor"),
            session_id: id("session"),
            scope: w::ScopeIdentity {
                agent_id: agent(),
                job_id: opening.request.job_id.clone(),
                lease_id: opening.lease.lease_id.clone(),
                fencing_token: 7,
                generation: id("generation"),
            },
            opening,
            boot: id("boot"),
            broker: id("broker"),
            policy_generation: id("policy"),
            issued_wall_ms: 100,
            issued_monotonic_ms: 50,
            lifetime: SessionLifetime::Bounded(SessionEnd {
                wall_ms: 600,
                monotonic_ms: 550,
            }),
        }
    }
    fn completion(b: &SessionBinding) -> Request {
        request(
            "opened",
            w::Mutation::Complete(w::Completion {
                job_id: b.opening.request.job_id.clone(),
                lease: b.opening.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::Succeeded(b.opened_result()),
            }),
        )
    }
    fn starting(store: &SqliteStoreV2, b: &SessionBinding) {
        admit_job(store, &b.opening, "claim-open");
        assert!(store.persist(completion(b)).is_err());
        store.tx(|tx| store.reserve_session(tx, b, 170)).unwrap();
        assert!(store.tx(|tx| store.reserve_session(tx, b, 170)).is_err());
        store
            .session_transition(b, SessionState::Prepared, 1, true)
            .unwrap();
        store
            .session_transition(b, SessionState::Starting, 2, true)
            .unwrap();
        assert!(store
            .session_transition(b, SessionState::Starting, 2, true)
            .is_err());
    }
    #[test]
    fn reserve_rollback_and_reopen_preserve_original_binding() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        let b = binding();
        admit_job(&store, &b.opening, "claim-open");
        assert!(store
            .tx(|tx| {
                store.reserve_session(tx, &b, 170)?;
                Err::<(), _>(E::Unavailable.into())
            })
            .is_err());
        assert!(store.tx(|tx| store.exact_session(tx, &b)).is_err());
        assert!(store
            .tx(|tx| Ok(store.job(tx, &b.opening.request.job_id)?.scope))
            .unwrap()
            .is_none());
        store.tx(|tx| store.reserve_session(tx, &b, 170)).unwrap();
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        let record = reopened
            .session_recovery_tx(|tx| reopened.exact_session(tx, &b))
            .unwrap();
        assert_eq!(record.state, SessionState::Unknown);
        assert_eq!(record.owner, ScopeOwner::OpeningJob);
        assert_eq!(record.binding, b);
        assert!(reopened
            .session_transition(&b, SessionState::Prepared, 1, true)
            .is_err());
        assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn retained_session_capacity_refuses_reuse_and_never_evicts() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock).unwrap();
        let b = binding();
        admit_job(&store, &b.opening, "claim-open");
        // Test-only seed of stopped tombstones to exercise the real limit.
        // These are metadata fixtures, not observations of actual processes.
        let seed = |tx: &Transaction<'_>, i: i64| -> Result<()> {
            let mut old = binding();
            old.session_id = id(&format!("old-session-{i}"));
            old.opening.request.job_id = JobId::new(format!("old-job-{i}"))?;
            old.opening.request.request_id = id(&format!("old-request-{i}"));
            old.scope.job_id = old.opening.request.job_id.clone();
            old.scope.generation = id(&format!("old-scope-{i}"));
            sql(tx.execute(
                "INSERT INTO jobs(id,actor,intent,scope,stopped,terminal,lease)
                 VALUES(?1,'actor',?2,?3,1,1,?4)",
                params![
                    old.opening.request.job_id.as_str(),
                    w::encode(&old.opening)?,
                    w::encode(&old.scope)?,
                    w::encode(&old.opening.lease)?
                ],
            ))?;
            sql(tx.execute(
                "INSERT INTO sessions(id,opening,scope,generation,boot,boot_id,broker,policy,issued,mono,expires,watchdog,open_deadline,state,stop_proof)
                 VALUES(?1,?2,?3,?4,?5,'boot','broker','policy',100,'50',600,'550',170,6,1)",
                params![old.session_id.as_str(), old.opening.request.job_id.as_str(), w::encode(&old.scope)?, old.scope.generation.as_str(), store.boot],
            ))?;
            Ok(())
        };
        store.tx(|tx| seed(tx, 0)).unwrap();
        let mut reused = b.clone();
        reused.session_id = id("old-session-0");
        assert!(store
            .tx(|tx| store.reserve_session(tx, &reused, 170))
            .is_err());
        reused = b.clone();
        reused.scope.generation = id("old-scope-0");
        assert!(store
            .tx(|tx| store.reserve_session(tx, &reused, 170))
            .is_err());
        store
            .tx(|tx| {
                for i in 1..MAX_SESSIONS {
                    seed(tx, i)?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .tx(|tx| store.reserve_session(tx, &b, 170))
                .unwrap_err()
                .code,
            E::QuotaExceeded
        );
        let (count, retained): (i64, bool) = store
            .tx(|tx| {
                sql(tx.query_row(
                    "SELECT count(*), EXISTS(SELECT 1 FROM sessions WHERE id='old-session-0') FROM sessions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                ))
            })
            .unwrap();
        assert_eq!(count, MAX_SESSIONS);
        assert!(retained);
        assert!(store
            .tx(|tx| Ok(store.job(tx, &b.opening.request.job_id)?.scope))
            .unwrap()
            .is_none());
    }

    #[test]
    fn atomic_handoff_lost_ack_and_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("store.db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let b = binding();
        let c = completion(&b);
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        starting(&store, &b);
        assert!(store
            .tx(|tx| {
                store.transfer_session(tx, &b, 170, &c)?;
                Err::<(), _>(E::Unavailable.into())
            })
            .is_err());
        assert_eq!(
            store.tx(|tx| store.exact_session(tx, &b)).unwrap().state,
            SessionState::Starting
        );
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &c))
            .unwrap();
        assert_eq!(
            store.tx(|tx| store.exact_session(tx, &b)).unwrap().owner,
            ScopeOwner::Session
        );
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        let ack = receipt(&c, w::MutationReply::Complete(w::Ack { accepted: true }));
        assert!(store.acknowledge_session(&b, &ack).is_err());
        assert!(store.attempt(id("actor"), c.clone()).unwrap());
        assert!(!store.attempt(id("actor"), c).unwrap());
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert_eq!(
            reopened
                .tx(|tx| reopened.exact_session(tx, &b))
                .unwrap()
                .state,
            SessionState::Unknown
        );
        assert!(reopened.acknowledge_session(&b, &ack).is_err());
        assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
    }
    #[test]
    fn exact_receipt_enables_only_matching_live_operations() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let c = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &c))
            .unwrap();
        assert!(store.attempt(id("actor"), c.clone()).unwrap());
        let ack = receipt(&c, w::MutationReply::Complete(w::Ack { accepted: true }));
        store.acknowledge_session(&b, &ack).unwrap();
        clock.0.store(201, Ordering::SeqCst);
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        assert!(!store
            .tx(|tx| admit(tx, &b.opening.request.operation))
            .unwrap());
        assert!(store
            .tx(|tx| admit(
                tx,
                &w::Operation::TerminalClose {
                    session_id: b.session_id.clone()
                }
            ))
            .unwrap());
        let mut wrong = b.clone();
        wrong.scope.generation = id("wrong");
        assert!(store
            .session_transition(&wrong, SessionState::Stopping, 5, false)
            .is_err());
        store
            .session_transition(&b, SessionState::Stopping, 5, false)
            .unwrap();
        let mut proof = SessionStopEvidence {
            binding: b.clone(),
            sealed_empty: true,
            root_reaped: false,
            cleanup_observed: true,
        };
        assert!(store.session_stop(&proof).is_err());
        proof.root_reaped = true;
        store.session_stop(&proof).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn unknown_latch_survives_verified_cleanup_and_clock_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let c = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &c))
            .unwrap();
        assert!(store.attempt(id("actor"), c.clone()).unwrap());
        let ack = receipt(&c, w::MutationReply::Complete(w::Ack { accepted: true }));
        store.acknowledge_session(&b, &ack).unwrap();
        clock.0.store(99, Ordering::SeqCst);
        assert!(store.claim_allowed(id("actor"), agent()).is_err());
        store
            .session_transition(&b, SessionState::Stopping, 5, false)
            .unwrap();
        store
            .session_stop(&SessionStopEvidence {
                binding: b,
                sealed_empty: true,
                root_reaped: true,
                cleanup_observed: true,
            })
            .unwrap();
        clock.0.store(100, Ordering::SeqCst);
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn stable_write_identity_requires_full_result_and_matching_bytes() {
        check_stable_write_identity(binding(), false);
    }

    #[test]
    fn live_write_identity_retains_exact_replay_and_conflict() {
        let mut b = binding();
        b.opening.request.operation = w::Operation::TerminalOpenLive {
            profile_id: id("personal-shell"),
            rows: 24,
            cols: 80,
        };
        b.lifetime = SessionLifetime::Live { policy_end: None };
        check_stable_write_identity(b.clone(), false);
        check_stable_write_identity(b, true);
    }

    fn check_stable_write_identity(b: SessionBinding, reuse_request: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock).unwrap();
        starting(&store, &b);
        let c = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &c))
            .unwrap();
        assert!(store.attempt(id("actor"), c.clone()).unwrap());
        store
            .acknowledge_session(
                &b,
                &receipt(&c, w::MutationReply::Complete(w::Ack { accepted: true })),
            )
            .unwrap();
        let make = |name: &str, data: w::Data| {
            let mut j = job();
            j.request.job_id = JobId::new(name).unwrap();
            j.request.request_id = id(name);
            j.request.operation = w::Operation::TerminalWrite {
                session_id: b.session_id.clone(),
                write_id: id("write"),
                data,
            };
            j
        };
        let written = |bytes| w::OperationResult::TerminalWritten {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            bytes,
        };
        let j = make("write-one", w::Data::Utf8("abc".into()));
        admit_job(&store, &j, "claim-one");
        let wrong = SessionBinding {
            session_id: id("not-the-owned-session"),
            ..b.clone()
        };
        assert!(store
            .tx(|tx| store.operation_start(tx, &wrong, &b.actor, &j, 170))
            .is_err());
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                .unwrap(),
            AttemptDecision::Fresh
        );
        store.operation_finish(&b, &j, &written(3)).unwrap();
        let done = request(
            "write-complete",
            w::Mutation::Complete(w::Completion {
                job_id: j.request.job_id.clone(),
                lease: j.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::Succeeded(written(3)),
            }),
        );
        store.persist(done.clone()).unwrap();
        assert!(store.attempt(id("actor"), done.clone()).unwrap());
        store
            .ack(receipt(
                &done,
                w::MutationReply::Complete(w::Ack { accepted: true }),
            ))
            .unwrap();
        let next = make("write-two", w::Data::Hex("616263".into()));
        admit_job(&store, &next, "claim-two");
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &next, 170))
                .unwrap(),
            AttemptDecision::Replay(written(3))
        );
        let replay_done = request(
            "replay-complete",
            w::Mutation::Complete(w::Completion {
                job_id: next.request.job_id.clone(),
                lease: next.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::Succeeded(written(3)),
            }),
        );
        store.persist(replay_done.clone()).unwrap();
        assert!(store.attempt(id("actor"), replay_done.clone()).unwrap());
        store
            .ack(receipt(
                &replay_done,
                w::MutationReply::Complete(w::Ack { accepted: true }),
            ))
            .unwrap();
        let mut changed = make("write-three", w::Data::Utf8("abd".into()));
        if reuse_request {
            changed.request.request_id = j.request.request_id.clone();
            if let w::Operation::TerminalWrite { write_id, .. } = &mut changed.request.operation {
                *write_id = id("different-write");
            }
        }
        admit_job(&store, &changed, "claim-three");
        assert!(store
            .tx(|tx| store.operation_start(tx, &b, &b.actor, &changed, 170))
            .is_err());
        let count: i64 = store
            .tx(|tx| {
                sql(tx.query_row(
                    "SELECT count(*) FROM session_ops WHERE job=?1",
                    [changed.request.job_id.as_str()],
                    |r| r.get(0),
                ))
            })
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn retains_more_than_1024_distinct_session_operations() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("long-session.db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let opened = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
            .unwrap();
        assert!(store.attempt(id("actor"), opened.clone()).unwrap());
        store
            .acknowledge_session(
                &b,
                &receipt(
                    &opened,
                    w::MutationReply::Complete(w::Ack { accepted: true }),
                ),
            )
            .unwrap();
        for i in 0..1025 {
            let name = format!("long-write-{i}");
            let mut j = job();
            j.request.job_id = JobId::new(&name).unwrap();
            j.request.request_id = id(&name);
            j.request.operation = w::Operation::TerminalWrite {
                session_id: b.session_id.clone(),
                write_id: id(&name),
                data: w::Data::Utf8("x".into()),
            };
            admit_job(&store, &j, &format!("long-claim-{i}"));
            assert_eq!(
                store
                    .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                    .unwrap(),
                AttemptDecision::Fresh
            );
            let outcome = w::OperationResult::TerminalWritten {
                session_id: b.session_id.clone(),
                write_id: id(&name),
                bytes: 1,
            };
            store.operation_finish(&b, &j, &outcome).unwrap();
            let done = request(
                &format!("long-complete-{i}"),
                w::Mutation::Complete(w::Completion {
                    job_id: j.request.job_id.clone(),
                    lease: j.lease.clone(),
                    timestamp: 100,
                    body: w::CompletionBody::Succeeded(outcome),
                }),
            );
            store.persist(done.clone()).unwrap();
            assert!(store.attempt(id("actor"), done.clone()).unwrap());
            store
                .ack(receipt(
                    &done,
                    w::MutationReply::Complete(w::Ack { accepted: true }),
                ))
                .unwrap();
        }
        store
            .session_transition(&b, SessionState::Stopping, 5, false)
            .unwrap();
        store
            .session_stop(&SessionStopEvidence {
                binding: b,
                sealed_empty: true,
                root_reaped: true,
                cleanup_observed: true,
            })
            .unwrap();
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        let count: i64 = reopened
            .tx(|tx| {
                sql(tx.query_row(
                    "SELECT count(*) FROM session_ops WHERE outcome IS NOT NULL",
                    [],
                    |r| r.get(0),
                ))
            })
            .unwrap();
        assert_eq!(count, 1025);
        assert!(reopened
            .receipt_by_id(&id("long-complete-0"))
            .unwrap()
            .is_some());
    }

    #[test]
    fn stopped_unfinished_write_cannot_clear_barrier_with_failure_ack() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let opened = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
            .unwrap();
        assert!(store.attempt(id("actor"), opened.clone()).unwrap());
        store
            .acknowledge_session(
                &b,
                &receipt(
                    &opened,
                    w::MutationReply::Complete(w::Ack { accepted: true }),
                ),
            )
            .unwrap();
        let mut j = job();
        j.request.job_id = JobId::new("write").unwrap();
        j.request.request_id = id("write-job");
        j.request.operation = w::Operation::TerminalWrite {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            data: w::Data::Utf8("abc".into()),
        };
        admit_job(&store, &j, "claim-write");
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                .unwrap(),
            AttemptDecision::Fresh
        );
        quarantine_and_stop_without_review(&store, &b);
        let done = request(
            "write-unknown",
            w::Mutation::Complete(w::Completion {
                job_id: j.request.job_id.clone(),
                lease: j.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::UnknownOutcome,
            }),
        );
        store.persist(done.clone()).unwrap();
        assert!(store.attempt(id("actor"), done.clone()).unwrap());
        store
            .ack(receipt(
                &done,
                w::MutationReply::Complete(w::Ack { accepted: true }),
            ))
            .unwrap();
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
        assert_eq!(
            reopened
                .session_recovery_tx(|tx| reopened.exact_session(tx, &b))
                .unwrap()
                .state,
            SessionState::StoppedVerified
        );
    }

    #[test]
    fn stopped_pending_close_stays_blocked_after_crash_or_unknown_ack() {
        for crash in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("db");
            let clock = Arc::new(TestClock(AtomicU64::new(100)));
            let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
            let b = binding();
            starting(&store, &b);
            let opened = completion(&b);
            store
                .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
                .unwrap();
            assert!(store.attempt(id("actor"), opened.clone()).unwrap());
            store
                .acknowledge_session(
                    &b,
                    &receipt(
                        &opened,
                        w::MutationReply::Complete(w::Ack { accepted: true }),
                    ),
                )
                .unwrap();
            let mut j = job();
            j.request.job_id = JobId::new("close").unwrap();
            j.request.request_id = id("close-job");
            j.request.operation = w::Operation::TerminalClose {
                session_id: b.session_id.clone(),
            };
            admit_job(&store, &j, "claim-close");
            assert_eq!(
                store
                    .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                    .unwrap(),
                AttemptDecision::Fresh
            );
            quarantine_and_stop_without_review(&store, &b);
            if !crash {
                let done = request(
                    "close-unknown",
                    w::Mutation::Complete(w::Completion {
                        job_id: j.request.job_id.clone(),
                        lease: j.lease.clone(),
                        timestamp: 100,
                        body: w::CompletionBody::UnknownOutcome,
                    }),
                );
                store.persist(done.clone()).unwrap();
                assert!(store.attempt(id("actor"), done.clone()).unwrap());
                store
                    .ack(receipt(
                        &done,
                        w::MutationReply::Complete(w::Ack { accepted: true }),
                    ))
                    .unwrap();
                assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
            }
            drop(store);
            let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
            assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
            assert!(reopened
                .session_recovery_tx(|tx| sql(tx.query_row(
                    "SELECT quarantined FROM sessions WHERE id=?1",
                    [b.session_id.as_str()],
                    |row| row.get::<_, bool>(0),
                )))
                .unwrap());
        }
    }

    #[test]
    fn stopped_handoff_late_receipt_does_not_clear_barrier() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let opened = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
            .unwrap();
        assert!(store.attempt(id("actor"), opened.clone()).unwrap());
        quarantine_and_stop_without_review(&store, &b);
        let ack = receipt(
            &opened,
            w::MutationReply::Complete(w::Ack { accepted: true }),
        );
        assert!(store.acknowledge_session(&b, &ack).is_err());
        store.ack(ack).unwrap();
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
    }

    // Deliberately do not call quarantine: STOP must preserve ambiguity itself.
    fn quarantine_and_stop_without_review(store: &SqliteStoreV2, b: &SessionBinding) {
        store
            .session_transition(b, SessionState::Stopping, 5, false)
            .unwrap();
        store
            .session_stop(&SessionStopEvidence {
                binding: b.clone(),
                sealed_empty: true,
                root_reaped: true,
                cleanup_observed: true,
            })
            .unwrap();
    }

    #[test]
    fn partial_write_cannot_be_reclassified_as_success() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock).unwrap();
        let b = binding();
        starting(&store, &b);
        let c = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &c))
            .unwrap();
        assert!(store.attempt(id("actor"), c.clone()).unwrap());
        store
            .acknowledge_session(
                &b,
                &receipt(&c, w::MutationReply::Complete(w::Ack { accepted: true })),
            )
            .unwrap();
        let mut j = job();
        j.request.job_id = JobId::new("write").unwrap();
        j.request.request_id = id("write-job");
        j.request.operation = w::Operation::TerminalWrite {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            data: w::Data::Utf8("abc".into()),
        };
        admit_job(&store, &j, "claim-write");
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                .unwrap(),
            AttemptDecision::Fresh
        );
        let written = |bytes| w::OperationResult::TerminalWritten {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            bytes,
        };
        assert!(store.operation_finish(&b, &j, &written(2)).is_err());
        assert!(store.operation_finish(&b, &j, &written(3)).is_err());
        assert_eq!(
            store
                .session_recovery_tx(|tx| store.exact_session(tx, &b))
                .unwrap()
                .state,
            SessionState::Unknown
        );
    }
    #[test]
    fn stopped_write_cannot_publish_or_get_new_send_marker() {
        for (persist_first, attempt_first) in [(false, false), (true, false), (true, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("db");
            let clock = Arc::new(TestClock(AtomicU64::new(100)));
            let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
            let b = binding();
            starting(&store, &b);
            let opened = completion(&b);
            store
                .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
                .unwrap();
            assert!(store.attempt(id("actor"), opened.clone()).unwrap());
            store
                .acknowledge_session(
                    &b,
                    &receipt(
                        &opened,
                        w::MutationReply::Complete(w::Ack { accepted: true }),
                    ),
                )
                .unwrap();
            let mut j = job();
            j.request.job_id = JobId::new("write").unwrap();
            j.request.request_id = id("write-job");
            j.request.operation = w::Operation::TerminalWrite {
                session_id: b.session_id.clone(),
                write_id: id("write"),
                data: w::Data::Utf8("abc".into()),
            };
            admit_job(&store, &j, "claim-write");
            assert_eq!(
                store
                    .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                    .unwrap(),
                AttemptDecision::Fresh
            );
            let result = w::OperationResult::TerminalWritten {
                session_id: b.session_id.clone(),
                write_id: id("write"),
                bytes: 3,
            };
            store.operation_finish(&b, &j, &result).unwrap();
            let done = request(
                "write-complete",
                w::Mutation::Complete(w::Completion {
                    job_id: j.request.job_id.clone(),
                    lease: j.lease.clone(),
                    timestamp: 100,
                    body: w::CompletionBody::Succeeded(result),
                }),
            );
            if persist_first {
                store.persist(done.clone()).unwrap();
            }
            if attempt_first {
                assert!(store.attempt(id("actor"), done.clone()).unwrap());
            }
            store
                .session_transition(&b, SessionState::Stopping, 5, false)
                .unwrap();
            store
                .session_stop(&SessionStopEvidence {
                    binding: b,
                    sealed_empty: true,
                    root_reaped: true,
                    cleanup_observed: true,
                })
                .unwrap();
            if persist_first {
                assert!(store.persist(done.clone()).is_ok()); // immutable historical row
                if attempt_first {
                    assert!(!store.attempt(id("actor"), done.clone()).unwrap());
                } else {
                    assert!(store.attempt(id("actor"), done.clone()).is_err());
                }
                assert!(store.check_send_deadline(&done).is_err());
                assert_eq!(
                    store
                        .tx(|tx| sql(tx.query_row(
                            "SELECT attempted FROM outbox WHERE id=?1",
                            [done.request_id.as_str()],
                            |r| r.get::<_, bool>(0),
                        )))
                        .unwrap(),
                    attempt_first
                );
            } else {
                assert!(store.persist(done.clone()).is_err());
                assert!(store
                    .tx(|tx| SqliteStoreV2::original(tx, &done.request_id))
                    .unwrap()
                    .is_none());
            }
            drop(store);
            let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
            assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
            if attempt_first {
                reopened
                    .ack(receipt(
                        &done,
                        w::MutationReply::Complete(w::Ack { accepted: true }),
                    ))
                    .unwrap();
                assert!(!reopened.attempt(id("actor"), done).unwrap());
            }
        }
    }

    #[test]
    fn mid_transaction_clock_rollback_latches_unknown_and_rolls_back_write() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let c = completion(&b);
        assert!(store
            .tx(|tx| {
                store.transfer_session(tx, &b, 170, &c)?;
                clock.0.store(99, Ordering::SeqCst);
                Ok(())
            })
            .is_err());
        assert_eq!(
            store
                .session_recovery_tx(|tx| store.exact_session(tx, &b))
                .unwrap()
                .state,
            SessionState::Unknown
        );
        assert!(store
            .session_recovery_tx(|tx| SqliteStoreV2::original(tx, &c.request_id))
            .unwrap()
            .is_none());
    }

    #[test]
    fn exact_close_requires_original_scope_stop_proof() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock).unwrap();
        let b = binding();
        starting(&store, &b);
        let opened = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
            .unwrap();
        assert!(store.attempt(id("actor"), opened.clone()).unwrap());
        store
            .acknowledge_session(
                &b,
                &receipt(
                    &opened,
                    w::MutationReply::Complete(w::Ack { accepted: true }),
                ),
            )
            .unwrap();
        let mut j = job();
        j.request.job_id = JobId::new("close").unwrap();
        j.request.request_id = id("close-job");
        j.request.operation = w::Operation::TerminalClose {
            session_id: b.session_id.clone(),
        };
        admit_job(&store, &j, "claim-close");
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                .unwrap(),
            AttemptDecision::Fresh
        );
        let result = w::OperationResult::TerminalClosed {
            session_id: b.session_id.clone(),
            state: w::StopState::StoppedVerified,
        };
        let done = request(
            "close-complete",
            w::Mutation::Complete(w::Completion {
                job_id: j.request.job_id.clone(),
                lease: j.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::Succeeded(result.clone()),
            }),
        );
        assert!(store.operation_finish(&b, &j, &result).is_err());
        assert!(store.persist(done.clone()).is_err());
        store
            .session_transition(&b, SessionState::Stopping, 5, false)
            .unwrap();
        let mut wrong = b.clone();
        wrong.scope.generation = id("forged");
        assert!(store
            .session_stop(&SessionStopEvidence {
                binding: wrong,
                sealed_empty: true,
                root_reaped: true,
                cleanup_observed: true,
            })
            .is_err());
        store
            .session_stop(&SessionStopEvidence {
                binding: b.clone(),
                sealed_empty: true,
                root_reaped: true,
                cleanup_observed: true,
            })
            .unwrap();
        store.operation_finish(&b, &j, &result).unwrap();
        store.persist(done.clone()).unwrap();
        assert!(store.attempt(id("actor"), done.clone()).unwrap());
        store.check_send_deadline(&done).unwrap();
    }

    struct JumpClock {
        now: AtomicU64,
        jump: AtomicU64,
    }
    impl Clock for JumpClock {
        fn now(&self) -> u64 {
            let jump = self.jump.swap(0, Ordering::SeqCst);
            if jump == 0 {
                self.now.load(Ordering::SeqCst)
            } else {
                self.now.swap(jump, Ordering::SeqCst)
            }
        }
    }

    #[test]
    fn expiry_between_initial_sample_and_commit_denies_new_publication() {
        for persist_first in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let clock = Arc::new(JumpClock {
                now: AtomicU64::new(100),
                jump: AtomicU64::new(0),
            });
            let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock.clone()).unwrap();
            let b = binding();
            starting(&store, &b);
            let opened = completion(&b);
            store
                .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
                .unwrap();
            assert!(store.attempt(id("actor"), opened.clone()).unwrap());
            store
                .acknowledge_session(
                    &b,
                    &receipt(
                        &opened,
                        w::MutationReply::Complete(w::Ack { accepted: true }),
                    ),
                )
                .unwrap();
            let mut j = job();
            j.request.job_id = JobId::new("write").unwrap();
            j.request.request_id = id("write-job");
            j.request.operation = w::Operation::TerminalWrite {
                session_id: b.session_id.clone(),
                write_id: id("write"),
                data: w::Data::Utf8("abc".into()),
            };
            admit_job(&store, &j, "claim-write");
            assert_eq!(
                store
                    .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                    .unwrap(),
                AttemptDecision::Fresh
            );
            let result = w::OperationResult::TerminalWritten {
                session_id: b.session_id.clone(),
                write_id: id("write"),
                bytes: 3,
            };
            store.operation_finish(&b, &j, &result).unwrap();
            let done = request(
                "write-complete",
                w::Mutation::Complete(w::Completion {
                    job_id: j.request.job_id.clone(),
                    lease: j.lease.clone(),
                    timestamp: 100,
                    body: w::CompletionBody::Succeeded(result),
                }),
            );
            if persist_first {
                store.persist(done.clone()).unwrap();
            }
            clock.jump.store(170, Ordering::SeqCst);
            if persist_first {
                assert!(store.attempt(id("actor"), done.clone()).is_err());
                assert!(!store
                    .tx(|tx| sql(tx.query_row(
                        "SELECT attempted FROM outbox WHERE id=?1",
                        [done.request_id.as_str()],
                        |r| r.get::<_, bool>(0),
                    )))
                    .unwrap());
            } else {
                assert!(store.persist(done.clone()).is_err());
                assert!(store
                    .tx(|tx| SqliteStoreV2::original(tx, &done.request_id))
                    .unwrap()
                    .is_none());
            }
        }
    }

    #[test]
    fn concurrent_attempts_never_issue_two_fresh_permits() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        let b = binding();
        starting(&store, &b);
        let opened = completion(&b);
        store
            .tx(|tx| store.transfer_session(tx, &b, 170, &opened))
            .unwrap();
        assert!(store.attempt(id("actor"), opened.clone()).unwrap());
        store
            .acknowledge_session(
                &b,
                &receipt(
                    &opened,
                    w::MutationReply::Complete(w::Ack { accepted: true }),
                ),
            )
            .unwrap();
        let mut j = job();
        j.request.job_id = JobId::new("write").unwrap();
        j.request.request_id = id("write-job");
        j.request.operation = w::Operation::TerminalWrite {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            data: w::Data::Utf8("abc".into()),
        };
        admit_job(&store, &j, "claim-write");
        let (one, two) = std::thread::scope(|threads| {
            let first =
                threads.spawn(|| store.tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170)));
            let second =
                threads.spawn(|| store.tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170)));
            (
                first.join().unwrap().unwrap(),
                second.join().unwrap().unwrap(),
            )
        });
        assert!(
            (one == AttemptDecision::Fresh && two == AttemptDecision::Unknown)
                || (one == AttemptDecision::Unknown && two == AttemptDecision::Fresh)
        );
        assert_eq!(
            store
                .session_recovery_tx(|tx| store.exact_session(tx, &b))
                .unwrap()
                .state,
            SessionState::Unknown
        );
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert!(!reopened.claim_allowed(id("actor"), agent()).unwrap());
    }

    struct TestReviewer {
        stale: bool,
        deny: bool,
    }

    impl LocalSessionReviewer for TestReviewer {
        fn approve(&self, snapshot: &SessionReviewSnapshot) -> Result<SessionReviewApproval> {
            let mut snapshot = snapshot.clone();
            if self.stale {
                snapshot.current_store_boot -= 1;
            }
            Ok(SessionReviewApproval {
                snapshot,
                operator: id("local-operator"),
                review_id: id("review-one"),
                valid_until: 150,
            })
        }

        fn recheck(&self, _: &SessionReviewApproval) -> Result<()> {
            if self.deny {
                Err(E::Forbidden.into())
            } else {
                Ok(())
            }
        }
    }

    fn reviewed_fixture(store: &SqliteStoreV2, b: &SessionBinding, ack: bool) {
        starting(store, b);
        let c = completion(b);
        store
            .tx(|tx| store.transfer_session(tx, b, 170, &c))
            .unwrap();
        assert!(store.attempt(id("actor"), c.clone()).unwrap());
        if ack {
            store
                .acknowledge_session(
                    b,
                    &receipt(&c, w::MutationReply::Complete(w::Ack { accepted: true })),
                )
                .unwrap();
        }
    }

    fn quarantine_and_stop(store: &SqliteStoreV2, b: &SessionBinding) {
        store
            .session_transition(b, SessionState::Unknown, 7, false)
            .unwrap();
        store
            .session_transition(b, SessionState::Stopping, 5, false)
            .unwrap();
        store
            .session_stop(&SessionStopEvidence {
                binding: b.clone(),
                sealed_empty: true,
                root_reaped: true,
                cleanup_observed: true,
            })
            .unwrap();
    }

    #[test]
    fn reviewed_release_is_exact_atomic_and_durable_after_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let b = binding();
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        reviewed_fixture(&store, &b, true);
        drop(store);
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        let reviewer = TestReviewer {
            stale: false,
            deny: false,
        };
        assert!(store.reconcile_reviewed_session(&b, &reviewer).is_err());
        quarantine_and_stop(&store, &b);
        let mut wrong = b.clone();
        wrong.scope.generation = id("wrong");
        assert!(store.reconcile_reviewed_session(&wrong, &reviewer).is_err());
        let mut wrong = b.clone();
        wrong.actor = id("wrong");
        assert!(store.reconcile_reviewed_session(&wrong, &reviewer).is_err());
        for reviewer in [
            TestReviewer {
                stale: true,
                deny: false,
            },
            TestReviewer {
                stale: false,
                deny: true,
            },
        ] {
            assert!(store.reconcile_reviewed_session(&b, &reviewer).is_err());
            assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        }
        std::thread::scope(|scope| {
            let first = scope.spawn(|| store.reconcile_reviewed_session(&b, &reviewer));
            let second = scope.spawn(|| store.reconcile_reviewed_session(&b, &reviewer));
            assert_ne!(
                first.join().unwrap().is_ok(),
                second.join().unwrap().is_ok()
            );
        });
        assert!(store.reconcile_reviewed_session(&b, &reviewer).is_err());
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        drop(store);
        let reopened = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert!(reopened.claim_allowed(id("actor"), agent()).unwrap());
        assert_eq!(
            reopened
                .tx(|tx| reopened.exact_session(tx, &b))
                .unwrap()
                .state,
            SessionState::StoppedVerified
        );
        let audits: i64 = reopened
            .tx(|tx| sql(tx.query_row("SELECT count(*) FROM session_reviews", [], |r| r.get(0))))
            .unwrap();
        assert_eq!(audits, 1);
        let mut next = binding();
        next.opening.request.job_id = JobId::new("opening-two").unwrap();
        next.opening.request.request_id = id("open-request-two");
        next.opening.lease.lease_id = LeaseId::new("lease-two").unwrap();
        next.opening.lease.fencing_token = 8;
        next.scope.job_id = next.opening.request.job_id.clone();
        next.scope.lease_id = next.opening.lease.lease_id.clone();
        next.scope.fencing_token = 8;
        next.scope.generation = id("generation-two");
        next.session_id = id("session-two");
        admit_job(&reopened, &next.opening, "claim-two");
        reopened
            .tx(|tx| reopened.reserve_session(tx, &next, 170))
            .unwrap();
    }

    #[test]
    fn reviewed_release_refuses_unacknowledged_open_and_unknown_write() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let reviewer = TestReviewer {
            stale: false,
            deny: false,
        };
        let b = binding();
        let store =
            SqliteStoreV2::open(tmp.path().join("pending"), agent(), clock.clone()).unwrap();
        reviewed_fixture(&store, &b, false);
        quarantine_and_stop(&store, &b);
        assert!(store.reconcile_reviewed_session(&b, &reviewer).is_err());
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        // Only the exact authenticated historical ACK can settle this outbox.
        let c = completion(&b);
        store
            .ack(receipt(
                &c,
                w::MutationReply::Complete(w::Ack { accepted: true }),
            ))
            .unwrap();
        store.reconcile_reviewed_session(&b, &reviewer).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());

        let store = SqliteStoreV2::open(tmp.path().join("unknown"), agent(), clock).unwrap();
        reviewed_fixture(&store, &b, true);
        let mut j = job();
        j.request.job_id = JobId::new("unknown-write").unwrap();
        j.request.request_id = id("unknown-write");
        j.request.operation = w::Operation::TerminalWrite {
            session_id: b.session_id.clone(),
            write_id: id("unknown"),
            data: w::Data::Utf8("abc".into()),
        };
        admit_job(&store, &j, "claim-unknown");
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                .unwrap(),
            AttemptDecision::Fresh
        );
        quarantine_and_stop(&store, &b);
        assert!(store.reconcile_reviewed_session(&b, &reviewer).is_err());
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn reviewed_release_checks_exact_settled_followup_and_preserves_journal() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let b = binding();
        let store = SqliteStoreV2::open(tmp.path().join("db"), agent(), clock).unwrap();
        reviewed_fixture(&store, &b, true);
        let mut j = job();
        j.request.job_id = JobId::new("known-write").unwrap();
        j.request.request_id = id("known-write");
        j.request.operation = w::Operation::TerminalWrite {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            data: w::Data::Utf8("abc".into()),
        };
        admit_job(&store, &j, "claim-known");
        assert_eq!(
            store
                .tx(|tx| store.operation_start(tx, &b, &b.actor, &j, 170))
                .unwrap(),
            AttemptDecision::Fresh
        );
        let written = w::OperationResult::TerminalWritten {
            session_id: b.session_id.clone(),
            write_id: id("write"),
            bytes: 3,
        };
        store.operation_finish(&b, &j, &written).unwrap();
        let done = request(
            "known-complete",
            w::Mutation::Complete(w::Completion {
                job_id: j.request.job_id.clone(),
                lease: j.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::Succeeded(written),
            }),
        );
        store.persist(done.clone()).unwrap();
        assert!(store.attempt(id("actor"), done.clone()).unwrap());
        quarantine_and_stop(&store, &b);
        let reviewer = TestReviewer {
            stale: false,
            deny: false,
        };
        assert!(store.reconcile_reviewed_session(&b, &reviewer).is_err());
        store
            .ack(receipt(
                &done,
                w::MutationReply::Complete(w::Ack { accepted: true }),
            ))
            .unwrap();
        store.reconcile_reviewed_session(&b, &reviewer).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let retained: i64 = store
            .tx(|tx| {
                sql(tx.query_row(
                    "SELECT count(*) FROM session_ops WHERE outcome IS NOT NULL",
                    [],
                    |r| r.get(0),
                ))
            })
            .unwrap();
        assert_eq!(retained, 1);
        assert!(!store.attempt(id("actor"), done).unwrap());
    }
}
