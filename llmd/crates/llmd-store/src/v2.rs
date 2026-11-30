//! Durable v2 intent and outbox. Single trusted scheduler; no effect executor.
use super::sql;
mod session;
use llmd_agent::v2::{DurableStoreV2, IntentDecisionV2, RecoveryRecordV2};
use llmd_agent::{BoxFuture, Clock};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, JobId, RequestId, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
pub use session::{LocalSessionReviewer, SessionReviewApproval, SessionReviewSnapshot};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use w::Wire;

type Request = w::DeviceRequest<w::Mutation>;
const MAX_ROWS: i64 = 65_536;
const MAX_JOBS: i64 = 8192;
const DB_LIMIT_BYTES: i64 = 512 * 1024 * 1024;
const CLEANUP_RESERVE_BYTES: i64 = 16 * 1024 * 1024;

/// Retained rows include acknowledged and quarantined entries; never evict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacity {
    pub outbox_used: i64,
    pub outbox_limit: i64,
    pub jobs_used: i64,
    pub jobs_limit: i64,
}

pub struct SqliteStoreV2 {
    conn: Mutex<Connection>,
    agent: AgentId,
    clock: Arc<dyn Clock>,
    boot: i64,
    // Keep the exclusive inode lock until after the SQLite connection drops.
    _instance_lock: File,
}

struct Job {
    actor: RequestId,
    intent: w::LeasedJob,
    scope: Option<w::ScopeIdentity>,
    stopped: bool,
    terminal: bool,
    recovered: bool,
    lease: w::Lease,
}

fn read<T: Wire>(data: &[u8]) -> Result<T> {
    w::decode(data).map_err(|_| E::Unavailable.into())
}

/// Budget the actual normal reply and full receipt with a maximal lookup ID.
pub fn receipt_budget(
    original: &Request,
    reply: &w::DeviceResponse<w::MutationReply>,
) -> Result<()> {
    let receipt = w::Receipt {
        original: original.clone(),
        reply: reply.clone(),
    };
    receipt.validate()?;
    w::encode(reply)?;
    w::encode(&w::DeviceResponse {
        protocol_version: w::VERSION,
        request_id: RequestId::new("x".repeat(64))?,
        agent_id: original.agent_id.clone(),
        payload: w::ReceiptLookup::Found(Box::new(receipt)),
    })?;
    Ok(())
}

fn preflight(r: &Request) -> Result<()> {
    w::encode(r)?;
    let payload = match &r.payload {
        w::Mutation::Events(_) => w::MutationReply::Events(w::Ack { accepted: true }),
        w::Mutation::Complete(_) => w::MutationReply::Complete(w::Ack { accepted: true }),
        w::Mutation::Renew(v) => w::MutationReply::Renew(w::RenewGrant {
            job_id: v.job_id.clone(),
            old_lease: v.old_lease.clone(),
            approved_expires_at: v.requested_expires_at,
        }),
        w::Mutation::Reconcile(v) => w::MutationReply::Reconcile(w::ReconcileAck {
            job_id: v.job_id.clone(),
            historical_lease: v.historical_lease.clone(),
            reconciliation_id: v.reconciliation_id.clone(),
            accepted: true,
        }),
        w::Mutation::Heartbeat(_) => w::MutationReply::Heartbeat(w::HeartbeatAck {
            server_time: w::MAX_SAFE,
            cancel_jobs: vec![JobId::new("x".repeat(64))?],
        }),
        // Claim's unknown reply cannot be predicted locally. Server admission
        // must enforce full receipt budget before making the lease visible.
        w::Mutation::Claim(_) => w::MutationReply::Claim(w::Claimed { jobs: vec![] }),
    };
    receipt_budget(
        r,
        &w::DeviceResponse {
            protocol_version: w::VERSION,
            agent_id: r.agent_id.clone(),
            request_id: r.request_id.clone(),
            payload,
        },
    )
}

/// Preflight a bounded UTF-8 prefix before assigning the immutable outbox ID.
/// The caller creates a fresh event and stream sequence for each remainder.
pub fn fit_output_prefix(request: &Request, text: &str) -> Result<usize> {
    let mut boundaries = vec![0];
    for (i, c) in text.char_indices() {
        let end = i + c.len_utf8();
        if end > llmd_protocol::MAX_OUTPUT_BYTES {
            break;
        }
        boundaries.push(end);
    }
    let mut candidate = request.clone();
    let mut low = 0;
    let mut high = boundaries.len() - 1;
    loop {
        let mid = low + (high - low).div_ceil(2);
        let w::Mutation::Events(event) = &mut candidate.payload else {
            return Err(E::InvalidRequest.into());
        };
        let w::EventBody::Output(chunk) = &mut event.body else {
            return Err(E::InvalidRequest.into());
        };
        chunk.text = text[..boundaries[mid]].to_owned();
        match preflight(&candidate) {
            Ok(()) => low = mid,
            Err(e) if e.code == E::QuotaExceeded && mid > 0 => high = mid - 1,
            Err(e) => return Err(e),
        }
        if low == high {
            if !text.is_empty() && low == 0 {
                return Err(E::QuotaExceeded.into());
            }
            return Ok(boundaries[low]);
        }
    }
}

impl SqliteStoreV2 {
    /// Observational snapshot, not a reservation or server capacity guarantee.
    pub fn capacity(&self) -> Result<Capacity> {
        self.tx(Self::capacity_in)
    }

    fn capacity_in(tx: &Transaction<'_>) -> Result<Capacity> {
        Ok(Capacity {
            outbox_used: sql(tx.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0)))?,
            outbox_limit: MAX_ROWS,
            jobs_used: sql(tx.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0)))?,
            jobs_limit: MAX_JOBS,
        })
    }

    // Logical page reserve, not physical filesystem preallocation.
    fn admission_space(tx: &Transaction<'_>) -> Result<bool> {
        let page: i64 = sql(tx.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
        let pages: i64 = sql(tx.query_row("PRAGMA page_count", [], |r| r.get(0)))?;
        let limit: i64 = sql(tx.query_row("PRAGMA max_page_count", [], |r| r.get(0)))?;
        Ok(limit.saturating_sub(pages).saturating_mul(page) >= CLEANUP_RESERVE_BYTES)
    }

    /// Dedicated v2 database; no implicit migration of v1 active intents.
    pub fn open(path: impl AsRef<Path>, agent: AgentId, clock: Arc<dyn Clock>) -> Result<Self> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path == Path::new(":memory:") {
            return Err(E::InvalidRequest.into());
        }
        // Trusted bootstrap supplies a private, stable local path. Lock the DB
        // inode, not a replaceable sidecar. SQLite's own POSIX locks are separate
        // from the Linux flock used by File::try_lock.
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(E::Forbidden.into());
        }
        let instance_lock = options.open(path).map_err(|_| E::Unavailable)?;
        let metadata = instance_lock.metadata().map_err(|_| E::Unavailable)?;
        if !metadata.is_file() {
            return Err(E::Forbidden.into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err(E::Forbidden.into());
            }
        }
        instance_lock.try_lock().map_err(|_| E::Conflict)?;
        let mut conn = sql(Connection::open(path))?;
        // Reject old schema before any schema/pragma writes. In v2 a historical
        // claim could already have been acknowledged without a reservation.
        let version: i64 = sql(conn.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        let app: i64 = sql(conn.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
        if !matches!((version, app), (0, 0) | (3..=7, 1279874610)) {
            return Err(E::Unavailable.into());
        }
        sql(conn.busy_timeout(Duration::from_millis(250)))?;
        let mode: String = sql(conn.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0)))?;
        if mode != "delete" {
            return Err(E::Unavailable.into());
        }
        sql(conn.execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;",
        ))?;
        let page: i64 = sql(conn.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
        if !(512..=65536).contains(&page) {
            return Err(E::Unavailable.into());
        }
        let cap = DB_LIMIT_BYTES / page;
        let actual: i64 =
            sql(conn.query_row(&format!("PRAGMA max_page_count={cap}"), [], |r| r.get(0)))?;
        if actual != cap {
            return Err(E::QuotaExceeded.into());
        }
        let check: String = sql(conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0)))?;
        if check != "ok" {
            return Err(E::Unavailable.into());
        }
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let version: i64 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        let app: i64 = sql(tx.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
        if version == 0 && app == 0 {
            let n: i64 = sql(tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0)))?;
            if n != 0 {
                return Err(E::Unavailable.into());
            }
            sql(tx.execute_batch("
                CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    agent TEXT NOT NULL, actor TEXT, boot INTEGER NOT NULL CHECK(boot>=0),
                    last_now INTEGER NOT NULL CHECK(last_now>=0));
                CREATE TABLE jobs(id TEXT PRIMARY KEY, actor TEXT NOT NULL,
                    intent BLOB NOT NULL, scope BLOB, stopped INTEGER NOT NULL DEFAULT 0,
                    terminal INTEGER NOT NULL DEFAULT 0, recovered INTEGER NOT NULL DEFAULT 0, lease BLOB NOT NULL);
                CREATE UNIQUE INDEX one_active ON jobs((1)) WHERE terminal=0;
                CREATE TABLE outbox(ord INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL,
                    job TEXT REFERENCES jobs(id), request BLOB NOT NULL,
                    actor TEXT NOT NULL, boot INTEGER NOT NULL,
                    receipt BLOB, attempted INTEGER NOT NULL DEFAULT 0, quarantined INTEGER NOT NULL DEFAULT 0, seq INTEGER, stream INTEGER, stream_seq INTEGER);
                CREATE UNIQUE INDEX event_seq ON outbox(job,seq) WHERE seq IS NOT NULL;
                CREATE INDEX pending ON outbox(ord) WHERE receipt IS NULL;
                CREATE TABLE claims(id TEXT PRIMARY KEY REFERENCES outbox(id),
                    actor TEXT NOT NULL, boot INTEGER NOT NULL,
                    leased BLOB NOT NULL, expires INTEGER NOT NULL,
                    status INTEGER NOT NULL CHECK(status IN (0,1,2)));
                CREATE UNIQUE INDEX one_live_claim ON claims((1)) WHERE status=0;
                PRAGMA application_id=1279874610; PRAGMA user_version=3;"))?;
            sql(tx.execute(
                "INSERT INTO identity VALUES(1,?1,NULL,0,0)",
                [agent.as_str()],
            ))?;
        } else if !matches!(version, 3..=7) || app != 1279874610 {
            return Err(E::Unavailable.into());
        }
        session::initialize(&tx)?;
        let version: i64 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if version == 5 {
            sql(tx.execute_batch(
                "ALTER TABLE outbox ADD COLUMN heartbeat_used INTEGER NOT NULL DEFAULT 0
                    CHECK(heartbeat_used IN (0,1));
                 UPDATE outbox SET heartbeat_used=1;
                 PRAGMA user_version=6;",
            ))?;
        }
        session::migrate_lifetime(&tx)?;
        sql(tx.prepare("SELECT heartbeat_used FROM outbox"))?;
        let bound: String = sql(tx.query_row("SELECT agent FROM identity", [], |r| r.get(0)))?;
        if bound != agent.as_str() {
            return Err(E::Forbidden.into());
        }
        let previous_boot: i64 = sql(tx.query_row(
            "SELECT boot FROM identity WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        let boot = previous_boot.checked_add(1).ok_or(E::QuotaExceeded)?;
        sql(tx.execute("UPDATE identity SET boot=?1 WHERE singleton=1", [boot]))?;
        // No live reservation survives dropping this exclusive owner, even
        // if the lease is not expired. Keep evidence and block new claims.
        sql(tx.execute("UPDATE claims SET status=1 WHERE status=0", []))?;
        sql(tx.execute(
            "UPDATE sessions SET state=7,quarantined=1 WHERE state<>6",
            [],
        ))?;
        // A crash after stop proof but before finishing an attempted operation
        // is still ambiguous (including a close whose result was not committed).
        sql(tx.execute(
            "UPDATE sessions SET quarantined=1 WHERE state=6 AND EXISTS(
                SELECT 1 FROM session_ops WHERE session=sessions.id AND outcome IS NULL)",
            [],
        ))?;
        // A real reopen invalidates all unresolved local execution authority.
        sql(tx.execute(
            "UPDATE jobs SET recovered=1 WHERE terminal=0 OR id IN
            (SELECT job FROM outbox WHERE job IS NOT NULL AND receipt IS NULL AND quarantined=0)",
            [],
        ))?;
        sql(tx.commit())?;
        Ok(Self {
            conn: Mutex::new(conn),
            agent,
            clock,
            boot,
            _instance_lock: instance_lock,
        })
    }

    /// Exact positive receipt retained for the scheduler (including a claim).
    pub fn receipt_by_id(&self, id: &RequestId) -> Result<Option<w::Receipt>> {
        self.tx(|tx| {
            let raw: Option<Option<Vec<u8>>> = sql(tx
                .query_row(
                    "SELECT receipt FROM outbox WHERE id=?1",
                    [id.as_str()],
                    |r| r.get(0),
                )
                .optional())?;
            let Some(raw) = raw.flatten() else {
                return Ok(None);
            };
            let receipt: w::Receipt = read(&raw)?;
            let original = Self::original(tx, id)?.ok_or(E::Unavailable)?;
            receipt.validate_original(&original)?;
            Ok(Some(receipt))
        })
    }

    /// One-use evidence for the trusted direct response feed, not freshness.
    /// Caller must independently validate the original dual-clock observation.
    pub fn consume_direct_heartbeat(&self, actor: &RequestId, receipt: &w::Receipt) -> Result<()> {
        receipt.validate()?;
        if receipt.original.agent_id != self.agent
            || !matches!(&receipt.original.payload, w::Mutation::Heartbeat(h) if h.accepting)
            || !matches!(&receipt.reply.payload, w::MutationReply::Heartbeat(h) if h.cancel_jobs.is_empty())
        {
            return Err(E::Forbidden.into());
        }
        self.tx_checked(
            |tx| {
                if Self::bound_actor(tx)?.as_ref() != Some(actor) {
                    return Err(E::Forbidden.into());
                }
                let id = &receipt.original.request_id;
                let original = Self::original(tx, id)?.ok_or(E::Conflict)?;
                receipt.validate_original(&original)?;
                let prior: Option<Option<Vec<u8>>> = sql(tx
                    .query_row(
                        "SELECT receipt FROM outbox WHERE id=?1 AND actor=?2 AND boot=?3
                         AND attempted=1 AND quarantined=0 AND heartbeat_used=0",
                        params![id.as_str(), actor.as_str(), self.boot],
                        |r| r.get(0),
                    )
                    .optional())?;
                if prior
                    .flatten()
                    .as_deref()
                    .map(read::<w::Receipt>)
                    .transpose()?
                    .as_ref()
                    != Some(receipt)
                {
                    return Err(E::Conflict.into());
                }
                receipt.original.validate_at(Self::now(tx)?)?;
                let changed = sql(tx.execute(
                    "UPDATE outbox SET heartbeat_used=1 WHERE id=?1 AND heartbeat_used=0",
                    [id.as_str()],
                ))?;
                if changed != 1 {
                    return Err(E::Conflict.into());
                }
                Ok(())
            },
            |_, _, now| receipt.original.validate_at(now),
        )
    }

    /// Delivery lease, not authorization to extend the original execution.
    pub fn delivery_lease(&self, id: &JobId) -> Result<w::Lease> {
        self.tx(|tx| Ok(self.job(tx, id)?.lease))
    }

    fn observe_time(tx: &Transaction<'_>, boot: i64, now: u64) -> Result<bool> {
        let (stored_boot, last): (i64, u64) = sql(tx.query_row(
            "SELECT boot,last_now FROM identity WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        if stored_boot != boot {
            return Err(E::Forbidden.into());
        }
        let valid = now <= w::MAX_SAFE && now >= last;
        if valid {
            sql(tx.execute("UPDATE identity SET last_now=?1 WHERE singleton=1", [now]))?;
            sql(tx.execute(
                "UPDATE claims SET status=1 WHERE status=0 AND expires<=?1",
                [now],
            ))?;
            sql(tx.execute("UPDATE sessions SET state=7,quarantined=1 WHERE state IN (0,1,2,3,4) AND expires<=?1", [now]))?;
        } else {
            sql(tx.execute("UPDATE claims SET status=1 WHERE status=0", []))?;
            sql(tx.execute(
                "UPDATE sessions SET state=7,quarantined=1 WHERE state<>6",
                [],
            ))?;
        }
        Ok(valid)
    }

    fn tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        self.tx_checked(f, |_, _, _| Ok(()))
    }

    // Sample trusted wall time again after writes, under the same exclusive
    // transaction. A rejected mutation rolls back, but clock uncertainty and
    // expiry observations are recorded separately and cannot resurrect scope.
    fn tx_checked<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T>,
        check: impl FnOnce(&Transaction<'_>, &T, u64) -> Result<()>,
    ) -> Result<T> {
        let mut conn = self.conn.lock().map_err(|_| E::Unavailable)?;
        let now = self.clock.now();
        let observed = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let valid = Self::observe_time(&observed, self.boot, now)?;
        sql(observed.commit())?;
        if !valid {
            return Err(E::Expired.into());
        }
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let value = f(&tx);
        let final_now = self.clock.now();
        let result = if Self::observe_time(&tx, self.boot, final_now)? {
            value.and_then(|value| {
                check(&tx, &value, final_now)?;
                Ok(value)
            })
        } else {
            Err(E::Expired.into())
        };
        match result {
            Ok(value) => {
                sql(tx.commit())?;
                Ok(value)
            }
            Err(error) => {
                drop(tx);
                let observed = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
                Self::observe_time(&observed, self.boot, final_now)?;
                sql(observed.commit())?;
                Err(error)
            }
        }
    }

    fn job(&self, tx: &Transaction<'_>, id: &JobId) -> Result<Job> {
        let (actor, intent, scope, stopped, terminal, recovered, lease) = sql(tx
            .query_row(
                "SELECT actor,intent,scope,stopped,terminal,recovered,lease FROM jobs WHERE id=?1",
                [id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, bool>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                    ))
                },
            )
            .optional())?
        .ok_or(E::Conflict)?;
        let intent: w::LeasedJob = read(&intent)?;
        let lease: w::Lease = read(&lease)?;
        let scope: Option<w::ScopeIdentity> = scope.as_deref().map(read).transpose()?;
        if intent.request.job_id != *id
            || intent.request.agent_id != self.agent
            || lease.lease_id != intent.lease.lease_id
            || lease.fencing_token != intent.lease.fencing_token
            || lease.expires_at < intent.lease.expires_at
            || lease.expires_at > intent.request.deadline
        {
            return Err(E::Unavailable.into());
        }
        if let Some(s) = &scope {
            s.validate_job(&intent)?;
        }
        Ok(Job {
            actor: RequestId::new(actor)?,
            intent,
            scope,
            stopped,
            terminal,
            recovered,
            lease,
        })
    }

    fn now(tx: &Transaction<'_>) -> Result<u64> {
        sql(
            tx.query_row("SELECT last_now FROM identity WHERE singleton=1", [], |r| {
                r.get(0)
            }),
        )
    }

    fn bound_actor(tx: &Transaction<'_>) -> Result<Option<RequestId>> {
        let raw: Option<String> = sql(tx.query_row(
            "SELECT actor FROM identity WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        raw.map(RequestId::new).transpose()
    }

    fn jobs_clear(tx: &Transaction<'_>) -> Result<bool> {
        let n: i64 = sql(tx.query_row(
            "SELECT count(*) FROM jobs WHERE terminal=0 OR (scope IS NOT NULL AND stopped=0)",
            [],
            |r| r.get(0),
        ))?;
        Ok(n == 0)
    }

    fn pending_clear(tx: &Transaction<'_>) -> Result<bool> {
        let n: i64 = sql(tx.query_row(
            "SELECT count(*) FROM outbox WHERE receipt IS NULL AND quarantined=0",
            [],
            |r| r.get(0),
        ))?;
        Ok(n == 0)
    }

    fn claims_clear(tx: &Transaction<'_>) -> Result<bool> {
        let n: i64 = sql(
            tx.query_row("SELECT count(*) FROM claims WHERE status<>2", [], |r| {
                r.get(0)
            }),
        )?;
        Ok(n == 0)
    }

    fn ready(tx: &Transaction<'_>) -> Result<bool> {
        Ok(Self::jobs_clear(tx)?
            && Self::pending_clear(tx)?
            && Self::claims_clear(tx)?
            && session::barrier(tx)?)
    }

    fn claim_allowed(&self, actor: RequestId, agent: AgentId) -> Result<bool> {
        if agent != self.agent {
            return Err(E::Forbidden.into());
        }
        self.tx(|tx| {
            if let Some(bound) = Self::bound_actor(tx)? {
                if bound != actor {
                    return Err(E::Forbidden.into());
                }
            } else {
                if !Self::ready(tx)? {
                    return Ok(false);
                }
                sql(tx.execute(
                    "UPDATE identity SET actor=?1 WHERE singleton=1 AND actor IS NULL",
                    [actor.as_str()],
                ))?;
            }
            let cap = Self::capacity_in(tx)?;
            // Reserve claim, completion and one reconciliation slot. This is
            // local only; the server's independent receipt budget can be lower.
            Ok(Self::ready(tx)?
                && cap.jobs_used < cap.jobs_limit
                && cap.outbox_used <= cap.outbox_limit - 3
                && Self::admission_space(tx)?)
        })
    }

    fn live_reservation(
        &self,
        tx: &Transaction<'_>,
        actor: &RequestId,
        job: &w::LeasedJob,
    ) -> Result<Option<RequestId>> {
        if job.request.agent_id != self.agent || Self::bound_actor(tx)?.as_ref() != Some(actor) {
            return Err(E::Forbidden.into());
        }
        if !Self::jobs_clear(tx)?
            || !Self::pending_clear(tx)?
            || !session::admit(tx, &job.request.operation)?
        {
            return Ok(None);
        }
        let total: i64 = sql(tx.query_row(
            "SELECT count(*) FROM claims WHERE status<>2",
            [],
            |r| r.get(0),
        ))?;
        if total != 1 {
            return Ok(None);
        }
        let row: Option<(String, Vec<u8>)> = sql(tx
            .query_row(
                "SELECT id,leased FROM claims WHERE status=0 AND actor=?1 AND boot=?2",
                params![actor.as_str(), self.boot],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional())?;
        let Some((id, raw)) = row else {
            return Ok(None);
        };
        if read::<w::LeasedJob>(&raw)? != *job {
            return Ok(None);
        }
        let now = Self::now(tx)?;
        job.request.validate_at(now)?;
        job.lease.validate_at(now)?;
        Ok(Some(RequestId::new(id)?))
    }

    /// Unconsumed historical claims remain durable and visible; no release API.
    pub fn orphan_claims(&self) -> Result<Vec<RecoveryRecordV2>> {
        self.tx(Self::orphan_records)
    }

    fn orphan_records(tx: &Transaction<'_>) -> Result<Vec<RecoveryRecordV2>> {
        let mut stmt =
            sql(tx.prepare("SELECT actor,leased FROM claims WHERE status=1 ORDER BY id"))?;
        let mut rows = sql(stmt.query([]))?;
        let mut records = Vec::new();
        while let Some(row) = sql(rows.next())? {
            let actor = RequestId::new(sql(row.get::<_, String>(0))?)?;
            let bytes: Vec<u8> = sql(row.get(1))?;
            records.push(RecoveryRecordV2 {
                actor,
                job: read(&bytes)?,
                scope: None,
            });
        }
        Ok(records)
    }

    /// Called only by trusted orchestration after independent provider proof.
    /// A receipt is never stop proof. An unscoped unresolved intent remains blocked.
    pub fn record_verified_stop(
        &self,
        scope: &w::ScopeIdentity,
        proof: w::StopState,
    ) -> Result<()> {
        if proof != w::StopState::StoppedVerified {
            return Err(E::UnknownOutcome.into());
        }
        self.tx(|tx| {
            let job = self.job(tx, &scope.job_id)?;
            if job.scope.as_ref() != Some(scope) || session::scope_used(tx, scope)? {
                return Err(E::Conflict.into());
            }
            sql(tx.execute(
                "UPDATE jobs SET stopped=1 WHERE id=?1",
                [scope.job_id.as_str()],
            ))?;
            Ok(())
        })
    }

    fn intent(&self, actor: RequestId, job: w::LeasedJob) -> Result<IntentDecisionV2> {
        job.validate()?;
        if job.request.agent_id != self.agent {
            return Err(E::Forbidden.into());
        }
        self.tx_checked(
            |tx| {
                let exists: bool = sql(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM jobs WHERE id=?1)",
                    [job.request.job_id.as_str()],
                    |r| r.get(0),
                ))?;
                if exists {
                    let old = self.job(tx, &job.request.job_id)?;
                    return Ok(if old.actor == actor && old.intent == job && old.terminal {
                        IntentDecisionV2::Replay
                    } else {
                        IntentDecisionV2::Unknown
                    });
                }
                let reservation = self
                    .live_reservation(tx, &actor, &job)?
                    .ok_or(E::Conflict)?;
                let count: i64 = sql(tx.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0)))?;
                if count >= MAX_JOBS {
                    return Err(E::QuotaExceeded.into());
                }
                sql(tx.execute(
                    "INSERT INTO jobs(id,actor,intent,lease) VALUES(?1,?2,?3,?4)",
                    params![
                        job.request.job_id.as_str(),
                        actor.as_str(),
                        w::encode(&job)?,
                        w::encode(&job.lease)?
                    ],
                ))?;
                let changed = sql(tx.execute(
                    "UPDATE claims SET status=2 WHERE id=?1 AND status=0 AND boot=?2",
                    params![reservation.as_str(), self.boot],
                ))?;
                if changed != 1 {
                    return Err(E::Conflict.into());
                }
                Ok(IntentDecisionV2::Recorded)
            },
            |tx, decision, now| {
                if *decision == IntentDecisionV2::Recorded {
                    job.request.validate_at(now)?;
                    job.lease.validate_at(now)?;
                    if !session::admit(tx, &job.request.operation)? {
                        return Err(E::Conflict.into());
                    }
                }
                Ok(())
            },
        )
    }

    fn scope(&self, scope: w::ScopeIdentity) -> Result<()> {
        self.tx(|tx| {
            let job = self.job(tx, &scope.job_id)?;
            scope.validate_job(&job.intent)?;
            if session::followup_operation(&job.intent.request.operation)
                || session::scope_used(tx, &scope)?
            {
                return Err(E::Conflict.into());
            }
            if job.terminal || job.stopped || job.recovered {
                return Err(E::Conflict.into());
            }
            if let Some(old) = job.scope {
                return if old == scope {
                    Ok(())
                } else {
                    Err(E::Conflict.into())
                };
            }
            job.intent.lease.validate_at(Self::now(tx)?)?;
            sql(tx.execute(
                "UPDATE jobs SET scope=?1 WHERE id=?2",
                params![w::encode(&scope)?, scope.job_id.as_str()],
            ))?;
            Ok(())
        })
    }

    /// Read the next immutable pending entry. No separate path grants a send.
    pub fn next_delivery(&self, actor: &RequestId) -> Result<Option<Request>> {
        self.tx(|tx| {
            if Self::bound_actor(tx)?.as_ref() != Some(actor) {
                return Err(E::Forbidden.into());
            }
            Self::head(tx)
        })
    }

    /// Check trusted time again after the durable marker and before network IO.
    pub(crate) fn check_send_deadline(&self, request: &Request) -> Result<()> {
        self.tx_checked(
            |tx| {
                let (attempted, boot, acked, quarantined): (bool, i64, bool, bool) = sql(tx
                    .query_row(
                    "SELECT attempted,boot,receipt IS NOT NULL,quarantined FROM outbox WHERE id=?1",
                    [request.request_id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                ))?;
                if !attempted
                    || boot != self.boot
                    || acked
                    || quarantined
                    || Self::original(tx, &request.request_id)?.as_ref() != Some(request)
                {
                    return Err(E::Conflict.into());
                }
                Ok(())
            },
            |tx, _, now| self.check_publication(tx, request, now),
        )
    }

    fn check_publication(&self, tx: &Transaction<'_>, request: &Request, now: u64) -> Result<()> {
        request.validate_at(now)?;
        if let Some((id, lease)) = request.payload.scope() {
            let job = self.job(tx, id)?;
            if !matches!(&request.payload, w::Mutation::Reconcile(_)) {
                if job.recovered || lease != &job.lease {
                    return Err(E::Conflict.into());
                }
                job.intent.request.validate_at(now)?;
                job.intent.lease.validate_at(now)?;
                lease.validate_at(now)?;
            }
            if let w::Mutation::Complete(c) = &request.payload {
                session::check_publication(tx, &job, request, c, now)?;
            }
        } else if !Self::jobs_clear(tx)? || !Self::claims_clear(tx)? || !session::barrier(tx)? {
            return Err(E::Conflict.into());
        }
        Ok(())
    }

    fn head(tx: &Transaction<'_>) -> Result<Option<Request>> {
        let raw: Option<Vec<u8>> = sql(tx.query_row(
            "SELECT request FROM outbox WHERE receipt IS NULL AND quarantined=0 ORDER BY CASE WHEN seq=-1 THEN 0 ELSE 1 END,ord LIMIT 1",
            [], |r| r.get(0)).optional())?;
        raw.as_deref().map(read).transpose()
    }

    fn attempt(&self, actor: RequestId, request: Request) -> Result<bool> {
        if request.agent_id != self.agent {
            return Err(E::Forbidden.into());
        }
        self.tx_checked(|tx| {
            if Self::bound_actor(tx)?.as_ref() != Some(&actor) {
                return Err(E::Forbidden.into());
            }
            let old = Self::original(tx, &request.request_id)?.ok_or(E::Conflict)?;
            if old != request { return Err(E::Conflict.into()); }
            let (owner, boot, attempted, acked, quarantined): (String,i64,bool,bool,bool) =
                sql(tx.query_row("SELECT actor,boot,attempted,receipt IS NOT NULL,quarantined FROM outbox WHERE id=?1",
                    [request.request_id.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))))?;
            if owner != actor.as_str() { return Err(E::Forbidden.into()); }
            if boot != self.boot || attempted || acked || quarantined { return Ok(false); }
            if Self::head(tx)?.as_ref() != Some(&request) { return Err(E::Conflict.into()); }
            let now = Self::now(tx)?;
            request.validate_at(now)?;
            if let Some((id, lease)) = request.payload.scope() {
                let job = self.job(tx, id)?;
                if job.actor != actor { return Err(E::Forbidden.into()); }
                if !matches!(&request.payload, w::Mutation::Reconcile(_)) {
                    if job.recovered || lease != &job.lease { return Err(E::Conflict.into()); }
                    job.intent.lease.validate_at(now)?;
                    lease.validate_at(now)?;
                } else if job.scope.is_none() || !job.stopped {
                    return Err(E::UnknownOutcome.into());
                }
            } else if !Self::jobs_clear(tx)? || !Self::claims_clear(tx)? || !session::barrier(tx)? {
                return Err(E::Conflict.into());
            }
            self.check_publication(tx, &request, now)?;
            let changed = sql(tx.execute("UPDATE outbox SET attempted=1 WHERE id=?1 AND attempted=0 AND boot=?2 AND receipt IS NULL AND quarantined=0",
                params![request.request_id.as_str(), self.boot]))?;
            Ok(changed == 1)
        }, |tx, granted, now| {
            if *granted { self.check_publication(tx, &request, now)?; }
            Ok(())
        })
    }

    fn original(tx: &Transaction<'_>, id: &RequestId) -> Result<Option<Request>> {
        let raw: Option<Vec<u8>> = sql(tx
            .query_row(
                "SELECT request FROM outbox WHERE id=?1",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional())?;
        raw.as_deref().map(read).transpose()
    }

    fn persist(&self, request: Request) -> Result<()> {
        if request.agent_id != self.agent {
            return Err(E::Forbidden.into());
        }
        self.tx_checked(|tx| {
            if let Some(old) = Self::original(tx, &request.request_id)? {
                return if old == request { Ok(false) } else { Err(E::Conflict.into()) };
            }
            let actor = Self::bound_actor(tx)?.ok_or(E::Forbidden)?;
            request.validate_at(Self::now(tx)?)?;
            preflight(&request)?;
            if request.payload.scope().is_none() && !Self::ready(tx)? {
                return Err(E::Conflict.into());
            }
            let count: i64 = sql(tx.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0)))?;
            if count >= MAX_ROWS { return Err(E::QuotaExceeded.into()); }
            if !matches!(&request.payload, w::Mutation::Complete(_) | w::Mutation::Reconcile(_)) && !Self::admission_space(tx)? { return Err(E::QuotaExceeded.into()); }
            if matches!(&request.payload, w::Mutation::Claim(_)) {
                let cap = Self::capacity_in(tx)?;
                if cap.jobs_used >= cap.jobs_limit || count > MAX_ROWS - 3 { return Err(E::QuotaExceeded.into()); }
            }
            if matches!(&request.payload, w::Mutation::Heartbeat(_) | w::Mutation::Renew(_)) && count >= MAX_ROWS - 2 { return Err(E::QuotaExceeded.into()); }
            let mut seq = None;
            let mut stream = None;
            let mut stream_seq = None;
            if let Some((id, lease)) = request.payload.scope() {
                let job = self.job(tx, id)?;
                if (job.terminal || job.recovered) && !matches!(&request.payload, w::Mutation::Reconcile(_)) { return Err(E::Conflict.into()); }
                if job.actor != actor { return Err(E::Forbidden.into()); }
                let now = Self::now(tx)?;
                match &request.payload {
                    w::Mutation::Reconcile(_) => {
                        if lease != &job.intent.lease && lease != &job.lease {
                            return Err(E::Conflict.into());
                        }
                    }
                    _ => {
                        if lease != &job.lease { return Err(E::Conflict.into()); }
                        job.intent.lease.validate_at(now)?;
                        lease.validate_at(now)?;
                    }
                }
                match &request.payload {
                    w::Mutation::Events(event) => {
                        if count >= MAX_ROWS - 2 { return Err(E::QuotaExceeded.into()); }
                        let last: u64 = sql(tx.query_row("SELECT coalesce(max(seq),0) FROM outbox WHERE job=?1 AND seq>0",
                            [id.as_str()], |r| r.get(0)))?;
                        let mut last_stream = 0;
                        if let w::EventBody::Output(c) = &event.body {
                            let key = match c.stream { llmd_protocol::Stream::Stdout => 0, llmd_protocol::Stream::Stderr => 1 };
                            last_stream = sql(tx.query_row("SELECT coalesce(max(stream_seq),0) FROM outbox WHERE job=?1 AND stream=?2",
                                params![id.as_str(), key], |r| r.get(0)))?;
                            stream = Some(key);
                            stream_seq = Some(c.seq);
                        }
                        w::classify_event(event, None, last, last_stream)?;
                        seq = Some(event.seq);
                    }
                    w::Mutation::Complete(c) => {
                        let mut bound = job.intent.clone();
                        bound.lease = job.lease.clone();
                        c.validate_for(&bound)?;
                        if job.scope.is_some() && !job.stopped { return Err(E::UnknownOutcome.into()); }
                        session::check_completion(tx, &job, c, now)?;
                        // A negative completion after a pending close is not a
                        // substitute for its durable typed outcome.
                        if !matches!(&c.body, w::CompletionBody::Succeeded(_)) {
                            sql(tx.execute("UPDATE sessions SET quarantined=1 WHERE state=6 AND id IN
                                (SELECT session FROM session_ops WHERE job=?1 AND outcome IS NULL)", [id.as_str()]))?;
                        }
                        sql(tx.execute("UPDATE jobs SET terminal=1 WHERE id=?1", [id.as_str()]))?;
                    }
                    w::Mutation::Renew(v) => {
                        if v.requested_expires_at > job.intent.request.deadline { return Err(E::Conflict.into()); }
                        let pending: i64 = sql(tx.query_row("SELECT count(*) FROM outbox WHERE job=?1 AND receipt IS NULL AND quarantined=0",
                            [id.as_str()], |r| r.get(0)))?;
                        if pending != 0 { return Err(E::Conflict.into()); }
                    }
                    w::Mutation::Reconcile(_) => {
                        // A reconciliation may overtake an ambiguous delivery only
                        // after independent stop proof. Preserve old envelope.
                        if !job.stopped || job.scope.is_none() {
                            return Err(E::UnknownOutcome.into());
                        }
                        let existing: i64 = sql(tx.query_row("SELECT count(*) FROM outbox WHERE job=?1 AND seq=-1",
                            [id.as_str()], |r| r.get(0)))?;
                        if existing != 0 { return Err(E::Conflict.into()); }
                        // Historical jobs must not steal the last two slots
                        // reserved for a different live/unsettled job or claim.
                        if count >= MAX_ROWS - 2 {
                            let other_job: bool = sql(tx.query_row(
                                "SELECT EXISTS(SELECT 1 FROM jobs WHERE id<>?1 AND (terminal=0 OR (scope IS NOT NULL AND stopped=0)))",
                                [id.as_str()], |r| r.get(0)))?;
                            let other_pending: bool = sql(tx.query_row(
                                "SELECT EXISTS(SELECT 1 FROM outbox WHERE receipt IS NULL AND quarantined=0 AND (job IS NULL OR job<>?1))",
                                [id.as_str()], |r| r.get(0)))?;
                            if other_job || other_pending || !Self::claims_clear(tx)? {
                                return Err(E::QuotaExceeded.into());
                            }
                        }
                        // Sentinel assigned only in insert below.
                    }
                    _ => return Err(E::InvalidRequest.into()),
                }
            }
            sql(tx.execute("INSERT INTO outbox(id,job,request,seq,stream,stream_seq,actor,boot) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![request.request_id.as_str(), request.payload.scope().map(|(id,_)| id.as_str()),
                    w::encode(&request)?, if matches!(&request.payload, w::Mutation::Reconcile(_)) { Some(-1_i64) } else { seq.map(|n| n as i64) }, stream, stream_seq, actor.as_str(), self.boot]))?;
            Ok(true)
        }, |tx, inserted, now| {
            if *inserted { self.check_publication(tx, &request, now)?; }
            Ok(())
        }).map(|_| ())
    }

    fn ack(&self, receipt: w::Receipt) -> Result<()> {
        self.ack_inner(None, receipt)
    }

    fn ack_inner(&self, live_actor: Option<RequestId>, receipt: w::Receipt) -> Result<()> {
        self.tx_checked(|tx| {
            let request = Self::original(tx, &receipt.original.request_id)?.ok_or(E::Conflict)?;
            receipt.validate_original(&request)?;
            receipt_budget(&request, &receipt.reply)?;
            let (prior, owner, boot, attempted, quarantined): (Option<Vec<u8>>,String,i64,bool,bool) =
                sql(tx.query_row("SELECT receipt,actor,boot,attempted,quarantined FROM outbox WHERE id=?1",
                    [request.request_id.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))))?;
            let actor = RequestId::new(owner)?;
            if Self::bound_actor(tx)?.as_ref() != Some(&actor) || request.agent_id != self.agent {
                return Err(E::Forbidden.into());
            }
            if let Some(ref live) = live_actor {
                if live != &actor || boot != self.boot || !attempted || quarantined
                    || prior.is_some() || !matches!(&receipt.reply.payload, w::MutationReply::Claim(_)) {
                    return Err(E::Conflict.into());
                }
                request.validate_at(Self::now(tx)?)?;
                if !Self::jobs_clear(tx)? || !Self::claims_clear(tx)? || Self::head(tx)?.as_ref() != Some(&request) {
                    return Err(E::Conflict.into());
                }
            }
            if let Some(prior) = prior {
                return if read::<w::Receipt>(&prior)? == receipt { Ok(()) } else { Err(E::Conflict.into()) };
            }
            if !attempted || quarantined { return Err(E::Conflict.into()); }
            match &receipt.reply.payload {
                w::MutationReply::Claim(claimed) => {
                    if live_actor.is_some() {
                        claimed.validate_for(&self.agent, Self::now(tx)?)?;
                        if let Some(job) = claimed.jobs.first() {
                            if !session::admit(tx, &job.request.operation)? {
                                return Err(E::Conflict.into());
                            }
                        }
                    }
                    if let Some(job) = claimed.jobs.first() {
                        let status = if live_actor.is_some() { 0 } else { 1 };
                        sql(tx.execute("INSERT INTO claims(id,actor,boot,leased,expires,status) VALUES(?1,?2,?3,?4,?5,?6)",
                            params![request.request_id.as_str(), actor.as_str(), boot,
                                w::encode(job)?, job.lease.expires_at, status]))?;
                    }
                }
                w::MutationReply::Renew(grant) => {
                    let job = self.job(tx, &grant.job_id)?;
                    if job.lease != grant.old_lease || grant.approved_expires_at > job.intent.request.deadline {
                        return Err(E::Conflict.into());
                    }
                    let lease = w::Lease { expires_at: grant.approved_expires_at, ..grant.old_lease.clone() };
                    // Never mutate the original execution intent/deadline.
                    sql(tx.execute("UPDATE jobs SET lease=?1 WHERE id=?2",
                        params![w::encode(&lease)?, grant.job_id.as_str()]))?;
                }
                w::MutationReply::Reconcile(ack) => {
                    let job = self.job(tx, &ack.job_id)?;
                    if job.scope.is_some() && job.stopped {
                        sql(tx.execute("UPDATE jobs SET terminal=1 WHERE id=?1", [ack.job_id.as_str()]))?;
                        sql(tx.execute("UPDATE outbox SET quarantined=1 WHERE job=?1 AND id<>?2 AND receipt IS NULL",
                            params![ack.job_id.as_str(), request.request_id.as_str()]))?;
                    }
                }
                _ => {}
            }
            sql(tx.execute("UPDATE outbox SET receipt=?1 WHERE id=?2",
                params![w::encode(&receipt)?, request.request_id.as_str()]))?;
            Ok(())
        }, |tx, _, now| {
            if live_actor.is_some() {
                receipt.original.validate_at(now)?;
                if let w::MutationReply::Claim(claimed) = &receipt.reply.payload {
                    claimed.validate_for(&self.agent, now)?;
                    if let Some(job) = claimed.jobs.first() {
                        if !session::admit(tx, &job.request.operation)? {
                            return Err(E::Conflict.into());
                        }
                    }
                }
            }
            Ok(())
        })
    }
}

impl DurableStoreV2 for SqliteStoreV2 {
    fn recovery_ready(&self, agent: &AgentId) -> BoxFuture<'_, bool> {
        let valid = agent == &self.agent;
        Box::pin(async move {
            if !valid {
                return Err(E::Forbidden.into());
            }
            self.tx(Self::ready)
        })
    }
    fn claim_ready(&self, actor: RequestId, agent: AgentId) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.claim_allowed(actor, agent) })
    }
    fn begin_attempt(&self, actor: RequestId, request: Request) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.attempt(actor, request) })
    }
    fn acknowledge_live_claim(&self, actor: RequestId, receipt: w::Receipt) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.ack_inner(Some(actor), receipt) })
    }
    fn recovery_ready_for(&self, actor: RequestId, job: w::LeasedJob) -> BoxFuture<'_, bool> {
        Box::pin(
            async move { self.tx(|tx| Ok(self.live_reservation(tx, &actor, &job)?.is_some())) },
        )
    }
    fn record_intent(
        &self,
        actor: RequestId,
        job: w::LeasedJob,
    ) -> BoxFuture<'_, IntentDecisionV2> {
        Box::pin(async move { self.intent(actor, job) })
    }
    fn record_scope(&self, scope: w::ScopeIdentity) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.scope(scope) })
    }
    fn persist_mutation(&self, request: Request) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.persist(request) })
    }
    fn pending_mutations(&self, limit: u16) -> BoxFuture<'_, Vec<Request>> {
        Box::pin(async move {
            if !(1..=128).contains(&limit) {
                return Err(E::InvalidRequest.into());
            }
            self.tx(|tx| {
                let mut stmt = sql(tx.prepare("SELECT request FROM outbox WHERE receipt IS NULL AND quarantined=0 ORDER BY CASE WHEN seq=-1 THEN 0 ELSE 1 END,ord LIMIT ?1"))?;
                let mut rows = sql(stmt.query([limit]))?;
                let mut result = Vec::new();
                while let Some(row) = sql(rows.next())? {
                    let raw: Vec<u8> = sql(row.get(0))?;
                    let request: Request = read(&raw)?;
                    if request.agent_id != self.agent { return Err(E::Unavailable.into()); }
                    result.push(request);
                }
                Ok(result)
            })
        })
    }
    fn acknowledge_receipt(&self, receipt: w::Receipt) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.ack(receipt) })
    }
    fn commit_renewal(
        &self,
        request: w::DeviceRequest<w::Renew>,
        grant: w::DeviceResponse<w::RenewGrant>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            grant.validate_for(&request)?;
            self.ack(w::Receipt {
                original: w::DeviceRequest {
                    protocol_version: request.protocol_version,
                    request_id: request.request_id,
                    agent_id: request.agent_id,
                    deadline: request.deadline,
                    payload: w::Mutation::Renew(request.payload),
                },
                reply: w::DeviceResponse {
                    protocol_version: grant.protocol_version,
                    request_id: grant.request_id,
                    agent_id: grant.agent_id,
                    payload: w::MutationReply::Renew(grant.payload),
                },
            })
        })
    }
    fn recover_incomplete(&self, agent: AgentId) -> BoxFuture<'_, Vec<RecoveryRecordV2>> {
        Box::pin(async move {
            if agent != self.agent {
                return Err(E::Forbidden.into());
            }
            self.tx(|tx| {
                let mut stmt = sql(tx.prepare("SELECT id FROM jobs WHERE terminal=0 OR (scope IS NOT NULL AND stopped=0) OR id IN (SELECT job FROM outbox WHERE receipt IS NULL AND quarantined=0)"))?;
                let mut rows = sql(stmt.query([]))?;
                let mut result = Vec::new();
                while let Some(row) = sql(rows.next())? {
                    let id = JobId::new(sql(row.get::<_,String>(0))?)?;
                    let job = self.job(tx, &id)?;
                    result.push(RecoveryRecordV2 { actor: job.actor, job: job.intent, scope: job.scope });
                }
                result.extend(Self::orphan_records(tx)?);
                Ok(result)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use llmd_protocol::{LeaseId, Stream};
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
                request_id: id("job-request"),
                agent_id: agent(),
                job_id: JobId::new("job").unwrap(),
                deadline: 300,
                operation: w::Operation::Ping,
            },
            lease: w::Lease {
                lease_id: LeaseId::new("lease").unwrap(),
                fencing_token: 7,
                expires_at: 200,
            },
        }
    }
    fn req(id_: &str, payload: w::Mutation) -> Request {
        Request {
            protocol_version: w::VERSION,
            request_id: id(id_),
            agent_id: agent(),
            deadline: 180,
            payload,
        }
    }
    fn completion(j: &w::LeasedJob) -> Request {
        req(
            "completion",
            w::Mutation::Complete(w::Completion {
                job_id: j.request.job_id.clone(),
                lease: j.lease.clone(),
                timestamp: 100,
                body: w::CompletionBody::UnknownOutcome,
            }),
        )
    }
    fn receipt(r: &Request, payload: w::MutationReply) -> w::Receipt {
        w::Receipt {
            original: r.clone(),
            reply: w::DeviceResponse {
                protocol_version: w::VERSION,
                request_id: r.request_id.clone(),
                agent_id: agent(),
                payload,
            },
        }
    }

    fn reserve(store: &SqliteStoreV2, job: &w::LeasedJob) {
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let claim = req("claim-fixture", w::Mutation::Claim(w::Claim { limit: 1 }));
        store.persist(claim.clone()).unwrap();
        assert!(store.attempt(id("actor"), claim.clone()).unwrap());
        store
            .ack_inner(
                Some(id("actor")),
                receipt(
                    &claim,
                    w::MutationReply::Claim(w::Claimed {
                        jobs: vec![job.clone()],
                    }),
                ),
            )
            .unwrap();
    }

    #[test]
    fn durable_heartbeat_consumption_exceeds_old_limit_and_denies_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("heartbeat.sqlite");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let actor = id("actor");
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        assert!(store.claim_allowed(actor.clone(), agent()).unwrap());
        let mut first = None;
        for i in 0..1301 {
            let r = req(
                &format!("heartbeat-{i}"),
                w::Mutation::Heartbeat(w::Heartbeat {
                    accepting: true,
                    capabilities: vec![w::OperationKind::Ping],
                }),
            );
            let ack = receipt(
                &r,
                w::MutationReply::Heartbeat(w::HeartbeatAck {
                    server_time: 100,
                    cancel_jobs: vec![],
                }),
            );
            store.persist(r.clone()).unwrap();
            assert!(store.attempt(actor.clone(), r).unwrap());
            assert!(store.consume_direct_heartbeat(&actor, &ack).is_err());
            store.ack(ack.clone()).unwrap();
            assert!(store.consume_direct_heartbeat(&id("wrong"), &ack).is_err());
            store.consume_direct_heartbeat(&actor, &ack).unwrap();
            assert!(store.consume_direct_heartbeat(&actor, &ack).is_err());
            if i == 0 {
                first = Some(ack);
            }
        }
        let first = first.unwrap();
        assert!(store.consume_direct_heartbeat(&actor, &first).is_err());
        assert_eq!(store.capacity().unwrap().outbox_used, 1301);
        drop(store);
        let store = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert_eq!(
            store.receipt_by_id(&first.original.request_id).unwrap(),
            Some(first.clone())
        );
        assert!(store.consume_direct_heartbeat(&actor, &first).is_err());
    }

    #[test]
    fn heartbeat_consumption_write_failure_rolls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("failure.db"), agent(), clock).unwrap();
        let actor = id("actor");
        assert!(store.claim_allowed(actor.clone(), agent()).unwrap());
        let r = req(
            "failure-heartbeat",
            w::Mutation::Heartbeat(w::Heartbeat {
                accepting: true,
                capabilities: vec![w::OperationKind::Ping],
            }),
        );
        let ack = receipt(
            &r,
            w::MutationReply::Heartbeat(w::HeartbeatAck {
                server_time: 100,
                cancel_jobs: vec![],
            }),
        );
        store.persist(r.clone()).unwrap();
        assert!(store.attempt(actor.clone(), r.clone()).unwrap());
        store.ack(ack.clone()).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_consume BEFORE UPDATE OF heartbeat_used ON outbox
                 BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;",
            )
            .unwrap();
        }
        assert!(store.consume_direct_heartbeat(&actor, &ack).is_err());
        assert_eq!(
            store.receipt_by_id(&r.request_id).unwrap(),
            Some(ack.clone())
        );
        let used: i64 = store
            .tx(|tx| {
                sql(tx.query_row(
                    "SELECT heartbeat_used FROM outbox WHERE id=?1",
                    [r.request_id.as_str()],
                    |row| row.get(0),
                ))
            })
            .unwrap();
        assert_eq!(used, 0);
    }

    #[test]
    fn heartbeat_migration_retains_receipts_without_reviving_old_boot() {
        for version in 3..=5 {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("legacy.sqlite");
            let clock = Arc::new(TestClock(AtomicU64::new(100)));
            let actor = id("actor");
            let r = req(
                "legacy-heartbeat",
                w::Mutation::Heartbeat(w::Heartbeat {
                    accepting: true,
                    capabilities: vec![w::OperationKind::Ping],
                }),
            );
            let ack = receipt(
                &r,
                w::MutationReply::Heartbeat(w::HeartbeatAck {
                    server_time: 100,
                    cancel_jobs: vec![],
                }),
            );
            {
                let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
                assert!(store.claim_allowed(actor.clone(), agent()).unwrap());
                store.persist(r.clone()).unwrap();
                assert!(store.attempt(actor.clone(), r.clone()).unwrap());
                store.ack(ack.clone()).unwrap();
            }
            {
                let conn = Connection::open(&path).unwrap();
                conn.execute_batch("ALTER TABLE outbox DROP COLUMN heartbeat_used;")
                    .unwrap();
                if version <= 4 {
                    conn.execute_batch("DROP TABLE session_reviews;").unwrap();
                }
                if version == 3 {
                    conn.execute_batch("DROP TABLE session_ops; DROP TABLE sessions;")
                        .unwrap();
                }
                conn.pragma_update(None, "user_version", version).unwrap();
            }
            let store = SqliteStoreV2::open(&path, agent(), clock).unwrap();
            assert_eq!(
                store.receipt_by_id(&r.request_id).unwrap(),
                Some(ack.clone())
            );
            assert!(store.consume_direct_heartbeat(&actor, &ack).is_err());
            assert_eq!(store.capacity().unwrap().outbox_used, 1);
        }
    }

    #[test]
    fn logical_page_reserve_blocks_new_claims() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("reserve.db"), agent(), clock).unwrap();
        let actor = id("actor");
        assert!(store.claim_allowed(actor.clone(), agent()).unwrap());
        {
            let conn = store.conn.lock().unwrap();
            let pages: i64 = conn
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .unwrap();
            conn.pragma_update(None, "max_page_count", pages + 128)
                .unwrap();
        }
        assert!(!store.tx(SqliteStoreV2::admission_space).unwrap());
        assert!(!store.claim_allowed(actor, agent()).unwrap());
        assert_eq!(store.persist(claim()).unwrap_err().code, E::QuotaExceeded);
    }

    #[test]
    fn capacity_reserves_three_slots_and_never_evicts() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store =
            SqliteStoreV2::open(tmp.path().join("capacity.sqlite"), agent(), clock).unwrap();
        assert_eq!(store.capacity().unwrap().outbox_used, 0);
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let claim = req("claim-capacity", w::Mutation::Claim(w::Claim { limit: 1 }));
        // Seed retained rows without pretending these are valid wire receipts.
        store
            .tx(|tx| {
                for i in 0..MAX_ROWS - 2 {
                    sql(tx.execute(
                    "INSERT INTO outbox(id,request,actor,boot,quarantined) VALUES(?1,?2,?3,?4,1)",
                    params![format!("seed-{i}"), w::encode(&claim)?, "actor", store.boot],
                ))?;
                }
                Ok(())
            })
            .unwrap();
        let cap = store.capacity().unwrap();
        assert_eq!(cap.outbox_used, MAX_ROWS - 2);
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        assert_eq!(store.persist(claim).unwrap_err().code, E::QuotaExceeded);
        assert_eq!(store.capacity().unwrap(), cap);
    }

    #[test]
    fn capacity_protects_active_job_from_historical_reconcile() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("reserve.sqlite"), agent(), clock).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let old = job();
        let mut current = job();
        current.request.job_id = JobId::new("current").unwrap();
        let scope = |j: &w::LeasedJob| w::ScopeIdentity {
            agent_id: agent(),
            job_id: j.request.job_id.clone(),
            lease_id: j.lease.lease_id.clone(),
            fencing_token: j.lease.fencing_token,
            generation: id("scope"),
        };
        let reconcile = |name: &str, j: &w::LeasedJob| {
            req(
                name,
                w::Mutation::Reconcile(w::Reconcile {
                    job_id: j.request.job_id.clone(),
                    historical_lease: j.lease.clone(),
                    outcome: w::ReconcileOutcome::UnknownOutcome,
                    reconciliation_id: id(name),
                }),
            )
        };
        // Test-only seed of retained rows and independently stopped scopes.
        store
            .tx(|tx| {
                for (j, terminal) in [(&old, 1), (&current, 0)] {
                    sql(tx.execute(
                        "INSERT INTO jobs(id,actor,intent,scope,stopped,terminal,lease) VALUES(?1,'actor',?2,?3,1,?4,?5)",
                        params![j.request.job_id.as_str(), w::encode(j)?, w::encode(&scope(j))?, terminal, w::encode(&j.lease)?],
                    ))?;
                }
                let seed = w::encode(&req("seed", w::Mutation::Claim(w::Claim { limit: 1 })))?;
                for i in 0..MAX_ROWS - 2 {
                    sql(tx.execute(
                        "INSERT INTO outbox(id,request,actor,boot,quarantined) VALUES(?1,?2,'actor',?3,1)",
                        params![format!("seed-{i}"), &seed, store.boot],
                    ))?;
                }
                Ok(())
            })
            .unwrap();
        let old_reconcile = reconcile("old-reconcile", &old);
        assert_eq!(
            store.persist(old_reconcile.clone()).unwrap_err().code,
            E::QuotaExceeded
        );
        store.persist(completion(&current)).unwrap();
        assert_eq!(
            store.persist(old_reconcile).unwrap_err().code,
            E::QuotaExceeded
        );
        store
            .persist(reconcile("current-reconcile", &current))
            .unwrap();
        assert_eq!(store.capacity().unwrap().outbox_used, MAX_ROWS);
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn restart_unresolved_intent_and_scope_never_grant_again() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("v2.sqlite");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let j = job();
        let scope = w::ScopeIdentity {
            agent_id: agent(),
            job_id: j.request.job_id.clone(),
            lease_id: j.lease.lease_id.clone(),
            fencing_token: j.lease.fencing_token,
            generation: id("boot-scope"),
        };
        {
            let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
            reserve(&store, &j);
            assert_eq!(
                store.intent(id("actor"), j.clone()).unwrap(),
                IntentDecisionV2::Recorded
            );
            store.scope(scope.clone()).unwrap();
        }
        let store = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert!(!store.tx(SqliteStoreV2::ready).unwrap());
        assert_eq!(
            store.intent(id("actor"), j.clone()).unwrap(),
            IntentDecisionV2::Unknown
        );
        assert!(store.persist(completion(&j)).is_err());
        assert!(store
            .record_verified_stop(&scope, w::StopState::Stopping)
            .is_err());
        let mut wrong = scope.clone();
        wrong.generation = id("wrong");
        assert!(store
            .record_verified_stop(&wrong, w::StopState::StoppedVerified)
            .is_err());
        store
            .record_verified_stop(&scope, w::StopState::StoppedVerified)
            .unwrap();
        assert!(!store.tx(SqliteStoreV2::ready).unwrap());
        let r = req(
            "reconcile",
            w::Mutation::Reconcile(w::Reconcile {
                job_id: j.request.job_id.clone(),
                historical_lease: j.lease.clone(),
                outcome: w::ReconcileOutcome::UnknownOutcome,
                reconciliation_id: id("stable-reconcile"),
            }),
        );
        store.persist(r.clone()).unwrap();
        let a = receipt(
            &r,
            w::MutationReply::Reconcile(w::ReconcileAck {
                job_id: j.request.job_id.clone(),
                historical_lease: j.lease.clone(),
                reconciliation_id: id("stable-reconcile"),
                accepted: true,
            }),
        );
        assert!(store.attempt(id("actor"), r).unwrap());
        store.ack(a).unwrap();
        assert!(store.tx(SqliteStoreV2::ready).unwrap());
        assert_eq!(
            store.intent(id("actor"), j).unwrap(),
            IntentDecisionV2::Replay
        );
    }

    #[test]
    fn completion_outbox_and_send_marker_survive_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("v2.sqlite");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let j = job();
        let r = completion(&j);
        {
            let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
            reserve(&store, &j);
            store.intent(id("actor"), j).unwrap();
            store.persist(r.clone()).unwrap();
            assert_eq!(store.next_delivery(&id("actor")).unwrap(), Some(r.clone()));
            assert!(store.attempt(id("actor"), r.clone()).unwrap());
        }
        let store = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert_eq!(store.next_delivery(&id("actor")).unwrap(), Some(r.clone()));
        assert!(!store.attempt(id("actor"), r.clone()).unwrap());
        assert!(!store.tx(SqliteStoreV2::ready).unwrap());
        let mut bad = receipt(&r, w::MutationReply::Complete(w::Ack { accepted: true }));
        bad.original.deadline += 1;
        assert!(store.ack(bad).is_err());
        assert_eq!(store.next_delivery(&id("actor")).unwrap(), Some(r.clone()));
        assert!(!store.attempt(id("actor"), r.clone()).unwrap());
        let a = receipt(&r, w::MutationReply::Complete(w::Ack { accepted: true }));
        store.ack(a.clone()).unwrap();
        store.ack(a).unwrap();
        assert_eq!(store.next_delivery(&id("actor")).unwrap(), None);
        assert!(store.tx(SqliteStoreV2::ready).unwrap());
    }

    #[test]
    fn receipt_budget_escaped_payload_rejected_without_state_change() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(tmp.path().join("v2.sqlite"), agent(), clock).unwrap();
        let j = job();
        reserve(&store, &j);
        store.intent(id("actor"), j.clone()).unwrap();
        let make = |text: String| {
            req(
                "event",
                w::Mutation::Events(w::JobEvent {
                    job_id: j.request.job_id.clone(),
                    lease: j.lease.clone(),
                    seq: 1,
                    timestamp: 100,
                    body: w::EventBody::Output(w::OutputChunk {
                        seq: 1,
                        stream: Stream::Stdout,
                        text,
                        truncated: false,
                    }),
                }),
            )
        };
        // Use a near-cap encoded payload: original fits but nested receipt does not.
        let mut low = 0_usize;
        let mut high = 16384_usize;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if w::encode(&make("\0".repeat(mid))).is_ok() {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let unicode = "\0é".repeat(6000);
        let template = make(String::new());
        let fit = fit_output_prefix(&template, &unicode).unwrap();
        assert!(fit < unicode.len() && unicode.is_char_boundary(fit));
        assert!(preflight(&make(unicode[..fit].to_owned())).is_ok());
        let oversized = make("\0".repeat(low));
        assert!(w::encode(&oversized).is_ok());
        assert!(store.persist(oversized).is_err());
        assert!(store.next_delivery(&id("actor")).unwrap().is_none());
        store.persist(make("é\0".into())).unwrap();
        assert!(store.next_delivery(&id("actor")).unwrap().is_some());
    }

    #[test]
    fn transaction_rollback_keeps_intent_recoverable() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("v2.sqlite");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let j = job();
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        reserve(&store, &j);
        store.intent(id("actor"), j.clone()).unwrap();
        let error: Result<()> = store.tx(|tx| {
            sql(tx.execute("UPDATE jobs SET terminal=1", []))?;
            Err(E::QuotaExceeded.into())
        });
        assert!(error.is_err());
        drop(store);
        let store = SqliteStoreV2::open(&path, agent(), clock).unwrap();
        assert!(!store.tx(SqliteStoreV2::ready).unwrap());
        assert_eq!(
            store.intent(id("actor"), j).unwrap(),
            IntentDecisionV2::Unknown
        );
    }

    #[test]
    fn process_restart_preserves_only_committed_transactions() {
        const CHILD: &str = "LLMD_D16_CRASH_FIXTURE";
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        if let Some(path) = std::env::var_os(CHILD) {
            let store = SqliteStoreV2::open(path, agent(), clock).unwrap();
            reserve(&store, &job());
            store.intent(id("actor"), job()).unwrap();
            let _: Result<()> = store.tx(|tx| {
                sql(tx.execute("UPDATE jobs SET terminal=1", []))?;
                // Exit without Rust destructors or an explicit transaction rollback.
                std::process::exit(73);
            });
            panic!("child did not exit");
        }
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("process.sqlite");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("v2::tests::process_restart_preserves_only_committed_transactions")
            .env(CHILD, &path)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let store = SqliteStoreV2::open(path, agent(), clock).unwrap();
        assert!(!store.tx(SqliteStoreV2::ready).unwrap());
        assert_eq!(
            store.intent(id("actor"), job()).unwrap(),
            IntentDecisionV2::Unknown
        );
    }

    fn claim() -> Request {
        req("claim-fixture", w::Mutation::Claim(w::Claim { limit: 1 }))
    }

    fn claimed(request: &Request, jobs: Vec<w::LeasedJob>) -> w::Receipt {
        receipt(request, w::MutationReply::Claim(w::Claimed { jobs }))
    }

    fn ready_future<T>(future: BoxFuture<'_, T>) -> Result<T> {
        use std::{
            future::Future,
            task::{Context, Poll, Wake, Waker},
        };
        struct Noop;
        impl Wake for Noop {
            fn wake(self: Arc<Self>) {}
        }
        let mut future = future;
        let waker = Waker::from(Arc::new(Noop));
        match Future::poll(future.as_mut(), &mut Context::from_waker(&waker)) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("SQLite fixture unexpectedly pending"),
        }
    }

    #[test]
    fn only_exact_live_claim_can_create_one_intent() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(
            SqliteStoreV2::open(
                tmp.path().join("v2.sqlite"),
                agent(),
                Arc::new(TestClock(AtomicU64::new(100))),
            )
            .unwrap(),
        );
        let actor = id("actor");
        let j = job();
        assert!(ready_future(store.claim_ready(actor.clone(), agent())).unwrap());
        assert!(ready_future(store.claim_ready(id("other"), agent())).is_err());
        assert!(ready_future(store.record_intent(actor.clone(), j.clone())).is_err());
        let request = claim();
        ready_future(store.persist_mutation(request.clone())).unwrap();
        assert!(!ready_future(store.claim_ready(actor.clone(), agent())).unwrap());
        assert!(ready_future(
            store.acknowledge_live_claim(actor.clone(), claimed(&request, vec![j.clone()]))
        )
        .is_err());
        assert!(ready_future(store.begin_attempt(actor.clone(), request.clone())).unwrap());
        assert!(!ready_future(store.begin_attempt(actor.clone(), request.clone())).unwrap());
        let response = claimed(&request, vec![j.clone()]);
        assert!(ready_future(store.acknowledge_live_claim(id("other"), response.clone())).is_err());
        ready_future(store.acknowledge_live_claim(actor.clone(), response.clone())).unwrap();
        assert!(ready_future(store.acknowledge_live_claim(actor.clone(), response)).is_err());
        assert!(!ready_future(store.recovery_ready(&agent())).unwrap());
        assert!(!ready_future(store.claim_ready(actor.clone(), agent())).unwrap());
        let mut wrong = j.clone();
        wrong.lease.fencing_token += 1;
        assert!(!ready_future(store.recovery_ready_for(actor.clone(), wrong.clone())).unwrap());
        assert!(ready_future(store.record_intent(actor.clone(), wrong)).is_err());
        assert!(ready_future(store.recovery_ready_for(actor.clone(), j.clone())).unwrap());

        let start = Arc::new(std::sync::Barrier::new(2));
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let store = store.clone();
                    let start = start.clone();
                    let actor = actor.clone();
                    let j = j.clone();
                    scope.spawn(move || {
                        start.wait();
                        ready_future(store.record_intent(actor, j)).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|v| **v == IntentDecisionV2::Recorded)
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|v| **v == IntentDecisionV2::Unknown)
                .count(),
            1
        );
        assert!(!ready_future(store.recovery_ready_for(actor, j)).unwrap());
    }

    #[test]
    fn concurrent_attempts_and_changed_id_never_grant_second_send() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("v2.sqlite");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = Arc::new(SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap());
        assert!(SqliteStoreV2::open(&path, agent(), clock).is_err());
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let r = claim();
        store.persist(r.clone()).unwrap();
        let mut altered = r.clone();
        altered.deadline += 1;
        assert!(store.persist(altered.clone()).is_err());
        assert!(store.attempt(id("actor"), altered).is_err());
        assert!(store.attempt(id("wrong"), r.clone()).is_err());
        assert!(store.ack(claimed(&r, vec![])).is_err());
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let store = store.clone();
                    let barrier = barrier.clone();
                    let r = r.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        ready_future(store.begin_attempt(id("actor"), r)).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(outcomes.into_iter().filter(|v| *v).count(), 1);
        ready_future(store.acknowledge_live_claim(id("actor"), claimed(&r, vec![]))).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        assert!(!store.attempt(id("actor"), r).unwrap());
    }

    #[test]
    fn historical_nonempty_claim_is_orphan_even_in_current_boot() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("v2.sqlite");
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let r = claim();
        store.persist(r.clone()).unwrap();
        store.attempt(id("actor"), r.clone()).unwrap();
        let response = claimed(&r, vec![job()]);
        store.ack(response.clone()).unwrap();
        store.ack(response.clone()).unwrap();
        assert!(store
            .ack_inner(Some(id("actor")), response.clone())
            .is_err());
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        assert!(store.intent(id("actor"), job()).is_err());
        assert_eq!(store.orphan_claims().unwrap().len(), 1);
        drop(store);
        let store = SqliteStoreV2::open(path, agent(), clock).unwrap();
        assert_eq!(store.receipt_by_id(&r.request_id).unwrap(), Some(response));
        let records = ready_future(store.recover_incomplete(agent())).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].job, job());
        assert!(records[0].scope.is_none());
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn reopened_live_and_late_direct_claim_never_become_authority() {
        for had_live in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("v2.sqlite");
            let clock = Arc::new(TestClock(AtomicU64::new(100)));
            let r = claim();
            let response = claimed(&r, vec![job()]);
            {
                let store = SqliteStoreV2::open(&path, agent(), clock.clone()).unwrap();
                assert!(store.claim_allowed(id("actor"), agent()).unwrap());
                store.persist(r.clone()).unwrap();
                assert!(store.attempt(id("actor"), r.clone()).unwrap());
                if had_live {
                    store
                        .ack_inner(Some(id("actor")), response.clone())
                        .unwrap();
                }
            }
            let store = SqliteStoreV2::open(path, agent(), clock).unwrap();
            assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
            assert!(!store.attempt(id("actor"), r.clone()).unwrap());
            assert!(store
                .ack_inner(Some(id("actor")), response.clone())
                .is_err());
            store.ack(response).unwrap();
            assert_eq!(store.orphan_claims().unwrap().len(), 1);
            assert!(!ready_future(store.recovery_ready_for(id("actor"), job())).unwrap());
            assert!(store.intent(id("actor"), job()).is_err());
        }
    }

    #[test]
    fn expired_claim_and_clock_regression_cannot_resurrect_reservation() {
        for time in [99, 200] {
            let tmp = tempfile::tempdir().unwrap();
            let clock = Arc::new(TestClock(AtomicU64::new(100)));
            let store =
                SqliteStoreV2::open(tmp.path().join("v2.sqlite"), agent(), clock.clone()).unwrap();
            reserve(&store, &job());
            clock.0.store(time, Ordering::SeqCst);
            assert!(!ready_future(store.recovery_ready_for(id("actor"), job())).unwrap_or(false));
            clock.0.store(100, Ordering::SeqCst);
            assert!(store.intent(id("actor"), job()).is_err());
            clock.0.store(201, Ordering::SeqCst);
            assert_eq!(store.orphan_claims().unwrap().len(), 1);
            assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
        }
    }

    #[test]
    fn expired_direct_response_stays_pending_then_becomes_historical_orphan() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let store =
            SqliteStoreV2::open(tmp.path().join("v2.sqlite"), agent(), clock.clone()).unwrap();
        assert!(store.claim_allowed(id("actor"), agent()).unwrap());
        let r = claim();
        store.persist(r.clone()).unwrap();
        assert!(store.attempt(id("actor"), r.clone()).unwrap());
        let response = claimed(&r, vec![job()]);
        clock.0.store(180, Ordering::SeqCst);
        assert!(store
            .ack_inner(Some(id("actor")), response.clone())
            .is_err());
        assert!(store.receipt_by_id(&r.request_id).unwrap().is_none());
        clock.0.store(100, Ordering::SeqCst);
        assert!(store
            .ack_inner(Some(id("actor")), response.clone())
            .is_err());
        clock.0.store(201, Ordering::SeqCst);
        store.ack(response).unwrap();
        assert_eq!(store.orphan_claims().unwrap().len(), 1);
        assert!(!store.claim_allowed(id("actor"), agent()).unwrap());
    }

    #[test]
    fn old_schema_is_rejected_without_reset() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("old.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "PRAGMA application_id=1279874610; PRAGMA user_version=2;
                CREATE TABLE evidence(value TEXT); INSERT INTO evidence VALUES('retain');",
            )
            .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        assert!(
            SqliteStoreV2::open(&path, agent(), Arc::new(TestClock(AtomicU64::new(100)))).is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn crash_matrix_claim_before_persist_after_persist_after_marker_after_live() {
        const PATH: &str = "LLMD_D16_CLAIM_CRASH_DB";
        const PHASE: &str = "LLMD_D16_CLAIM_CRASH_PHASE";
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        if let Some(path) = std::env::var_os(PATH) {
            let phase: u8 = std::env::var(PHASE).unwrap().parse().unwrap();
            let store = SqliteStoreV2::open(path, agent(), clock).unwrap();
            assert!(store.claim_allowed(id("actor"), agent()).unwrap());
            let r = claim();
            if phase >= 1 {
                store.persist(r.clone()).unwrap();
            }
            if phase >= 2 {
                assert!(store.attempt(id("actor"), r.clone()).unwrap());
            }
            if phase >= 3 {
                store
                    .ack_inner(Some(id("actor")), claimed(&r, vec![job()]))
                    .unwrap();
            }
            std::process::exit(74);
        }
        for phase in 0..4 {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("crash.sqlite");
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("v2::tests::crash_matrix_claim_before_persist_after_persist_after_marker_after_live")
                .env(PATH, &path)
                .env(PHASE, phase.to_string())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(74));
            let store = SqliteStoreV2::open(path, agent(), clock.clone()).unwrap();
            assert_eq!(
                store.claim_allowed(id("actor"), agent()).unwrap(),
                phase == 0
            );
            assert!(store.intent(id("actor"), job()).is_err());
            if phase == 1 || phase == 2 {
                assert_eq!(store.next_delivery(&id("actor")).unwrap(), Some(claim()));
                assert!(!store.attempt(id("actor"), claim()).unwrap());
                let response = claimed(&claim(), vec![job()]);
                assert!(store
                    .ack_inner(Some(id("actor")), response.clone())
                    .is_err());
                if phase == 2 {
                    store.ack(response).unwrap();
                    assert_eq!(store.orphan_claims().unwrap().len(), 1);
                } else {
                    assert!(store.ack(response).is_err());
                }
            }
            if phase == 3 {
                assert_eq!(store.orphan_claims().unwrap().len(), 1);
            }
        }
    }
}
