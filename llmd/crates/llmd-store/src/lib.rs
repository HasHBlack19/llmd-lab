//! Local, durable JobStore; no execution, network or authorization.
use llmd_agent::{
    BoxFuture, Clock, DeliveryPayload, IntentDecision, JobStore, PendingDelivery, RecoveryRecord,
    MAX_DELIVERY_BATCH,
};
use llmd_protocol::{
    decode, encode, AgentId, Completion, CompletionBody, DeviceRequest, ErrorCode, EventBody,
    JobEvent, JobId, JobState, LeasedJob, Outcome, RequestId, Response, Result, Stream, VERSION,
};
use rusqlite::{
    params, Connection, Error as SqlError, OpenFlags, OptionalExtension, Transaction,
    TransactionBehavior,
};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const VERSION_DB: i64 = 1;
const APPLICATION_ID: i64 = 0x4c4c4d44;
const MAX_DB_BYTES: i64 = 64 * 1024 * 1024;
const MAX_JOBS: i64 = 2048;
const MAX_DELIVERIES: i64 = 8192;

const SCHEMA: &str = "
CREATE TABLE identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), agent TEXT NOT NULL);
CREATE TABLE jobs (
    id TEXT PRIMARY KEY NOT NULL,
    intent BLOB NOT NULL CHECK(length(intent)<=65536),
    state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 7),
    completion BLOB CHECK(length(completion)<=65536),
    CHECK((state IN (1,2) AND completion IS NULL) OR
          (state BETWEEN 3 AND 7 AND completion IS NOT NULL))
);
CREATE UNIQUE INDEX one_active ON jobs((1)) WHERE completion IS NULL;
CREATE TABLE deliveries (
    ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    job_id TEXT NOT NULL REFERENCES jobs(id),
    kind INTEGER NOT NULL CHECK(kind IN (0,1)),
    seq TEXT,
    stream INTEGER,
    stream_seq TEXT,
    payload BLOB NOT NULL CHECK(length(payload)<=65536),
    acked INTEGER NOT NULL DEFAULT 0 CHECK(acked IN (0,1)),
    CHECK((kind=0 AND seq IS NOT NULL AND length(seq)=16) OR
          (kind=1 AND seq IS NULL)),
    CHECK((stream IS NULL AND stream_seq IS NULL) OR
          (kind=0 AND stream IN (0,1) AND length(stream_seq)=16))
);
CREATE UNIQUE INDEX event_identity ON deliveries(job_id,seq) WHERE kind=0;
CREATE UNIQUE INDEX completion_identity ON deliveries(job_id) WHERE kind=1;
CREATE INDEX pending_order ON deliveries(acked,ordinal);
CREATE INDEX stream_order ON deliveries(job_id,stream,stream_seq);
";

/// One persistent database per agent. Synchronous SQLite operations are wrapped
/// in the frozen future interface; call on a dedicated blocking worker.
pub struct SqliteJobStore {
    conn: Mutex<Connection>,
    agent: AgentId,
    clock: Arc<dyn Clock>,
}

fn sql<T>(value: rusqlite::Result<T>) -> Result<T> {
    value.map_err(|e| match e {
        SqlError::SqliteFailure(ref code, _)
            if matches!(
                code.code,
                rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::TooBig
            ) =>
        {
            ErrorCode::QuotaExceeded.into()
        }
        _ => ErrorCode::Unavailable.into(),
    })
}

fn stored<T>(bytes: &[u8]) -> Result<T>
where
    T: serde_bridge::Decode,
{
    T::read(bytes)
}

// Avoid an additional direct serde dependency: only the known stored wire types
// may be decoded. Corrupted stored JSON is a local failure, not caller error.
mod serde_bridge {
    use super::*;
    pub(super) trait Decode: Sized {
        fn read(bytes: &[u8]) -> Result<Self>;
    }
    macro_rules! impl_decode {
        ($($t:ty),+) => {$(
            impl Decode for $t {
                fn read(bytes: &[u8]) -> Result<Self> {
                    decode(bytes).map_err(|_| ErrorCode::Unavailable.into())
                }
            }
        )+};
    }
    impl_decode!(LeasedJob, JobEvent, Completion);
}

fn state_num(state: JobState) -> i64 {
    match state {
        JobState::Queued => 0,
        JobState::Leased => 1,
        JobState::Running => 2,
        JobState::Succeeded => 3,
        JobState::Failed => 4,
        JobState::Cancelled => 5,
        JobState::TimedOut => 6,
        JobState::UnknownOutcome => 7,
    }
}

fn state_from(n: i64) -> Result<JobState> {
    match n {
        1 => Ok(JobState::Leased),
        2 => Ok(JobState::Running),
        3 => Ok(JobState::Succeeded),
        4 => Ok(JobState::Failed),
        5 => Ok(JobState::Cancelled),
        6 => Ok(JobState::TimedOut),
        7 => Ok(JobState::UnknownOutcome),
        _ => Err(ErrorCode::Unavailable.into()),
    }
}

fn completion_state(body: &CompletionBody) -> JobState {
    match body {
        CompletionBody::Succeeded(_) => JobState::Succeeded,
        CompletionBody::Failed(_) => JobState::Failed,
        CompletionBody::Cancelled => JobState::Cancelled,
        CompletionBody::TimedOut => JobState::TimedOut,
        CompletionBody::UnknownOutcome => JobState::UnknownOutcome,
    }
}

struct Record {
    job: LeasedJob,
    state: JobState,
    completion: Option<Completion>,
}

impl SqliteJobStore {
    pub fn open(path: impl AsRef<Path>, agent: AgentId, clock: Arc<dyn Clock>) -> Result<Self> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path == Path::new(":memory:") {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let mut conn = sql(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ))?;
        sql(conn.busy_timeout(Duration::from_millis(250)))?;
        let journal: String = sql(conn.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0)))?;
        if journal != "delete" {
            return Err(ErrorCode::Unavailable.into());
        }
        sql(conn.execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
             PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;",
        ))?;
        let page_size: i64 = sql(conn.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
        if !(512..=65536).contains(&page_size) {
            return Err(ErrorCode::Unavailable.into());
        }
        let cap = MAX_DB_BYTES / page_size;
        let actual: i64 =
            sql(conn.query_row(&format!("PRAGMA max_page_count={cap}"), [], |r| r.get(0)))?;
        if actual != cap {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        let integrity: String = sql(conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0)))?;
        if integrity != "ok" {
            return Err(ErrorCode::Unavailable.into());
        }
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let version: i64 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        let app: i64 = sql(tx.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
        if version == 0 && app == 0 {
            let count: i64 =
                sql(tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0)))?;
            if count != 0 {
                return Err(ErrorCode::Unavailable.into());
            }
            sql(tx.execute_batch(SCHEMA))?;
            sql(tx.execute("INSERT INTO identity VALUES(1,?1)", [agent.as_str()]))?;
            sql(tx.pragma_update(None, "application_id", APPLICATION_ID))?;
            sql(tx.pragma_update(None, "user_version", VERSION_DB))?;
        } else if version != VERSION_DB || app != APPLICATION_ID {
            return Err(ErrorCode::Unavailable.into());
        }
        let bound: String = sql(tx.query_row(
            "SELECT agent FROM identity WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        if bound != agent.as_str() {
            return Err(ErrorCode::Forbidden.into());
        }
        sql(tx.commit())?;
        Ok(Self {
            conn: Mutex::new(conn),
            agent,
            clock,
        })
    }

    fn transaction<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock().map_err(|_| ErrorCode::Unavailable)?;
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        if Self::active_count(&tx)? > 1 {
            return Err(ErrorCode::Unavailable.into());
        }
        let result = f(&tx)?;
        sql(tx.commit())?;
        Ok(result)
    }

    fn load(&self, tx: &Transaction<'_>, id: &JobId) -> Result<Option<Record>> {
        let row = sql(tx
            .query_row(
                "SELECT intent,state,completion FROM jobs WHERE id=?1",
                [id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional())?;
        let Some((intent, state, completion)) = row else {
            return Ok(None);
        };
        let job: LeasedJob = stored(&intent)?;
        let state = state_from(state)?;
        let completion: Option<Completion> = completion.as_deref().map(stored).transpose()?;
        if job.request.job_id != *id
            || job.request.agent_id != self.agent
            || job.request.protocol_version.validate().is_err()
            || job.request.operation.validate().is_err()
            || job.lease.validate_shape().is_err()
            || state.is_terminal() != completion.is_some()
        {
            return Err(ErrorCode::Unavailable.into());
        }
        if let Some(c) = &completion {
            if c.job_id != *id
                || c.lease != job.lease
                || c.validate_shape().is_err()
                || completion_state(&c.body) != state
            {
                return Err(ErrorCode::Unavailable.into());
            }
        }
        Ok(Some(Record {
            job,
            state,
            completion,
        }))
    }

    fn active_count(tx: &Transaction<'_>) -> Result<i64> {
        sql(tx.query_row(
            "SELECT count(*) FROM jobs WHERE completion IS NULL",
            [],
            |r| r.get(0),
        ))
    }

    fn delivery_count(tx: &Transaction<'_>) -> Result<i64> {
        sql(tx.query_row("SELECT count(*) FROM deliveries", [], |r| r.get(0)))
    }

    fn intent(&self, job: LeasedJob) -> Result<IntentDecision> {
        job.request.protocol_version.validate()?;
        job.request.operation.validate()?;
        job.lease.validate_shape()?;
        if job.request.agent_id != self.agent {
            return Err(ErrorCode::Forbidden.into());
        }
        let bytes = encode(&job)?;
        self.transaction(|tx| {
            let active = Self::active_count(tx)?;
            if active > 1 {
                return Err(ErrorCode::Unavailable.into());
            }
            let now = self.clock.now();
            if let Some(old) = self.load(tx, &job.request.job_id)? {
                if old.job != job {
                    return Err(ErrorCode::Conflict.into());
                }
                return Ok(match old.completion {
                    Some(c) => IntentDecision::AlreadyCompleted(c.body),
                    None if now >= job.lease.expires_at || now >= job.request.deadline => {
                        IntentDecision::UnknownOutcome
                    }
                    None => IntentDecision::AlreadyRecorded,
                });
            }
            job.request.validate(now)?;
            job.lease.validate(now)?;
            if active != 0 {
                return Err(ErrorCode::Conflict.into());
            }
            let count: i64 = sql(tx.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0)))?;
            if count >= MAX_JOBS || Self::delivery_count(tx)? >= MAX_DELIVERIES {
                return Err(ErrorCode::QuotaExceeded.into());
            }
            sql(tx.execute(
                "INSERT INTO jobs(id,intent,state) VALUES(?1,?2,1)",
                params![job.request.job_id.as_str(), bytes],
            ))?;
            Ok(IntentDecision::IntentRecorded)
        })
    }

    fn new_delivery_id(tx: &Transaction<'_>) -> Result<RequestId> {
        let id: String = sql(
            tx.query_row("SELECT 'd-' || lower(hex(randomblob(16)))", [], |r| {
                r.get(0)
            }),
        )?;
        RequestId::new(id)
    }

    fn check_envelope<T>(&self, id: &RequestId, payload: T) -> Result<()>
    where
        T: envelope::Check,
    {
        payload.check(&self.agent, id)
    }

    fn event(&self, event: JobEvent) -> Result<()> {
        event.validate_shape()?;
        let bytes = encode(&event)?;
        let sequence = format!("{:016x}", event.seq);
        self.transaction(|tx| {
            let old = self.load(tx, &event.job_id)?.ok_or(ErrorCode::Conflict)?;
            if old.job.lease != event.lease {
                return Err(ErrorCode::Conflict.into());
            }
            let prior: Option<Vec<u8>> = sql(tx
                .query_row(
                    "SELECT payload FROM deliveries WHERE job_id=?1 AND kind=0 AND seq=?2",
                    params![event.job_id.as_str(), sequence],
                    |r| r.get(0),
                )
                .optional())?;
            if let Some(prior) = prior {
                return if stored::<JobEvent>(&prior)? == event {
                    Ok(())
                } else {
                    Err(ErrorCode::Conflict.into())
                };
            }
            if old.state.is_terminal() {
                return Err(ErrorCode::Conflict.into());
            }
            event.lease.validate(self.clock.now())?;
            let last: Option<String> = sql(tx.query_row(
                "SELECT max(seq) FROM deliveries WHERE job_id=?1 AND kind=0",
                [event.job_id.as_str()],
                |r| r.get(0),
            ))?;
            if last.as_ref().is_some_and(|s| s >= &sequence) {
                return Err(ErrorCode::Conflict.into());
            }
            let (next, stream, stream_seq) = match &event.body {
                EventBody::State(next)
                    if *next == JobState::Running && old.state.can_transition_to(*next) =>
                {
                    (*next, None, None)
                }
                EventBody::State(_) => return Err(ErrorCode::Conflict.into()),
                EventBody::Output(chunk) if old.state == JobState::Running => {
                    let stream = match chunk.stream {
                        Stream::Stdout => 0_i64,
                        Stream::Stderr => 1,
                    };
                    let seq = format!("{:016x}", chunk.seq);
                    let last: Option<String> = sql(tx.query_row(
                        "SELECT max(stream_seq) FROM deliveries WHERE job_id=?1 AND stream=?2",
                        params![event.job_id.as_str(), stream],
                        |r| r.get(0),
                    ))?;
                    if last.as_ref().is_some_and(|s| s >= &seq) {
                        return Err(ErrorCode::Conflict.into());
                    }
                    (old.state, Some(stream), Some(seq))
                }
                EventBody::Output(_) => return Err(ErrorCode::Conflict.into()),
                EventBody::CancelObserved => (old.state, None, None),
            };
            // Retain one logical delivery slot for completion. Physical disk
            // exhaustion can still block completion; never discard the intent.
            if Self::delivery_count(tx)? >= MAX_DELIVERIES - 1 {
                return Err(ErrorCode::QuotaExceeded.into());
            }
            let id = Self::new_delivery_id(tx)?;
            self.check_envelope(&id, &event)?;
            sql(tx.execute(
                "UPDATE jobs SET state=?1 WHERE id=?2",
                params![state_num(next), event.job_id.as_str()],
            ))?;
            sql(tx.execute(
                "INSERT INTO deliveries(request_id,job_id,kind,seq,stream,stream_seq,payload)
                 VALUES(?1,?2,0,?3,?4,?5,?6)",
                params![
                    id.as_str(),
                    event.job_id.as_str(),
                    sequence,
                    stream,
                    stream_seq,
                    bytes
                ],
            ))?;
            Ok(())
        })
    }

    fn complete(&self, completion: Completion) -> Result<()> {
        completion.validate_shape()?;
        let bytes = encode(&completion)?;
        self.transaction(|tx| {
            let old = self
                .load(tx, &completion.job_id)?
                .ok_or(ErrorCode::Conflict)?;
            if old.job.lease != completion.lease {
                return Err(ErrorCode::Conflict.into());
            }
            if let Some(prior) = old.completion {
                return if prior == completion {
                    Ok(())
                } else {
                    Err(ErrorCode::Conflict.into())
                };
            }
            let next = completion_state(&completion.body);
            if !old.state.can_transition_to(next) {
                return Err(ErrorCode::Conflict.into());
            }
            // Expired leases cannot create new normal outcomes. Trusted recovery
            // may persist UnknownOutcome without claiming execution or stop.
            if next != JobState::UnknownOutcome {
                completion.lease.validate(self.clock.now())?;
            }
            if let CompletionBody::Succeeded(value) = &completion.body {
                Response {
                    protocol_version: VERSION,
                    request_id: old.job.request.request_id.clone(),
                    agent_id: self.agent.clone(),
                    job_id: completion.job_id.clone(),
                    outcome: Outcome::Success(value.clone()),
                }
                .validate_for(&old.job.request)?;
            }
            if Self::delivery_count(tx)? >= MAX_DELIVERIES {
                return Err(ErrorCode::QuotaExceeded.into());
            }
            let id = Self::new_delivery_id(tx)?;
            self.check_envelope(&id, &completion)?;
            sql(tx.execute(
                "UPDATE jobs SET state=?1,completion=?2 WHERE id=?3",
                params![state_num(next), bytes, completion.job_id.as_str()],
            ))?;
            sql(tx.execute(
                "INSERT INTO deliveries(request_id,job_id,kind,payload) VALUES(?1,?2,1,?3)",
                params![id.as_str(), completion.job_id.as_str(), bytes],
            ))?;
            Ok(())
        })
    }

    fn recover(&self) -> Result<Vec<RecoveryRecord>> {
        self.transaction(|tx| {
            let count = Self::active_count(tx)?;
            if count > 1 {
                return Err(ErrorCode::Unavailable.into());
            }
            let id: Option<String> = sql(tx
                .query_row(
                    "SELECT id FROM jobs WHERE completion IS NULL LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional())?;
            match id {
                None => Ok(vec![]),
                Some(id) => {
                    let id = JobId::new(id).map_err(|_| ErrorCode::Unavailable)?;
                    let rec = self.load(tx, &id)?.ok_or(ErrorCode::Unavailable)?;
                    Ok(vec![RecoveryRecord {
                        job: rec.job,
                        state: rec.state,
                    }])
                }
            }
        })
    }

    fn pending(&self, limit: u16) -> Result<Vec<PendingDelivery>> {
        if !(1..=MAX_DELIVERY_BATCH).contains(&limit) {
            return Err(ErrorCode::InvalidRequest.into());
        }
        self.transaction(|tx| {
            let mut stmt = sql(tx.prepare(
                "SELECT request_id,job_id,kind,payload FROM deliveries
                 WHERE acked=0 ORDER BY ordinal LIMIT ?1",
            ))?;
            let mut rows = sql(stmt.query([i64::from(limit)]))?;
            let mut result = Vec::new();
            while let Some(row) = sql(rows.next())? {
                let id = RequestId::new(sql(row.get::<_, String>(0))?)
                    .map_err(|_| ErrorCode::Unavailable)?;
                let job_id = JobId::new(sql(row.get::<_, String>(1))?)
                    .map_err(|_| ErrorCode::Unavailable)?;
                let rec = self.load(tx, &job_id)?.ok_or(ErrorCode::Unavailable)?;
                let bytes: Vec<u8> = sql(row.get(3))?;
                let payload = match sql(row.get::<_, i64>(2))? {
                    0 => {
                        let event: JobEvent = stored(&bytes)?;
                        if event.job_id != job_id || event.lease != rec.job.lease {
                            return Err(ErrorCode::Unavailable.into());
                        }
                        event.validate_shape()?;
                        self.check_envelope(&id, &event)?;
                        DeliveryPayload::Event(event)
                    }
                    1 => {
                        let c: Completion = stored(&bytes)?;
                        if rec.completion.as_ref() != Some(&c) {
                            return Err(ErrorCode::Unavailable.into());
                        }
                        self.check_envelope(&id, &c)?;
                        DeliveryPayload::Completion(c)
                    }
                    _ => return Err(ErrorCode::Unavailable.into()),
                };
                result.push(PendingDelivery {
                    request_id: id,
                    payload,
                });
            }
            Ok(result)
        })
    }

    fn ack(&self, id: RequestId) -> Result<()> {
        self.transaction(|tx| {
            let changed = sql(tx.execute(
                "UPDATE deliveries SET acked=1 WHERE request_id=?1",
                [id.as_str()],
            ))?;
            if changed != 1 {
                return Err(ErrorCode::Conflict.into());
            }
            Ok(())
        })
    }
}

// Check the worst-case encoded deadline (20 decimal digits), actual agent and
// delivery ID. The transport must use the same ID and agent when delivering.
mod envelope {
    use super::*;
    pub(super) trait Check {
        fn check(self, agent: &AgentId, id: &RequestId) -> Result<()>;
    }
    macro_rules! impl_check {
        ($($t:ty),+) => {$(
            impl Check for &$t {
                fn check(self, agent: &AgentId, id: &RequestId) -> Result<()> {
                    encode(&DeviceRequest {
                        protocol_version: VERSION,
                        request_id: id.clone(),
                        agent_id: agent.clone(),
                        deadline: u64::MAX,
                        payload: self,
                    }).map(|_| ())
                }
            }
        )+};
    }
    impl_check!(JobEvent, Completion);
}

impl JobStore for SqliteJobStore {
    fn record_intent(&self, job: LeasedJob) -> BoxFuture<'_, IntentDecision> {
        Box::pin(async move { self.intent(job) })
    }
    fn append_event(&self, event: JobEvent) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.event(event) })
    }
    fn record_completion(&self, completion: Completion) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.complete(completion) })
    }
    fn state(&self, job_id: JobId) -> BoxFuture<'_, Option<JobState>> {
        Box::pin(async move { self.transaction(|tx| Ok(self.load(tx, &job_id)?.map(|r| r.state))) })
    }
    fn recover_incomplete(&self) -> BoxFuture<'_, Vec<RecoveryRecord>> {
        Box::pin(async move { self.recover() })
    }
    fn pending_delivery(&self, limit: u16) -> BoxFuture<'_, Vec<PendingDelivery>> {
        Box::pin(async move { self.pending(limit) })
    }
    fn acknowledge_delivery(&self, id: RequestId) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.ack(id) })
    }
}

/// Durable v0.2 store implementation.
pub mod v2;

/// Ordered, fail-closed receipt delivery worker.
pub mod delivery;
