//! Bounded thin-mode connection pool for callers that need reusable sessions.
//!
//! `Cx`-first and `async` (B1): callers get bounded session reuse without a
//! Tokio/r2d2 boundary, and cancellation is observed through explicit
//! `&asupersync::Cx` checkpoints around checkout and through the native-async
//! DB calls themselves. A cancelled call or an uncertain failure discards the
//! checked-out connection DIRTY so a torn round trip can never be reused. An
//! invalidated metadata READ ONLY snapshot can return to idle after a proven
//! rollback and liveness check. A known safe, idempotent read failure may be
//! retried once under the shared driver taxonomy; only the final result decides
//! whether the session can return to the idle set.
//!
//! ## Sizing and failover posture (B4)
//!
//! `PoolSettings::max_size` is a *ceiling*; the effective ceiling applied at
//! construction is `min(max_size, cpu*2+1)` (plan §10) via
//! [`PoolSettings::resolved`]. Checkout waits up to `acquire_timeout_secs` for a
//! free or newly-openable connection and then returns a `Pool` (BUSY) error.
//! Exhausted checkouts park on the pool-local cancel-safe FIFO admission queue. One
//! freed slot wakes one live waiter, queued callers cannot be bypassed by new
//! arrivals, and a dropped head waiter hands the permit to its successor. A
//! bounded cancellation checkpoint wakes at most the waiting task; it never
//! removes and re-enqueues an admission waiter. [`PoolMetrics`] exposes the
//! checkout accounting and retained quarantine capacity. `is_balanced` proves
//! completed client checkout accounting, not zero Oracle server sessions.
//! `is_bounded` includes abandoned observation slots whose server retirement is
//! unconfirmed. Abandoned logons can recover after transport retirement and a
//! bounded grace; established query quarantines retain their charge until shutdown.

use std::collections::{HashMap, VecDeque};
use std::future::Future as StdFuture;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll as TaskPoll, Waker as TaskWaker};
use std::time::Duration;

use asupersync::{Cx, RegionId, TaskId, Time};
use async_trait::async_trait;

use crate::connection::{DbRequestQuota, OracleConnection, RustOracleConnection, db_checkpoint};
use crate::error::{DbError, RetryPolicy};
use crate::types::{
    OracleBackend, OracleBind, OracleConnectOptions, OracleConnectionInfo, OracleRow,
};

type PooledConnection = Box<dyn OracleConnection>;

/// Shared lifecycle/configuration seam for either primary backend. An absent
/// configuration lazily owns one spare slot; an explicit None disables it.
#[derive(Default)]
pub(crate) struct PolicyObservationSource {
    pool: Mutex<Option<Option<OraclePool>>>,
}

impl PolicyObservationSource {
    pub(crate) fn get(&self) -> Option<OraclePool> {
        self.pool
            .lock()
            .ok()
            .and_then(|source| source.clone().flatten())
    }

    pub(crate) fn configure(
        &self,
        opts: &OracleConnectOptions,
        pool: Option<OraclePool>,
    ) -> Result<(), DbError> {
        if pool
            .as_ref()
            .is_some_and(|pool| !pool.matches_profile(opts))
        {
            return Err(DbError::Internal(
                "policy observation source belongs to a different profile".to_owned(),
            ));
        }
        *self.pool.lock().map_err(|_| {
            DbError::Internal("policy observation source lock poisoned".to_owned())
        })? = Some(pool);
        Ok(())
    }

    pub(crate) async fn acquire(
        &self,
        cx: &Cx,
        opts: &OracleConnectOptions,
    ) -> Result<Box<dyn OracleConnection>, DbError> {
        let pool = self
            .pool
            .lock()
            .map_err(|_| DbError::Internal("policy observation source lock poisoned".to_owned()))?
            .get_or_insert_with(|| Some(OraclePool::observation_source(opts.clone())))
            .clone();
        match pool {
            Some(pool) => pool.open_policy_observation_session(cx).await,
            None => Err(DbError::Pool(
                "profile connection budget has no observation slot".to_owned(),
            )),
        }
    }

    pub(crate) async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        let source = self
            .pool
            .lock()
            .map_err(|_| DbError::Internal("policy observation source lock poisoned".to_owned()))?
            .clone()
            .flatten();
        match source {
            Some(pool) => pool.close(cx).await,
            None => Ok(()),
        }
    }
}

/// Opens profile sessions for the bounded shared source.
#[derive(Clone, Debug)]
pub struct OracleConnectionManager {
    opts: OracleConnectOptions,
}

impl OracleConnectionManager {
    /// A manager for the given connect options.
    #[must_use]
    pub fn new(opts: OracleConnectOptions) -> Self {
        OracleConnectionManager { opts }
    }
}

impl OracleConnectionManager {
    async fn connect(
        &self,
        cx: &Cx,
        observation: bool,
        custody: Option<&ObservationLogonCustody>,
    ) -> Result<PooledConnection, DbError> {
        // This owner drops after the nested async connector and its socket.
        // A synchronous alternate adds its own owner until its actor exits.
        let _owner = custody.map(ObservationLogonCustody::hold);
        db_checkpoint(cx, "oracle_pool.connect.before")?;
        let conn: PooledConnection = if observation {
            crate::connection::connect_oracle_with_logon_custody(
                cx,
                self.opts.clone(),
                custody.cloned(),
            )
            .await?
        } else {
            Box::new(RustOracleConnection::connect(cx, self.opts.clone()).await?)
        };
        db_checkpoint(cx, "oracle_pool.connect.after")?;
        Ok(conn)
    }

    async fn is_valid(&self, cx: &Cx, conn: &PooledConnection) -> Result<(), DbError> {
        conn.ping(cx).await
    }

    async fn has_broken(&self, cx: &Cx, conn: &PooledConnection) -> bool {
        conn.ping(cx).await.is_err()
    }
}

/// Pool sizing knobs (mirrors `oraclemcp_config::PoolConfig`; kept independent
/// so this crate stays config-agnostic).
#[derive(Clone, Copy, Debug)]
pub struct PoolSettings {
    /// Maximum pooled connections.
    pub max_size: u32,
    /// Minimum idle connections.
    pub min_idle: u32,
    /// Seconds to wait for a connection before `BUSY`.
    pub acquire_timeout_secs: u64,
    /// Per-connection statement-cache size for pool-created sessions.
    pub statement_cache_size: u32,
}

/// Largest supported pool-checkout wait, matching the strict config contract.
const MAX_POOL_ACQUIRE_TIMEOUT_SECS: u64 = 60 * 60;
const POOL_CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);
impl Default for PoolSettings {
    fn default() -> Self {
        PoolSettings {
            max_size: 16,
            min_idle: 2,
            acquire_timeout_secs: 5,
            statement_cache_size: 50,
        }
    }
}

/// The CPU-derived sizing ceiling from plan §10: `cpu * 2 + 1`, where `cpu`
/// is the available parallelism (defaulting to 1 when the platform cannot
/// report it). The configured `max_size` is treated as a hard ceiling, so the
/// effective ceiling is `min(configured_max_size, cpu * 2 + 1)`.
///
/// Kept as a free function (not a `PoolSettings` method) so the derivation is
/// testable with an injected `cpu` count independent of the host.
#[must_use]
fn cpu_derived_ceiling(cpu: u32) -> u32 {
    cpu.saturating_mul(2).saturating_add(1)
}

/// Available parallelism reported by the platform, clamped to at least 1.
#[must_use]
fn available_cpus() -> u32 {
    std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
        .unwrap_or(1)
        .max(1)
}

impl PoolSettings {
    /// Resolve the effective sizing for the async path (B4; plan §10).
    ///
    /// `max_size` is clamped to `min(configured, cpu * 2 + 1)` — the configured
    /// value is the documented ceiling, and the CPU-derived figure keeps a
    /// large configured ceiling (e.g. the default 16) from over-provisioning
    /// sessions on a small host. `min_idle` is then clamped to the resolved
    /// `max_size`, and every field is forced into its valid range so a
    /// hand-rolled `PoolSettings` can never build a degenerate pool. The static
    /// config default (`max_size = 16`) remains the ceiling; this is where the
    /// CPU-derived sizing the config doc-comment promises is actually applied.
    #[must_use]
    pub fn resolved(self) -> Self {
        self.resolved_for_cpus(available_cpus())
    }

    /// `resolved` against an explicit `cpu` count (deterministic; used by the
    /// async-path sizing tests so the verdict does not depend on the host).
    #[must_use]
    pub fn resolved_for_cpus(self, cpu: u32) -> Self {
        let configured = self.max_size.max(1);
        let max_size = configured.min(cpu_derived_ceiling(cpu)).max(1);
        PoolSettings {
            max_size,
            min_idle: self.min_idle.min(max_size),
            acquire_timeout_secs: self.acquire_timeout_secs.max(1),
            statement_cache_size: self.statement_cache_size,
        }
    }
}

/// A point-in-time snapshot of pool checkout accounting (B3/B4).
///
/// Used by the load/soak harness to assert balanced client checkouts: across a run,
/// `acquired` must equal `released + discarded` and, once every client has
/// finished, `in_use` must be `0` while `open` never exceeds `max_size`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolMetrics {
    /// Charged session slots (idle + in-use + quarantined). A disposed client
    /// transport does not prove that Oracle retired its server session.
    pub open: u32,
    /// Connections currently idle (available for checkout).
    pub idle: u32,
    /// Connections currently checked out (in flight).
    pub in_use: u32,
    /// Configured maximum (the bound `open` must never exceed).
    pub max_size: u32,
    /// Total successful checkouts over the pool's lifetime.
    pub acquired: u64,
    /// Total clean check-ins (connection returned to the idle set).
    pub released: u64,
    /// Total dirty discards (errored/cancelled/broken — connection NOT reused).
    pub discarded: u64,
}

impl PoolMetrics {
    /// Whether checkout accounting balances: every acquire has either been
    /// returned clean or discarded dirty, and nothing is still checked out.
    /// Quarantined capacity and lingering server sessions require separate
    /// accounting/census; this predicate does not prove server retirement.
    #[must_use]
    pub fn is_balanced(&self) -> bool {
        self.in_use == 0 && self.acquired == self.released + self.discarded
    }

    /// Whether the open-connection count respects the configured ceiling.
    #[must_use]
    pub fn is_bounded(&self) -> bool {
        self.open <= self.max_size
    }
}

struct PoolState {
    idle: Vec<PooledConnection>,
    quarantined: Vec<QuarantinedObservation>,
    open_count: u32,
    /// Once shutdown begins, no checkout may create or reuse a session and a
    /// late check-in is discarded instead of returning to the idle set.
    closing: bool,
    /// In-flight (checked-out) connections — the difference between a checkout
    /// and its matching check-in. Drives the zero-leaked-session accounting.
    in_use: u32,
    /// Lifetime checkout/return/discard counters (B3/B4 leak accounting).
    acquired: u64,
    released: u64,
    discarded: u64,
}

struct QuarantinedObservation {
    // A cancelled logon may have created a server session before returning a
    // client handle. Its transport future is dropped, but capacity stays held.
    connection: Option<PooledConnection>,
    // Keep admission charged even after sending a best-effort interrupt/EOF.
    // In-band cancellation need not stop a server-side PL/SQL sleep.
    _permit: Option<PoolCapacityPermit>,
    logon_custody: Option<ObservationLogonCustody>,
}

// A closed logon transport does not prove immediate server retirement. The
// operator-approved bounded retirement policy retains its charge for a further
// 30 seconds. Established query quarantines have no logon ticket and retain
// their existing source-close-only treatment.
const OBSERVATION_LOGON_RETIRE_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(crate) struct ObservationLogonCustody {
    state: Arc<Mutex<ObservationLogonState>>,
}

struct ObservationLogonState {
    owners: usize,
    closed_at: Option<std::time::Instant>,
}

pub(crate) struct ObservationLogonOwner {
    custody: ObservationLogonCustody,
}

impl ObservationLogonCustody {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(ObservationLogonState {
                owners: 0,
                closed_at: Some(std::time::Instant::now()),
            })),
        }
    }

    pub(crate) fn hold(&self) -> ObservationLogonOwner {
        if let Ok(mut state) = self.state.lock() {
            state.owners = state.owners.saturating_add(1);
            state.closed_at = None;
        }
        ObservationLogonOwner {
            custody: self.clone(),
        }
    }

    pub(crate) fn transport_closed_for(&self, now: std::time::Instant, grace: Duration) -> bool {
        self.state.lock().is_ok_and(|state| {
            state.owners == 0
                && state.closed_at.is_some_and(|closed_at| {
                    now.checked_duration_since(closed_at)
                        .is_some_and(|elapsed| elapsed >= grace)
                })
        })
    }
}

impl Drop for ObservationLogonOwner {
    fn drop(&mut self) {
        if let Ok(mut state) = self.custody.state.lock() {
            if let Some(remaining) = state.owners.checked_sub(1) {
                state.owners = remaining;
                if remaining == 0 {
                    state.closed_at = Some(std::time::Instant::now());
                }
            } else {
                state.closed_at = None;
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PoolRequestLimits {
    deadline: Option<Time>,
    quota: Option<DbRequestQuota>,
    metadata_read_only: Option<oraclemcp_guard::SessionLevelState>,
}

type PoolRequestKey = (RegionId, TaskId);

/// Restores the calling task's metadata transaction policy when a request ends.
/// This owns its pool state, so it also survives profile replacement without
/// borrowing the dispatcher or leaking a policy into another client task.
pub struct MetadataReadOnlyScope {
    limits: Arc<Mutex<HashMap<PoolRequestKey, PoolRequestLimits>>>,
    key: PoolRequestKey,
    previous: Option<oraclemcp_guard::SessionLevelState>,
}

impl Drop for MetadataReadOnlyScope {
    fn drop(&mut self) {
        match self.limits.lock() {
            Ok(mut limits) => {
                let entry = limits.entry(self.key).or_default();
                entry.metadata_read_only = self.previous.take();
                if entry.deadline.is_none()
                    && entry.quota.is_none()
                    && entry.metadata_read_only.is_none()
                {
                    limits.remove(&self.key);
                }
            }
            Err(error) => tracing::error!(error = %error, "metadata request scope restore failed"),
        }
    }
}

/// Private FIFO checkout admission. Unlike the upstream semaphore, this owns
/// every state transition around a user-owned `Waker`: the state is committed
/// before a callback and recovered if that callback panics.
#[derive(Clone, Debug)]
struct PoolCapacity {
    state: Arc<Mutex<PoolCapacityState>>,
}

#[derive(Debug)]
struct PoolCapacityState {
    total: usize,
    available: usize,
    /// Includes both permits returned to callers and grants awaiting a waiter
    /// future's next poll.
    held: usize,
    closed: bool,
    next_waiter_id: u64,
    waiters: VecDeque<PoolCapacityWaiter>,
}

#[derive(Debug)]
struct PoolCapacityWaiter {
    id: u64,
    phase: PoolCapacityWaiterPhase,
    waker: Option<TaskWaker>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolCapacityWaiterPhase {
    Waiting,
    Granted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolCapacityAcquireError {
    Closed,
    Poisoned,
    WaiterIdExhausted,
    WaiterQueueAllocationFailed,
    PolledAfterCompletion,
}

#[derive(Debug)]
struct PoolCapacityAcquire {
    capacity: PoolCapacity,
    waiter: Option<u64>,
    completed: bool,
}

#[derive(Debug)]
struct PoolCapacityPermit {
    capacity: PoolCapacity,
    active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolCapacityPoll {
    Pending,
    Acquired,
    Retry,
    Error(PoolCapacityAcquireError),
}

impl PoolCapacityState {
    fn has_waiting(&self) -> bool {
        self.waiters
            .iter()
            .any(|waiter| waiter.phase == PoolCapacityWaiterPhase::Waiting)
    }

    fn assert_invariant(&self) {
        debug_assert!(self.available <= self.total);
        debug_assert!(self.held <= self.total);
        debug_assert_eq!(self.available.checked_add(self.held), Some(self.total));
    }

    fn claim_available(&mut self) -> bool {
        if self.available == 0 || self.held == self.total {
            return false;
        }
        self.available -= 1;
        self.held += 1;
        self.assert_invariant();
        true
    }

    fn release_claim(&mut self) -> bool {
        let Some(held) = self.held.checked_sub(1) else {
            return false;
        };
        let Some(available) = self.available.checked_add(1) else {
            return false;
        };
        self.held = held;
        self.available = available;
        self.assert_invariant();
        true
    }
}

impl PoolCapacity {
    fn new(permits: usize) -> Self {
        PoolCapacity {
            state: Arc::new(Mutex::new(PoolCapacityState {
                total: permits,
                available: permits,
                held: 0,
                closed: false,
                next_waiter_id: 0,
                waiters: VecDeque::new(),
            })),
        }
    }

    fn acquire(&self) -> PoolCapacityAcquire {
        PoolCapacityAcquire {
            capacity: self.clone(),
            waiter: None,
            completed: false,
        }
    }

    /// Select the next runnable FIFO waiter while the capacity state is held.
    /// The selected waker is returned to be invoked only after the mutex guard
    /// has dropped.
    fn grant_next_locked(state: &mut PoolCapacityState) -> Option<(u64, TaskWaker)> {
        if state.closed || state.available == 0 {
            return None;
        }

        loop {
            let index = state
                .waiters
                .iter()
                .position(|waiter| waiter.phase == PoolCapacityWaiterPhase::Waiting)?;
            let (waiter_id, waker) = {
                let waiter = state
                    .waiters
                    .get_mut(index)
                    .expect("FIFO waiter index remains valid while locked");
                waiter.phase = PoolCapacityWaiterPhase::Granted;
                (waiter.id, waiter.waker.take())
            };

            let Some(waker) = waker else {
                let _ = state.waiters.remove(index);
                continue;
            };
            if state.claim_available() {
                return Some((waiter_id, waker));
            }

            let waiter = state
                .waiters
                .get_mut(index)
                .expect("granted waiter remains valid while locked");
            waiter.phase = PoolCapacityWaiterPhase::Waiting;
            waiter.waker = Some(waker);
            return None;
        }
    }

    /// Wake a granted waiter. A panic from safe `Wake::wake` cannot strand
    /// capacity: revoke that unconsumed grant, restore its slot, then continue
    /// with the next live waiter.
    fn dispatch(&self, mut next: Option<(u64, TaskWaker)>) {
        while let Some((waiter_id, waker)) = next {
            if std::panic::catch_unwind(move || waker.wake()).is_ok() {
                return;
            }

            tracing::warn!("pool capacity waker panicked; revoking its unconsumed grant");
            let mut removed = None;
            next = match self.state.lock() {
                Ok(mut state) => {
                    if let Some(index) = state.waiters.iter().position(|waiter| {
                        waiter.id == waiter_id && waiter.phase == PoolCapacityWaiterPhase::Granted
                    }) {
                        removed = state.waiters.remove(index);
                        if state.release_claim() && !state.closed {
                            Self::grant_next_locked(&mut state)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                Err(error) => {
                    tracing::error!(error = %error, "pool capacity state poisoned after waker panic");
                    None
                }
            };
            // A Waker's destructor is also foreign code; do not run it while
            // the capacity mutex is held.
            drop(removed);
        }
    }

    fn release(&self) {
        let next = match self.state.lock() {
            Ok(mut state) => {
                if !state.release_claim() || state.closed {
                    None
                } else {
                    Self::grant_next_locked(&mut state)
                }
            }
            Err(error) => {
                tracing::error!(error = %error, "pool capacity state poisoned while releasing a permit");
                None
            }
        };
        self.dispatch(next);
    }

    fn close(&self) {
        let waiters = match self.state.lock() {
            Ok(mut state) => {
                if state.closed {
                    return;
                }
                state.closed = true;
                let grants = state
                    .waiters
                    .iter()
                    .filter(|waiter| waiter.phase == PoolCapacityWaiterPhase::Granted)
                    .count();
                debug_assert!(grants <= state.held);
                state.held = state.held.saturating_sub(grants);
                state.available = state.available.saturating_add(grants).min(state.total);
                state.assert_invariant();
                std::mem::take(&mut state.waiters)
            }
            Err(error) => {
                tracing::error!(error = %error, "pool capacity state poisoned while closing");
                return;
            }
        };

        for waiter in waiters {
            if let Some(waker) = waiter.waker
                && std::panic::catch_unwind(move || waker.wake()).is_err()
            {
                tracing::warn!("pool capacity close waker panicked");
            }
        }
    }

    #[cfg(test)]
    fn waiter_count(&self) -> Result<usize, PoolCapacityAcquireError> {
        self.state
            .lock()
            .map(|state| state.waiters.len())
            .map_err(|_| PoolCapacityAcquireError::Poisoned)
    }

    #[cfg(test)]
    fn lock_is_available(&self) -> bool {
        self.state.try_lock().is_ok()
    }
}

impl StdFuture for PoolCapacityAcquire {
    type Output = Result<PoolCapacityPermit, PoolCapacityAcquireError>;

    fn poll(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> TaskPoll<Self::Output> {
        let this = self.get_mut();
        if this.completed {
            return TaskPoll::Ready(Err(PoolCapacityAcquireError::PolledAfterCompletion));
        }

        // Cloning a user-supplied Waker may itself execute foreign code, so it
        // happens before acquiring the capacity mutex.
        let mut supplied_waker = Some(context.waker().clone());
        loop {
            let mut retired_waker = None;
            let mut removed_waiter = None;
            let action = match this.capacity.state.lock() {
                Ok(mut state) => {
                    if state.closed {
                        if let Some(waiter_id) = this.waiter.take()
                            && let Some(index) = state
                                .waiters
                                .iter()
                                .position(|waiter| waiter.id == waiter_id)
                        {
                            let was_granted =
                                state.waiters[index].phase == PoolCapacityWaiterPhase::Granted;
                            removed_waiter = state.waiters.remove(index);
                            if was_granted {
                                let _ = state.release_claim();
                            }
                        }
                        PoolCapacityPoll::Error(PoolCapacityAcquireError::Closed)
                    } else if let Some(waiter_id) = this.waiter {
                        if let Some(index) = state
                            .waiters
                            .iter()
                            .position(|waiter| waiter.id == waiter_id)
                        {
                            if state.waiters[index].phase == PoolCapacityWaiterPhase::Granted {
                                removed_waiter = state.waiters.remove(index);
                                this.waiter = None;
                                PoolCapacityPoll::Acquired
                            } else {
                                let replacement = supplied_waker
                                    .take()
                                    .expect("each pending poll supplies a Waker");
                                let waiter = state
                                    .waiters
                                    .get_mut(index)
                                    .expect("FIFO waiter index remains valid while locked");
                                retired_waker = waiter.waker.replace(replacement);
                                PoolCapacityPoll::Pending
                            }
                        } else {
                            this.waiter = None;
                            PoolCapacityPoll::Retry
                        }
                    } else if !state.has_waiting() && state.claim_available() {
                        PoolCapacityPoll::Acquired
                    } else if state.next_waiter_id == u64::MAX {
                        PoolCapacityPoll::Error(PoolCapacityAcquireError::WaiterIdExhausted)
                    } else if state.waiters.try_reserve(1).is_err() {
                        PoolCapacityPoll::Error(
                            PoolCapacityAcquireError::WaiterQueueAllocationFailed,
                        )
                    } else {
                        let waiter_id = state.next_waiter_id;
                        state.next_waiter_id += 1;
                        state.waiters.push_back(PoolCapacityWaiter {
                            id: waiter_id,
                            phase: PoolCapacityWaiterPhase::Waiting,
                            waker: supplied_waker.take(),
                        });
                        this.waiter = Some(waiter_id);
                        PoolCapacityPoll::Pending
                    }
                }
                Err(_) => PoolCapacityPoll::Error(PoolCapacityAcquireError::Poisoned),
            };

            match action {
                PoolCapacityPoll::Retry => {
                    drop(retired_waker);
                    drop(removed_waiter);
                }
                PoolCapacityPoll::Pending => {
                    drop(retired_waker);
                    drop(removed_waiter);
                    drop(supplied_waker.take());
                    return TaskPoll::Pending;
                }
                PoolCapacityPoll::Acquired => {
                    this.completed = true;
                    let permit = PoolCapacityPermit {
                        capacity: this.capacity.clone(),
                        active: true,
                    };
                    drop(retired_waker);
                    drop(removed_waiter);
                    drop(supplied_waker.take());
                    return TaskPoll::Ready(Ok(permit));
                }
                PoolCapacityPoll::Error(error) => {
                    this.completed = true;
                    drop(retired_waker);
                    drop(removed_waiter);
                    drop(supplied_waker.take());
                    return TaskPoll::Ready(Err(error));
                }
            }
        }
    }
}

impl Drop for PoolCapacityAcquire {
    fn drop(&mut self) {
        let Some(waiter_id) = self.waiter.take() else {
            return;
        };

        let mut removed = None;
        let next = match self.capacity.state.lock() {
            Ok(mut state) => {
                if let Some(index) = state
                    .waiters
                    .iter()
                    .position(|waiter| waiter.id == waiter_id)
                {
                    let was_granted =
                        state.waiters[index].phase == PoolCapacityWaiterPhase::Granted;
                    removed = state.waiters.remove(index);
                    let should_dispatch = if was_granted {
                        state.release_claim()
                    } else {
                        state.available > 0
                    };
                    if should_dispatch && !state.closed {
                        PoolCapacity::grant_next_locked(&mut state)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Err(error) => {
                tracing::error!(error = %error, "pool capacity state poisoned while dropping an acquire future");
                None
            }
        };
        self.capacity.dispatch(next);
        drop(removed);
    }
}

impl Drop for PoolCapacityPermit {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.capacity.release();
        }
    }
}

/// A small async thin-mode Oracle connection pool.
#[derive(Clone)]
pub struct OraclePool {
    manager: OracleConnectionManager,
    settings: PoolSettings,
    state: Arc<Mutex<PoolState>>,
    /// One permit is held from checkout admission until the connection state is
    /// returned or discarded. The local FIFO queue supplies ordering,
    /// anti-barging, and cancellation baton handoff.
    capacity: PoolCapacity,
    /// Request limits are keyed by the explicit Asupersync task identity, not
    /// stored as one mutable pool-wide value. Concurrent callers therefore
    /// cannot overwrite or restore each other's absolute deadlines/quotas.
    request_limits: Arc<Mutex<HashMap<PoolRequestKey, PoolRequestLimits>>>,
    observation_acquire_failure: Arc<Mutex<Option<std::time::Instant>>>,
}

impl OraclePool {
    pub(crate) fn matches_profile(&self, opts: &OracleConnectOptions) -> bool {
        &self.manager.opts == opts
    }
    pub(crate) fn observation_source(opts: OracleConnectOptions) -> Self {
        let settings = PoolSettings {
            max_size: 1,
            min_idle: 0,
            ..PoolSettings::default()
        };
        Self {
            manager: OracleConnectionManager::new(opts),
            settings,
            state: Arc::new(Mutex::new(PoolState {
                idle: Vec::new(),
                quarantined: Vec::new(),
                open_count: 0,
                closing: false,
                in_use: 0,
                acquired: 0,
                released: 0,
                discarded: 0,
            })),
            capacity: PoolCapacity::new(1),
            request_limits: Arc::new(Mutex::new(HashMap::new())),
            observation_acquire_failure: Arc::new(Mutex::new(None)),
        }
    }
    fn request_key(cx: &Cx) -> PoolRequestKey {
        (cx.region_id(), cx.task_id())
    }

    fn request_limits_for(&self, cx: &Cx) -> Result<PoolRequestLimits, DbError> {
        self.request_limits
            .lock()
            .map(|limits| {
                limits
                    .get(&Self::request_key(cx))
                    .cloned()
                    .unwrap_or_default()
            })
            .map_err(|err| DbError::Internal(format!("pool request-limits lock poisoned: {err}")))
    }

    fn update_request_limits(
        &self,
        cx: &Cx,
        update: impl FnOnce(&mut PoolRequestLimits),
    ) -> Result<(), DbError> {
        let key = Self::request_key(cx);
        let mut limits = self.request_limits.lock().map_err(|err| {
            DbError::Internal(format!("pool request-limits lock poisoned: {err}"))
        })?;
        update(limits.entry(key).or_default());
        if limits.get(&key).is_some_and(|limits| {
            limits.deadline.is_none()
                && limits.quota.is_none()
                && limits.metadata_read_only.is_none()
        }) {
            limits.remove(&key);
        }
        Ok(())
    }

    /// Build a pool, eagerly establishing `min_idle` connections (so a bad
    /// profile fails fast). Requires a reachable database.
    pub async fn connect(
        cx: &Cx,
        opts: OracleConnectOptions,
        settings: PoolSettings,
    ) -> Result<Self, DbError> {
        let manager = OracleConnectionManager::new(opts);
        // B4: apply the plan §10 CPU-derived sizing ceiling — the configured
        // `max_size` is the ceiling, the effective is `min(configured,
        // cpu*2+1)`. This is the single place the config's documented
        // "cpu-derived sizing is applied at pool construction" actually happens.
        let settings = settings.resolved();
        let mut idle: Vec<PooledConnection> = Vec::new();
        let deadline =
            checkout_deadline(asupersync::time::wall_now(), settings.acquire_timeout_secs)?;
        for _ in 0..settings.min_idle {
            let acquisition =
                asupersync::time::timeout_at(deadline, manager.connect(cx, false, None))
                    .await
                    .map_err(|_| pool_acquire_timeout())
                    .and_then(|result| result);
            match acquisition {
                Ok(connection) => idle.push(connection),
                Err(error) => {
                    // Failed eager bootstrap must release sessions already
                    // established before the failing logon, even if cancelled.
                    for connection in idle {
                        if let Err(error) = connection.close(cx).await {
                            tracing::warn!(error = %error, "pool bootstrap session cleanup failed");
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(OraclePool {
            manager,
            settings,
            state: Arc::new(Mutex::new(PoolState {
                open_count: idle.len() as u32,
                idle,
                quarantined: Vec::new(),
                closing: false,
                in_use: 0,
                acquired: 0,
                released: 0,
                discarded: 0,
            })),
            capacity: PoolCapacity::new(settings.max_size as usize),
            request_limits: Arc::new(Mutex::new(HashMap::new())),
            observation_acquire_failure: Arc::new(Mutex::new(None)),
        })
    }

    /// Current charged slots, including quarantined observation connections.
    ///
    /// A poisoned accounting lock reports the resolved ceiling, which keeps
    /// callers conservative rather than fabricating healthy spare capacity.
    #[must_use]
    pub fn state_connections(&self) -> u32 {
        match self.state.lock() {
            Ok(state) => state.open_count,
            Err(error) => {
                tracing::error!(error = %error, "pool state poisoned while reading connection count");
                self.settings.max_size
            }
        }
    }

    /// Slots charged for abandoned observations. Pending logons retain their
    /// charge through transport retirement and its grace period; established
    /// query quarantines retain it until source shutdown.
    #[must_use]
    pub fn quarantined_connections(&self) -> u32 {
        self.state
            .lock()
            .map(|state| state.quarantined.len() as u32)
            .unwrap_or(self.settings.max_size)
    }

    /// The settings actually in force after CPU-derived resolution (B4).
    #[must_use]
    pub fn settings(&self) -> PoolSettings {
        self.settings
    }

    /// Log off every idle physical session and prevent future reuse.
    ///
    /// A lane calls this only after it has stopped dispatching through the
    /// pool. If a checkout is still unwinding, its check-in observes `closing`
    /// and discards that session instead of putting it back into the idle set.
    pub async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        let (idle, quarantined) = {
            let mut state = self
                .state
                .lock()
                .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
            state.closing = true;
            let idle = std::mem::take(&mut state.idle);
            let quarantined = std::mem::take(&mut state.quarantined);
            state.open_count = state
                .open_count
                .saturating_sub((idle.len() + quarantined.len()) as u32);
            (idle, quarantined)
        };
        self.capacity.close();

        let mut first_error = None;
        for connection in idle {
            if let Err(error) = connection.close(cx).await {
                tracing::warn!(error = %error, "pooled Oracle session logical close failed");
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        for retired in quarantined {
            // A dropped observation may still own an undisposed wire. Source
            // shutdown also gives it a bounded terminal-disposal attempt.
            if let Some(connection) = retired.connection
                && let Err(error) = connection.cancel_and_close(cx).await
            {
                tracing::warn!(error = %error, "quarantined observer transport disposal failed");
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// A snapshot of checkout accounting (B3/B4 zero-leaked-session evidence).
    ///
    /// A poisoned accounting lock produces a deliberately unhealthy snapshot:
    /// no idle capacity, every slot in use, and an unbalanced lifetime count.
    #[must_use]
    pub fn metrics(&self) -> PoolMetrics {
        match self.state.lock() {
            Ok(state) => PoolMetrics {
                open: state.open_count,
                idle: state.idle.len() as u32,
                in_use: state.in_use,
                max_size: self.settings.max_size,
                acquired: state.acquired,
                released: state.released,
                discarded: state.discarded,
            },
            Err(error) => {
                tracing::error!(error = %error, "pool state poisoned while reading metrics");
                PoolMetrics {
                    open: self.settings.max_size,
                    idle: 0,
                    in_use: self.settings.max_size,
                    max_size: self.settings.max_size,
                    acquired: u64::MAX,
                    released: 0,
                    discarded: 0,
                }
            }
        }
    }

    /// Run a query on a pooled connection with cancellation-aware checkout and
    /// DB execution boundaries.
    pub async fn query_rows(
        &self,
        cx: &Cx,
        sql: impl Into<String>,
        binds: Vec<OracleBind>,
    ) -> Result<Vec<OracleRow>, DbError> {
        let sql = sql.into();
        self.with_conn(cx, |cx, conn| {
            let sql = sql.clone();
            let binds = binds.clone();
            Box::pin(async move { conn.query_rows(cx, &sql, &binds).await })
        })
        .await
    }

    /// Run one page of a read query (bind-first, paginated, capped) on a pooled
    /// connection (plan §8.2, bead P1-2).
    pub async fn read_query(
        &self,
        cx: &Cx,
        sql: impl Into<String>,
        binds: Vec<OracleBind>,
        caps: crate::query::QueryCaps,
        offset: usize,
        serialize_opts: crate::serialize::SerializeOptions,
    ) -> Result<crate::query::QueryResponse, DbError> {
        let sql = sql.into();
        self.with_conn(cx, |cx, conn| {
            let sql = sql.clone();
            let binds = binds.clone();
            let serialize_opts = serialize_opts.clone();
            Box::pin(async move {
                crate::query::read_query(cx, conn, &sql, &binds, caps, offset, &serialize_opts)
                    .await
            })
        })
        .await
    }

    /// Describe a pooled connection (version / role / open-mode / schema) with
    /// cancellation-aware checkout and DB execution boundaries.
    pub async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.with_conn(cx, |cx, conn| {
            Box::pin(async move { conn.describe(cx).await })
        })
        .await
    }

    /// Confirm a pooled connection is live with cancellation-aware checkout.
    pub async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        self.with_conn(cx, |cx, conn| Box::pin(async move { conn.ping(cx).await }))
            .await
    }

    async fn with_conn<'c, T, F>(&self, cx: &'c Cx, f: F) -> Result<T, DbError>
    where
        F: for<'a> Fn(
            &'a Cx,
            &'a dyn OracleConnection,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, DbError>> + 'a>,
        >,
    {
        let retry_policy = RetryPolicy::one_immediate_retry();
        // Count every execution of `f`, regardless of whether it occurs on the
        // same session or after a reconnect. The retry budget is per request,
        // not per error category: a package reset followed by a connection
        // loss must not turn one permitted replay into two.
        let mut attempt = 1;
        loop {
            db_checkpoint(cx, "oracle_pool.checkout.before")?;
            let (conn, permit) = self.checkout(cx).await?;
            self.on_checked_out()?;
            // From this point, future drop is an unconditional dirty discard.
            // The guard owns both the physical session and the accounting edge,
            // so a lane hard timeout cannot leak `in_use`/`open_count`.
            let checkout = CheckedOutConnection::new(conn, Arc::clone(&self.state), permit);
            let limits = self.request_limits_for(cx)?;
            let previous_deadline = checkout.connection().request_deadline(cx)?;
            let previous_quota = checkout.connection().request_quota(cx)?;
            if let Err(error) = checkout
                .connection()
                .set_request_deadline(cx, limits.deadline)
            {
                checkout.finish(true)?;
                return Err(error);
            }
            if let Err(error) = checkout
                .connection()
                .set_request_quota(cx, limits.quota.clone())
            {
                let _ = checkout
                    .connection()
                    .set_request_deadline(cx, previous_deadline);
                checkout.finish(true)?;
                return Err(error);
            }

            let first = crate::metadata_read_only::metadata_read_attempt(
                cx,
                checkout.connection().as_ref(),
                limits.metadata_read_only.as_ref(),
                || f(cx, checkout.connection().as_ref()),
            )
            .await;
            let mut control_failed = first.control_failed;
            let mut reusable_snapshot_error = first.reusable_snapshot_error;
            let first_result = first.result;
            let result = match &first_result {
                Err(error)
                    if !control_failed
                        && retry_now(
                            retry_policy,
                            1,
                            error.retry_action(),
                            oraclemcp_error::OracleRetryAction::RetrySameConnection,
                        ) =>
                {
                    // ORA-04068 and driver retry-in-place conditions leave the
                    // session usable. Yield once before the one safe replay;
                    // this runtime deliberately has no timer dependency.
                    attempt += 1;
                    asupersync::runtime::yield_now().await;
                    let retried = crate::metadata_read_only::metadata_read_attempt(
                        cx,
                        checkout.connection().as_ref(),
                        limits.metadata_read_only.as_ref(),
                        || f(cx, checkout.connection().as_ref()),
                    )
                    .await;
                    control_failed = retried.control_failed;
                    reusable_snapshot_error = retried.reusable_snapshot_error;
                    retried.result
                }
                _ => first_result,
            };

            let retry_fresh = !control_failed
                && matches!(
                    &result,
                    Err(error)
                        if retry_now(
                            retry_policy,
                            attempt,
                            error.retry_action(),
                            oraclemcp_error::OracleRetryAction::ReconnectThenRetry,
                        )
                );
            let quota_restore = checkout.connection().set_request_quota(cx, previous_quota);
            let deadline_restore = checkout
                .connection()
                .set_request_deadline(cx, previous_deadline);
            let restore_error = quota_restore.err().or_else(|| deadline_restore.err());
            let reusable = result.is_ok() || reusable_snapshot_error;
            let release_error = if reusable && restore_error.is_none() {
                checkout
                    .connection()
                    .run_session_release_statements(cx)
                    .await
                    .err()
            } else {
                None
            };
            // ORA-01466 invalidates the read snapshot, not the transport. Only
            // an armed READ ONLY attempt with successful rollback may retain
            // that error's session. All other final errors still discard;
            // reuse also requires restored limits, release hooks and liveness.
            let discard_after_call = match reusable {
                false => true,
                true if release_error.is_some() => true,
                true => self.manager.has_broken(cx, checkout.connection()).await,
            };
            let discard = discard_after_call || restore_error.is_some();
            if discard && let Err(error) = checkout.connection().close(cx).await {
                tracing::warn!(error = %error, "discarded pooled Oracle session logical close failed");
            }
            checkout.finish(discard)?;
            if retry_fresh && restore_error.is_none() {
                attempt += 1;
                asupersync::runtime::yield_now().await;
                continue;
            }
            return match result {
                Err(primary) => Err(primary),
                Ok(value) => match restore_error {
                    Some(error) => Err(error),
                    None => match release_error {
                        Some(error) => Err(error),
                        None => Ok(value),
                    },
                },
            };
        }
    }

    async fn checkout(&self, cx: &Cx) -> Result<(PooledConnection, PoolCapacityPermit), DbError> {
        self.checkout_with_validation(cx, true).await
    }

    async fn checkout_with_validation(
        &self,
        cx: &Cx,
        validate_idle: bool,
    ) -> Result<(PooledConnection, PoolCapacityPermit), DbError> {
        self.check_quarantined_capacity()?;
        if !validate_idle {
            self.check_observation_retry()?;
        }
        let deadline = checkout_deadline(
            asupersync::time::wall_now(),
            self.settings.acquire_timeout_secs,
        )?;
        let permit = self.acquire_checkout_permit(cx, deadline).await?;
        db_checkpoint(cx, "oracle_pool.checkout.admitted")?;
        // Recheck after admission: concurrent waiters must not all replay the
        // same failed logon as each predecessor releases its permit.
        if !validate_idle {
            self.check_observation_retry()?;
        }
        if !validate_idle {
            return asupersync::time::timeout_at(
                deadline,
                self.open_observation_for_permit(cx, permit),
            )
            .await
            .map_err(|_| pool_acquire_timeout())?;
        }
        let connection = asupersync::time::timeout_at(
            deadline,
            self.open_connection_for_permit(cx, validate_idle),
        )
        .await
        .map_err(|_| pool_acquire_timeout())??;
        Ok((connection, permit))
    }

    async fn open_observation_for_permit(
        &self,
        cx: &Cx,
        permit: PoolCapacityPermit,
    ) -> Result<(PooledConnection, PoolCapacityPermit), DbError> {
        if self.is_closing()? {
            return Err(DbError::Pool(
                "thin Oracle connection pool is closing".to_owned(),
            ));
        }
        if let Some(connection) = self.take_idle_connection()? {
            return Ok((connection, permit));
        }
        if !self.reserve_new_connection()? {
            return Err(DbError::Internal(
                "observation permit had no idle or openable slot".to_owned(),
            ));
        }
        let custody = ObservationLogonCustody::new();
        let pending =
            PendingOpenSlot::observation(Arc::clone(&self.state), permit, custody.clone());
        match self.manager.connect(cx, true, Some(&custody)).await {
            Ok(connection) => Ok((connection, pending.complete_observation())),
            Err(error @ (DbError::Cancelled(_) | DbError::CallTimeout { .. })) => {
                // Cancellation can also be reported by the connector after
                // Oracle has accepted authentication. Drop keeps this charge.
                Err(error)
            }
            Err(error) => {
                // A reported rejection is distinct from abandoning the logon
                // future: authentication failures keep the bounded retry path.
                pending.discard()?;
                Err(error)
            }
        }
    }

    fn check_observation_retry(&self) -> Result<(), DbError> {
        let failed = self
            .observation_acquire_failure
            .lock()
            .map_err(|err| DbError::Internal(format!("observation retry lock poisoned: {err}")))?;
        if failed.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
            Err(DbError::Pool(
                "policy observation acquisition retry cooldown (1000 ms)".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn check_quarantined_capacity(&self) -> Result<(), DbError> {
        self.retire_abandoned_logons()?;
        let state = self
            .state
            .lock()
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
        if state.quarantined.len() >= self.settings.max_size as usize {
            let pending_logon = state
                .quarantined
                .iter()
                .any(|entry| entry.logon_custody.is_some());
            Err(DbError::Pool(
                if pending_logon {
                    "observation capacity quarantined: waiting for abandoned logon transport retirement"
                } else {
                    "observation capacity quarantined: server cancellation is unconfirmed; reconnect required"
                }.to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn retire_abandoned_logons(&self) -> Result<(), DbError> {
        let mut retired = Vec::new();
        {
            let mut state = self
                .state
                .lock()
                .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
            let now = std::time::Instant::now();
            let mut index = 0;
            while index < state.quarantined.len() {
                let entry = &state.quarantined[index];
                let releasable = entry.connection.is_none()
                    && entry.logon_custody.as_ref().is_some_and(|custody| {
                        custody.transport_closed_for(now, OBSERVATION_LOGON_RETIRE_GRACE)
                    });
                if releasable {
                    retired.push(state.quarantined.swap_remove(index));
                    state.open_count = state.open_count.saturating_sub(1);
                } else {
                    index += 1;
                }
            }
        }
        // Returning permits may wake callbacks which reenter the pool.
        drop(retired);
        Ok(())
    }

    async fn acquire_checkout_permit(
        &self,
        cx: &Cx,
        deadline: Time,
    ) -> Result<PoolCapacityPermit, DbError> {
        db_checkpoint(cx, "oracle_pool.checkout.wait.before")?;
        let mut acquire = Box::pin(self.capacity.acquire());
        loop {
            self.check_quarantined_capacity()?;
            let now = asupersync::time::wall_now();
            check_checkout_wait_deadline(cx, deadline, now)?;
            let poll_deadline = checkout_poll_deadline(now, deadline);
            match asupersync::time::timeout_at(poll_deadline, acquire.as_mut()).await {
                Ok(Ok(permit)) => {
                    db_checkpoint(cx, "oracle_pool.checkout.wait.after")?;
                    if asupersync::time::wall_now() > deadline {
                        return Err(pool_acquire_timeout());
                    }
                    return Ok(permit);
                }
                Ok(Err(PoolCapacityAcquireError::Closed)) => {
                    return Err(DbError::Pool(
                        "thin Oracle connection pool is closing".to_owned(),
                    ));
                }
                Ok(Err(PoolCapacityAcquireError::Poisoned)) => {
                    return Err(DbError::Internal("pool capacity lock poisoned".to_owned()));
                }
                Ok(Err(PoolCapacityAcquireError::WaiterIdExhausted)) => {
                    return Err(DbError::Internal(
                        "pool capacity waiter identifier exhausted".to_owned(),
                    ));
                }
                Ok(Err(PoolCapacityAcquireError::WaiterQueueAllocationFailed)) => {
                    return Err(DbError::Internal(
                        "pool capacity waiter queue allocation failed".to_owned(),
                    ));
                }
                Ok(Err(PoolCapacityAcquireError::PolledAfterCompletion)) => {
                    return Err(DbError::Internal(
                        "pool capacity acquire was polled after completion".to_owned(),
                    ));
                }
                Err(_) => check_checkout_wait_deadline(cx, deadline, asupersync::time::wall_now())?,
            }
        }
    }

    async fn open_connection_for_permit(
        &self,
        cx: &Cx,
        validate_idle: bool,
    ) -> Result<PooledConnection, DbError> {
        if self.is_closing()? {
            return Err(DbError::Pool(
                "thin Oracle connection pool is closing".to_owned(),
            ));
        }
        loop {
            if let Some(conn) = self.take_idle_connection()? {
                let pending_slot = PendingOpenSlot::new(Arc::clone(&self.state));
                if !validate_idle || self.manager.is_valid(cx, &conn).await.is_ok() {
                    pending_slot.complete();
                    return Ok(conn);
                }
                pending_slot.discard()?;
                continue;
            }
            if self.reserve_new_connection()? {
                let pending_slot = PendingOpenSlot::new(Arc::clone(&self.state));
                match self.manager.connect(cx, !validate_idle, None).await {
                    Ok(conn) => {
                        pending_slot.complete();
                        return Ok(conn);
                    }
                    Err(err) => {
                        pending_slot.discard()?;
                        return Err(err);
                    }
                }
            }
            return Err(DbError::Internal(
                "pool capacity permit had no idle or openable connection slot".to_owned(),
            ));
        }
    }

    fn take_idle_connection(&self) -> Result<Option<PooledConnection>, DbError> {
        let mut state = self
            .state
            .lock()
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
        Ok(state.idle.pop())
    }

    fn reserve_new_connection(&self) -> Result<bool, DbError> {
        let mut state = self
            .state
            .lock()
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
        if !state.closing && state.open_count < self.settings.max_size {
            state.open_count += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn on_checked_out(&self) -> Result<(), DbError> {
        let mut state = self
            .state
            .lock()
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
        state.in_use += 1;
        state.acquired += 1;
        Ok(())
    }

    fn is_closing(&self) -> Result<bool, DbError> {
        self.state
            .lock()
            .map(|state| state.closing)
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))
    }

    /// Build a pool WITHOUT connecting, pre-seeded to a chosen open-count, for
    /// offline tests of the bounded-reservation and acquire-timeout paths (B4).
    /// The manager is never used to `connect` in these tests because every
    /// `connect` site is guarded by an idle/reservation check that the seeded
    /// state forces to fail first.
    #[cfg(test)]
    fn for_test_at_open_count(settings: PoolSettings, open_count: u32) -> Self {
        let settings = settings.resolved();
        OraclePool {
            manager: OracleConnectionManager::new(OracleConnectOptions::default()),
            settings,
            state: Arc::new(Mutex::new(PoolState {
                idle: Vec::new(),
                quarantined: Vec::new(),
                open_count,
                closing: false,
                in_use: 0,
                acquired: 0,
                released: 0,
                discarded: 0,
            })),
            capacity: PoolCapacity::new(settings.max_size.saturating_sub(open_count) as usize),
            request_limits: Arc::new(Mutex::new(HashMap::new())),
            observation_acquire_failure: Arc::new(Mutex::new(None)),
        }
    }
}

fn checkout_deadline(now: Time, acquire_timeout_secs: u64) -> Result<Time, DbError> {
    if acquire_timeout_secs > MAX_POOL_ACQUIRE_TIMEOUT_SECS {
        return Err(DbError::Pool(format!(
            "acquire_timeout_secs must be at most {MAX_POOL_ACQUIRE_TIMEOUT_SECS}"
        )));
    }
    let timeout_nanos = Duration::from_secs(acquire_timeout_secs).as_nanos();
    let timeout_nanos = u64::try_from(timeout_nanos)
        .map_err(|_| DbError::Pool("acquire timeout cannot be represented".to_owned()))?;
    now.as_nanos()
        .checked_add(timeout_nanos)
        .map(Time::from_nanos)
        .ok_or_else(|| DbError::Pool("acquire timeout cannot be represented".to_owned()))
}

fn checkout_poll_deadline(now: Time, deadline: Time) -> Time {
    deadline.min(now + POOL_CANCEL_POLL_INTERVAL)
}

fn check_checkout_wait_deadline(cx: &Cx, deadline: Time, now: Time) -> Result<(), DbError> {
    db_checkpoint(cx, "oracle_pool.checkout.wait.poll")?;
    if now >= deadline {
        Err(pool_acquire_timeout())
    } else {
        Ok(())
    }
}

fn pool_acquire_timeout() -> DbError {
    DbError::Pool("timed out waiting for thin Oracle connection".to_owned())
}

/// Tracks an open pool slot while an idle-session validation or a new connect
/// is awaiting. Ordinary checkout releases an abandoned slot; an observation
/// logon retains its charge even before a connection handle exists.
struct PendingOpenSlot {
    state: Arc<Mutex<PoolState>>,
    active: bool,
    observation_permit: Option<PoolCapacityPermit>,
    logon_custody: Option<ObservationLogonCustody>,
}

impl PendingOpenSlot {
    fn new(state: Arc<Mutex<PoolState>>) -> Self {
        Self {
            state,
            active: true,
            observation_permit: None,
            logon_custody: None,
        }
    }

    fn complete(mut self) {
        self.active = false;
    }

    fn observation(
        state: Arc<Mutex<PoolState>>,
        permit: PoolCapacityPermit,
        custody: ObservationLogonCustody,
    ) -> Self {
        Self {
            state,
            active: true,
            observation_permit: Some(permit),
            logon_custody: Some(custody),
        }
    }

    fn complete_observation(mut self) -> PoolCapacityPermit {
        self.active = false;
        self.observation_permit
            .take()
            .expect("pending observation owns admission")
    }

    fn discard(mut self) -> Result<(), DbError> {
        let mut state = self
            .state
            .lock()
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
        state.open_count = state.open_count.saturating_sub(1);
        self.active = false;
        Ok(())
    }
}

impl Drop for PendingOpenSlot {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        match self.state.lock() {
            Ok(mut state) => {
                if let Some(permit) = self.observation_permit.take() {
                    state.quarantined.push(QuarantinedObservation {
                        connection: None,
                        _permit: Some(permit),
                        logon_custody: self.logon_custody.take(),
                    });
                } else {
                    state.open_count = state.open_count.saturating_sub(1);
                }
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "pending pool open slot dropped after the accounting lock was poisoned"
                );
            }
        }
    }
}

/// Owns one successful pool checkout until it is explicitly checked in.
/// Dropping an in-flight future therefore performs the dirty accounting edge
/// synchronously and never returns a possibly torn session to the idle set.
struct CheckedOutConnection<T> {
    connection: Option<T>,
    state: Arc<Mutex<PoolState>>,
    permit: Option<PoolCapacityPermit>,
    on_abandon: Option<AbandonedCheckout<T>>,
}

type AbandonedCheckout<T> =
    fn(T, &Arc<Mutex<PoolState>>, Option<PoolCapacityPermit>) -> Result<(), DbError>;

impl<T> CheckedOutConnection<T> {
    fn new(connection: T, state: Arc<Mutex<PoolState>>, permit: PoolCapacityPermit) -> Self {
        Self {
            connection: Some(connection),
            state,
            permit: Some(permit),
            on_abandon: None,
        }
    }

    #[cfg(test)]
    fn new_without_permit(connection: T, state: Arc<Mutex<PoolState>>) -> Self {
        Self {
            connection: Some(connection),
            state,
            permit: None,
            on_abandon: None,
        }
    }

    fn connection(&self) -> &T {
        self.connection
            .as_ref()
            .expect("checked-out connection remains owned until finish")
    }
}

impl CheckedOutConnection<PooledConnection> {
    fn new_observation(
        connection: PooledConnection,
        state: Arc<Mutex<PoolState>>,
        permit: PoolCapacityPermit,
    ) -> Self {
        let mut checkout = Self::new(connection, state, permit);
        checkout.on_abandon = Some(quarantine_observation);
        checkout
    }

    fn finish(mut self, broken: bool) -> Result<(), DbError> {
        if broken && let Some(quarantine) = self.on_abandon.take() {
            return quarantine(
                self.connection.take().expect("observation finishes once"),
                &self.state,
                self.permit.take(),
            );
        }
        let mut state = self
            .state
            .lock()
            .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
        let connection = self
            .connection
            .take()
            .expect("checked-out connection finishes exactly once");
        if record_checkin(&mut state, broken) {
            state.idle.push(connection);
            drop(state);
        } else {
            drop(state);
            drop(connection);
        }
        drop(self.permit.take());
        Ok(())
    }
}

impl<T> Drop for CheckedOutConnection<T> {
    fn drop(&mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        if let Some(quarantine) = self.on_abandon.take() {
            if let Err(error) = quarantine(connection, &self.state, self.permit.take()) {
                tracing::error!(error = %error, "abandoned observation quarantine failed");
            }
            return;
        }
        match self.state.lock() {
            Ok(mut state) => {
                let _ = record_checkin(&mut state, true);
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "pool checkout dropped after the accounting lock was poisoned"
                );
            }
        }
        drop(connection);
        drop(self.permit.take());
    }
}

fn quarantine_observation(
    connection: PooledConnection,
    state: &Arc<Mutex<PoolState>>,
    permit: Option<PoolCapacityPermit>,
) -> Result<(), DbError> {
    let mut state = state
        .lock()
        .map_err(|err| DbError::Internal(format!("pool lock poisoned: {err}")))?;
    state.in_use = state.in_use.saturating_sub(1);
    state.discarded += 1;
    // Neither socket shutdown nor a successful interrupt write proves server
    // retirement. Retain the connection owner and capacity until source close.
    // Drop alone cannot silently free a slot or forget the abandoned wire.
    state.quarantined.push(QuarantinedObservation {
        connection: Some(connection),
        _permit: permit,
        logon_custody: None,
    });
    Ok(())
}

/// Connection-agnostic check-in accounting (B4): decrement the in-use count and
/// either count a clean release (returns `true` — caller stashes the connection
/// for reuse) or a dirty discard (returns `false` — caller drops it, and
/// `open_count` is decremented so the slot can be re-opened). Split out so the
/// dirty-discard + accounting state machine is testable without a live driver
/// connection.
fn record_checkin(state: &mut PoolState, broken: bool) -> bool {
    // Every checkout decrements in-use exactly once here, regardless of whether
    // the connection is returned clean or discarded dirty.
    state.in_use = state.in_use.saturating_sub(1);
    if broken || state.closing {
        state.open_count = state.open_count.saturating_sub(1);
        state.discarded += 1;
        false
    } else {
        state.released += 1;
        true
    }
}

/// Owns a pool permit for the entire observation. Ordinary close returns a
/// successful read-only checkout; timeout cleanup consumes the physical wire.
/// Dropping this owner without close remains a dirty discard.
struct PolicyObservationCheckout {
    backend: OracleBackend,
    checkout: asupersync::sync::Mutex<Option<CheckedOutConnection<PooledConnection>>>,
    failed: std::sync::atomic::AtomicBool,
}

impl PolicyObservationCheckout {
    async fn finish(&self, cx: &Cx, dirty: bool) -> Result<(), DbError> {
        asupersync::combinator::try_commit_section(cx, 100, async {
            let mut guard = self.checkout.lock(cx).await.map_err(|err| {
                DbError::Internal(format!("observation checkout lock failed: {err}"))
            })?;
            let Some(checkout) = guard.take() else {
                return Ok(());
            };
            let cleanup = if dirty {
                checkout.connection().cancel_and_close(cx).await
            } else {
                checkout
                    .connection()
                    .run_session_release_statements(cx)
                    .await
            };
            if !dirty && cleanup.is_err() {
                // A failed release hook cannot put mutable/uncertain state in
                // the idle set, and still needs terminal server-side cleanup.
                let _ = checkout.connection().cancel_and_close(cx).await;
            }
            checkout.finish(dirty || cleanup.is_err())?;
            cleanup
        })
        .await
    }
}

#[async_trait(?Send)]
impl OracleConnection for PolicyObservationCheckout {
    fn backend(&self) -> OracleBackend {
        self.backend
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        let guard =
            self.checkout.lock(cx).await.map_err(|err| {
                DbError::Internal(format!("observation checkout lock failed: {err}"))
            })?;
        let checkout = guard
            .as_ref()
            .ok_or_else(|| DbError::Pool("observation checkout already closed".to_owned()))?;
        let result = checkout.connection().query_rows(cx, sql, binds).await;
        if result.is_err() {
            self.failed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: crate::ReadQueryProvenance,
        options: Option<&crate::SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        let guard =
            self.checkout.lock(cx).await.map_err(|err| {
                DbError::Internal(format!("observation checkout lock failed: {err}"))
            })?;
        let checkout = guard
            .as_ref()
            .ok_or_else(|| DbError::Pool("observation checkout already closed".to_owned()))?;
        let result = checkout
            .connection()
            .query_rows_with_provenance(cx, sql, binds, provenance, options)
            .await;
        if result.is_err() {
            self.failed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        let guard =
            self.checkout.lock(cx).await.map_err(|err| {
                DbError::Internal(format!("observation checkout lock failed: {err}"))
            })?;
        guard
            .as_ref()
            .ok_or_else(|| DbError::Pool("observation checkout already closed".to_owned()))?
            .connection()
            .ping(cx)
            .await
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        let guard =
            self.checkout.lock(cx).await.map_err(|err| {
                DbError::Internal(format!("observation checkout lock failed: {err}"))
            })?;
        guard
            .as_ref()
            .ok_or_else(|| DbError::Pool("observation checkout already closed".to_owned()))?
            .connection()
            .describe(cx)
            .await
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Err(DbError::Execute(
            "policy observation checkout does not execute statements".to_owned(),
        ))
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::Execute(
            "policy observation checkout does not own transactions".to_owned(),
        ))
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::Execute(
            "policy observation checkout does not own transactions".to_owned(),
        ))
    }
    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        self.finish(cx, self.failed.load(std::sync::atomic::Ordering::Acquire))
            .await
    }
    async fn cancel_and_close(&self, cx: &Cx) -> Result<(), DbError> {
        self.finish(cx, true).await
    }
}

#[async_trait(?Send)]
impl OracleConnection for OraclePool {
    fn metadata_read_only_scope(
        &self,
        cx: &Cx,
        level: oraclemcp_guard::SessionLevelState,
    ) -> Result<Option<MetadataReadOnlyScope>, DbError> {
        let key = Self::request_key(cx);
        let mut limits = self.request_limits.lock().map_err(|error| {
            DbError::Internal(format!("pool request-limits lock poisoned: {error}"))
        })?;
        let previous = limits
            .entry(key)
            .or_default()
            .metadata_read_only
            .replace(level);
        Ok(Some(MetadataReadOnlyScope {
            limits: Arc::clone(&self.request_limits),
            key,
            previous,
        }))
    }

    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    fn policy_observation_pool(&self) -> Option<OraclePool> {
        Some(self.clone())
    }

    async fn open_policy_observation_session(
        &self,
        cx: &Cx,
    ) -> Result<Box<dyn OracleConnection>, DbError> {
        // The first catalog round trip validates the lease. A failed query is
        // non-authorizing, and its owner terminally discards the wire. Avoid
        // an extra ping on every warm observation; ordinary pool calls retain
        // their preflight liveness check and retry contract.
        let (connection, permit) = match self.checkout_with_validation(cx, false).await {
            Ok(checkout) => checkout,
            Err(error) => {
                // Do not extend an already active cooldown on every read.
                if let Ok(mut failure) = self.observation_acquire_failure.lock()
                    && failure.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
                {
                    *failure = Some(std::time::Instant::now());
                }
                return Err(error);
            }
        };
        self.on_checked_out()?;
        Ok(Box::new(PolicyObservationCheckout {
            backend: connection.backend(),
            checkout: asupersync::sync::Mutex::new(Some(CheckedOutConnection::new_observation(
                connection,
                Arc::clone(&self.state),
                permit,
            ))),
            failed: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    fn request_deadline(&self, cx: &Cx) -> Result<Option<Time>, DbError> {
        Ok(self.request_limits_for(cx)?.deadline)
    }

    fn set_request_deadline(&self, cx: &Cx, deadline: Option<Time>) -> Result<(), DbError> {
        self.update_request_limits(cx, |limits| limits.deadline = deadline)
    }

    fn request_quota(&self, cx: &Cx) -> Result<Option<DbRequestQuota>, DbError> {
        Ok(self.request_limits_for(cx)?.quota)
    }

    fn set_request_quota(&self, cx: &Cx, quota: Option<DbRequestQuota>) -> Result<(), DbError> {
        self.update_request_limits(cx, |limits| limits.quota = quota)
    }

    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        OraclePool::ping(self, cx).await
    }

    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        OraclePool::close(self, cx).await
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        let mut info = OraclePool::describe(self, cx).await?;
        info.connection_strategy = Some("stateless_metadata_pool".to_owned());
        info.pool_open_connections = Some(self.state_connections());
        Ok(info)
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        OraclePool::query_rows(self, cx, sql.to_owned(), binds.to_vec()).await
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: crate::ReadQueryProvenance,
        options: Option<&crate::SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.with_conn(cx, |cx, conn| {
            let sql = sql.to_owned();
            let binds = binds.to_vec();
            let options = options.cloned();
            Box::pin(async move {
                conn.query_rows_with_provenance(cx, &sql, &binds, provenance, options.as_ref())
                    .await
            })
        })
        .await
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Err(DbError::Execute(
            "pooled stateless metadata connection does not execute statements".to_owned(),
        ))
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::Execute(
            "pooled stateless metadata connection does not own transactions".to_owned(),
        ))
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::Execute(
            "pooled stateless metadata connection does not own transactions".to_owned(),
        ))
    }
}

fn retry_now(
    retry_policy: RetryPolicy,
    attempt: u32,
    actual_action: oraclemcp_error::OracleRetryAction,
    expected_action: oraclemcp_error::OracleRetryAction,
) -> bool {
    actual_action == expected_action
        && retry_policy
            .next_delay_for_action(attempt, false, actual_action)
            .is_some_and(|delay| delay.is_zero())
}

#[cfg(test)]
fn should_discard_after_call<T>(
    result: &Result<T, DbError>,
    manager_broken: impl FnOnce() -> bool,
) -> bool {
    result.is_err() || manager_broken()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Future, pending};
    use std::panic::AssertUnwindSafe;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Instant;

    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct PanicWake;

    impl Wake for PanicWake {
        fn wake(self: Arc<Self>) {
            panic!("test wake panic");
        }
    }

    struct ReentrantWake {
        capacity: PoolCapacity,
        observed_unlocked: AtomicUsize,
    }

    impl Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            let observed = if self.capacity.lock_is_available() {
                1
            } else {
                0
            };
            self.observed_unlocked.store(observed, Ordering::Release);
        }
    }

    fn acquire_capacity(capacity: &PoolCapacity) -> PoolCapacityPermit {
        let mut acquire = Box::pin(capacity.acquire());
        let mut task_cx = Context::from_waker(Waker::noop());
        match acquire.as_mut().poll(&mut task_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("available capacity must acquire immediately: {other:?}"),
        }
    }

    #[cfg(feature = "live-xe")]
    #[test]
    fn live_metadata_pool_write_refused_by_db() {
        use oraclemcp_guard::{OperatingLevel, SessionLevelState};
        let Ok(password) = std::env::var("ORACLEMCP_TEST_PASSWORD") else {
            eprintln!(
                "[live-xe] SKIP live_metadata_pool_write_refused_by_db: credential not configured"
            );
            return;
        };
        let opts = OracleConnectOptions {
            connect_string: std::env::var("ORACLEMCP_TEST_DSN").expect("live DSN"),
            username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("live user")),
            password: Some(password),
            ..Default::default()
        };
        let reactor = asupersync::runtime::reactor::create_reactor().expect("live reactor");
        RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let observer = RustOracleConnection::connect(&cx, opts.clone())
                    .await
                    .expect("live observer");
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_micros()
                    % 1_000_000_000_000;
                let table = format!("E2E_MRO_{}_{}", std::process::id(), stamp);
                observer
                    .execute(&cx, &format!("CREATE TABLE {table} (ID NUMBER)"), &[])
                    .await
                    .expect("create run-owned table");
                // Open after DDL so the snapshot cannot predate the fixture.
                let pool = OraclePool::connect(
                    &cx,
                    opts,
                    PoolSettings {
                        max_size: 1,
                        min_idle: 0,
                        ..Default::default()
                    },
                )
                .await
                .expect("live pool");
                let scope = pool
                    .metadata_read_only_scope(
                        &cx,
                        SessionLevelState::new(OperatingLevel::ReadOnly, false),
                    )
                    .unwrap();
                let sql = format!("INSERT INTO {table} (ID) VALUES (731)");
                // This raw write-through-pool capability exists only in test code.
                let error = pool
                    .with_conn(&cx, |cx, conn| {
                        let sql = sql.clone();
                        Box::pin(async move { conn.execute(cx, &sql, &[]).await })
                    })
                    .await
                    .expect_err("Oracle READ ONLY must refuse the real INSERT");
                let envelope = error.into_envelope();
                assert_eq!(
                    envelope.ora_code,
                    Some(1456),
                    "only genuine ORA-01456 proves enforcement: {envelope:?}"
                );
                assert_eq!(pool.metrics().discarded, 1);
                drop(scope);
                let rows = observer
                    .query_rows(&cx, &format!("SELECT ID FROM {table}"), &[])
                    .await
                    .expect("independent reread");
                assert!(
                    rows.is_empty(),
                    "the refused write must leave the table unchanged"
                );
                pool.close(&cx).await.expect("pool close");
                observer
                    .execute(&cx, &format!("DROP TABLE {table} PURGE"), &[])
                    .await
                    .expect("clean run-owned fixture");
                observer.close(&cx).await.expect("observer close");
            });
    }

    #[cfg(feature = "live-xe")]
    #[test]
    fn live_metadata_snapshot_invalidation_retains_session_and_read_only() {
        use oraclemcp_guard::{OperatingLevel, SessionLevelState};
        let password = std::env::var("ORACLEMCP_TEST_PASSWORD")
            .expect("live metadata snapshot regression requires Oracle credentials");
        let opts = OracleConnectOptions {
            connect_string: std::env::var("ORACLEMCP_TEST_DSN").expect("live DSN"),
            username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("live user")),
            password: Some(password),
            ..Default::default()
        };
        let reactor = asupersync::runtime::reactor::create_reactor().expect("live reactor");
        RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let ddl = Arc::new(
                    RustOracleConnection::connect(&cx, opts.clone())
                        .await
                        .expect("DDL fixture session"),
                );
                let owner = ddl.describe(&cx).await.unwrap().current_schema.unwrap();
                let pool = OraclePool::connect(
                    &cx,
                    opts,
                    PoolSettings {
                        max_size: 1,
                        min_idle: 1,
                        ..Default::default()
                    },
                )
                .await
                .expect("live metadata pool");
                let scope = pool
                    .metadata_read_only_scope(
                        &cx,
                        SessionLevelState::new(OperatingLevel::ReadOnly, false),
                    )
                    .unwrap();
                let sid_sql = "SELECT SYS_CONTEXT('USERENV', 'SID') AS SID FROM dual";
                let before = pool.query_rows(&cx, sid_sql, Vec::new()).await.unwrap();
                let before_sid = before[0]
                    .text("SID")
                    .expect("physical session SID")
                    .to_owned();
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_micros()
                    % 1_000_000_000;
                let table = format!("E2E_MRO_S_{}_{}", std::process::id(), stamp);
                ddl.execute(
                    &cx,
                    &format!("CREATE TABLE {table} (ID NUMBER, NOTE VARCHAR2(40))"),
                    &[],
                )
                .await
                .expect("create run-owned table immediately before describe");
                match crate::describe_columns(&cx, &pool, &owner, &table).await {
                    Ok(columns) => assert_eq!(columns.len(), 2),
                    Err(error) => {
                        let envelope = error.into_envelope();
                        assert_eq!(envelope.ora_code, Some(1466));
                        assert_eq!(envelope.error_class, oraclemcp_error::ErrorClass::Transient);
                    }
                }
                assert_eq!(
                    pool.metrics().discarded,
                    0,
                    "post-CREATE describe retains its session"
                );

                // Force the real error on BOTH attempts: establish a snapshot,
                // then change the table's data object on a separate session.
                // This avoids relying on Oracle's post-CREATE timing window.
                let attempts = Arc::new(AtomicUsize::new(0));
                let result = pool
                    .with_conn(&cx, |cx, conn| {
                        let ddl = Arc::clone(&ddl);
                        let attempts = Arc::clone(&attempts);
                        let truncate = format!("TRUNCATE TABLE {table}");
                        let query = format!("SELECT ID FROM {table}");
                        Box::pin(async move {
                            attempts.fetch_add(1, Ordering::SeqCst);
                            conn.query_rows(cx, "SELECT DUMMY FROM dual", &[]).await?;
                            ddl.execute(cx, &truncate, &[]).await?;
                            conn.query_rows(cx, &query, &[]).await
                        })
                    })
                    .await;
                let error = result.expect_err("both old READ ONLY snapshots must fail");
                assert_eq!(
                    error.retry_action(),
                    oraclemcp_error::OracleRetryAction::RetrySameConnection
                );
                let envelope = error.into_envelope();
                assert_eq!(envelope.ora_code, Some(1466));
                assert_eq!(envelope.error_class, oraclemcp_error::ErrorClass::Transient);
                assert_eq!(
                    attempts.load(Ordering::SeqCst),
                    2,
                    "only one replay is allowed"
                );
                let metrics = pool.metrics();
                assert_eq!(
                    (
                        metrics.open,
                        metrics.idle,
                        metrics.in_use,
                        metrics.discarded
                    ),
                    (1, 1, 0, 0)
                );
                assert!(metrics.is_balanced());
                let after = pool.query_rows(&cx, sid_sql, Vec::new()).await.unwrap();
                assert_eq!(
                    before_sid,
                    after[0].text("SID").expect("retained session SID"),
                    "no reconnect shortcut"
                );

                // A later request can observe the new definition on the same
                // healthy session after the short DDL visibility window.
                asupersync::time::sleep(asupersync::time::wall_now(), Duration::from_secs(2)).await;
                let columns = crate::describe_columns(&cx, &pool, &owner, &table)
                    .await
                    .expect("fresh READ ONLY describe recovers");
                assert_eq!(
                    columns
                        .iter()
                        .filter_map(|row| row.text("COLUMN_NAME"))
                        .collect::<Vec<_>>(),
                    ["ID", "NOTE"]
                );
                assert_eq!(pool.metrics().discarded, 0);
                let insert = format!("INSERT INTO {table} (ID) VALUES (731)");
                let refused = pool
                    .with_conn(&cx, |cx, conn| {
                        let insert = insert.clone();
                        Box::pin(async move { conn.execute(cx, &insert, &[]).await })
                    })
                    .await
                    .expect_err("the recovered session still enforces READ ONLY");
                assert_eq!(refused.into_envelope().ora_code, Some(1456));
                assert!(
                    ddl.query_rows(&cx, &format!("SELECT ID FROM {table}"), &[])
                        .await
                        .unwrap()
                        .is_empty()
                );
                drop(scope);
                pool.close(&cx).await.unwrap();
                ddl.execute(&cx, &format!("DROP TABLE {table} PURGE"), &[])
                    .await
                    .unwrap();
                ddl.close(&cx).await.unwrap();
            });
    }

    fn recorded_metadata_checkout(
        enabled: bool,
        elevated: bool,
        fail_arm: bool,
        fail_cleanup: bool,
    ) -> (
        Result<Vec<OracleRow>, DbError>,
        Vec<&'static str>,
        PoolMetrics,
    ) {
        use crate::metadata_read_only::RecordingMetadataConnection;
        use oraclemcp_guard::{OperatingLevel, SessionLevelState};
        let recording = RecordingMetadataConnection {
            fail_arm,
            fail_cleanup,
            ..Default::default()
        };
        let calls = Arc::clone(&recording.calls);
        let pool = OraclePool::for_test_at_open_count(
            PoolSettings {
                max_size: 1,
                min_idle: 0,
                ..Default::default()
            },
            0,
        );
        {
            let mut state = pool.state.lock().unwrap();
            state.open_count = 1;
            state.idle.push(Box::new(recording));
        }
        let result = RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let mut level = SessionLevelState::new(OperatingLevel::Admin, false);
                if elevated {
                    level
                        .escalate_window(OperatingLevel::ReadWrite, Duration::from_secs(60))
                        .unwrap();
                }
                let _scope = if enabled {
                    pool.metadata_read_only_scope(&cx, level).unwrap()
                } else {
                    None
                };
                pool.query_rows(&cx, "SELECT 1 FROM dual", Vec::new()).await
            });
        assert!(
            pool.request_limits.lock().unwrap().is_empty(),
            "request policy must restore on drop"
        );
        let recorded = calls.lock().unwrap().clone();
        (result, recorded, pool.metrics())
    }

    #[test]
    fn metadata_pool_arms_read_only_when_enabled_at_read_only() {
        let (result, calls, metrics) = recorded_metadata_checkout(true, false, false, false);
        assert!(result.is_ok());
        assert_eq!(calls, ["rollback", "arm", "read", "rollback"]);
        assert_eq!(
            (metrics.idle, metrics.released, metrics.discarded),
            (1, 1, 0)
        );
        assert!(metrics.is_balanced());
    }

    #[test]
    fn metadata_pool_untouched_when_disabled() {
        let (result, calls, metrics) = recorded_metadata_checkout(false, false, false, false);
        assert!(result.is_ok());
        assert_eq!(calls, ["read"]);
        assert_eq!((metrics.idle, metrics.discarded), (1, 0));
    }

    #[test]
    fn metadata_pool_not_armed_above_read_only() {
        let (result, calls, metrics) = recorded_metadata_checkout(true, true, false, false);
        assert!(result.is_ok());
        assert_eq!(calls, ["read"]);
        assert_eq!((metrics.idle, metrics.discarded), (1, 0));
    }

    #[test]
    fn metadata_pool_arm_failure_refuses_and_discards() {
        let (result, calls, metrics) = recorded_metadata_checkout(true, false, true, false);
        assert!(result.is_err());
        assert_eq!(calls, ["rollback", "arm"]);
        assert_eq!((metrics.open, metrics.idle, metrics.discarded), (0, 0, 1));
        assert!(metrics.is_balanced());
    }

    #[test]
    fn metadata_pool_rollback_failure_discards_connection() {
        let (result, calls, metrics) = recorded_metadata_checkout(true, false, false, true);
        assert!(result.is_err());
        assert_eq!(calls, ["rollback", "arm", "read", "rollback"]);
        assert_eq!((metrics.open, metrics.idle, metrics.discarded), (0, 0, 1));
        assert!(metrics.is_balanced());
    }

    #[test]
    fn metadata_snapshot_error_retains_only_a_successfully_cleaned_session() {
        use crate::metadata_read_only::RecordingMetadataConnection;
        use oraclemcp_guard::{OperatingLevel, SessionLevelState};
        for fail_cleanup in [false, true] {
            let pool = OraclePool::for_test_at_open_count(
                PoolSettings {
                    max_size: 1,
                    min_idle: 0,
                    ..Default::default()
                },
                0,
            );
            let recording = RecordingMetadataConnection {
                fail_cleanup,
                ..Default::default()
            };
            let calls = Arc::clone(&recording.calls);
            {
                let mut state = pool.state.lock().unwrap();
                state.open_count = 1;
                state.idle.push(Box::new(recording));
            }
            RuntimeBuilder::current_thread()
                .build()
                .unwrap()
                .block_on(async {
                    let cx = Cx::current().unwrap();
                    let _scope = pool
                        .metadata_read_only_scope(
                            &cx,
                            SessionLevelState::new(OperatingLevel::ReadOnly, false),
                        )
                        .unwrap();
                    let error = pool
                        .with_conn(&cx, |cx, conn| {
                            Box::pin(async move {
                                conn.query_rows(cx, "SELECT 1 FROM dual", &[]).await?;
                                Err::<(), _>(DbError::ServerQuery(
                                    "ORA-01466: table definition has changed".into(),
                                ))
                            })
                        })
                        .await
                        .expect_err("snapshot failure stays visible");
                    assert_eq!(error.into_envelope().ora_code, Some(1466));
                    let metrics = pool.metrics();
                    assert!(metrics.is_balanced());
                    if fail_cleanup {
                        assert_eq!((metrics.open, metrics.idle, metrics.discarded), (0, 0, 1));
                        assert_eq!(
                            *calls.lock().unwrap(),
                            ["rollback", "arm", "read", "rollback"]
                        );
                    } else {
                        assert_eq!(
                            (
                                metrics.open,
                                metrics.idle,
                                metrics.released,
                                metrics.discarded
                            ),
                            (1, 1, 1, 0)
                        );
                        assert_eq!(
                            *calls.lock().unwrap(),
                            [
                                "rollback", "arm", "read", "rollback", "rollback", "arm", "read",
                                "rollback"
                            ]
                        );
                        pool.query_rows(&cx, "SELECT 1 FROM dual", Vec::new())
                            .await
                            .expect("next metadata request reuses the session");
                        assert_eq!(pool.metrics().discarded, 0);
                    }
                });
        }
    }

    #[test]
    fn pool_settings_defaults() {
        let s = PoolSettings::default();
        assert_eq!(s.max_size, 16);
        assert_eq!(s.min_idle, 2);
        assert_eq!(s.acquire_timeout_secs, 5);
        assert_eq!(s.statement_cache_size, 50);
    }

    #[test]
    fn oracle_pool_preserves_its_public_unwind_safety_contract() {
        fn assert_unwind_safe<T: std::panic::RefUnwindSafe + std::panic::UnwindSafe>() {}

        assert_unwind_safe::<OraclePool>();
    }

    #[test]
    fn checkout_deadline_rejects_every_out_of_contract_boundary_without_panicking() {
        let now = Time::from_secs(17);
        for timeout in [
            0,
            1,
            MAX_POOL_ACQUIRE_TIMEOUT_SECS,
            MAX_POOL_ACQUIRE_TIMEOUT_SECS + 1,
            u64::MAX,
        ] {
            let result = std::panic::catch_unwind(|| checkout_deadline(now, timeout));
            let result = result.expect("checkout deadline construction must never panic");
            if timeout <= MAX_POOL_ACQUIRE_TIMEOUT_SECS {
                assert!(result.is_ok(), "accepted timeout {timeout}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(DbError::Pool(_))),
                    "rejected timeout {timeout}: {result:?}"
                );
            }
        }

        assert!(
            checkout_deadline(Time::MAX, 1).is_err(),
            "absolute deadline arithmetic fails closed on overflow"
        );
    }

    #[test]
    fn checkout_poll_slice_never_moves_the_absolute_deadline_forward() {
        let deadline = Time::from_secs(10);
        assert_eq!(
            checkout_poll_deadline(Time::from_millis(9_950), deadline),
            deadline,
            "the final cancellation slice is capped by the original deadline"
        );
        assert_eq!(
            checkout_poll_deadline(Time::from_secs(11), deadline),
            deadline,
            "a delayed first poll cannot restart or extend the timeout"
        );
    }

    #[test]
    fn checkout_deadline_classification_preserves_cancellation_at_the_boundary() {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime");
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            cx.set_cancel_requested(true);
            let deadline = Time::from_secs(10);
            let result = check_checkout_wait_deadline(&cx, deadline, deadline);
            assert!(
                matches!(result, Err(DbError::Cancelled(_))),
                "cancellation wins when it arrives at the checkout deadline: {result:?}"
            );
        });
    }

    #[test]
    fn stateless_pool_refuses_mutation_without_checking_out_a_session() {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime");
        let pool = OraclePool::for_test_at_open_count(PoolSettings::default(), 0);

        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let concrete_error = pool
                .execute(&cx, "UPDATE sensitive_table SET value = 1", &[])
                .await
                .expect_err("concrete stateless pool must refuse mutation");
            assert!(
                matches!(
                    concrete_error,
                    DbError::Execute(ref message)
                        if message == "pooled stateless metadata connection does not execute statements"
                ),
                "unexpected concrete refusal: {concrete_error:?}"
            );

            let connection: &dyn OracleConnection = &pool;
            let trait_error = connection
                .execute(&cx, "ALTER SESSION SET CURRENT_SCHEMA = OTHER", &[])
                .await
                .expect_err("trait-object stateless pool must refuse mutation");
            assert!(
                matches!(
                    trait_error,
                    DbError::Execute(ref message)
                        if message == "pooled stateless metadata connection does not execute statements"
                ),
                "unexpected trait-object refusal: {trait_error:?}"
            );
        });

        let metrics = pool.metrics();
        assert_eq!(metrics.acquired, 0, "refusal must happen before checkout");
        assert_eq!(metrics.released, 0);
        assert_eq!(metrics.discarded, 0);
        assert_eq!(metrics.in_use, 0);
    }

    #[test]
    fn cpu_derived_ceiling_is_two_n_plus_one() {
        assert_eq!(cpu_derived_ceiling(1), 3);
        assert_eq!(cpu_derived_ceiling(4), 9);
        assert_eq!(cpu_derived_ceiling(8), 17);
        // The default config ceiling (16) is reached at cpu>=8 (cpu*2+1>=17).
        assert!(cpu_derived_ceiling(8) > 16);
        // Saturating: no overflow at the u32 edge.
        assert_eq!(cpu_derived_ceiling(u32::MAX), u32::MAX);
    }

    #[test]
    fn resolved_clamps_max_size_to_cpu_ceiling() {
        // On a small host (1 cpu => ceiling 3) the default max_size=16 is
        // clamped DOWN to 3 — the cpu-derived sizing the config promises.
        let resolved = PoolSettings::default().resolved_for_cpus(1);
        assert_eq!(resolved.max_size, 3, "max_size clamped to cpu*2+1");
        // min_idle (2) still fits under the resolved ceiling.
        assert_eq!(resolved.min_idle, 2);
        assert_eq!(resolved.acquire_timeout_secs, 5);
        assert_eq!(resolved.statement_cache_size, 50);
    }

    #[test]
    fn resolved_keeps_configured_max_when_below_cpu_ceiling() {
        // A small configured ceiling is the binding constraint even on a big
        // host (the configured value is a ceiling, never a floor).
        let configured = PoolSettings {
            max_size: 4,
            min_idle: 8, // deliberately too large
            acquire_timeout_secs: 0,
            statement_cache_size: 64,
        };
        let resolved = configured.resolved_for_cpus(64);
        assert_eq!(
            resolved.max_size, 4,
            "configured ceiling wins under big cpu"
        );
        assert_eq!(resolved.min_idle, 4, "min_idle clamped to max_size");
        assert_eq!(
            resolved.acquire_timeout_secs, 1,
            "acquire timeout floored to >=1s"
        );
    }

    #[test]
    fn pool_metrics_balance_and_bound_predicates() {
        let balanced = PoolMetrics {
            open: 2,
            idle: 2,
            in_use: 0,
            max_size: 4,
            acquired: 10,
            released: 7,
            discarded: 3,
        };
        assert!(balanced.is_balanced(), "10 == 7 + 3 and nothing in flight");
        assert!(balanced.is_bounded(), "open 2 <= max 4");

        let leaked = PoolMetrics {
            in_use: 1,
            ..balanced
        };
        assert!(!leaked.is_balanced(), "a connection is still checked out");

        let unbalanced = PoolMetrics {
            discarded: 2,
            ..balanced
        };
        assert!(
            !unbalanced.is_balanced(),
            "10 != 7 + 2 — an acquire is unaccounted for"
        );

        let over = PoolMetrics {
            open: 5,
            ..balanced
        };
        assert!(!over.is_bounded(), "open 5 > max 4");
    }

    #[test]
    fn released_permit_wakes_only_fifo_head_and_blocks_barging() {
        let capacity = PoolCapacity::new(1);
        let held = acquire_capacity(&capacity);
        let mut first_wait = Box::pin(capacity.acquire());
        let mut second_wait = Box::pin(capacity.acquire());
        let first_wakes = Arc::new(WakeCounter::default());
        let second_wakes = Arc::new(WakeCounter::default());
        let first_waker = Waker::from(Arc::clone(&first_wakes));
        let second_waker = Waker::from(Arc::clone(&second_wakes));
        let mut first_cx = Context::from_waker(&first_waker);
        let mut second_cx = Context::from_waker(&second_waker);

        assert!(first_wait.as_mut().poll(&mut first_cx).is_pending());
        assert!(second_wait.as_mut().poll(&mut second_cx).is_pending());
        drop(held);
        assert_eq!(
            first_wakes.0.load(Ordering::Acquire),
            1,
            "one released slot wakes one parked checkout exactly once"
        );
        assert_eq!(
            second_wakes.0.load(Ordering::Acquire),
            0,
            "one released slot must not wake the rest of the checkout queue"
        );
        let mut barger = Box::pin(capacity.acquire());
        let barger_waker = Waker::noop();
        let mut barger_cx = Context::from_waker(barger_waker);
        assert!(
            barger.as_mut().poll(&mut barger_cx).is_pending(),
            "new arrivals cannot barge ahead of the queued FIFO head"
        );
        assert!(second_wait.as_mut().poll(&mut second_cx).is_pending());
        let first_permit = match first_wait.as_mut().poll(&mut first_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("FIFO head must acquire the released permit: {other:?}"),
        };
        drop(first_permit);
        let second_permit = match second_wait.as_mut().poll(&mut second_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("FIFO successor must acquire after the head: {other:?}"),
        };
        drop(second_permit);
        let barger_permit = match barger.as_mut().poll(&mut barger_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("new arrival acquires only after FIFO predecessors: {other:?}"),
        };
        drop(barger_permit);
    }

    #[test]
    fn dropping_woken_fifo_head_hands_the_permit_to_its_successor() {
        let capacity = PoolCapacity::new(1);
        let held = acquire_capacity(&capacity);
        let mut first_wait = Box::pin(capacity.acquire());
        let mut second_wait = Box::pin(capacity.acquire());
        let first_wakes = Arc::new(WakeCounter::default());
        let second_wakes = Arc::new(WakeCounter::default());
        let first_waker = Waker::from(Arc::clone(&first_wakes));
        let second_waker = Waker::from(Arc::clone(&second_wakes));
        let mut first_cx = Context::from_waker(&first_waker);
        let mut second_cx = Context::from_waker(&second_waker);

        assert!(first_wait.as_mut().poll(&mut first_cx).is_pending());
        assert!(second_wait.as_mut().poll(&mut second_cx).is_pending());
        drop(held);
        assert_eq!(
            first_wakes.0.load(Ordering::Acquire),
            1,
            "the released permit first wakes the FIFO head"
        );
        drop(first_wait);
        assert_eq!(
            second_wakes.0.load(Ordering::Acquire),
            1,
            "dropping the selected head hands runnable capacity to its successor"
        );
        let second_permit = match second_wait.as_mut().poll(&mut second_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("successor must acquire the handed-off permit: {other:?}"),
        };
        drop(second_permit);
    }

    #[test]
    fn dropped_fifo_acquire_removes_its_registration() {
        let capacity = PoolCapacity::new(1);
        let held = acquire_capacity(&capacity);
        let mut waiter = Box::pin(capacity.acquire());
        let mut task_cx = Context::from_waker(Waker::noop());
        assert!(waiter.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(capacity.waiter_count().expect("healthy capacity"), 1);
        drop(waiter);
        assert_eq!(capacity.waiter_count().expect("healthy capacity"), 0);
        drop(held);
        let fresh = acquire_capacity(&capacity);
        drop(fresh);
    }

    #[test]
    fn panicking_wake_recovers_capacity_and_serves_the_successor() {
        let capacity = PoolCapacity::new(1);
        let held = acquire_capacity(&capacity);
        let mut panicking_waiter = Box::pin(capacity.acquire());
        let panic_waker = Waker::from(Arc::new(PanicWake));
        let mut panic_cx = Context::from_waker(&panic_waker);
        assert!(panicking_waiter.as_mut().poll(&mut panic_cx).is_pending());

        let mut successor = Box::pin(capacity.acquire());
        let successor_wakes = Arc::new(WakeCounter::default());
        let successor_waker = Waker::from(Arc::clone(&successor_wakes));
        let mut successor_cx = Context::from_waker(&successor_waker);
        assert!(successor.as_mut().poll(&mut successor_cx).is_pending());

        let release = std::panic::catch_unwind(move || drop(held));
        assert!(release.is_ok(), "a safe Wake panic must stay contained");
        assert_eq!(
            successor_wakes.0.load(Ordering::Acquire),
            1,
            "the recovered slot is handed to the next live waiter"
        );
        let successor_permit = match successor.as_mut().poll(&mut successor_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("successor receives capacity after wake recovery: {other:?}"),
        };
        drop(successor_permit);

        let recovery_waker = Waker::noop();
        let mut recovery_cx = Context::from_waker(recovery_waker);
        let recovered_waiter_permit = match panicking_waiter.as_mut().poll(&mut recovery_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("stale waiter may re-register after wake recovery: {other:?}"),
        };
        drop(recovered_waiter_permit);
        assert_eq!(capacity.waiter_count().expect("healthy capacity"), 0);
    }

    #[test]
    fn pool_capacity_wakes_callbacks_without_holding_its_mutex() {
        let capacity = PoolCapacity::new(1);
        let held = acquire_capacity(&capacity);
        let mut waiter = Box::pin(capacity.acquire());
        let reentrant = Arc::new(ReentrantWake {
            capacity: capacity.clone(),
            observed_unlocked: AtomicUsize::new(0),
        });
        let reentrant_waker = Waker::from(Arc::clone(&reentrant));
        let mut task_cx = Context::from_waker(&reentrant_waker);
        assert!(waiter.as_mut().poll(&mut task_cx).is_pending());

        drop(held);
        assert_eq!(
            reentrant.observed_unlocked.load(Ordering::Acquire),
            1,
            "reentrant callback observed the capacity mutex unlocked"
        );
        let permit = match waiter.as_mut().poll(&mut task_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("reentrant waiter receives its grant: {other:?}"),
        };
        drop(permit);
    }

    #[test]
    fn close_with_panicking_waker_remains_closed_and_fail_closed() {
        let capacity = PoolCapacity::new(1);
        let held = acquire_capacity(&capacity);
        let mut waiter = Box::pin(capacity.acquire());
        let panic_waker = Waker::from(Arc::new(PanicWake));
        let mut panic_cx = Context::from_waker(&panic_waker);
        assert!(waiter.as_mut().poll(&mut panic_cx).is_pending());

        let close = std::panic::catch_unwind(|| capacity.close());
        assert!(close.is_ok(), "a close wake panic must stay contained");
        assert!(matches!(
            waiter.as_mut().poll(&mut panic_cx),
            Poll::Ready(Err(PoolCapacityAcquireError::Closed))
        ));
        drop(held);

        let mut after_close = Box::pin(capacity.acquire());
        assert!(matches!(
            after_close.as_mut().poll(&mut panic_cx),
            Poll::Ready(Err(PoolCapacityAcquireError::Closed))
        ));
    }

    #[test]
    fn poisoned_pool_capacity_fails_closed() {
        let capacity = PoolCapacity::new(1);
        let state = Arc::clone(&capacity.state);
        let poisoned = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _guard = state.lock().expect("pool capacity starts healthy");
            panic!("poison pool capacity for deterministic test");
        }));
        assert!(poisoned.is_err());

        let mut acquire = Box::pin(capacity.acquire());
        let mut task_cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            acquire.as_mut().poll(&mut task_cx),
            Poll::Ready(Err(PoolCapacityAcquireError::Poisoned))
        ));
    }

    #[test]
    fn poisoned_pool_accounting_is_conservative_not_healthy_zeroes() {
        let pool = OraclePool::for_test_at_open_count(PoolSettings::default(), 1);
        let state = Arc::clone(&pool.state);
        let poisoned = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _guard = state.lock().expect("pool state starts healthy");
            panic!("poison pool state for deterministic test");
        }));
        assert!(poisoned.is_err());
        let metrics = pool.metrics();
        assert!(!metrics.is_balanced(), "poison must not look healthy");
        assert_eq!(metrics.idle, 0, "poison exposes no spare capacity");
        assert_eq!(metrics.in_use, pool.settings.max_size);
        assert_eq!(pool.state_connections(), pool.settings.max_size);
    }

    #[test]
    fn every_final_failure_discards_checked_out_connection() {
        let cancelled: Result<(), DbError> =
            Err(DbError::Cancelled("test cancellation".to_owned()));
        assert!(
            should_discard_after_call(&cancelled, || false),
            "a cancelled DB call may have crossed an Oracle boundary and must not return clean"
        );
        let package_reset: Result<(), DbError> = Err(DbError::Query(
            "ORA-04068: existing state of packages has been discarded".to_owned(),
        ));
        assert!(
            should_discard_after_call(&package_reset, || false),
            "a final failed pooled call is discarded even if the error class was retry-in-place"
        );
        let syntax_error: Result<(), DbError> = Err(DbError::Query("ORA-00942".to_owned()));
        assert!(
            should_discard_after_call(&syntax_error, || false),
            "ordinary final SQL errors are not returned to the idle pool"
        );
        let ok: Result<(), DbError> = Ok(());
        assert!(!should_discard_after_call(&ok, || false));
        assert!(should_discard_after_call(&ok, || true));
    }

    #[test]
    fn retry_policy_allows_exactly_one_immediate_retry_per_request() {
        let policy = RetryPolicy::one_immediate_retry();
        for action in [
            oraclemcp_error::OracleRetryAction::RetrySameConnection,
            oraclemcp_error::OracleRetryAction::ReconnectThenRetry,
        ] {
            assert!(
                retry_now(policy, 1, action, action),
                "first {action:?} failure gets one immediate replay"
            );
            assert!(
                !retry_now(policy, 2, action, action),
                "the retry budget is exhausted after the first replay"
            );
        }
        assert!(!retry_now(
            policy,
            1,
            oraclemcp_error::OracleRetryAction::Never,
            oraclemcp_error::OracleRetryAction::ReconnectThenRetry,
        ));
    }

    fn seeded_state(open_count: u32) -> PoolState {
        PoolState {
            quarantined: Vec::new(),
            idle: Vec::new(),
            open_count,
            closing: false,
            in_use: 1,
            acquired: 1,
            released: 0,
            discarded: 0,
        }
    }

    #[test]
    fn record_checkin_clean_returns_to_idle_and_counts_release() {
        // A healthy connection: returns true (caller stashes it for reuse), the
        // release counter advances, and the open-count is unchanged.
        let mut state = seeded_state(3);
        let stash = record_checkin(&mut state, false);
        assert!(stash, "a clean connection is returned to the idle set");
        assert_eq!(state.released, 1);
        assert_eq!(state.discarded, 0);
        assert_eq!(
            state.open_count, 3,
            "a clean check-in does not close the slot"
        );
        assert_eq!(state.in_use, 0, "the checkout is no longer in flight");
    }

    #[test]
    fn record_checkin_dirty_discards_and_frees_slot() {
        // A dirty/errored/cancelled connection: returns false (caller DROPS it,
        // never reuses it), the discard counter advances, and the open-count is
        // decremented so the freed slot can be re-opened with a fresh session.
        let mut state = seeded_state(3);
        let stash = record_checkin(&mut state, true);
        assert!(!stash, "a dirty connection is NOT returned to the idle set");
        assert_eq!(state.discarded, 1);
        assert_eq!(state.released, 0);
        assert_eq!(state.open_count, 2, "the dirty connection's slot is freed");
        assert_eq!(state.in_use, 0);
        // Accounting balances: 1 acquired == 0 released + 1 discarded.
        assert_eq!(state.acquired, state.released + state.discarded);
    }

    #[test]
    fn closing_pool_discards_a_late_clean_checkin() {
        // A shutdown race must never reintroduce a session after `close` has
        // drained the idle set. The late checkout is discarded and its slot is
        // accounted for exactly like a broken connection.
        let mut state = seeded_state(3);
        state.closing = true;
        let stash = record_checkin(&mut state, false);
        assert!(!stash, "a closing pool never reuses a checked-in session");
        assert_eq!(state.discarded, 1);
        assert_eq!(state.released, 0);
        assert_eq!(state.open_count, 2);
        assert_eq!(state.in_use, 0);
    }

    #[test]
    fn dirty_discard_no_pool_return() {
        let settings = PoolSettings {
            max_size: 2,
            min_idle: 0,
            acquire_timeout_secs: 1,
            statement_cache_size: 50,
        };
        let pool = OraclePool::for_test_at_open_count(settings, 2);
        {
            let mut state = pool.state.lock().expect("pool state lock");
            state.in_use = 1;
            state.acquired = 1;
            assert_eq!(state.open_count, pool.settings.max_size);
            assert_eq!(state.idle.len(), 0);

            let return_to_idle = record_checkin(&mut state, true);
            assert!(!return_to_idle, "dirty connection is dropped, not pooled");
            assert_eq!(state.idle.len(), 0, "dirty connection never reaches idle");
            assert_eq!(state.discarded, 1);
            assert_eq!(state.released, 0);
            assert_eq!(state.open_count, pool.settings.max_size - 1);
            assert_eq!(state.in_use, 0);
        }

        assert!(
            pool.reserve_new_connection().expect("replacement slot"),
            "dirty discard frees capacity only for a fresh connection"
        );
        let metrics = pool.metrics();
        assert!(metrics.is_balanced());
        assert!(metrics.is_bounded());
        assert_eq!(metrics.open, metrics.max_size);
        assert_eq!(metrics.idle, 0, "replacement was reserved, not reused idle");
    }

    #[test]
    fn request_limits_are_isolated_by_runtime_task_identity() {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime");
        let pool = OraclePool::for_test_at_open_count(PoolSettings::default(), 0);
        let ready = Arc::new(AtomicUsize::new(0));

        let deadline_a = Time::from_secs(11);
        let quota_a = DbRequestQuota::new(Budget::new().with_poll_quota(3).with_cost_quota(13));
        let task_a = {
            let pool = pool.clone();
            let ready = Arc::clone(&ready);
            let expected_quota = quota_a.clone();
            runtime.handle().spawn(async move {
                let cx = Cx::current().expect("spawned task installs its own Cx");
                let _metadata_scope = pool
                    .metadata_read_only_scope(
                        &cx,
                        oraclemcp_guard::SessionLevelState::new(
                            oraclemcp_guard::OperatingLevel::ReadOnly,
                            false,
                        ),
                    )
                    .unwrap();
                pool.set_request_deadline(&cx, Some(deadline_a))
                    .expect("task A deadline");
                pool.set_request_quota(&cx, Some(expected_quota))
                    .expect("task A quota");
                ready.fetch_add(1, Ordering::AcqRel);
                while ready.load(Ordering::Acquire) < 2 {
                    asupersync::runtime::yield_now().await;
                }
                let observed = (
                    OraclePool::request_key(&cx),
                    pool.request_deadline(&cx).expect("task A deadline read"),
                    pool.request_quota(&cx).expect("task A quota read"),
                    pool.request_limits_for(&cx)
                        .unwrap()
                        .metadata_read_only
                        .unwrap()
                        .effective_level(),
                );
                pool.set_request_deadline(&cx, None)
                    .expect("clear task A deadline");
                pool.set_request_quota(&cx, None)
                    .expect("clear task A quota");
                observed
            })
        };

        let deadline_b = Time::from_secs(29);
        let quota_b = DbRequestQuota::new(Budget::new().with_poll_quota(7).with_cost_quota(31));
        let task_b = {
            let pool = pool.clone();
            let ready = Arc::clone(&ready);
            let expected_quota = quota_b.clone();
            runtime.handle().spawn(async move {
                let cx = Cx::current().expect("spawned task installs its own Cx");
                let mut metadata_level = oraclemcp_guard::SessionLevelState::new(
                    oraclemcp_guard::OperatingLevel::Admin,
                    false,
                );
                metadata_level
                    .escalate_window(
                        oraclemcp_guard::OperatingLevel::Admin,
                        Duration::from_secs(60),
                    )
                    .unwrap();
                let _metadata_scope = pool.metadata_read_only_scope(&cx, metadata_level).unwrap();
                pool.set_request_deadline(&cx, Some(deadline_b))
                    .expect("task B deadline");
                pool.set_request_quota(&cx, Some(expected_quota))
                    .expect("task B quota");
                ready.fetch_add(1, Ordering::AcqRel);
                while ready.load(Ordering::Acquire) < 2 {
                    asupersync::runtime::yield_now().await;
                }
                let observed = (
                    OraclePool::request_key(&cx),
                    pool.request_deadline(&cx).expect("task B deadline read"),
                    pool.request_quota(&cx).expect("task B quota read"),
                    pool.request_limits_for(&cx)
                        .unwrap()
                        .metadata_read_only
                        .unwrap()
                        .effective_level(),
                );
                pool.set_request_deadline(&cx, None)
                    .expect("clear task B deadline");
                pool.set_request_quota(&cx, None)
                    .expect("clear task B quota");
                observed
            })
        };

        let observed_a = runtime.block_on(task_a);
        let observed_b = runtime.block_on(task_b);
        assert_ne!(
            observed_a.0, observed_b.0,
            "spawned requests must have distinct pool request-limit keys"
        );
        assert_eq!(observed_a.3, oraclemcp_guard::OperatingLevel::ReadOnly);
        assert_eq!(observed_b.3, oraclemcp_guard::OperatingLevel::Admin);
        assert_eq!(observed_a.1, Some(deadline_a));
        assert_eq!(observed_b.1, Some(deadline_b));
        let observed_quota_a = observed_a.2.expect("task A quota remains installed");
        let observed_quota_b = observed_b.2.expect("task B quota remains installed");
        assert!(observed_quota_a.ptr_eq(&quota_a));
        assert!(!observed_quota_a.ptr_eq(&quota_b));
        assert_eq!(observed_quota_a.polls_remaining(), 3);
        assert_eq!(observed_quota_a.cost_remaining(), Some(13));
        assert!(observed_quota_b.ptr_eq(&quota_b));
        assert!(!observed_quota_b.ptr_eq(&quota_a));
        assert_eq!(observed_quota_b.polls_remaining(), 7);
        assert_eq!(observed_quota_b.cost_remaining(), Some(31));
        assert!(
            pool.request_limits
                .lock()
                .expect("request limits lock")
                .is_empty(),
            "restoring both limits to None removes the per-task map entries"
        );
    }

    #[test]
    fn dropped_checked_out_future_dirty_discards_without_accounting_leak() {
        let state = Arc::new(Mutex::new(seeded_state(1)));
        let guard_state = Arc::clone(&state);
        let mut in_flight = Box::pin(async move {
            let _checkout = CheckedOutConnection::new_without_permit((), guard_state);
            pending::<()>().await;
        });
        let mut task_cx = Context::from_waker(Waker::noop());
        assert!(
            in_flight.as_mut().poll(&mut task_cx).is_pending(),
            "future reaches its in-flight wait with the checkout guard alive"
        );

        drop(in_flight);

        let state = state.lock().expect("pool state lock");
        assert_eq!(state.open_count, 0, "dirty drop frees the open slot");
        assert_eq!(state.in_use, 0, "dirty drop closes the in-use edge");
        assert_eq!(state.discarded, 1);
        assert_eq!(state.released, 0);
        assert_eq!(state.acquired, state.released + state.discarded);
        assert!(state.idle.is_empty(), "a torn checkout is never reused");
    }

    #[test]
    fn dropped_pending_open_future_releases_reserved_slot() {
        let state = Arc::new(Mutex::new(PoolState {
            idle: Vec::new(),
            quarantined: Vec::new(),
            open_count: 1,
            closing: false,
            in_use: 0,
            acquired: 0,
            released: 0,
            discarded: 0,
        }));
        let guard_state = Arc::clone(&state);
        let mut opening = Box::pin(async move {
            let _pending_slot = PendingOpenSlot::new(guard_state);
            pending::<()>().await;
        });
        let mut task_cx = Context::from_waker(Waker::noop());
        assert!(
            opening.as_mut().poll(&mut task_cx).is_pending(),
            "future reaches its connection wait with the reservation alive"
        );

        drop(opening);

        let state = state.lock().expect("pool state lock");
        assert_eq!(
            state.open_count, 0,
            "dropping connection establishment releases its reserved capacity"
        );
        assert_eq!(state.in_use, 0);
        assert_eq!(state.acquired, 0);
        assert_eq!(state.released, 0);
        assert_eq!(state.discarded, 0);
    }

    #[test]
    fn reserve_new_connection_is_bounded_by_max_size() {
        // At the ceiling, no new connection may be reserved (so the pool can
        // never open more than `max_size` sessions to one DB).
        let pool = OraclePool::for_test_at_open_count(PoolSettings::default(), 0);
        let max = pool.settings.max_size;
        // Reserve up to the ceiling.
        for _ in 0..max {
            assert!(pool.reserve_new_connection().expect("reserve ok"));
        }
        assert!(
            !pool.reserve_new_connection().expect("reserve ok"),
            "reservation refused once open_count hits max_size"
        );
        let metrics = pool.metrics();
        assert_eq!(metrics.open, max, "open never exceeds the ceiling");
        assert!(metrics.is_bounded());
    }

    #[test]
    fn abandoned_logon_returns_capacity_only_after_transport_owners_and_grace_end() {
        let pool = OraclePool::for_test_at_open_count(
            PoolSettings {
                max_size: 1,
                min_idle: 0,
                ..Default::default()
            },
            0,
        );
        let permit = acquire_capacity(&pool.capacity);
        assert!(pool.reserve_new_connection().unwrap());
        let custody = ObservationLogonCustody::new();
        let caller = custody.hold();
        let native_actor = custody.hold();
        drop(PendingOpenSlot::observation(
            Arc::clone(&pool.state),
            permit,
            custody.clone(),
        ));
        drop(caller);
        // Even an old timestamp cannot release a still-owned transport.
        custody.state.lock().unwrap().closed_at =
            Some(Instant::now() - OBSERVATION_LOGON_RETIRE_GRACE);
        assert!(pool.check_quarantined_capacity().is_err());
        assert_eq!(pool.metrics().open, 1);
        drop(native_actor);
        assert!(
            pool.check_quarantined_capacity().is_err(),
            "transport closure starts, not skips, the grace"
        );
        let mut waiting = Box::pin(pool.capacity.acquire());
        let mut task_cx = Context::from_waker(Waker::noop());
        assert!(waiting.as_mut().poll(&mut task_cx).is_pending());
        custody.state.lock().unwrap().closed_at =
            Some(Instant::now() - OBSERVATION_LOGON_RETIRE_GRACE);
        pool.check_quarantined_capacity()
            .expect("bounded retirement releases quarantine");
        assert_eq!(pool.quarantined_connections(), 0);
        assert_eq!(pool.metrics().open, 0);
        assert!(matches!(
            waiting.as_mut().poll(&mut task_cx),
            Poll::Ready(Ok(_))
        ));
        assert!(pool.metrics().is_balanced());
    }

    #[test]
    fn poisoned_logon_custody_never_reports_transport_closure() {
        let custody = ObservationLogonCustody::new();
        let poison = custody.clone();
        let _ = std::panic::catch_unwind(move || {
            let _guard = poison.state.lock().unwrap();
            panic!("poison transport custody");
        });
        assert!(!custody.transport_closed_for(
            Instant::now() + OBSERVATION_LOGON_RETIRE_GRACE,
            Duration::ZERO
        ));
    }

    #[test]
    fn observation_without_a_logon_retirement_ticket_stays_quarantined() {
        let pool = OraclePool::for_test_at_open_count(
            PoolSettings {
                max_size: 1,
                min_idle: 0,
                ..Default::default()
            },
            1,
        );
        pool.state
            .lock()
            .unwrap()
            .quarantined
            .push(QuarantinedObservation {
                connection: None,
                _permit: None,
                logon_custody: None,
            });
        let error = pool
            .check_quarantined_capacity()
            .expect_err("no transport proof, no release");
        assert!(error.to_string().contains("reconnect required"));
        assert_eq!(pool.metrics().open, 1);
        assert_eq!(pool.quarantined_connections(), 1);
    }

    #[test]
    fn parked_checkout_permit_observes_cx_cancellation_within_poll_slice() {
        let settings = PoolSettings {
            max_size: 1,
            min_idle: 0,
            acquire_timeout_secs: 5,
            statement_cache_size: 0,
        };
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime");
        runtime.block_on(async move {
            let cancel_cx = Cx::current().expect("block_on installs a current Cx");
            let pool = OraclePool::for_test_at_open_count(settings, 1);
            let deadline =
                checkout_deadline(asupersync::time::wall_now(), settings.acquire_timeout_secs)
                    .expect("representable checkout deadline");
            let canceller_cx = cancel_cx.clone();
            let capacity = pool.capacity.clone();
            let canceller = std::thread::spawn(move || {
                let registration_deadline = Instant::now() + Duration::from_secs(1);
                let registered = loop {
                    if capacity.waiter_count().is_ok_and(|count| count == 1) {
                        break true;
                    }
                    if Instant::now() >= registration_deadline {
                        break false;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                };
                canceller_cx.cancel_fast(asupersync::types::CancelKind::User);
                registered
            });
            let started = Instant::now();
            let result = pool.acquire_checkout_permit(&cancel_cx, deadline).await;
            let registered = canceller.join().expect("cancellation helper joins");
            assert!(registered, "the checkout was parked before cancellation");
            assert!(
                matches!(result, Err(DbError::Cancelled(_))),
                "the parked checkout preserves cancellation classification: {result:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "cancellation must not wait for the five-second acquire deadline"
            );
        });
    }

    #[test]
    fn checkout_respects_acquire_timeout_when_exhausted() {
        // A pool seeded full (open_count == max_size) with no idle connections
        // must time out the checkout with a `Pool` (BUSY) error — never block
        // forever and never call `connect` (the manager has no reachable DB).
        let settings = PoolSettings {
            max_size: 2,
            min_idle: 0,
            acquire_timeout_secs: 1,
            statement_cache_size: 50,
        };
        let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let runtime = RuntimeBuilder::current_thread()
                .build()
                .expect("current-thread runtime");
            let observation = runtime.block_on(async {
                let cx = Cx::current().expect("block_on installs a current Cx");
                // Resolve to learn the effective ceiling, then seed the pool full.
                let effective_max = settings.resolved().max_size;
                let pool = OraclePool::for_test_at_open_count(settings, effective_max);
                let start = Instant::now();
                let result = pool.checkout(&cx).await;
                (matches!(result, Err(DbError::Pool(_))), start.elapsed())
            });
            let _ = result_tx.send(observation);
        });

        let (timed_out_as_busy, elapsed) = result_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("watchdog: exhausted checkout must finish within three seconds");
        assert!(
            timed_out_as_busy,
            "an exhausted pool times out with a Pool/BUSY error"
        );
        assert!(
            elapsed >= Duration::from_secs(1),
            "the checkout waited for the full acquire timeout before giving up"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "the checkout exceeded its one-second absolute deadline by too much: {elapsed:?}"
        );
    }

    #[test]
    fn observation_acquire_deadline_bounds_a_silent_logon_and_retains_capacity() {
        // Real loopback TCP, deliberately no Oracle greeting: this exercises
        // connection establishment rather than only a full admission queue.
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let peer = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "bounded TCP accept");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("TCP accept: {error}"),
                }
            };
            // Winsock inherits the listener's nonblocking mode on accept.
            // The silent peer must wait for client EOF, not close early on
            // WouldBlock and turn the acquisition timeout into a logon error.
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut received = Vec::new();
            socket
                .read_to_end(&mut received)
                .expect("abandoned logon closes its TCP transport");
            assert!(
                !received.is_empty(),
                "driver must really send its connect packet"
            );
        });
        let reactor = asupersync::runtime::reactor::create_reactor().unwrap();
        let runtime = RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let pool = OraclePool::connect(
                &cx,
                OracleConnectOptions {
                    connect_string: format!("{address}/SYNTHETIC_SERVICE"),
                    username: Some("SYNTHETIC_USER".to_owned()),
                    password: Some(String::new()),
                    connect_timeout: Some(Duration::from_secs(30)),
                    ..OracleConnectOptions::default()
                },
                PoolSettings {
                    max_size: 1,
                    min_idle: 0,
                    acquire_timeout_secs: 1,
                    statement_cache_size: 0,
                },
            )
            .await
            .unwrap();
            let started = Instant::now();
            let result = pool.open_policy_observation_session(&cx).await;
            assert!(matches!(result, Err(DbError::Pool(_))));
            assert!(started.elapsed() >= Duration::from_secs(1));
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "acquire budget includes the logon"
            );
            assert_eq!(
                pool.metrics().open,
                1,
                "abandoned observation logon stays charged"
            );
            assert_eq!(pool.quarantined_connections(), 1);
            assert_eq!(pool.metrics().in_use, 0);
            assert!(pool.metrics().is_balanced());
        });
        peer.join().unwrap();
    }
}
