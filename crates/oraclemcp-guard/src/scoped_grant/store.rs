//! The in-process scoped-grant lifecycle store.
//!
//! A grant is pinned to the [`ExecGrantBinding`] that minted it: it is visible
//! only to that session/lane/subject, and it dies on TTL, explicit drop, and any
//! lane generation change (reconnect and profile switch bump the generation).
//! A dead grant leaves a tombstone until its original deadline, so a lookup
//! answers a typed `Revoked`/`Expired` instead of silently `Unknown`; the
//! tombstone drops the grant (and with it the zeroizing predicate values)
//! immediately. A reservation debits credits before Oracle can see a write.
//!
//! Capacity is bounded by [`MAX_LIVE_SCOPED_GRANTS`]. Unlike the single-use
//! execution grant store, a full store **refuses** a new grant rather than
//! evicting a live one: eviction would let one session revoke another's grant.

use asupersync::sync::Notify;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::MonotonicDeadline;
use crate::exec_grant::ExecGrantBinding;

use super::{ScopedGrant, hex};

/// Hard cap on grants (live plus tombstones) held by one store.
pub const MAX_LIVE_SCOPED_GRANTS: usize = 1024;

/// Why a grant was suspended (it can no longer be used; T13.5 owns resume).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuspendReason {
    /// The target's catalog identity or `LAST_DDL_TIME` drifted.
    TargetDrift,
    /// The DML effect closure changed.
    ClosureDrift,
    /// The recorded scope digest no longer recomputes.
    DigestMismatch,
    /// The candidate touched more rows than its reservation.
    AttemptedBreach,
    /// A submitted execution ended without a known row count.
    ExecutionUncertain,
    /// An operator suspended it.
    Operator,
}

/// The lifecycle state of a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantState {
    /// Usable (subject to per-use checks).
    Active,
    /// Temporarily unusable.
    Suspended {
        /// Why.
        reason: SuspendReason,
    },
    /// Dropped, or killed by a generation change. Terminal.
    Revoked,
    /// The TTL passed. Terminal.
    Expired,
}

/// Why a lookup refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopedGrantLookupError {
    /// Never issued, or purged.
    Unknown,
    /// The TTL passed.
    Expired,
    /// Dropped or killed by a generation change.
    Revoked,
    /// Suspended.
    Suspended {
        /// Why.
        reason: SuspendReason,
    },
    /// Presented by a different session.
    SessionMismatch,
    /// Presented on a different lane.
    LaneMismatch,
    /// Presented by a different subject.
    SubjectMismatch,
    /// The lane generation differs from the minting generation.
    GenerationMismatch {
        /// The generation presented.
        presented: u64,
        /// The generation the grant was minted under.
        granted: u64,
    },
    /// The store is at [`MAX_LIVE_SCOPED_GRANTS`]; nothing was evicted.
    StoreFull,
    /// The pre-count exceeds the statement or remaining row budget.
    RowLimit,
    /// No statement credits remain.
    StatementLimit,
}

impl ScopedGrantLookupError {
    /// The stable machine-readable refusal code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            ScopedGrantLookupError::Unknown => "GRANT_UNKNOWN",
            ScopedGrantLookupError::Expired => "GRANT_EXPIRED",
            ScopedGrantLookupError::Revoked => "GRANT_REVOKED",
            ScopedGrantLookupError::Suspended { .. } => "GRANT_SUSPENDED",
            ScopedGrantLookupError::SessionMismatch
            | ScopedGrantLookupError::LaneMismatch
            | ScopedGrantLookupError::SubjectMismatch => "GRANT_BINDING_MISMATCH",
            ScopedGrantLookupError::GenerationMismatch { .. } => "GRANT_GENERATION_MISMATCH",
            ScopedGrantLookupError::StoreFull => "GRANT_STORE_FULL",
            ScopedGrantLookupError::RowLimit => "GRANT_ROW_LIMIT",
            ScopedGrantLookupError::StatementLimit => "GRANT_STATEMENT_LIMIT",
        }
    }
}

/// A redacted listing row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedGrantSummary {
    /// The raw grant id (sign it with [`super::SignedGrantRef`] before handing
    /// it to a client).
    pub id: String,
    /// Lifecycle state.
    pub state: GrantState,
    /// Hex keyed scope digest.
    pub scope_digest: String,
    /// Lane generation that minted this entry.
    pub generation: u64,
    /// Redacted scope, retained while this entry is listed.
    pub scope: super::ScopedGrantStatus,
    /// Remaining row and statement credits after outstanding reservations.
    pub rows_left: u64,
    pub statements_left: u64,
    /// Time left before expiry.
    pub remaining: Duration,
}

struct GrantEntry {
    binding: ExecGrantBinding,
    deadline: MonotonicDeadline,
    state: GrantState,
    scope_digest: [u8; 32],
    redacted_scope: super::ScopedGrantStatus,
    /// `None` once the grant is dead: a tombstone keeps no predicate values.
    grant: Option<Arc<ScopedGrant>>,
    rows_left: u64,
    statements_left: u64,
    executing: usize,
}

impl GrantEntry {
    fn active(
        &mut self,
        binding: &ExecGrantBinding,
    ) -> Result<&Arc<ScopedGrant>, ScopedGrantLookupError> {
        check_identity(&self.binding, binding)?;
        self.settle();
        if self.is_live() && self.binding.generation != binding.generation {
            let granted = self.binding.generation;
            if binding.generation > granted {
                self.kill(GrantState::Revoked);
            }
            return Err(ScopedGrantLookupError::GenerationMismatch {
                presented: binding.generation,
                granted,
            });
        }
        match (&self.state, &self.grant) {
            (GrantState::Active, Some(grant)) => Ok(grant),
            (GrantState::Suspended { reason }, _) => Err(ScopedGrantLookupError::Suspended {
                reason: reason.clone(),
            }),
            (GrantState::Expired, _) => Err(ScopedGrantLookupError::Expired),
            _ => Err(ScopedGrantLookupError::Revoked),
        }
    }

    fn kill(&mut self, state: GrantState) {
        self.state = state;
        self.grant = None;
    }

    fn is_live(&self) -> bool {
        matches!(
            self.state,
            GrantState::Active | GrantState::Suspended { .. }
        )
    }

    /// Settle expiry: an expired live grant becomes an `Expired` tombstone.
    fn settle(&mut self) {
        if self.is_live() && self.deadline.is_expired() {
            self.kill(GrantState::Expired);
        }
    }
}

fn check_identity(
    entry: &ExecGrantBinding,
    presented: &ExecGrantBinding,
) -> Result<(), ScopedGrantLookupError> {
    if entry.session_id != presented.session_id {
        return Err(ScopedGrantLookupError::SessionMismatch);
    }
    if entry.lane_id != presented.lane_id {
        return Err(ScopedGrantLookupError::LaneMismatch);
    }
    if entry.subject_id != presented.subject_id {
        return Err(ScopedGrantLookupError::SubjectMismatch);
    }
    Ok(())
}

/// Debited credits which are automatically released if no candidate was submitted.
#[must_use]
pub struct GrantReservation<'a> {
    store: &'a ScopedGrantStore,
    id: String,
    binding: ExecGrantBinding,
    scope_digest: [u8; 32],
    rows: u64,
    started: bool,
    settled: bool,
}

impl<'a> GrantReservation<'a> {
    /// The maximum number of rows allowed to survive this execution.
    pub fn rows(&self) -> u64 {
        self.rows
    }

    /// Identity of the scope which paid for this reservation.
    pub fn scope_digest(&self) -> [u8; 32] {
        self.scope_digest
    }

    /// Linearize submission against revoke and expiry immediately before the
    /// candidate call. A dropped running use suspends the grant conservatively.
    pub fn start(mut self) -> Result<RunningGrantUse<'a>, ScopedGrantLookupError> {
        {
            let mut entries = self.store.entries.lock().expect("poisoned");
            let entry = entries
                .get_mut(&self.id)
                .ok_or(ScopedGrantLookupError::Unknown)?;
            entry.active(&self.binding)?;
            entry.executing += 1;
            self.started = true;
        }
        Ok(RunningGrantUse(self))
    }

    fn settle(&mut self, actual: Option<u64>) {
        let mut entries = self.store.entries.lock().expect("poisoned");
        if let Some(entry) = entries.get_mut(&self.id) {
            if self.started {
                entry.executing -= 1;
                match actual {
                    Some(n) if n <= self.rows => entry.rows_left += self.rows - n,
                    other if entry.state == GrantState::Active => {
                        entry.state = GrantState::Suspended {
                            reason: if other.is_some() {
                                SuspendReason::AttemptedBreach
                            } else {
                                SuspendReason::ExecutionUncertain
                            },
                        };
                    }
                    _ => {}
                }
            } else {
                entry.rows_left += self.rows;
                entry.statements_left += 1;
            }
        }
        self.settled = true;
        drop(entries);
        if self.started {
            self.store.finished.notify_waiters();
        }
    }
}

impl Drop for GrantReservation<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.settle(None);
        }
    }
}

/// A submitted candidate. Keep until the isolated transaction has been settled.
#[must_use]
pub struct RunningGrantUse<'a>(GrantReservation<'a>);

impl RunningGrantUse<'_> {
    /// Close admission immediately if a submitted candidate exceeded the
    /// reservation, while its transaction is still being rolled back.
    pub fn check_affected_rows(&self, actual: u64) -> Result<(), ScopedGrantLookupError> {
        if actual <= self.0.rows {
            return Ok(());
        }
        let mut entries = self.0.store.entries.lock().expect("poisoned");
        if let Some(entry) = entries.get_mut(&self.0.id)
            && entry.state == GrantState::Active
        {
            entry.state = GrantState::Suspended {
                reason: SuspendReason::AttemptedBreach,
            };
        }
        Err(ScopedGrantLookupError::RowLimit)
    }

    /// Charge attempted rows even after rollback and suspend on an overrun.
    pub fn finalize(mut self, actual: u64) -> Result<(), ScopedGrantLookupError> {
        self.0.settle(Some(actual));
        if actual > self.0.rows {
            Err(ScopedGrantLookupError::RowLimit)
        } else {
            Ok(())
        }
    }
}

/// In-process store of scoped grants keyed by an opaque id.
#[derive(Default)]
pub struct ScopedGrantStore {
    entries: Mutex<HashMap<String, GrantEntry>>,
    counter: AtomicU64,
    finished: Notify,
}

impl ScopedGrantStore {
    /// A new empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `grant`, starting its TTL now. Returns the raw grant id.
    ///
    /// Expired entries are purged first, then tombstones are dropped if
    /// needed; if the store is still full the grant is refused
    /// ([`ScopedGrantLookupError::StoreFull`]) — a live grant is never evicted.
    pub fn issue(&self, grant: ScopedGrant) -> Result<String, ScopedGrantLookupError> {
        self.issue_after(grant, || Ok::<(), ScopedGrantLookupError>(()))
    }

    /// Check capacity and durably record approval before publishing any authority.
    pub fn issue_after<E: From<ScopedGrantLookupError>>(
        &self,
        grant: ScopedGrant,
        record: impl FnOnce() -> Result<(), E>,
    ) -> Result<String, E> {
        let mut entries = self.entries.lock().expect("poisoned");
        entries.retain(|_, entry| entry.executing != 0 || !entry.deadline.is_expired());
        if entries.len() >= MAX_LIVE_SCOPED_GRANTS {
            entries.retain(|_, entry| entry.executing != 0 || entry.is_live());
        }
        if entries.len() >= MAX_LIVE_SCOPED_GRANTS {
            return Err(ScopedGrantLookupError::StoreFull.into());
        }
        let id = format!(
            "sgrant-{}-{}",
            std::process::id(),
            self.counter.fetch_add(1, Ordering::SeqCst)
        );
        record()?;
        entries.insert(
            id.clone(),
            GrantEntry {
                binding: grant.binding().clone(),
                deadline: MonotonicDeadline::after(grant.ttl()),
                state: GrantState::Active,
                scope_digest: grant.scope_digest(),
                redacted_scope: grant.status(),
                rows_left: grant.limits().max_total_rows,
                statements_left: grant.limits().max_statements,
                executing: 0,
                grant: Some(Arc::new(grant)),
            },
        );
        Ok(id)
    }

    /// Look up grant `id` for `binding`. Only an `Active` grant presented by
    /// its own session/lane/subject at its minting generation is returned. A
    /// presented generation *newer* than the minting one means the lane moved
    /// on (reconnect or profile switch), so the grant is revoked on the spot.
    pub fn get(
        &self,
        id: &str,
        binding: &ExecGrantBinding,
    ) -> Result<Arc<ScopedGrant>, ScopedGrantLookupError> {
        let mut entries = self.entries.lock().expect("poisoned");
        let entry = entries.get_mut(id).ok_or(ScopedGrantLookupError::Unknown)?;
        entry.active(binding).map(Arc::clone)
    }

    /// Atomically debit one statement and its complete pre-count. A zero count
    /// still reserves a statement; the executor probes for one unexpected row.
    pub fn reserve<'a>(
        &'a self,
        id: &str,
        binding: &ExecGrantBinding,
        count: u64,
    ) -> Result<GrantReservation<'a>, ScopedGrantLookupError> {
        let mut entries = self.entries.lock().expect("poisoned");
        let entry = entries.get_mut(id).ok_or(ScopedGrantLookupError::Unknown)?;
        let grant = entry.active(binding)?;
        if count > grant.limits().max_rows_per_statement || count > entry.rows_left {
            return Err(ScopedGrantLookupError::RowLimit);
        }
        if entry.statements_left == 0 {
            return Err(ScopedGrantLookupError::StatementLimit);
        }
        entry.rows_left -= count;
        entry.statements_left -= 1;
        Ok(GrantReservation {
            store: self,
            id: id.to_owned(),
            binding: binding.clone(),
            scope_digest: entry.scope_digest,
            rows: count,
            started: false,
            settled: false,
        })
    }

    /// Redacted rows for every grant held by `binding`'s session/lane/subject
    /// (any generation, so a caller can see what a reconnect killed).
    #[must_use]
    pub fn list_for_binding(&self, binding: &ExecGrantBinding) -> Vec<ScopedGrantSummary> {
        let mut entries = self.entries.lock().expect("poisoned");
        let mut rows = entries
            .iter_mut()
            .filter(|(_, entry)| check_identity(&entry.binding, binding).is_ok())
            .map(|(id, entry)| {
                entry.settle();
                ScopedGrantSummary {
                    id: id.clone(),
                    state: entry.state.clone(),
                    scope_digest: hex(&entry.scope_digest),
                    generation: entry.binding.generation,
                    scope: entry.redacted_scope.clone(),
                    rows_left: entry.rows_left,
                    statements_left: entry.statements_left,
                    remaining: entry.deadline.remaining(),
                }
            })
            .collect::<Vec<_>>();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        rows
    }

    /// Drop (revoke) grant `id` on behalf of its own session/lane/subject.
    pub async fn drop_grant(
        &self,
        id: &str,
        binding: &ExecGrantBinding,
    ) -> Result<(), ScopedGrantLookupError> {
        self.drop_grant_after(id, binding, || Ok::<(), ScopedGrantLookupError>(()))
            .await
    }

    /// Record the revocation after validating the binding and before changing the grant.
    pub async fn drop_grant_after<E: From<ScopedGrantLookupError>>(
        &self,
        id: &str,
        binding: &ExecGrantBinding,
        record: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        self.revoke_entry_after(id, Some(binding), |_| record())
            .await
    }

    /// Every live (active or suspended) grant with the binding that minted it,
    /// for the authenticated operator view. Rows carry only the redacted scope;
    /// the caller must not serialize the binding's session id.
    #[must_use]
    pub fn list_live(&self) -> Vec<(ExecGrantBinding, ScopedGrantSummary)> {
        let mut entries = self.entries.lock().expect("poisoned");
        let mut rows = entries
            .iter_mut()
            .filter_map(|(id, entry)| {
                entry.settle();
                entry.is_live().then(|| {
                    (
                        entry.binding.clone(),
                        ScopedGrantSummary {
                            id: id.clone(),
                            state: entry.state.clone(),
                            scope_digest: hex(&entry.scope_digest),
                            generation: entry.binding.generation,
                            scope: entry.redacted_scope.clone(),
                            rows_left: entry.rows_left,
                            statements_left: entry.statements_left,
                            remaining: entry.deadline.remaining(),
                        },
                    )
                })
            })
            .collect::<Vec<_>>();
        rows.sort_by(|a, b| a.1.id.cmp(&b.1.id));
        rows
    }

    /// Operator revocation of grant `id` regardless of which session holds it.
    ///
    /// This only ever removes authority: it runs the same tombstone path as
    /// [`Self::drop_grant_after`] (serialized with reservations under the store
    /// lock, then waiting for a running use to settle). `record` receives the
    /// grant's scope digest and must durably record the revocation; if it
    /// fails, the grant is left unchanged.
    pub async fn revoke_after<E: From<ScopedGrantLookupError>>(
        &self,
        id: &str,
        record: impl FnOnce(&str) -> Result<(), E>,
    ) -> Result<(), E> {
        self.revoke_entry_after(id, None, record).await
    }

    async fn revoke_entry_after<E: From<ScopedGrantLookupError>>(
        &self,
        id: &str,
        binding: Option<&ExecGrantBinding>,
        record: impl FnOnce(&str) -> Result<(), E>,
    ) -> Result<(), E> {
        let executing = {
            let mut entries = self.entries.lock().expect("poisoned");
            let entry = entries.get_mut(id).ok_or(ScopedGrantLookupError::Unknown)?;
            if let Some(binding) = binding {
                check_identity(&entry.binding, binding)?;
            }
            entry.settle();
            match entry.state {
                GrantState::Expired => return Err(ScopedGrantLookupError::Expired.into()),
                GrantState::Revoked => return Err(ScopedGrantLookupError::Revoked.into()),
                GrantState::Active | GrantState::Suspended { .. } => {
                    record(&hex(&entry.scope_digest))?;
                    entry.kill(GrantState::Revoked)
                }
            }
            entry.executing != 0
        };
        if executing {
            self.finished
                .wait_until(|| {
                    self.entries
                        .lock()
                        .expect("poisoned")
                        .get(id)
                        .is_none_or(|entry| entry.executing == 0)
                })
                .await;
        }
        Ok(())
    }

    /// Server-side suspension of a live grant (drift detected, operator).
    pub fn suspend(&self, id: &str, reason: SuspendReason) -> Result<(), ScopedGrantLookupError> {
        let mut entries = self.entries.lock().expect("poisoned");
        let entry = entries.get_mut(id).ok_or(ScopedGrantLookupError::Unknown)?;
        entry.settle();
        match entry.state {
            GrantState::Expired => Err(ScopedGrantLookupError::Expired),
            GrantState::Revoked => Err(ScopedGrantLookupError::Revoked),
            GrantState::Active | GrantState::Suspended { .. } => {
                entry.state = GrantState::Suspended { reason };
                Ok(())
            }
        }
    }

    /// The lane `(session_id, lane_id)` is now at `current_generation`: revoke
    /// every live grant of that lane minted under another generation. Returns
    /// the number revoked. Call on reconnect and profile/level switch.
    pub fn invalidate_generation(
        &self,
        session_id: &str,
        lane_id: &str,
        current_generation: u64,
    ) -> usize {
        let mut entries = self.entries.lock().expect("poisoned");
        let mut revoked = 0;
        for entry in entries.values_mut() {
            if entry.binding.session_id == session_id
                && entry.binding.lane_id == lane_id
                && entry.binding.generation != current_generation
                && entry.is_live()
            {
                entry.kill(GrantState::Revoked);
                revoked += 1;
            }
        }
        revoked
    }

    /// Remove every entry (live or tombstone) whose deadline passed. Returns
    /// the count removed; those ids now look up as `Unknown`.
    pub fn purge_expired(&self) -> usize {
        let mut entries = self.entries.lock().expect("poisoned");
        let before = entries.len();
        entries.retain(|_, entry| entry.executing != 0 || !entry.deadline.is_expired());
        before - entries.len()
    }

    /// Revoke every live grant (key rotation, shutdown). Returns the count.
    pub fn revoke_all(&self) -> usize {
        let mut entries = self.entries.lock().expect("poisoned");
        let mut revoked = 0;
        for entry in entries.values_mut().filter(|entry| entry.is_live()) {
            entry.kill(GrantState::Revoked);
            revoked += 1;
        }
        revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<F: std::future::Future>(future: F) -> F::Output {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn grant_exec_ttl_expiry_between_reserve_and_execute_refused() {
        let store = ScopedGrantStore::new();
        let grant = super::super::authorization::tests::grant();
        let binding = grant.binding().clone();
        let id = store.issue(grant).unwrap();
        let reservation = store.reserve(&id, &binding, 1).unwrap();
        store.entries.lock().unwrap().get_mut(&id).unwrap().deadline =
            MonotonicDeadline::already_expired();
        assert!(matches!(
            reservation.start(),
            Err(ScopedGrantLookupError::Expired)
        ));
        let entries = store.entries.lock().unwrap();
        let entry = &entries[&id];
        assert_eq!(
            (entry.executing, entry.rows_left, entry.statements_left),
            (0, 1, 1)
        );
        assert_eq!(entry.state, GrantState::Expired);
    }

    #[test]
    fn operator_revoke_records_first_and_only_tightens() {
        let store = ScopedGrantStore::new();
        let grant = super::super::authorization::tests::grant();
        let binding = grant.binding().clone();
        let digest = hex(&grant.scope_digest());
        let id = store.issue(grant).unwrap();
        let live = store.list_live();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].0, binding);
        assert_eq!(live[0].1.id, id);

        // A failed durable record leaves the grant usable and unchanged.
        let failed = run(store.revoke_after(&id, |_| {
            Err::<(), ScopedGrantLookupError>(ScopedGrantLookupError::StoreFull)
        }));
        assert_eq!(failed, Err(ScopedGrantLookupError::StoreFull));
        assert!(store.get(&id, &binding).is_ok());

        let mut recorded = None;
        run(store.revoke_after(&id, |scope_digest| {
            recorded = Some(scope_digest.to_owned());
            Ok::<(), ScopedGrantLookupError>(())
        }))
        .unwrap();
        assert_eq!(recorded.as_deref(), Some(digest.as_str()));
        let refused = store.get(&id, &binding).unwrap_err();
        assert_eq!(refused.code(), "GRANT_REVOKED");
        assert!(store.list_live().is_empty());
        let again = run(store.revoke_after(&id, |_| Ok::<(), ScopedGrantLookupError>(())));
        assert_eq!(again, Err(ScopedGrantLookupError::Revoked));
        let unknown =
            run(store.revoke_after("sgrant-none", |_| Ok::<(), ScopedGrantLookupError>(())));
        assert_eq!(unknown, Err(ScopedGrantLookupError::Unknown));
    }
}
