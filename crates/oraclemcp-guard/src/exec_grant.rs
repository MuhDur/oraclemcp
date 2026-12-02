//! The execution grant (plan §5.5, §8.1; bead P1-QE / oracle-qmwz.2.16).
//!
//! When `oracle_query` classifies a write statement and the step-up gate
//! approves an operating level, the server mints an execution grant bound to the
//! SQL digest, the issuing lane/session/subject binding, the lane generation,
//! the granted operating level, and a **monotonic** deadline (P0-CLK).
//! `oracle_query_execute` later consumes it, validating those invariants before
//! the statement runs:
//!
//! - **single-use** — a consumed grant cannot be replayed;
//! - **digest match** — the executed SQL bytes must exactly match the statement
//!   that was approved;
//! - **binding match** — the grant is pinned to the lane/session/subject that
//!   requested it;
//! - **generation match** — a grant minted before profile/level generation
//!   changes cannot be replayed after the change;
//! - **not expired** — the monotonic deadline has not passed;
//! - **level not exceeded** — the requested level is ≤ the granted level.
//!
//! Like the allow-once token ([`crate::token`]) this is **friction + an audit
//! artifact, not a security boundary** — the agent is untrusted and the real
//! walls are the DB-privilege ceiling and the human step-up. The grant only
//! ensures the *execute* call runs exactly the approved statement, once, at no
//! more than the approved level.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::clock::MonotonicDeadline;
use crate::levels::OperatingLevel;

/// Immutable approval material. Only digests are retained, never SQL or binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantMaterial {
    /// Digest of the exact statement or canonical action envelope.
    pub sql_digest: [u8; 32],
    /// Canonical decisive facts of the impact shown at approval.
    pub decisive_digest: [u8; 32],
    /// For an execute preview, the action kind and digest of the caller's
    /// envelope before live routine facts are bound. Checked before any I/O.
    pub execute_envelope: Option<(crate::ActionKind, [u8; 32])>,
    // At most the closed DecisiveField set: no source, binds or unbounded
    // object vectors are retained in the approval store.
    fields: std::collections::BTreeMap<crate::impact_binding::DecisiveField, [u8; 32]>,
    authority: [u8; 32],
    computed_observations: std::collections::BTreeSet<crate::impact_binding::DecisiveField>,
}

impl GrantMaterial {
    /// Bind exact execution material to a version-checked impact binding.
    pub fn new(
        statement: &str,
        impact: &crate::ImpactBindingV1,
    ) -> Result<Self, crate::ImpactVersionError> {
        Ok(Self {
            execute_envelope: None,
            sql_digest: crate::ActionEnvelopeV1::statement_digest(statement),
            decisive_digest: impact.decisive_digest()?,
            fields: crate::impact_binding::field_fingerprints(impact),
            authority: crate::impact_binding::authority_fingerprint(impact),
            computed_observations: crate::impact_binding::computed_observations(impact).collect(),
        })
    }

    /// Complete producer inputs are attached before minting; preserve the
    /// exact original execution material while replacing that pre-mint proof.
    pub fn with_impact(
        &self,
        impact: &crate::ImpactBindingV1,
    ) -> Result<Self, crate::ImpactVersionError> {
        Ok(Self {
            execute_envelope: self.execute_envelope.clone(),
            sql_digest: self.sql_digest,
            decisive_digest: impact.decisive_digest()?,
            fields: crate::impact_binding::field_fingerprints(impact),
            authority: crate::impact_binding::authority_fingerprint(impact),
            computed_observations: crate::impact_binding::computed_observations(impact).collect(),
        })
    }

    /// Check the authenticated destination separately, before collecting any target facts.
    pub fn matches_execution_identity(&self, identity: [u8; 32]) -> bool {
        use crate::impact_binding::{DecisiveField, FieldStatus, field_fingerprint};
        let field = DecisiveField::ExecutionIdentity;
        let mut observed = crate::ImpactBindingV1::default();
        observed
            .decisive
            .action_fields
            .insert(field, FieldStatus::Computed { value: identity });
        self.fields
            .get(&field)
            .is_some_and(|expected| field_fingerprint(&observed, field).as_ref() == Some(expected))
    }

    /// A fresh binding may differ in advisory observations. Required fields
    /// and the original execution/policy authority must still match.
    pub fn revalidate(
        &self,
        current: &crate::ImpactBindingV1,
        required: &[crate::impact_binding::DecisiveField],
    ) -> Result<(), crate::impact_binding::DecisiveRevalidationRefusal> {
        use crate::impact_binding::*;
        for &field in required.iter().chain(self.computed_observations.iter()) {
            if self.fields.get(&field).copied() != field_fingerprint(current, field) {
                return Err(DecisiveRevalidationRefusal::Changed { field });
            }
        }
        // Scope is also part of execution authority. A grant row names it
        // explicitly; other changes to immutable authority belong to Envelope.
        if self.authority != authority_fingerprint(current) {
            return Err(DecisiveRevalidationRefusal::Changed {
                field: DecisiveField::Envelope,
            });
        }
        check_decisive(current, required)?;
        Ok(())
    }

    /// Domain-separated digest of both immutable approval fingerprints.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"omcp/exec-grant/material/v1\0");
        hash.update((self.sql_digest.len() as u64).to_be_bytes());
        hash.update(self.sql_digest);
        hash.update(self.decisive_digest);
        hash.finalize().into()
    }
}

/// Why consuming an execution grant failed. Validation failures other than
/// `Expired` do **not** consume the grant (a correct retry can still succeed);
/// `Expired` removes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecGrantError {
    /// The token is unknown — never issued, already consumed (replay), or purged.
    Unknown,
    /// The monotonic deadline has passed (the grant is removed).
    Expired,
    /// The presented SQL does not match the approved statement's digest.
    DigestMismatch,
    /// The decisive impact facts changed; the grant remains unconsumed.
    DecisiveMismatch,
    /// The presented session id does not match the grant's session.
    SessionMismatch,
    /// The presented lane id does not match the grant's lane.
    LaneMismatch,
    /// The presented subject id does not match the grant's subject.
    SubjectMismatch,
    /// The lane/profile generation changed after the grant was minted.
    GenerationMismatch {
        /// The generation presented by the caller.
        presented: u64,
        /// The generation captured when the grant was minted.
        granted: u64,
    },
    /// The requested operating level exceeds the granted level.
    LevelExceedsGrant {
        /// The level the caller asked to run at.
        requested: OperatingLevel,
        /// The level the grant actually authorizes.
        granted: OperatingLevel,
    },
}

/// The non-secret lane binding captured when an execution grant is minted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecGrantBinding {
    /// MCP Streamable HTTP session id or equivalent server-owned session key.
    pub session_id: String,
    /// Server-assigned lane id.
    pub lane_id: String,
    /// Verified, server-derived subject/principal id.
    pub subject_id: String,
    /// Monotonic lane/profile/level generation.
    pub generation: u64,
}

impl ExecGrantBinding {
    /// Build a binding from already-verified, non-secret lane identity values.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        lane_id: impl Into<String>,
        subject_id: impl Into<String>,
        generation: u64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            lane_id: lane_id.into(),
            subject_id: subject_id.into(),
            generation,
        }
    }
}

struct Entry {
    material: GrantMaterial,
    binding: ExecGrantBinding,
    granted_level: OperatingLevel,
    deadline: MonotonicDeadline,
}

impl Entry {
    fn validate_identity(&self, binding: &ExecGrantBinding) -> Result<(), ExecGrantError> {
        if self.binding.session_id != binding.session_id {
            return Err(ExecGrantError::SessionMismatch);
        }
        if self.binding.lane_id != binding.lane_id {
            return Err(ExecGrantError::LaneMismatch);
        }
        if self.binding.subject_id != binding.subject_id {
            return Err(ExecGrantError::SubjectMismatch);
        }
        if self.binding.generation != binding.generation {
            return Err(ExecGrantError::GenerationMismatch {
                presented: binding.generation,
                granted: self.binding.generation,
            });
        }
        Ok(())
    }
}

/// Hard cap on live execution grants retained in the store. Grants are
/// single-use and TTL-bounded, so `issue` drops expired grants on every mint;
/// the cap additionally bounds a burst of still-live grants so no `issue` call
/// site can grow the store without limit. Sized well above any realistic count
/// of concurrently-pending step-up grants for one process.
pub const MAX_LIVE_GRANTS: usize = 1024;

/// An in-process, single-use store of execution grants keyed by an opaque id.
#[derive(Default)]
pub struct ExecGrantStore {
    entries: Mutex<HashMap<String, Entry>>,
    counter: AtomicU64,
}

impl std::fmt::Debug for ExecGrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let entries = self.entries.lock().map_err(|_| std::fmt::Error)?;
        f.debug_struct("ExecGrantStore")
            .field(
                "materials",
                &entries
                    .values()
                    .map(|entry| &entry.material)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl ExecGrantStore {
    /// A new empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a grant binding both immutable fingerprints, the verified lane
    /// identity, and `granted_level` for `ttl`.
    /// Returns the opaque token id the agent echoes back to `oracle_query_execute`.
    ///
    /// Every mint bounds the store so no call site can grow it without limit: it
    /// first drops expired grants (a grant is single-use and TTL-bounded), then
    /// enforces [`MAX_LIVE_GRANTS`] by evicting the grant nearest expiry. Eviction
    /// fails closed — an evicted token is [`ExecGrantError::Unknown`] on the next
    /// `consume`.
    pub fn issue(
        &self,
        material: GrantMaterial,
        binding: ExecGrantBinding,
        granted_level: OperatingLevel,
        ttl: Duration,
    ) -> String {
        let id = format!(
            "xgrant-{}-{}",
            std::process::id(),
            self.counter.fetch_add(1, Ordering::SeqCst)
        );
        let entry = Entry {
            material,
            binding,
            granted_level,
            deadline: MonotonicDeadline::after(ttl),
        };
        let mut entries = self.entries.lock().expect("poisoned");
        entries.retain(|_, e| !e.deadline.is_expired());
        while entries.len() >= MAX_LIVE_GRANTS {
            let evict = entries
                .iter()
                .min_by_key(|(_, entry)| entry.deadline.remaining())
                .map(|(key, _)| key.clone());
            match evict {
                Some(key) => {
                    entries.remove(&key);
                }
                None => break,
            }
        }
        entries.insert(id.clone(), entry);
        id
    }

    /// Read an authenticated lane's approved field commitments without
    /// consuming the grant. Expiry and context checks match consumption.
    pub fn material_for_revalidation(
        &self,
        token: &str,
        binding: &ExecGrantBinding,
        requested_level: OperatingLevel,
    ) -> Result<GrantMaterial, ExecGrantError> {
        let mut entries = self.entries.lock().expect("poisoned");
        let entry = entries.get(token).ok_or(ExecGrantError::Unknown)?;
        if entry.deadline.is_expired() {
            entries.remove(token);
            return Err(ExecGrantError::Expired);
        }
        entry.validate_identity(binding)?;
        if requested_level > entry.granted_level {
            return Err(ExecGrantError::LevelExceedsGrant {
                requested: requested_level,
                granted: entry.granted_level,
            });
        }
        Ok(entry.material.clone())
    }

    /// Consume `token` for revalidated `material` at `requested_level`.
    /// Validates single-use, expiry, both digests, lane/session/subject binding,
    /// generation, and level; on success the grant is removed (cannot be
    /// replayed) and the **granted** level returned.
    pub fn consume(
        &self,
        token: &str,
        material: &GrantMaterial,
        binding: &ExecGrantBinding,
        requested_level: OperatingLevel,
    ) -> Result<OperatingLevel, ExecGrantError> {
        let mut entries = self.entries.lock().expect("poisoned");
        let entry = entries.get(token).ok_or(ExecGrantError::Unknown)?;
        if entry.deadline.is_expired() {
            entries.remove(token);
            return Err(ExecGrantError::Expired);
        }
        // Non-consuming validation failures (a correct retry may still succeed).
        entry.validate_identity(binding)?;
        if entry.material.sql_digest != material.sql_digest {
            return Err(ExecGrantError::DigestMismatch);
        }
        if entry.material.digest() != material.digest() {
            return Err(ExecGrantError::DecisiveMismatch);
        }
        if requested_level > entry.granted_level {
            return Err(ExecGrantError::LevelExceedsGrant {
                requested: requested_level,
                granted: entry.granted_level,
            });
        }
        let granted = entry.granted_level;
        entries.remove(token); // single-use
        Ok(granted)
    }

    /// Drop expired grants; returns the count removed.
    pub fn purge_expired(&self) -> usize {
        let mut entries = self.entries.lock().expect("poisoned");
        let before = entries.len();
        entries.retain(|_, e| !e.deadline.is_expired());
        before - entries.len()
    }

    /// Drop all in-process grants, for example after a lane profile/level
    /// generation transition. Existing client tokens become unknown.
    pub fn clear(&self) {
        self.entries.lock().expect("poisoned").clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SQL: &str = "UPDATE orders SET status='X' WHERE id=42";
    const TTL: Duration = Duration::from_secs(60);

    fn material(sql: &str) -> GrantMaterial {
        GrantMaterial::new(sql, &crate::ImpactBindingV1::default()).expect("binding version")
    }

    fn binding() -> ExecGrantBinding {
        ExecGrantBinding::new("sess-1", "lane-1", "subject-1", 1)
    }

    #[test]
    fn valid_grant_runs_once_then_replay_is_rejected() {
        let store = ExecGrantStore::new();
        let binding = binding();
        let tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        // Exact digest match, same session, level <= grant.
        assert_eq!(
            store.consume(&tok, &material(SQL), &binding, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite)
        );
        // Replay -> unknown (single-use).
        assert_eq!(
            store.consume(&tok, &material(SQL), &binding, OperatingLevel::ReadWrite),
            Err(ExecGrantError::Unknown)
        );
    }

    #[test]
    fn exec_grant_material_binds_decisive_digest() {
        let approved = material(SQL);
        let mut changed = approved.clone();
        changed.decisive_digest[0] ^= 1;
        assert_ne!(approved.digest(), changed.digest());
        changed = approved.clone();
        changed.sql_digest[0] ^= 1;
        assert_ne!(approved.digest(), changed.digest());
    }

    #[test]
    fn exec_grant_consume_rejects_decisive_mismatch_without_consuming() {
        let store = ExecGrantStore::new();
        let binding = binding();
        let approved = material(SQL);
        let token = store.issue(
            approved.clone(),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        let mut drifted = approved.clone();
        drifted.decisive_digest[31] ^= 1;
        assert_eq!(
            store.consume(&token, &drifted, &binding, OperatingLevel::ReadWrite),
            Err(ExecGrantError::DecisiveMismatch)
        );
        assert_eq!(
            store.consume(&token, &approved, &binding, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite)
        );
    }

    #[test]
    fn digest_mismatch_does_not_consume() {
        let store = ExecGrantStore::new();
        let binding = binding();
        let tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        assert_eq!(
            store.consume(
                &tok,
                &material("DROP TABLE orders"),
                &binding,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::DigestMismatch)
        );
        // Not consumed: the correct SQL still works.
        assert_eq!(
            store.consume(&tok, &material(SQL), &binding, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite)
        );
    }

    #[test]
    fn session_mismatch_is_rejected_without_consuming() {
        let store = ExecGrantStore::new();
        let binding = binding();
        let tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        let other_session = ExecGrantBinding::new("other-session", "lane-1", "subject-1", 1);
        assert_eq!(
            store.consume(
                &tok,
                &material(SQL),
                &other_session,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::SessionMismatch)
        );
        assert_eq!(
            store.consume(&tok, &material(SQL), &binding, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite)
        );
    }

    #[test]
    fn lane_subject_and_generation_mismatch_do_not_consume() {
        let store = ExecGrantStore::new();
        let binding = binding();

        let lane_tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        let other_lane = ExecGrantBinding::new("sess-1", "lane-2", "subject-1", 1);
        assert_eq!(
            store.consume(
                &lane_tok,
                &material(SQL),
                &other_lane,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::LaneMismatch)
        );
        assert_eq!(
            store.consume(
                &lane_tok,
                &material(SQL),
                &binding,
                OperatingLevel::ReadWrite
            ),
            Ok(OperatingLevel::ReadWrite)
        );

        let subject_tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        let other_subject = ExecGrantBinding::new("sess-1", "lane-1", "subject-2", 1);
        assert_eq!(
            store.consume(
                &subject_tok,
                &material(SQL),
                &other_subject,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::SubjectMismatch)
        );
        assert_eq!(
            store.consume(
                &subject_tok,
                &material(SQL),
                &binding,
                OperatingLevel::ReadWrite
            ),
            Ok(OperatingLevel::ReadWrite)
        );

        let generation_tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        let stale_generation = ExecGrantBinding::new("sess-1", "lane-1", "subject-1", 2);
        assert_eq!(
            store.consume(
                &generation_tok,
                &material(SQL),
                &stale_generation,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::GenerationMismatch {
                presented: 2,
                granted: 1,
            })
        );
        assert_eq!(
            store.consume(
                &generation_tok,
                &material(SQL),
                &binding,
                OperatingLevel::ReadWrite
            ),
            Ok(OperatingLevel::ReadWrite)
        );
    }

    #[test]
    fn requesting_above_the_granted_level_is_rejected() {
        let store = ExecGrantStore::new();
        let binding = ExecGrantBinding::new("s", "lane", "subject", 1);
        let tok = store.issue(
            material("DROP TABLE t"),
            binding.clone(),
            OperatingLevel::ReadWrite,
            TTL,
        );
        assert_eq!(
            store.consume(
                &tok,
                &material("DROP TABLE t"),
                &binding,
                OperatingLevel::Ddl
            ),
            Err(ExecGrantError::LevelExceedsGrant {
                requested: OperatingLevel::Ddl,
                granted: OperatingLevel::ReadWrite,
            })
        );
        // A request AT the granted level is fine, and consumes the grant.
        assert_eq!(
            store.consume(
                &tok,
                &material("DROP TABLE t"),
                &binding,
                OperatingLevel::ReadWrite
            ),
            Ok(OperatingLevel::ReadWrite)
        );
    }

    #[test]
    fn expired_grant_is_rejected_and_purged() {
        let store = ExecGrantStore::new();
        let binding = ExecGrantBinding::new("s", "lane", "subject", 1);
        let tok = store.issue(
            material(SQL),
            binding.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(0),
        );
        assert_eq!(
            store.consume(&tok, &material(SQL), &binding, OperatingLevel::ReadWrite),
            Err(ExecGrantError::Expired)
        );
        assert_eq!(
            store.consume(&tok, &material(SQL), &binding, OperatingLevel::ReadWrite),
            Err(ExecGrantError::Unknown)
        );
    }

    #[test]
    fn purge_drops_only_expired() {
        let store = ExecGrantStore::new();
        let binding = ExecGrantBinding::new("s", "lane", "subject", 1);
        // Issue the LIVE grant first: `issue` now purges expired grants on every
        // mint, so minting "b" after an expired "a" would already drop "a". Mint
        // the live one first, then the expiring one, so `purge_expired` still has
        // exactly one expired entry to drop and one live entry to keep.
        store.issue(
            material("b"),
            binding.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(3600),
        );
        store.issue(
            material("a"),
            binding,
            OperatingLevel::ReadWrite,
            Duration::from_secs(0),
        );
        assert_eq!(store.purge_expired(), 1);
    }

    #[test]
    fn issue_purges_expired_grants_before_insert() {
        let store = ExecGrantStore::new();
        let b = binding();
        // An expired grant, then a live one: minting the live grant purges the
        // expired entry, so it never accumulates.
        let stale = store.issue(
            material(SQL),
            b.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(0),
        );
        let live = store.issue(material(SQL), b.clone(), OperatingLevel::ReadWrite, TTL);
        assert_eq!(store.entries.lock().expect("poisoned").len(), 1);
        assert_eq!(
            store.consume(&stale, &material(SQL), &b, OperatingLevel::ReadWrite),
            Err(ExecGrantError::Unknown),
            "the expired grant was purged during the next issue"
        );
        assert_eq!(
            store.consume(&live, &material(SQL), &b, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite)
        );
    }

    #[test]
    fn issue_enforces_hard_cap_on_live_grants() {
        let store = ExecGrantStore::new();
        let b = binding();
        // Mint well past the cap with all-live grants: the store must never grow
        // beyond MAX_LIVE_GRANTS, no matter how many grants a caller mints.
        for _ in 0..(MAX_LIVE_GRANTS + 50) {
            store.issue(material(SQL), b.clone(), OperatingLevel::ReadWrite, TTL);
        }
        assert_eq!(
            store.entries.lock().expect("poisoned").len(),
            MAX_LIVE_GRANTS
        );
    }

    #[test]
    fn hard_cap_evicts_the_grant_nearest_expiry_first() {
        let store = ExecGrantStore::new();
        let b = binding();
        // A long-lived "keeper", then fill to force eviction with shorter-lived
        // grants: eviction targets the grant nearest expiry, so the keeper — the
        // furthest from expiry — survives and is still consumable.
        let keeper = store.issue(
            material(SQL),
            b.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(7200),
        );
        for _ in 0..MAX_LIVE_GRANTS {
            store.issue(
                material(SQL),
                b.clone(),
                OperatingLevel::ReadWrite,
                Duration::from_secs(3600),
            );
        }
        assert_eq!(
            store.entries.lock().expect("poisoned").len(),
            MAX_LIVE_GRANTS
        );
        assert_eq!(
            store.consume(&keeper, &material(SQL), &b, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite),
            "the furthest-from-expiry grant is never the eviction target"
        );
    }

    #[test]
    fn clear_invalidates_unconsumed_grants() {
        let store = ExecGrantStore::new();
        let b = binding();
        let token = store.issue(material(SQL), b.clone(), OperatingLevel::ReadWrite, TTL);

        store.clear();

        assert_eq!(
            store.consume(&token, &material(SQL), &b, OperatingLevel::ReadWrite),
            Err(ExecGrantError::Unknown)
        );
    }

    #[test]
    fn purge_expired_reports_only_expired_entries_and_preserves_liveness() {
        let store = ExecGrantStore::new();
        let b = binding();
        let live = store.issue(material(SQL), b.clone(), OperatingLevel::ReadWrite, TTL);

        {
            let mut entries = store.entries.lock().expect("poisoned");
            entries.insert(
                "expired-1".to_string(),
                Entry {
                    material: material("SELECT 1"),
                    binding: b.clone(),
                    granted_level: OperatingLevel::ReadWrite,
                    deadline: MonotonicDeadline::already_expired(),
                },
            );
            entries.insert(
                "expired-2".to_string(),
                Entry {
                    material: material("SELECT 2"),
                    binding: b.clone(),
                    granted_level: OperatingLevel::ReadWrite,
                    deadline: MonotonicDeadline::already_expired(),
                },
            );
        }

        assert_eq!(store.purge_expired(), 2);
        assert_eq!(
            store.consume(&live, &material(SQL), &b, OperatingLevel::ReadWrite),
            Ok(OperatingLevel::ReadWrite)
        );
    }
}
