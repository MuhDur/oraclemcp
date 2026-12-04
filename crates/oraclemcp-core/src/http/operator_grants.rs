//! `/operator/v1/grants`: the operator's view of live scoped grants and the
//! one tightening action on them (bead pvlqq.15.9).
//!
//! - `GET /operator/v1/grants` lists every active or suspended grant across
//!   the dispatchers registered in [`ScopedGrantRegistry`]. Rows carry only the
//!   guard's redacted scope: the predicate is its structure with every value
//!   rendered `<redacted:KIND>`, the MCP session id is hashed, and no signed
//!   grant reference, confirmation token or signature is ever produced here.
//! - `POST /operator/v1/grants/revoke` revokes one grant. It runs the guard
//!   store's own drop path, so it is serialized with reservations and waits
//!   for a running use to settle. The revocation is durably audited with the
//!   same `grant_request` record shape as the MCP `drop` action before the
//!   grant changes; if that record cannot be written the grant stays as it
//!   was.
//!
//! There is deliberately no route that creates, extends or widens a grant
//! (see `operator_action_policy::OPERATOR_GRANT_ROUTES`); grants are issued
//! only by `oracle_request_grant` on the agent's own lane.
use std::sync::Weak;

use oraclemcp_guard::scoped_grant::ScopedGrantSummary;
use oraclemcp_guard::scoped_grant::SuspendReason;
use oraclemcp_guard::{ExecGrantBinding, GrantState, ScopedGrantLookupError, ScopedGrantStore};
use serde::Deserialize;

use super::operator::operator_json_response;
use super::*;
use crate::operator_protocol::operator_subject_id_hash;

/// Tool name and SQL label of the MCP grant-management audit record; the
/// operator revocation reuses that record shape so one consumer reads both.
const GRANT_AUDIT_TOOL: &str = "oracle_request_grant";
const GRANT_AUDIT_SQL: &str = "scoped grant management";
const GRANT_AUDIT_DANGER: &str = "GUARDED";
const GRANT_AUDIT_ACTION: &str = "drop";

/// The in-process scoped-grant stores the operator API may list and revoke.
///
/// Each dispatcher registers its own store; the registry holds only weak
/// references, so a closed lane's store disappears with its dispatcher. A
/// registered store keeps its own per-dispatcher isolation: the registry
/// never merges, shares or re-binds grants.
#[derive(Default)]
pub struct ScopedGrantRegistry {
    stores: Mutex<Vec<RegisteredGrantStore>>,
    next_key: AtomicU64,
}

struct RegisteredGrantStore {
    key: u64,
    store: Weak<ScopedGrantStore>,
    approval_mode: &'static str,
}

impl std::fmt::Debug for ScopedGrantRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedGrantRegistry")
            .field("stores", &self.stores.lock().len())
            .finish()
    }
}

impl ScopedGrantRegistry {
    /// Register a dispatcher's grant store. `approval_mode` names how that
    /// dispatcher approves grants (for example `self_confirmation`); it is
    /// shown to the operator verbatim and never upgraded here.
    pub fn register(&self, store: &Arc<ScopedGrantStore>, approval_mode: &'static str) {
        let key = self.next_key.fetch_add(1, Ordering::Relaxed);
        let mut stores = self.stores.lock();
        stores.retain(|entry| entry.store.strong_count() > 0);
        stores.push(RegisteredGrantStore {
            key,
            store: Arc::downgrade(store),
            approval_mode,
        });
    }

    fn live_stores(&self) -> Vec<(u64, Arc<ScopedGrantStore>, &'static str)> {
        let mut stores = self.stores.lock();
        stores.retain(|entry| entry.store.strong_count() > 0);
        stores
            .iter()
            .filter_map(|entry| {
                entry
                    .store
                    .upgrade()
                    .map(|store| (entry.key, store, entry.approval_mode))
            })
            .collect()
    }

    fn store(&self, key: u64) -> Option<(Arc<ScopedGrantStore>, &'static str)> {
        self.live_stores()
            .into_iter()
            .find(|(candidate, _, _)| *candidate == key)
            .map(|(_, store, mode)| (store, mode))
    }
}

/// Operator-facing grant id: the store-local id qualified by its registry
/// key, because store-local ids are only unique within one dispatcher.
fn operator_grant_id(store_key: u64, local_id: &str) -> String {
    format!("{local_id}.{store_key}")
}

fn parse_operator_grant_id(id: &str) -> Option<(u64, &str)> {
    let (local, key) = id.rsplit_once('.')?;
    if local.is_empty() || key.is_empty() || !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((key.parse().ok()?, local))
}

fn session_id_hash(session_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oraclemcp.operator.grant-session.v1\0");
    hasher.update(session_id.as_bytes());
    let mut out = String::from("session-sha256:");
    for byte in hasher.finalize() {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn suspend_reason(reason: &SuspendReason) -> &'static str {
    match reason {
        SuspendReason::TargetDrift => "target_drift",
        SuspendReason::ClosureDrift => "closure_drift",
        SuspendReason::DigestMismatch => "digest_mismatch",
        SuspendReason::AttemptedBreach => "attempted_breach",
        SuspendReason::ExecutionUncertain => "execution_uncertain",
        SuspendReason::Operator => "operator",
        _ => "unspecified",
    }
}

/// One redacted row. Fields are an explicit allow-list so a later addition to
/// the guard's status type cannot leak into the operator payload.
fn grant_row(
    store_key: u64,
    approval_mode: &str,
    binding: &ExecGrantBinding,
    row: &ScopedGrantSummary,
) -> Option<Value> {
    let (state, reason) = match &row.state {
        GrantState::Active => ("active", None),
        GrantState::Suspended { reason } => ("suspended", Some(suspend_reason(reason))),
        GrantState::Revoked | GrantState::Expired => return None,
    };
    let scope = &row.scope;
    Some(json!({
        "grant_id": operator_grant_id(store_key, &row.id),
        "state": state,
        "suspend_reason": reason,
        "approval_mode": approval_mode,
        "profile": scope.profile,
        // Without a transport lane the binding's lane id is the session id;
        // never echo a session id, only its hash.
        "lane_id": (binding.lane_id != binding.session_id).then(|| binding.lane_id.clone()),
        "session_id_hash": session_id_hash(&binding.session_id),
        "subject_id_hash": operator_subject_id_hash(&binding.subject_id),
        "grant_generation": row.generation,
        "target": {
            "owner": scope.target.owner,
            "object_name": scope.target.object_name,
            "edition": scope.target.edition,
        },
        "verbs": scope.verbs,
        "columns": scope.columns,
        "predicate": scope.row_predicate,
        "limits": scope.limits,
        "remaining_rows": row.rows_left,
        "remaining_statements": row.statements_left,
        "remaining_ttl_ms": u64::try_from(row.remaining.as_millis()).unwrap_or(u64::MAX),
        "ttl_ms": u64::try_from(scope.ttl_ms).unwrap_or(u64::MAX),
        "commit_allowed": scope.commit_allowed,
        "required_level": scope.required_level,
        "scope_digest": row.scope_digest,
        "shape_digest": scope.shape_digest,
    }))
}

pub(super) fn operator_grants_data(config: &HttpTransportConfig) -> Value {
    let Some(registry) = config.scoped_grants.as_ref() else {
        return json!({ "source": "unavailable", "grants": [] });
    };
    let mut grants = Vec::new();
    for (key, store, mode) in registry.live_stores() {
        for (binding, row) in store.list_live() {
            grants.extend(grant_row(key, mode, &binding, &row));
        }
    }
    json!({ "source": "scoped_grant_store", "grants": grants })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRevokeRequest {
    grant_id: String,
}

fn revoke_error(path: &str, status: u16, error: &str, message: &str) -> HttpResponse {
    operator_json_response(status, path, json!({ "error": error, "message": message }))
}

/// Revoke one scoped grant. Authentication, CSRF/origin and the route-scoped
/// dashboard action ticket were enforced by the caller exactly as for every
/// other operator POST; this handler only ever removes authority.
pub(super) fn handle_operator_grant_revoke_route(
    config: &HttpTransportConfig,
    request: &HttpRequest,
    operator_subject: &AuditSubject,
) -> HttpResponse {
    let path = request.path.as_str();
    if !content_type_is_json(request) {
        return empty_response(415);
    }
    let Ok(payload) = serde_json::from_slice::<GrantRevokeRequest>(&request.body) else {
        return revoke_error(
            path,
            400,
            "invalid_operator_grant_revoke",
            "grant revoke accepts only a grant_id; grants cannot be created, extended or widened here",
        );
    };
    let Some((store_key, local_id)) = parse_operator_grant_id(payload.grant_id.trim()) else {
        return revoke_error(
            path,
            400,
            "invalid_operator_grant_id",
            "grant_id must be an id listed by GET /operator/v1/grants",
        );
    };
    let Some(registry) = config.scoped_grants.as_ref() else {
        return revoke_error(
            path,
            409,
            "operator_grant_registry_unavailable",
            "this server has no scoped-grant registry",
        );
    };
    let Some(auditor) = config.operator_auditor.as_ref() else {
        return revoke_error(
            path,
            409,
            "operator_grant_audit_required",
            "grant revocation requires an audit sink",
        );
    };
    let Some((store, approval_mode)) = registry.store(store_key) else {
        return revoke_error(
            path,
            404,
            "operator_grant_not_found",
            "no live scoped grant has this id",
        );
    };
    let outcome = crate::lane::block_on_lane_bridge(store.revoke_after(local_id, |scope_digest| {
        record_grant_revocation(auditor, operator_subject, approval_mode, scope_digest)
    }));
    let grant_id = operator_grant_id(store_key, local_id);
    match outcome {
        Ok(()) => operator_json_response(
            200,
            path,
            json!({
                "status": "revoked",
                "grant_id": grant_id,
                "revoked": true,
                "changed": true,
                "approval_mode": approval_mode,
            }),
        ),
        Err(GrantRevokeError::Lookup(ScopedGrantLookupError::Revoked)) => operator_json_response(
            200,
            path,
            json!({ "status": "revoked", "grant_id": grant_id, "revoked": true, "changed": false }),
        ),
        Err(GrantRevokeError::Lookup(ScopedGrantLookupError::Expired)) => operator_json_response(
            200,
            path,
            json!({ "status": "expired", "grant_id": grant_id, "revoked": false, "changed": false }),
        ),
        Err(GrantRevokeError::Lookup(_)) => revoke_error(
            path,
            404,
            "operator_grant_not_found",
            "no live scoped grant has this id",
        ),
        Err(GrantRevokeError::Audit) => revoke_error(
            path,
            503,
            "operator_grant_audit_failed",
            "the revocation could not be audited, so the grant was left unchanged",
        ),
    }
}

enum GrantRevokeError {
    Lookup(ScopedGrantLookupError),
    Audit,
}

impl From<ScopedGrantLookupError> for GrantRevokeError {
    fn from(error: ScopedGrantLookupError) -> Self {
        Self::Lookup(error)
    }
}

fn record_grant_revocation(
    auditor: &Auditor,
    subject: &AuditSubject,
    approval_mode: &str,
    scope_digest: &str,
) -> Result<(), GrantRevokeError> {
    let draft = AuditEntryDraft {
        subject: subject.clone(),
        db_evidence: Some(DbEvidence {
            grant_request: Some(oraclemcp_audit::AuditGrantRequest {
                action: GRANT_AUDIT_ACTION.to_owned(),
                approval_mode: approval_mode.to_owned(),
                scope_digest: scope_digest.to_owned(),
            }),
            ..Default::default()
        }),
        cancel: None,
        result_masking: None,
        tool: GRANT_AUDIT_TOOL.to_owned(),
        sql: GRANT_AUDIT_SQL.to_owned(),
        danger_level: GRANT_AUDIT_DANGER.to_owned(),
        decision: AuditDecision::Allowed,
        rows_affected: None,
        outcome: AuditOutcome::Succeeded,
    };
    auditor
        .append(&draft, audit_timestamp(), true)
        .map(|_| ())
        .map_err(|_| GrantRevokeError::Audit)
}
