//! Live Oracle dictionary-backed semantic name resolution.
//!
//! The resolver is loaded asynchronously from the connection and then exposed
//! through the synchronous, engine-free [`CatalogResolver`] port.  A loaded
//! snapshot is usable only with the exact session, statement-scope, and catalog
//! generation context that produced it; a cache miss or context mismatch is
//! deliberately unresolved.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use asupersync::Cx;
use oraclemcp_error::{ErrorClass, ErrorEnvelope, ReasonCategory, StructuredReason};
use oraclemcp_guard::classifier::{UnprovenForm, UnprovenName, ascii_fold_is_exact};
use oraclemcp_guard::mutation_closure::{MutationSecurityCatalog, MutationSecurityCatalogFailure};
use oraclemcp_guard::{
    CatalogObjectKind, CatalogResolver, ObjectRef, Purity, QueryBlock, QueryBlockKind,
    QuoteSemantics, RawName, RawNamePart, Resolution, ResolveCtx, ResolvedContainer,
    ResolvedIdentity, ResolvedObject, ResolvedOverload, RoutineArgument, RoutineArgumentValue,
    RoutineIdentifier, RoutineRef, SemanticReadPlan, SideEffectOracle, StatementScope, SynonymHop,
    SyntacticRole, hard_parse_user_calls, semantic_read_plan_checked,
};
use sha2::{Digest, Sha256};

use crate::catalog_facts::read_closure_database_identity;
#[cfg(test)]
use crate::catalog_query::{
    ALL_POLICIES_VISIBILITY_SQL, COLUMN_CONFLICT_SQL, FGA_CATALOG_PROOF_SQL, MEMBER_ARGUMENTS_SQL,
    MEMBER_PROCEDURES_SQL, OBJECTS_SQL, POLICY_CATALOG_PROOF_SQL, POLICY_ROWS_FOR_RELATIONS_32_SQL,
    RELATION_COLUMN_SQL, SELECT_POLICY_SQL, STANDALONE_ARGUMENTS_SQL, STANDALONE_PROCEDURES_SQL,
    SYNONYMS_SQL, TARGET_COLUMN_CATALOG_PROOF_SQL, VIRTUAL_COLUMN_SQL,
    VIRTUAL_COLUMNS_FOR_RELATIONS_32_SQL, VPD_RLS_POLICY_BY_OBJECT_SQL,
    VPD_RLS_POLICY_BY_SCHEMA_SQL,
};
use crate::catalog_query::{CatalogQueryId, run_catalog_query};
use crate::{DbError, OracleBind, OracleConnection, OracleRow, ScnCapabilityUnavailable};

/// Maximum number of syntactic names loaded into one immutable resolver.
pub const MAX_CATALOG_NAMES: usize = 64;

const MAX_CATALOG_CACHE_ENTRIES: usize = 4_096;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_CANDIDATES: usize = 32;
const MAX_SYNONYM_HOPS: usize = 16;
const MAX_ARGUMENT_ROWS: usize = 512;
const MAX_SESSION_ROLES: usize = 256;
const MAX_DICTIONARY_VIEW_DEPENDENCIES: usize = 256;
const MAX_TRUSTED_VIEW_DEPTH: u8 = 8;

/// The catalog evidence used for an exact node in a view's read closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewProofBasis {
    /// Complete application-view source passed the recursive read proof.
    TrustedSource,
    /// The visible object's own Oracle-maintained flag is Y.
    ObjectOracleMaintained,
    /// The object row is hidden; its visible dependency owner is Oracle maintained.
    OwnerOracleMaintained,
    /// A resolved base table passed the ordinary relation/policy proof.
    ProvenRelation,
}

/// Statement-local commitments to an exact view or dependency identity.
/// No source text or reusable admission fact is persisted here.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ViewProof {
    /// Exact catalog identity, including the session-visible edition.
    pub identity: ViewProofIdentity,
    /// Owner, name, object kind, object id (when visible), and edition commitment.
    pub identity_hash: String,
    /// Complete TEXT_VC bytes, absent when source was not the evidence basis.
    pub source_hash: Option<String>,
    /// Sorted child identities, source/dependency hashes, and evidence bases.
    pub dependency_hash: String,
    /// The evidence actually available for this node.
    pub basis: ViewProofBasis,
    /// Child identity commitments into this statement's flattened proof graph.
    pub children: Vec<String>,
}

/// Exact local identity of a proof node; hidden object rows have no id.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ViewProofIdentity {
    /// Exact Oracle owner.
    pub owner: String,
    /// Exact Oracle object name.
    pub name: String,
    /// Oracle catalog object type.
    pub kind: String,
    /// ALL_OBJECTS.OBJECT_ID when visible.
    pub object_id: Option<u64>,
    /// ALL_OBJECTS.EDITION_NAME when visible/applicable.
    pub edition: Option<String>,
}

#[derive(Default)]
struct StatementViewProofState {
    identities: HashSet<String>,
    proofs: HashMap<String, ViewProof>,
}

impl StatementViewProofState {
    fn charge(&mut self, identity: String) -> bool {
        self.identities.insert(identity);
        self.identities.len() <= MAX_DICTIONARY_VIEW_DEPENDENCIES
    }

    fn record(&mut self, proof: ViewProof) -> bool {
        if !self.charge(proof.identity_hash.clone()) {
            return false;
        }
        self.proofs.insert(proof.identity_hash.clone(), proof);
        true
    }

    fn snapshot(&self) -> Vec<ViewProof> {
        let mut proofs = self.proofs.values().cloned().collect::<Vec<_>>();
        proofs.sort_by(|a, b| a.identity_hash.cmp(&b.identity_hash));
        proofs
    }
}

fn view_proof_hash(domain: &str, bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain.as_bytes());
    hash.update([0]);
    hash.update(bytes);
    let hex: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn view_identity_hash(
    owner: &str,
    name: &str,
    kind: &str,
    object_id: Option<u64>,
    edition: Option<&str>,
) -> String {
    view_proof_hash(
        "oraclemcp:view-identity:v1",
        &serde_json::to_vec(&(owner, name, kind, object_id, edition))
            .expect("identity serialization"),
    )
}

fn relation_view_identity_hash(relation: &ResolvedObject) -> String {
    view_identity_hash(
        &relation.owner,
        &relation.name,
        match relation.kind {
            CatalogObjectKind::View => "VIEW",
            _ => "TABLE",
        },
        Some(relation.identity.object_id),
        relation.identity.edition.as_deref(),
    )
}

fn view_dependencies_hash(mut dependencies: Vec<ViewProof>) -> String {
    dependencies.sort_by(|a, b| a.identity_hash.cmp(&b.identity_hash));
    dependencies.dedup();
    view_proof_hash(
        "oraclemcp:view-dependencies:v1",
        &serde_json::to_vec(&dependencies).expect("proof serialization"),
    )
}

fn relation_view_identity(relation: &ResolvedObject) -> ViewProofIdentity {
    ViewProofIdentity {
        owner: relation.owner.clone(),
        name: relation.name.clone(),
        kind: if relation.kind == CatalogObjectKind::View {
            "VIEW"
        } else {
            "TABLE"
        }
        .to_owned(),
        object_id: Some(relation.identity.object_id),
        edition: relation.identity.edition.clone(),
    }
}

fn view_source_hash(source: &str) -> String {
    let hex: String = Sha256::digest(source.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Maximum VPD/RLS policy rows surfaced in one diagnostic observation.
pub const MAX_VPD_RLS_POLICY_ROWS: usize = 64;

/// A visibility observation must never consume the caller's read budget.
///
/// This is deliberately a diagnostic bound, not an admission bound: a timeout
/// becomes an explicit unavailable observation under R36.
pub const RLS_VPD_VISIBILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Session-security context observed through Oracle's own `USERENV` and role
/// catalog for VPD/RLS diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OracleSessionSecurityContext {
    /// `SYS_CONTEXT('USERENV', 'SESSION_USER')`.
    pub session_user: String,
    /// `SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')`.
    pub current_schema: String,
    /// `SYS_CONTEXT('USERENV', 'CURRENT_EDITION_NAME')`, when Oracle reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition_name: Option<String>,
    /// Enabled roles visible in `SESSION_ROLES`, capped at the resolver role
    /// bound.
    pub enabled_roles: Vec<String>,
}

/// Visibility status for the `ALL_POLICIES` probe used by RLS/VPD diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OraclePolicyCatalogVisibility {
    /// One or more policy rows are visible to the current principal.
    PolicyRowsVisible,
    /// `ALL_POLICIES` returned zero visible rows. This is not proof that no
    /// policy exists; it may mean the principal is catalog-blind.
    NoPolicyRowsVisible,
    /// The probe itself could not be read.
    Unavailable,
}

/// The cheap `ALL_POLICIES` visibility probe attached to VPD/RLS observations.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OraclePolicyCatalogProbe {
    /// Probe result.
    pub visibility: OraclePolicyCatalogVisibility,
    /// Whether at least one row was visible, when the count probe succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_policy_rows_probe: Option<bool>,
    /// Human-readable, non-secret explanation of the observation boundary.
    pub detail: String,
}

/// The `DBMS_FLASHBACK.GET_SYSTEM_CHANGE_NUMBER` capability observed for one
/// pinned Oracle session generation. This caches only whether the expression
/// is usable; a usable session still obtains a fresh SCN for every audited
/// read so audit provenance remains exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScnCapability {
    /// No audited read has probed the capability in this generation.
    Unprobed,
    /// The expression succeeded in this generation.
    Granted,
    /// Oracle proved that the expression is unavailable to this session.
    NotGranted {
        /// The typed Oracle capability refusal observed for this session.
        reason: ScnCapabilityUnavailable,
    },
}

/// One visible Oracle VPD/RLS policy row.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OracleVpdRlsPolicy {
    /// Policy target owner.
    pub object_owner: String,
    /// Policy target object name.
    pub object_name: String,
    /// Policy name.
    pub policy_name: String,
    /// Policy function owner, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_owner: Option<String>,
    /// Policy package, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    /// Policy function, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    /// Statement classes this policy applies to, as visible in `ALL_POLICIES`.
    pub statement_types: Vec<String>,
    /// Whether Oracle reports the policy enabled.
    pub enabled: bool,
}

/// Overall status for a VPD/RLS diagnostic observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleVpdRlsObservationStatus {
    /// One or more matching policies were observed and are named in `policies`.
    PoliciesObserved,
    /// Policy catalog rows are visible, but none matched the requested scope.
    NoVisibleMatchingPolicies,
    /// No policy rows are visible at all; this is explicitly not an absence
    /// proof for protected objects.
    NoVisiblePolicyCatalogRows,
    /// The server could not inspect policy visibility.
    VisibilityUnavailable,
}

/// VPD/RLS observation attached to doctor and query results.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OracleVpdRlsObservation {
    /// Diagnostic status.
    pub status: OracleVpdRlsObservationStatus,
    /// Scope of the observation, such as `schema:APP` or `relations`.
    pub scope: String,
    /// Context of the separate profile session used for this observation.
    /// This does not describe mutable state on the caller's pinned session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<OracleSessionSecurityContext>,
    /// Visibility probe for `ALL_POLICIES`.
    pub all_policies_probe: OraclePolicyCatalogProbe,
    /// Visible matching policies, capped at [`MAX_VPD_RLS_POLICY_ROWS`].
    pub policies: Vec<OracleVpdRlsPolicy>,
    /// Human-readable, non-secret explanation of the observation boundary.
    pub detail: String,
}

/// Immutable set of live dictionary answers for one exact resolution context.
#[derive(Debug, Clone)]
pub struct OracleCatalogResolver {
    context: ResolveCtx,
    entries: HashMap<RawName, Resolution>,
}

/// A catalog event that invalidates every resolution proof in one lane/profile.
///
/// Reasons are retained as a closed vocabulary so mutation call sites must
/// state why they are advancing the generation. All variants have the same
/// fail-closed effect: advance the monotonic generation and clear positive and
/// negative entries atomically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CatalogInvalidation {
    /// A general DDL statement may have changed object identity or visibility.
    Ddl,
    /// A synonym was created, replaced, altered, or dropped.
    Synonym,
    /// A package or type specification/body was compiled or replaced.
    Package,
    /// Callable overload or argument metadata may have changed.
    Overload,
    /// `CURRENT_SCHEMA` changed for the Oracle session.
    CurrentSchema,
    /// The active Oracle edition changed.
    Edition,
    /// Enabled roles or grants affecting `ALL_*` visibility changed.
    Roles,
    /// A physical connection or active profile was replaced.
    Reconnect,
    /// Live session state changed while a dictionary snapshot was loading.
    SessionContextChanged,
    /// A served read starts a fresh proof, preventing external DDL observed by
    /// the session from inheriting a prior request's object identity.
    SemanticProofRefresh,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResolverCacheKey {
    generation: u64,
    connected_schema: String,
    resolving_schema: String,
    edition: Option<String>,
    enabled_roles: Vec<String>,
    aliases: Vec<RawNamePart>,
    common_table_expressions: Vec<RawNamePart>,
    relations: Vec<oraclemcp_guard::StatementRelation>,
    raw_name: RawName,
}

impl ResolverCacheKey {
    fn new(name: &RawName, context: &ResolveCtx) -> Self {
        Self {
            generation: context.generation.0,
            connected_schema: context.connected_schema.clone(),
            resolving_schema: context.current_schema.clone(),
            edition: context.edition.clone(),
            enabled_roles: context.enabled_roles.iter().cloned().collect(),
            aliases: context.statement_scope.aliases.clone(),
            common_table_expressions: context.statement_scope.common_table_expressions.clone(),
            relations: context.statement_scope.relations.clone(),
            raw_name: name.clone(),
        }
    }
}

#[derive(Debug)]
struct ResolverCacheState {
    generation: u64,
    catalog_change_generation: u64,
    exhausted: bool,
    entries: HashMap<ResolverCacheKey, Resolution>,
    policy_catalog_probe: Option<OraclePolicyCatalogProbe>,
    policy_catalog_probe_recorded_at: Option<std::time::Instant>,
    scn_capability: ScnCapability,
}

/// Bounded generation-scoped resolution cache for one lane/profile.
///
/// The single lock makes generation checks, invalidation, and publication
/// linearizable. No method holds it across an Oracle await: [`Self::preload`]
/// captures a generation, performs dictionary I/O without the lock, then
/// publishes only if that exact generation is still current. A racing
/// invalidation therefore turns the caller's old context stale and cannot
/// repopulate the new generation with old evidence.
#[derive(Debug)]
pub struct OracleCatalogResolverCache {
    // SAFETY: this is the cache's only lock. Never hold it across Oracle I/O or
    // while acquiring dispatcher/lane state; consumers acquire lane state
    // first and call these short non-awaiting critical sections second.
    state: RwLock<ResolverCacheState>,
}

impl Default for OracleCatalogResolverCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OracleCatalogResolverCache {
    /// Build an empty cache at generation one.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(ResolverCacheState {
                generation: 1,
                catalog_change_generation: 1,
                exhausted: false,
                entries: HashMap::new(),
                policy_catalog_probe: None,
                policy_catalog_probe_recorded_at: None,
                scn_capability: ScnCapability::Unprobed,
            }),
        }
    }

    /// Current monotonic generation.
    ///
    /// A poisoned cache reports the terminal generation. Resolution still
    /// fails closed because [`CatalogResolver::resolve`] refuses a poisoned
    /// lock.
    #[must_use]
    pub fn generation(&self) -> oraclemcp_guard::CatalogGeneration {
        self.state
            .read()
            .map(|state| oraclemcp_guard::CatalogGeneration(state.generation))
            .unwrap_or(oraclemcp_guard::CatalogGeneration(u64::MAX))
    }

    /// Generation of the most recent catalog or session change. A new read
    /// still discards all cached proofs, but its refresh alone changes no
    /// Oracle object, edition, role or session. Scoped grants use this value
    /// alongside fresh target identity and mutation closure checks on each use.
    #[must_use]
    pub fn catalog_change_generation(&self) -> oraclemcp_guard::CatalogGeneration {
        self.state
            .read()
            .map(|state| oraclemcp_guard::CatalogGeneration(state.catalog_change_generation))
            .unwrap_or(oraclemcp_guard::CatalogGeneration(u64::MAX))
    }

    /// Number of positive and negative entries in the current generation.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .map(|state| state.entries.len())
            .unwrap_or(0)
    }

    /// Whether the current generation contains no cached answers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Atomically advance the generation and discard all prior evidence.
    ///
    /// Generation exhaustion permanently disables publication and resolution
    /// rather than wrapping to a value that could make ancient evidence appear
    /// current again.
    pub fn invalidate(&self, reason: CatalogInvalidation) -> oraclemcp_guard::CatalogGeneration {
        let Ok(mut state) = self.state.write() else {
            return oraclemcp_guard::CatalogGeneration(u64::MAX);
        };
        state.entries.clear();
        state.policy_catalog_probe = None;
        state.policy_catalog_probe_recorded_at = None;
        // An SCN capability belongs to the physical session/security context,
        // not to catalog object proof. Ordinary served reads deliberately
        // refresh semantic catalog proof, and DDL refreshes object metadata,
        // but neither alone changes whether this pinned session can execute
        // DBMS_FLASHBACK. Reset only when the session or its security context
        // may have changed.
        if matches!(
            reason,
            CatalogInvalidation::CurrentSchema
                | CatalogInvalidation::Edition
                | CatalogInvalidation::Roles
                | CatalogInvalidation::Reconnect
                | CatalogInvalidation::SessionContextChanged
        ) {
            state.scn_capability = ScnCapability::Unprobed;
        }
        match state.generation.checked_add(1) {
            Some(next) if !state.exhausted => state.generation = next,
            _ => {
                state.generation = u64::MAX;
                state.exhausted = true;
            }
        }
        if reason != CatalogInvalidation::SemanticProofRefresh || state.exhausted {
            state.catalog_change_generation = state.generation;
        }
        oraclemcp_guard::CatalogGeneration(state.generation)
    }

    /// Return the `ALL_POLICIES` visibility observation for this exact session
    /// generation, if it has already been collected.
    #[must_use]
    pub fn policy_catalog_probe(&self) -> Option<OraclePolicyCatalogProbe> {
        self.state.read().ok().and_then(|state| {
            let probe = state.policy_catalog_probe.as_ref()?;
            if probe.visibility == OraclePolicyCatalogVisibility::Unavailable
                && state.policy_catalog_probe_recorded_at?.elapsed() >= Duration::from_secs(1)
            {
                return None;
            }
            Some(probe.clone())
        })
    }

    /// Cache one non-authorizing visibility observation for the current
    /// generation. This is intentionally separate from resolution evidence:
    /// it can only enrich a response, never admit a read.
    pub fn cache_policy_catalog_probe(&self, probe: OraclePolicyCatalogProbe) {
        if let Ok(mut state) = self.state.write()
            && !state.exhausted
        {
            state.policy_catalog_probe = Some(probe);
            state.policy_catalog_probe_recorded_at = Some(std::time::Instant::now());
        }
    }

    /// Return the SCN capability observed for this exact session generation.
    #[must_use]
    pub fn scn_capability(&self) -> ScnCapability {
        self.state
            .read()
            .map(|state| state.scn_capability.clone())
            .unwrap_or(ScnCapability::Unprobed)
    }

    /// Publish an SCN capability observation for the current generation.
    ///
    /// This deliberately stores capability rather than an SCN value. The
    /// caller must still issue the server-owned SCN query for every audited
    /// read after a `Granted` observation.
    pub fn cache_scn_capability(&self, capability: ScnCapability) {
        if let Ok(mut state) = self.state.write()
            && !state.exhausted
        {
            state.scn_capability = capability;
        }
    }

    /// Load missing names from the live session into the current generation.
    ///
    /// The returned context is the exact context used for cache keys. If an
    /// invalidation races the load, that context is intentionally stale and
    /// subsequent [`CatalogResolver::resolve`] calls return `Unresolved`.
    pub async fn preload(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        names: &[RawName],
        statement_scope: StatementScope,
    ) -> Result<ResolveCtx, DbError> {
        if names.len() > MAX_CATALOG_NAMES {
            return Err(DbError::Query(format!(
                "catalog resolver name cap exceeded: {} > {MAX_CATALOG_NAMES}",
                names.len()
            )));
        }
        let generation = {
            let state = self.state.read().map_err(cache_lock_error)?;
            if state.exhausted {
                return Err(DbError::Query(
                    "catalog resolver generation is exhausted".to_owned(),
                ));
            }
            oraclemcp_guard::CatalogGeneration(state.generation)
        };
        let context = read_catalog_resolve_context(cx, conn, generation, statement_scope).await?;
        let missing = {
            let state = self.state.read().map_err(cache_lock_error)?;
            if state.exhausted || state.generation != generation.0 {
                return Ok(context);
            }
            let mut seen = HashSet::new();
            names
                .iter()
                .filter(|name| seen.insert((*name).clone()))
                .filter(|name| {
                    !state
                        .entries
                        .contains_key(&ResolverCacheKey::new(name, &context))
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        if missing.is_empty() {
            return Ok(context);
        }

        let loaded = OracleCatalogResolver::load(cx, conn, &missing, &context).await?;
        if loaded.entries.len() != missing.len() {
            self.invalidate(CatalogInvalidation::SessionContextChanged);
            return Ok(context);
        }
        self.publish(generation, &context, loaded.entries);
        Ok(context)
    }

    fn publish(
        &self,
        generation: oraclemcp_guard::CatalogGeneration,
        context: &ResolveCtx,
        entries: HashMap<RawName, Resolution>,
    ) -> bool {
        let Ok(mut state) = self.state.write() else {
            return false;
        };
        if state.exhausted || state.generation != generation.0 || context.generation != generation {
            return false;
        }
        if state.entries.len().saturating_add(entries.len()) > MAX_CATALOG_CACHE_ENTRIES {
            state.entries.clear();
        }
        for (name, resolution) in entries {
            state
                .entries
                .insert(ResolverCacheKey::new(&name, context), resolution);
        }
        true
    }
}

impl CatalogResolver for OracleCatalogResolverCache {
    fn resolve(&self, name: &RawName, context: &ResolveCtx) -> Resolution {
        let Ok(state) = self.state.read() else {
            return Resolution::Unresolved;
        };
        if state.exhausted || state.generation != context.generation.0 {
            return Resolution::Unresolved;
        }
        state
            .entries
            .get(&ResolverCacheKey::new(name, context))
            .cloned()
            .unwrap_or(Resolution::Unresolved)
    }
}

/// The function an enabled SELECT VPD policy runs, as ALL_POLICIES names it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PolicyFunctionRef {
    /// `PF_OWNER`: the schema owning the function.
    pub owner: String,
    /// `PACKAGE`, when the function is a package member.
    pub package: Option<String>,
    /// `FUNCTION`: the function or package member name.
    pub function: String,
}

/// Proves that a VPD policy function, and the predicate it returns, run no
/// user-controlled code. This crate supplies no prover: without one every
/// policy row stays `Unknown`. A prover may only narrow that refusal for a
/// function it fully proves; it never admits a relation by itself.
#[async_trait::async_trait(?Send)]
pub trait PolicyFunctionProver {
    /// True only when the function and every predicate it can return are
    /// proven to run no user code on this connection.
    async fn proves_policy_function(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        function: &PolicyFunctionRef,
    ) -> Result<bool, DbError>;
}

/// Prove that exact resolved relations cannot invoke user-controlled code on a
/// plain fetch under the currently visible catalog and statement value names.
///
/// Ordinary tables need no enabled SELECT VPD policy or executable virtual
/// column dependency. A narrow built-in dictionary-view set may additionally
/// be proven only from its exact public-synonym identity and a complete,
/// Oracle-maintained dependency closure. Every other view and object kind
/// remains `Unknown`.
pub async fn resolved_relations_read_purity(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    values: &[RawName],
) -> Result<oraclemcp_guard::Purity, DbError> {
    let state = Mutex::new(StatementViewProofState::default());
    resolved_relations_read_purity_inner(cx, conn, relations, values, &state, None).await
}

async fn resolved_relations_read_purity_inner(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    values: &[RawName],
    state: &Mutex<StatementViewProofState>,
    policy_functions: Option<&dyn PolicyFunctionProver>,
) -> Result<Purity, DbError> {
    if relations.is_empty() {
        return Ok(oraclemcp_guard::Purity::ProvenReadOnly);
    }
    if relations.len() > 256 {
        return Ok(oraclemcp_guard::Purity::Unknown);
    }
    for relation in relations {
        if relation.db_link.is_some() || relation.identity.object_id == 0 {
            return Ok(oraclemcp_guard::Purity::Unknown);
        }
        match relation.kind {
            CatalogObjectKind::Table => {}
            CatalogObjectKind::View if dictionary_view_identity_is_eligible(relation) => {
                if !dictionary_view_closure_is_proven(cx, conn, relation, state).await? {
                    return Ok(oraclemcp_guard::Purity::Unknown);
                }
            }
            _ => return Ok(oraclemcp_guard::Purity::Unknown),
        }
    }
    for chunk in relations.chunks(32) {
        let mut binds = Vec::with_capacity(64);
        for relation in chunk {
            binds.push(OracleBind::from(relation.owner.as_str()));
            binds.push(OracleBind::from(relation.name.as_str()));
        }
        while binds.len() < 64 {
            binds.push(OracleBind::from(""));
        }
        let policies =
            run_catalog_query(cx, conn, CatalogQueryId::PolicyRowsForRelations32, &binds).await?;
        if !policies.is_empty()
            && !policy_functions_are_proven(cx, conn, chunk, &policies, policy_functions).await?
        {
            return Ok(oraclemcp_guard::Purity::Unknown);
        }
        let virtual_columns = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::VirtualColumnsForRelations32,
            &binds,
        )
        .await?;
        // The row cap must be strictly above the number processed. An exact
        // hit may conceal a later unsafe virtual column.
        if virtual_columns.len() >= 257
            || virtual_columns.iter().any(|row| {
                let Some(owner) = required_text(row, "OWNER") else {
                    return true;
                };
                let Some(table) = required_text(row, "TABLE_NAME") else {
                    return true;
                };
                let Some(column) = required_text(row, "COLUMN_NAME") else {
                    return true;
                };
                let Some(expression) = required_text(row, "DATA_DEFAULT") else {
                    return true;
                };
                let hidden_system = row.text("HIDDEN_COLUMN") == Some("YES")
                    && row.text("USER_GENERATED") == Some("NO");
                let user_generated = row.text("USER_GENERATED") == Some("YES")
                    && matches!(row.text("HIDDEN_COLUMN"), Some("YES" | "NO"));
                !chunk
                    .iter()
                    .any(|relation| relation.owner == owner && relation.name == table)
                    || row.cell("DATA_DEFAULT").is_some_and(|cell| {
                        cell.source_length
                            .is_some_and(|length| length > expression.chars().count())
                    })
                    || if hidden_system {
                        values.iter().any(|value| {
                            normalize_parts(&value.parts)
                                .is_some_and(|parts| parts.iter().any(|part| part == &column))
                        }) || !oraclemcp_guard::builtin_only_virtual_column_expression(
                            &column,
                            &expression,
                        )
                    } else {
                        !user_generated
                            || !oraclemcp_guard::function_free_virtual_column_expression(
                                &expression,
                            )
                    }
            })
        {
            return Ok(oraclemcp_guard::Purity::Unknown);
        }
    }
    // Once per statement, prove both catalog surfaces are readable. Successful
    // empty probes are visibility evidence; a failed probe aborts the proof.
    prove_policy_catalog_readable(cx, conn).await?;
    prove_target_column_catalog_readable(cx, conn, &relations[0]).await?;
    Ok(oraclemcp_guard::Purity::ProvenReadOnly)
}

/// Every enabled SELECT policy on these relations must name a function the
/// prover fully proves. A saturated batch, a row for another relation, or a
/// row without a function identity is uncertainty, never absence.
async fn policy_functions_are_proven(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    policies: &[OracleRow],
    prover: Option<&dyn PolicyFunctionProver>,
) -> Result<bool, DbError> {
    let Some(prover) = prover else {
        return Ok(false);
    };
    if policies.len() >= 257 {
        return Ok(false);
    }
    let mut proven = HashSet::new();
    for row in policies {
        let (Some(object_owner), Some(object_name), Some(owner), Some(function)) = (
            required_text(row, "OBJECT_OWNER"),
            required_text(row, "OBJECT_NAME"),
            required_text(row, "PF_OWNER"),
            required_text(row, "FUNCTION"),
        ) else {
            return Ok(false);
        };
        if !relations
            .iter()
            .any(|relation| relation.owner == object_owner && relation.name == object_name)
        {
            return Ok(false);
        }
        let function = PolicyFunctionRef {
            owner: owner.to_owned(),
            package: row.text("PACKAGE").map(str::to_owned),
            function: function.to_owned(),
        };
        if proven.contains(&function) {
            continue;
        }
        if !prover.proves_policy_function(cx, conn, &function).await? {
            return Ok(false);
        }
        proven.insert(function);
    }
    Ok(true)
}

/// Extend the ordinary relation proof with the narrowly configured application
/// views whose source can itself complete the same semantic proof.  The
/// configuration is eligibility only: an unavailable, malformed, truncated,
/// or non-read-only source remains unknown.
#[derive(Clone, Copy)]
struct TrustedViewProofContext<'a> {
    fga_policy: FgaEvidencePolicy,
    trusted_views: &'a [String],
    policy_functions: Option<&'a dyn PolicyFunctionProver>,
    view_depth: u8,
    view_path: &'a [ReadObjectIdentity],
    state: &'a Mutex<StatementViewProofState>,
}

#[derive(Clone, Copy)]
struct TrustedViewProofPolicy<'a> {
    cache: &'a OracleCatalogResolverCache,
    context: TrustedViewProofContext<'a>,
}

async fn resolved_relations_read_purity_with_trusted_views(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    values: &[RawName],
    policy: TrustedViewProofPolicy<'_>,
) -> Result<Purity, DbError> {
    let mut policy_relations = Vec::with_capacity(relations.len());
    for relation in relations {
        if relation.kind == CatalogObjectKind::View
            && trusted_view_identity_is_eligible(relation, policy.context.trusted_views)
        {
            if !trusted_view_source_is_proven(cx, conn, relation, policy).await? {
                return Ok(Purity::Unknown);
            }
            let mut policy_relation = relation.clone();
            policy_relation.kind = CatalogObjectKind::Table;
            policy_relations.push(policy_relation);
        } else {
            policy_relations.push(relation.clone());
        }
    }
    resolved_relations_read_purity_inner(
        cx,
        conn,
        &policy_relations,
        values,
        policy.context.state,
        policy.context.policy_functions,
    )
    .await
}

fn trusted_view_identity_is_eligible(relation: &ResolvedObject, trusted_views: &[String]) -> bool {
    trusted_views
        .iter()
        .any(|candidate| matches!(oraclemcp_guard::parse_trusted_proof_target(candidate).as_deref(), Some([owner, name]) if owner == &relation.owner && name == &relation.name))
}

async fn trusted_view_source_is_proven(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relation: &ResolvedObject,
    policy: TrustedViewProofPolicy<'_>,
) -> Result<bool, DbError> {
    if policy.context.view_depth >= MAX_TRUSTED_VIEW_DEPTH {
        return Ok(false);
    }
    let identity = ReadObjectIdentity::from(relation);
    if policy.context.view_path.contains(&identity) {
        return Ok(false);
    }
    let binds = [
        OracleBind::from(relation.owner.as_str()),
        OracleBind::from(relation.name.as_str()),
    ];
    let rows = match run_catalog_query(cx, conn, CatalogQueryId::TrustedViewText, &binds).await {
        Ok(rows) => rows,
        Err(error) if trusted_view_text_vc_is_unavailable(&error) => {
            // Do not fall back to ALL_VIEWS.TEXT: it is a LONG, and a driver
            // that cannot decode it must not turn an incomplete definition
            // into a proof. The metadata query makes this legacy refusal
            // observable without touching the LONG value.
            let _ = run_catalog_query(
                cx,
                conn,
                CatalogQueryId::TrustedViewTextLegacyMetadata,
                &binds,
            )
            .await?;
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let Some(row) = rows.first().filter(|_| rows.len() == 1) else {
        return Ok(false);
    };
    let Some(source) = required_text(row, "TEXT_VC") else {
        return Ok(false);
    };
    let Some(text_length) = row.parse_i64("TEXT_LENGTH") else {
        return Ok(false);
    };
    if text_length < 0 || usize::try_from(text_length).ok() != Some(source.chars().count()) {
        return Ok(false);
    }
    // A trusted view is only a bounded relation wrapper.  Scalar calls in its
    // definition can execute code even when the caller projects a constant,
    // so their effects are not covered by the relation-only recursive proof.
    // Tokenization uncertainty is likewise not proof.
    if !matches!(hard_parse_user_calls(&source), Ok(calls) if calls.is_empty()) {
        return Ok(false);
    }
    let Ok(plan) = semantic_read_plan_checked(&source) else {
        return Ok(false);
    };
    if trusted_view_calls_shadowed(cx, conn, &binds, &plan.shadowed_calls).await? {
        return Ok(false);
    }
    let mut next_path = policy.context.view_path.to_vec();
    next_path.push(identity);
    let next_context = TrustedViewProofContext {
        view_depth: policy.context.view_depth + 1,
        view_path: &next_path,
        ..policy.context
    };
    let proof = Box::pin(prove_semantic_read_plan_inner(
        cx,
        conn,
        policy.cache,
        &plan,
        next_context,
    ))
    .await;
    if let Err(error) = &proof {
        tracing::debug!(
            owner = relation.owner,
            view = relation.name,
            depth = policy.context.view_depth,
            reason = ?error,
            "trusted view source closure was not proven"
        );
    }
    let Ok(proof) = proof else {
        return Ok(false);
    };
    let Ok(mut state) = policy.context.state.lock() else {
        return Ok(false);
    };
    let Some(dependencies) = proof
        .relations
        .iter()
        .map(|dependency| {
            state
                .proofs
                .get(&relation_view_identity_hash(dependency))
                .cloned()
        })
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(false);
    };
    Ok(state.record(ViewProof {
        identity: relation_view_identity(relation),
        identity_hash: relation_view_identity_hash(relation),
        source_hash: Some(view_source_hash(&source)),
        children: dependencies
            .iter()
            .map(|proof| proof.identity_hash.clone())
            .collect(),
        dependency_hash: view_dependencies_hash(dependencies),
        basis: ViewProofBasis::TrustedSource,
    }))
}

/// Whether a view can call a routine where its text looks like a built-in. The
/// owner's routines need not be visible to this user, but the dependencies are.
async fn trusted_view_calls_shadowed(
    cx: &Cx,
    conn: &dyn OracleConnection,
    view: &[OracleBind; 2],
    calls: &[UnprovenName],
) -> Result<bool, DbError> {
    if calls.is_empty() {
        return Ok(false);
    }
    let [owner, name] = view.clone();
    let limit = OracleBind::from((MAX_DICTIONARY_VIEW_DEPENDENCIES + 1) as i64);
    let query = CatalogQueryId::DictionaryViewDependencies;
    let rows = run_catalog_query(cx, conn, query, &[owner, name, limit]).await?;
    // Every view depends on something, so no row is no answer.
    Ok(rows.is_empty()
        || rows.len() > MAX_DICTIONARY_VIEW_DEPENDENCIES
        || rows.iter().any(|row| {
            !matches!(row.text("REFERENCED_TYPE"), Some("TABLE" | "VIEW"))
                && row.text("REFERENCED_NAME").is_none_or(|name| {
                    calls
                        .iter()
                        .any(|call| call.parts.iter().any(|part| part == name))
                })
        }))
}

fn trusted_view_text_vc_is_unavailable(error: &DbError) -> bool {
    matches!(
        error,
        DbError::Query(detail) | DbError::ServerQuery(detail)
            if detail.contains("ORA-00904")
    )
}

/// A dictionary spelling is eligible only when Oracle resolved it through its
/// sole PUBLIC synonym to the exact uppercase SYS view. Local objects, private
/// synonyms, direct SYS qualification, quoted lookalikes, and synonym chains
/// are deliberately outside this narrow eligibility boundary.
fn dictionary_view_identity_is_eligible(relation: &ResolvedObject) -> bool {
    !relation.quote_exact
        && oraclemcp_guard::is_builtin_dictionary_view(&relation.owner, &relation.name)
        && matches!(
            relation.synonym_chain.as_slice(),
            [SynonymHop { owner, name, .. }] if owner == "PUBLIC" && name == &relation.name
        )
}

/// Prove the evidence boundary for one already-eligible dictionary view.
///
/// Oracle-maintained status is established for the exact resolved view and for
/// each dependency owner. `ALL_OBJECTS` intentionally hides internal SYS
/// objects from a least-privilege principal, while `ALL_DEPENDENCIES` still
/// supplies their exact identities; `ALL_USERS.ORACLE_MAINTAINED` is the
/// visible maintenance evidence for those owners. A capped result, remote
/// dependency, missing cell, edition mismatch, or an empty closure is
/// insufficient evidence and stays unproven. This is intentionally stricter
/// than an allowlist: the allowlist merely permits these catalog reads.
async fn dictionary_view_closure_is_proven(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relation: &ResolvedObject,
    state: &Mutex<StatementViewProofState>,
) -> Result<bool, DbError> {
    let identity = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::DictionaryViewIdentity,
        &[
            OracleBind::from(relation.owner.as_str()),
            OracleBind::from(relation.name.as_str()),
        ],
    )
    .await?;
    if identity.len() != 1
        || identity[0]
            .parse_i64("OBJECT_ID")
            .and_then(|id| u64::try_from(id).ok())
            != Some(relation.identity.object_id)
        || identity[0].text("ORACLE_MAINTAINED") != Some("Y")
        || optional_text(&identity[0], "EDITION_NAME") != relation.identity.edition
    {
        return Ok(false);
    }

    let dependencies = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::DictionaryViewDependencies,
        &[
            OracleBind::from(relation.owner.as_str()),
            OracleBind::from(relation.name.as_str()),
            OracleBind::from((MAX_DICTIONARY_VIEW_DEPENDENCIES + 1) as i64),
        ],
    )
    .await?;
    if dependencies.is_empty() || dependencies.len() > MAX_DICTIONARY_VIEW_DEPENDENCIES {
        return Ok(false);
    }
    let mut proofs = Vec::new();
    for row in &dependencies {
        let (Some(owner), Some(name), Some(kind)) = (
            required_text(row, "REFERENCED_OWNER"),
            required_text(row, "REFERENCED_NAME"),
            required_text(row, "REFERENCED_TYPE"),
        ) else {
            return Ok(false);
        };
        if row.text("REFERENCED_LINK_NAME").is_some()
            || row.parse_i64("DEPENDENCY_CYCLE") != Some(0)
            || !matches!(row.parse_i64("DEPENDENCY_DEPTH"), Some(1..=8))
        {
            return Ok(false);
        }
        let object_id = row
            .parse_i64("OBJECT_ID")
            .and_then(|id| u64::try_from(id).ok())
            .filter(|id| *id > 0);
        let basis = match (object_id, row.text("OBJECT_ORACLE_MAINTAINED")) {
            (Some(_), Some("Y")) => ViewProofBasis::ObjectOracleMaintained,
            (None, None) if row.text("OWNER_ORACLE_MAINTAINED") == Some("Y") => {
                ViewProofBasis::OwnerOracleMaintained
            }
            _ => return Ok(false),
        };
        proofs.push(ViewProof {
            identity: ViewProofIdentity {
                owner: owner.clone(),
                name: name.clone(),
                kind: kind.clone(),
                object_id,
                edition: optional_text(row, "EDITION_NAME"),
            },
            identity_hash: view_identity_hash(
                &owner,
                &name,
                &kind,
                object_id,
                row.text("EDITION_NAME"),
            ),
            source_hash: None,
            dependency_hash: view_dependencies_hash(Vec::new()),
            basis,
            children: Vec::new(),
        });
    }
    let root = ViewProof {
        identity: relation_view_identity(relation),
        identity_hash: relation_view_identity_hash(relation),
        source_hash: None,
        dependency_hash: view_dependencies_hash(proofs.clone()),
        basis: ViewProofBasis::ObjectOracleMaintained,
        children: proofs
            .iter()
            .map(|proof| proof.identity_hash.clone())
            .collect(),
    };
    let Ok(mut state) = state.lock() else {
        return Ok(false);
    };
    Ok(proofs
        .into_iter()
        .chain([root])
        .all(|proof| state.record(proof)))
}

/// Statement class used to match Oracle FGA policy flags. The mutation effect
/// collector uses the same catalog proof for its three DML classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FgaStatementKind {
    /// SELECT, including a query nested in another statement.
    Select,
    /// INSERT.
    Insert,
    /// UPDATE.
    Update,
    /// DELETE.
    Delete,
}

/// The four statement classes named by one FGA policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgaAppliesTo {
    /// SELECT applicability.
    pub select: bool,
    /// INSERT applicability.
    pub insert: bool,
    /// UPDATE applicability.
    pub update: bool,
    /// DELETE applicability.
    pub delete: bool,
}

impl FgaAppliesTo {
    fn includes(self, kind: FgaStatementKind) -> bool {
        match kind {
            FgaStatementKind::Select => self.select,
            FgaStatementKind::Insert => self.insert,
            FgaStatementKind::Update => self.update,
            FgaStatementKind::Delete => self.delete,
        }
    }
}

/// Exact catalog evidence for one fine-grained auditing policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FgaPolicyEvidence {
    /// Target owner and object name.
    pub object: (String, String),
    /// Oracle policy name.
    pub policy_name: String,
    /// Whether Oracle reports the policy enabled.
    pub enabled: bool,
    /// Statement classes to which the policy applies.
    pub applies_to: FgaAppliesTo,
    /// Handler owner, optional package, and function.
    pub handler: Option<(String, Option<String>, String)>,
    /// Condition evaluated by Oracle as the statement runs.
    pub audit_condition: Option<String>,
}

/// A complete FGA closure or the specific evidence that refuses admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FgaClosure {
    /// Catalog was readable, complete, and no matching policy invokes user code.
    ProvenReadOnly,
    /// A matching enabled policy can run an autonomous handler.
    Autonomous {
        /// Exact policy that can call an autonomous handler.
        policy: FgaPolicyEvidence,
    },
    /// Catalog evidence was truncated, ambiguous, or failed for a reason
    /// other than the principal lacking access to the FGA catalog.
    Unknown {
        /// Stable internal evidence-gap reason.
        reason: &'static str,
    },
    /// Oracle positively reported that this principal cannot read the FGA
    /// catalog (ORA-00942 or ORA-01031). No policy row was seen, so nothing is
    /// proven either way; R36 lets a read proceed on this evidence only with an
    /// `fga_evidence: unavailable` observation, unless the profile requires
    /// proof.
    Unavailable,
}

impl FgaClosure {
    /// Project the FGA verdict onto the common purity lattice.
    #[must_use]
    pub fn purity(&self) -> Purity {
        match self {
            Self::ProvenReadOnly => Purity::ProvenReadOnly,
            Self::Autonomous { .. } => Purity::ProvenSideEffecting,
            Self::Unknown { .. } | Self::Unavailable => Purity::Unknown,
        }
    }
}

/// Map a failed FGA catalog read. Only Oracle's own "no such view" and
/// "insufficient privileges" answers mean the catalog is unreadable to this
/// principal; any other failure (cancellation, lost session, adapter error)
/// stays unknown evidence and refuses.
fn fga_catalog_failure(error: &DbError) -> FgaClosure {
    let message = match error {
        DbError::Query(message) | DbError::ServerQuery(message) => message,
        _ => {
            return FgaClosure::Unknown {
                reason: "fga_catalog_query_failed",
            };
        }
    };
    if oraclemcp_error::parse_ora_code(message).is_some_and(|code| matches!(code, 942 | 1031)) {
        FgaClosure::Unavailable
    } else {
        FgaClosure::Unknown {
            reason: "fga_catalog_query_failed",
        }
    }
}

/// How a read treats FGA evidence that the principal cannot read (R36).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FgaEvidencePolicy {
    /// Admit the read and report `fga_evidence: unavailable` (the default).
    AdmitUnavailable,
    /// Refuse the read with `fga_evidence_unknown` (`require_fga_evidence`).
    RequireProof,
}

/// The FGA evidence a successful read proof rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FgaEvidence {
    /// The catalog was readable and no matching policy can run user code.
    Proven,
    /// The principal cannot read the FGA catalog; admitted under
    /// [`FgaEvidencePolicy::AdmitUnavailable`].
    Unavailable,
}

/// Security feature whose filtering behavior requires a served read refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationSecurityFeature {
    /// Oracle Label Security.
    Ols,
    /// Real Application Security.
    Ras,
    /// Oracle Data Redaction.
    Redaction,
}

/// Strict database and object identity to which a security observation applies.
///
/// This follows the whole-closure key boundary used by catalog facts: a result
/// is bound to one database, container, edition and exact dictionary object id.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RelationSecurityKey {
    /// `SYS_CONTEXT('USERENV', 'DBID')` observed in the current session.
    pub dbid: Option<String>,
    /// `SYS_CONTEXT('USERENV', 'CON_NAME')` observed in the current session.
    pub container: Option<String>,
    /// Current session edition, absent when identity could not be read.
    pub edition: Option<String>,
    /// Exact owner from the resolved dictionary object.
    pub owner: String,
    /// Exact object name from the resolved dictionary object.
    pub name: String,
    /// Exact Oracle `ALL_OBJECTS.OBJECT_ID` from resolution.
    pub object_id: u64,
    /// Object edition identity from `ALL_OBJECTS`, when present.
    pub object_edition: Option<String>,
}

/// Catalog state observed for one security feature and strict relation key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationSecurityState {
    /// The readable feature catalog had no enabled policy for the relation.
    Absent,
    /// OLS option evidence positively showed that OLS is not enabled.
    NotInstalled,
    /// An enabled policy or realm applies to the relation.
    Protected,
    /// The evidence source could not be read or did not return a complete answer.
    Unavailable,
}

/// Per-relation security observation retained by a successful read proof.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RelationSecurityObservation {
    /// Exact database and object identity for the result.
    pub key: RelationSecurityKey,
    /// OLS table/schema policy evidence.
    pub ols: RelationSecurityState,
    /// RAS applied-policy evidence.
    pub ras: RelationSecurityState,
    /// Data Redaction policy evidence.
    pub redaction: RelationSecurityState,
}

/// Why security evidence blocks a served read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelationSecurityProofError {
    /// Positive evidence of a policy on the relation.
    Protected {
        /// Feature that protects the relation.
        feature: RelationSecurityFeature,
        /// Exact relation key attached to the finding.
        observation: RelationSecurityObservation,
    },
    /// A source was unreadable or incomplete; its observation is still bound to
    /// the strict identity so consumers cannot reuse it for a different object.
    VisibilityUnknown {
        /// Feature whose evidence is unavailable.
        feature: RelationSecurityFeature,
        /// Exact relation key and all observations gathered so far.
        observation: RelationSecurityObservation,
    },
}

impl From<RelationSecurityProofError> for DbError {
    fn from(error: RelationSecurityProofError) -> Self {
        let (category, code, message, observation) = match error {
            RelationSecurityProofError::Protected {
                feature,
                observation,
            } => {
                let (category, code, feature_name) = match feature {
                    RelationSecurityFeature::Ols => (
                        ReasonCategory::ProtectedByOls,
                        "protected_by_ols",
                        "Oracle Label Security",
                    ),
                    RelationSecurityFeature::Ras => (
                        ReasonCategory::ProtectedByRas,
                        "protected_by_ras",
                        "Real Application Security",
                    ),
                    RelationSecurityFeature::Redaction => (
                        ReasonCategory::ProtectedByRedaction,
                        "protected_by_redaction",
                        "Data Redaction",
                    ),
                };
                (
                    category,
                    code,
                    format!("read refused because a {feature_name} policy applies"),
                    observation,
                )
            }
            RelationSecurityProofError::VisibilityUnknown { observation, .. } => (
                ReasonCategory::SecurityFeatureVisibilityUnknown,
                "security_feature_visibility_unknown",
                "read refused because required security policy evidence is unavailable".to_owned(),
                observation,
            ),
        };
        let structured = StructuredReason::new(category)
            .with_offending_construct(code)
            .with_relation_security_observation(relation_security_observation_value(&observation));
        DbError::Refused(Box::new(
            ErrorEnvelope::new(ErrorClass::ForbiddenStatement, message)
                .with_structured_reason(structured),
        ))
    }
}

fn relation_security_observation_value(
    observation: &RelationSecurityObservation,
) -> serde_json::Value {
    fn state(value: RelationSecurityState) -> &'static str {
        match value {
            RelationSecurityState::Absent => "absent",
            RelationSecurityState::NotInstalled => "not_installed",
            RelationSecurityState::Protected => "protected",
            RelationSecurityState::Unavailable => "unavailable",
        }
    }

    serde_json::json!({
        "key": {
            "dbid": &observation.key.dbid,
            "container": &observation.key.container,
            "edition": &observation.key.edition,
            "owner": &observation.key.owner,
            "name": &observation.key.name,
            "object_id": observation.key.object_id,
            "object_edition": &observation.key.object_edition,
        },
        "ols": state(observation.ols),
        "ras": state(observation.ras),
        "redaction": state(observation.redaction),
    })
}

/// Read current OLS enablement evidence from `V$OPTION`. Query failures or
/// malformed answers remain errors so callers can distinguish denied evidence
/// from a positive disabled result.
pub async fn ols_installation_evidence(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<bool, DbError> {
    let rows = run_catalog_query(cx, conn, CatalogQueryId::OlsInstallationEvidence, &[]).await?;
    match rows.as_slice() {
        [row] => match required_text(row, "VALUE").as_deref() {
            Some("TRUE") => Ok(true),
            Some("FALSE") => Ok(false),
            _ => Err(DbError::Query(
                "OLS option catalog returned an incomplete answer".to_owned(),
            )),
        },
        _ => Err(DbError::Query(
            "OLS option catalog returned an incomplete answer".to_owned(),
        )),
    }
}

/// Read explicit Data Redaction option evidence before relying on the optional
/// policy view. Missing, denied, or malformed results stay unknown.
async fn redaction_installation_evidence(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<bool, DbError> {
    let rows =
        run_catalog_query(cx, conn, CatalogQueryId::RedactionInstallationEvidence, &[]).await?;
    match rows.as_slice() {
        [row] => match required_text(row, "DATA_REDACTION").as_deref() {
            Some(value) if value.eq_ignore_ascii_case("TRUE") => Ok(true),
            Some(value) if value.eq_ignore_ascii_case("FALSE") => Ok(false),
            _ => Err(DbError::Query(
                "Data Redaction option catalog returned an incomplete answer".to_owned(),
            )),
        },
        _ => Err(DbError::Query(
            "Data Redaction option catalog returned an incomplete answer".to_owned(),
        )),
    }
}

/// Read bounded OLS, RAS and Data Redaction evidence for exact resolved
/// relations. This is shared with mutation-closure consumers; every returned
/// fact is bound to a DBID/container/edition/object-id key and every unreadable
/// or incomplete source returns an error rather than proving absence.
pub async fn observe_relation_security(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> Result<Vec<RelationSecurityObservation>, RelationSecurityProofError> {
    observe_mutation_relation_security(cx, conn, relations, &mut BTreeSet::new()).await
}

pub(crate) async fn observe_mutation_relation_security(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    unreadable: &mut BTreeSet<MutationSecurityCatalogFailure>,
) -> Result<Vec<RelationSecurityObservation>, RelationSecurityProofError> {
    let observations =
        observe_relation_security_inner(cx, conn, relations, true, unreadable).await?;
    if let Some(observation) = observations.iter().find(|observation| {
        observation.ols == RelationSecurityState::Unavailable
            || observation.ras == RelationSecurityState::Unavailable
            || observation.redaction == RelationSecurityState::Unavailable
    }) {
        let feature = if observation.ols == RelationSecurityState::Unavailable {
            RelationSecurityFeature::Ols
        } else if observation.ras == RelationSecurityState::Unavailable {
            RelationSecurityFeature::Ras
        } else {
            RelationSecurityFeature::Redaction
        };
        return Err(RelationSecurityProofError::VisibilityUnknown {
            feature,
            observation: observation.clone(),
        });
    }
    Ok(observations)
}

/// Read current relation security evidence for a served read. Unlike the
/// strict mutation-closure helper, unavailable catalog visibility is retained
/// as a keyed observation so the caller can apply the profile's R36 policy.
pub(crate) async fn observe_relation_security_for_read(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> Result<Vec<RelationSecurityObservation>, RelationSecurityProofError> {
    observe_relation_security_inner(cx, conn, relations, false, &mut BTreeSet::new()).await
}

/// Compile proofs need every policy flag, including write-only RAS policies.
/// Preserve unavailable visibility for the caller's R36 admission policy.
pub(crate) async fn observe_relation_security_for_compile(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> Result<Vec<RelationSecurityObservation>, RelationSecurityProofError> {
    observe_relation_security_inner(cx, conn, relations, true, &mut BTreeSet::new()).await
}

async fn observe_relation_security_inner(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    mutation: bool,
    unreadable: &mut BTreeSet<MutationSecurityCatalogFailure>,
) -> Result<Vec<RelationSecurityObservation>, RelationSecurityProofError> {
    if relations.is_empty() {
        return Ok(Vec::new());
    }
    if relations.len() > 256 {
        let relation = &relations[0];
        return Err(RelationSecurityProofError::VisibilityUnknown {
            feature: RelationSecurityFeature::Ols,
            observation: RelationSecurityObservation {
                key: RelationSecurityKey {
                    dbid: None,
                    container: None,
                    edition: None,
                    owner: relation.owner.clone(),
                    name: relation.name.clone(),
                    object_id: relation.identity.object_id,
                    object_edition: relation.identity.edition.clone(),
                },
                ols: RelationSecurityState::Unavailable,
                ras: RelationSecurityState::Unavailable,
                redaction: RelationSecurityState::Unavailable,
            },
        });
    }
    let identity = read_closure_database_identity(cx, conn).await.ok();
    let dbid = identity.as_ref().map(|identity| identity.dbid.clone());
    let container = identity.as_ref().map(|identity| identity.container.clone());
    let edition = identity.as_ref().map(|identity| identity.edition.clone());

    let mut observations = Vec::with_capacity(relations.len());
    for relation in relations {
        let mut observation = RelationSecurityObservation {
            key: RelationSecurityKey {
                dbid: dbid.clone(),
                container: container.clone(),
                edition: edition.clone(),
                owner: relation.owner.clone(),
                name: relation.name.clone(),
                object_id: relation.identity.object_id,
                object_edition: relation.identity.edition.clone(),
            },
            ols: RelationSecurityState::Unavailable,
            ras: RelationSecurityState::Unavailable,
            redaction: RelationSecurityState::Unavailable,
        };
        if relation.db_link.is_some()
            || relation.identity.object_id == 0
            || !matches!(
                relation.kind,
                CatalogObjectKind::Table
                    | CatalogObjectKind::View
                    | CatalogObjectKind::MaterializedView
            )
            || relation.owner.is_empty()
            || relation.name.is_empty()
        {
            return Err(RelationSecurityProofError::VisibilityUnknown {
                feature: RelationSecurityFeature::Ols,
                observation,
            });
        }

        let mut record_failure = |view, error: DbError| {
            unreadable.insert(MutationSecurityCatalogFailure {
                view,
                ora_code: error.into_envelope().ora_code,
            });
        };
        let ols = ols_installation_evidence(cx, conn).await.map_err(|error| {
            record_failure(MutationSecurityCatalog::DatabaseOptions, error);
        });
        if matches!(ols, Ok(false)) {
            observation.ols = RelationSecurityState::NotInstalled;
        } else {
            let table_policies = if relation.kind == CatalogObjectKind::Table {
                run_catalog_query(
                    cx,
                    conn,
                    CatalogQueryId::ReadOlsTablePolicies,
                    &[
                        OracleBind::from(relation.owner.as_str()),
                        OracleBind::from(relation.name.as_str()),
                        OracleBind::I64(2),
                    ],
                )
                .await
                .map_err(|error| {
                    record_failure(MutationSecurityCatalog::OlsTablePolicies, error);
                })
            } else {
                Ok(Vec::new())
            };
            let schema_policies = run_catalog_query(
                cx,
                conn,
                CatalogQueryId::ReadOlsSchemaPolicies,
                &[
                    OracleBind::from(relation.owner.as_str()),
                    OracleBind::I64(2),
                ],
            )
            .await
            .map_err(|error| {
                record_failure(MutationSecurityCatalog::OlsSchemaPolicies, error);
            });
            if table_policies
                .as_ref()
                .is_ok_and(|policies| !policies.is_empty())
                || schema_policies
                    .as_ref()
                    .is_ok_and(|policies| !policies.is_empty())
            {
                observation.ols = RelationSecurityState::Protected;
                return Err(RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Ols,
                    observation,
                });
            }
            if ols.is_ok() && table_policies.is_ok() && schema_policies.is_ok() {
                observation.ols = RelationSecurityState::Absent;
            }
        }

        let ras_policies = run_catalog_query(
            cx,
            conn,
            if mutation {
                CatalogQueryId::MutationRasPolicies
            } else {
                CatalogQueryId::ReadRasPolicies
            },
            &[
                OracleBind::from(relation.owner.as_str()),
                OracleBind::from(relation.name.as_str()),
                OracleBind::I64(2),
            ],
        )
        .await;
        match ras_policies {
            Ok(ras_policies) if !ras_policies.is_empty() => {
                observation.ras = RelationSecurityState::Protected;
                return Err(RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Ras,
                    observation,
                });
            }
            Ok(_) => observation.ras = RelationSecurityState::Absent,
            Err(error) => {
                record_failure(MutationSecurityCatalog::RasPolicies, error);
            }
        }

        let redaction = redaction_installation_evidence(cx, conn)
            .await
            .map_err(|error| {
                record_failure(MutationSecurityCatalog::DatabaseOptions, error);
            });
        if matches!(redaction, Ok(false)) {
            observation.redaction = RelationSecurityState::NotInstalled;
        } else {
            let policies = run_catalog_query(
                cx,
                conn,
                CatalogQueryId::ReadRedactionPolicies,
                &[
                    OracleBind::from(relation.owner.as_str()),
                    OracleBind::from(relation.name.as_str()),
                    OracleBind::I64(2),
                ],
            )
            .await
            .map_err(|error| {
                record_failure(MutationSecurityCatalog::RedactionPolicies, error);
            });
            match policies {
                Ok(policies) if !policies.is_empty() => {
                    observation.redaction = RelationSecurityState::Protected;
                    return Err(RelationSecurityProofError::Protected {
                        feature: RelationSecurityFeature::Redaction,
                        observation,
                    });
                }
                Ok(_) if redaction.is_ok() => observation.redaction = RelationSecurityState::Absent,
                _ => {}
            }
        }
        observations.push(observation);
    }
    Ok(observations)
}

fn fga_flag(row: &OracleRow, name: &str) -> Option<bool> {
    match row.text(name)? {
        "YES" => Some(true),
        "NO" => Some(false),
        _ => None,
    }
}

fn parse_fga_policy(row: &OracleRow) -> Result<FgaPolicyEvidence, &'static str> {
    let object = (
        required_text(row, "OBJECT_SCHEMA").ok_or("fga_object_identity_unknown")?,
        required_text(row, "OBJECT_NAME").ok_or("fga_object_identity_unknown")?,
    );
    let policy_name = required_text(row, "POLICY_NAME").ok_or("fga_policy_identity_unknown")?;
    let enabled = fga_flag(row, "ENABLED").ok_or("fga_enabled_flag_unknown")?;
    let applies_to = FgaAppliesTo {
        select: fga_flag(row, "SEL").ok_or("fga_statement_flag_unknown")?,
        insert: fga_flag(row, "INS").ok_or("fga_statement_flag_unknown")?,
        update: fga_flag(row, "UPD").ok_or("fga_statement_flag_unknown")?,
        delete: fga_flag(row, "DEL").ok_or("fga_statement_flag_unknown")?,
    };
    if ["PF_SCHEMA", "PF_PACKAGE", "PF_FUNCTION", "POLICY_TEXT"]
        .iter()
        .any(|name| row.cell(name).is_none())
    {
        return Err("fga_catalog_columns_unknown");
    }
    let schema = optional_text(row, "PF_SCHEMA");
    let package = optional_text(row, "PF_PACKAGE");
    let function = optional_text(row, "PF_FUNCTION");
    let handler = match (schema, package, function) {
        (Some(schema), package, Some(function)) => Some((schema, package, function)),
        (None, None, None) => None,
        _ => return Err("fga_handler_identity_unknown"),
    };
    Ok(FgaPolicyEvidence {
        object,
        policy_name,
        enabled,
        applies_to,
        handler,
        audit_condition: optional_text(row, "POLICY_TEXT"),
    })
}

/// Whether a policy predicate is proven to call no code: NULL (Oracle's
/// unconditional policy) or exactly the constant `1=1`. FGA audit conditions
/// and the predicates VPD policy functions return share this rule.
#[must_use]
pub fn policy_predicate_proven_builtin(condition: Option<&str>) -> bool {
    // These exact constant forms contain no callable expression. All other
    // text stays unproven: an Oracle predicate can invoke a user function,
    // and a bare identifier may name a zero-argument function.
    condition.is_none_or(|text| matches!(text.trim(), "1=1" | "1 = 1"))
}

fn fga_policy_impossible_for_local_sys_object(object: &ResolvedObject) -> bool {
    object.owner == "SYS" && object.db_link.is_none() && object.identity.object_id != 0
}

/// Prove FGA policies cannot invoke user code for the exact resolved objects.
/// An unreadable catalog, malformed row, or a saturated batch is uncertainty.
pub async fn fga_closure(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    kind: FgaStatementKind,
) -> FgaClosure {
    // No base object can have an FGA policy. This is a complete structural
    // proof for relationless reads; requiring catalog visibility here would
    // refuse SELECT 1 without increasing safety.
    if relations.is_empty() {
        return FgaClosure::ProvenReadOnly;
    }
    if relations.len() > 256 {
        return FgaClosure::Unknown {
            reason: "fga_relation_cap_exceeded",
        };
    }
    if relations
        .iter()
        .any(|relation| relation.db_link.is_some() || relation.identity.object_id == 0)
    {
        return FgaClosure::Unknown {
            reason: "fga_relation_identity_unknown",
        };
    }
    // Oracle refuses FGA policies on SYS-owned objects. Only exact resolved,
    // local object identities qualify; a synonym targeting another owner is
    // checked under the target owner, and any unresolved identity refused above.
    let policy_eligible = relations
        .iter()
        .filter(|relation| !fga_policy_impossible_for_local_sys_object(relation))
        .collect::<Vec<_>>();
    if policy_eligible.is_empty() {
        return FgaClosure::ProvenReadOnly;
    }
    for chunk in policy_eligible.chunks(32) {
        let mut binds = Vec::with_capacity(64);
        for relation in chunk {
            binds.push(OracleBind::from(relation.owner.as_str()));
            binds.push(OracleBind::from(relation.name.as_str()));
        }
        while binds.len() < 64 {
            binds.push(OracleBind::from(""));
        }
        let rows =
            match run_catalog_query(cx, conn, CatalogQueryId::FgaPoliciesForRelations32, &binds)
                .await
            {
                Ok(rows) => rows,
                Err(error) => return fga_catalog_failure(&error),
            };
        if rows.len() >= 257 {
            return FgaClosure::Unknown {
                reason: "fga_evidence_truncated",
            };
        }
        for row in &rows {
            // Oracle cannot run a disabled policy or a policy for a different
            // statement class. Its handler metadata is immaterial in those
            // cases, including a partially populated legacy row.
            let Some(enabled) = fga_flag(row, "ENABLED") else {
                return FgaClosure::Unknown {
                    reason: "fga_enabled_flag_unknown",
                };
            };
            let column = match kind {
                FgaStatementKind::Select => "SEL",
                FgaStatementKind::Insert => "INS",
                FgaStatementKind::Update => "UPD",
                FgaStatementKind::Delete => "DEL",
            };
            let Some(applies) = fga_flag(row, column) else {
                return FgaClosure::Unknown {
                    reason: "fga_statement_flag_unknown",
                };
            };
            if !enabled || !applies {
                continue;
            }
            let policy = match parse_fga_policy(row) {
                Ok(policy) => policy,
                Err(reason) => return FgaClosure::Unknown { reason },
            };
            if !chunk.iter().any(|relation| {
                relation.owner == policy.object.0 && relation.name == policy.object.1
            }) {
                return FgaClosure::Unknown {
                    reason: "fga_object_identity_mismatch",
                };
            }
            debug_assert!(policy.enabled && policy.applies_to.includes(kind));
            if policy.handler.is_some() {
                return FgaClosure::Autonomous { policy };
            }
            if !policy_predicate_proven_builtin(policy.audit_condition.as_deref()) {
                return FgaClosure::Unknown {
                    reason: "fga_audit_condition_unknown",
                };
            }
        }
    }
    // A successful empty probe establishes catalog readability even when no
    // FGA policy is visible. ALL_AUDIT_POLICIES covers accessible objects only
    // when the principal can query the view; a failed probe never proves absence.
    if let Err(error) = run_catalog_query(cx, conn, CatalogQueryId::FgaCatalogProof, &[]).await {
        return fga_catalog_failure(&error);
    }
    FgaClosure::ProvenReadOnly
}

/// Why a lexical read plan failed before caller SQL could reach Oracle.
#[derive(Debug)]
pub enum ReadPlanProofError {
    /// A required dictionary read failed.
    Database(DbError),
    /// A base relation had no unique local catalog identity.
    MissingRelation(RawName),
    /// A value was neither a column nor a proven local projection.
    MissingColumn(RawName),
    /// A structural or effect dependency remains unproven.
    Unproven(&'static str),
    /// What looks like a built-in or a column calls a routine of this name.
    ShadowedBuiltin(String),
    /// An enabled FGA handler can execute autonomously on this read.
    FgaHandlerAutonomous,
    /// FGA catalog evidence did not establish absence of user code.
    FgaEvidenceUnknown,
}

/// The full local identity of a catalog relation, including its edition.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ReadObjectIdentity {
    owner: String,
    name: String,
    identity: ResolvedIdentity,
}

impl From<&ResolvedObject> for ReadObjectIdentity {
    fn from(object: &ResolvedObject) -> Self {
        Self {
            owner: object.owner.clone(),
            name: object.name.clone(),
            identity: object.identity.clone(),
        }
    }
}

/// A statement-purity oracle bound to the exact syntactic base-object set and
/// every catalog identity proved for each member of that set.
pub struct ReadPlanProof {
    /// Every resolved base relation, retained for consumers that need its identity.
    pub relations: Vec<ResolvedObject>,
    /// The FGA evidence this read was admitted on.
    pub fga_evidence: FgaEvidence,
    /// OLS/RAS/Redaction evidence for each exact base relation in this proof.
    pub relation_security: Vec<RelationSecurityObservation>,
    /// All exact view/dependency commitments observed during this statement.
    pub view_proofs: Vec<ViewProof>,
    by_source: HashMap<ObjectRef, Vec<ReadObjectIdentity>>,
    by_identity: HashMap<ReadObjectIdentity, Purity>,
    proved_value_columns: HashSet<RawName>,
}

impl SideEffectOracle for ReadPlanProof {
    fn proves_value_column(&self, name: &RawName) -> bool {
        self.proved_value_columns.contains(name)
    }

    fn statement_purity(&self, base_objects: &[ObjectRef]) -> Purity {
        let asked: HashSet<_> = base_objects.iter().collect();
        if asked.len() != self.by_source.len()
            || !asked
                .iter()
                .all(|source| self.by_source.contains_key(*source))
        {
            return Purity::Unknown;
        }
        if self
            .by_source
            .values()
            .flatten()
            .all(|identity| self.by_identity.get(identity) == Some(&Purity::ProvenReadOnly))
        {
            Purity::ProvenReadOnly
        } else {
            Purity::Unknown
        }
    }
}

fn source_object(name: &RawName) -> Option<ObjectRef> {
    let last = name.parts.last()?;
    let schema = (name.parts.len() > 1).then(|| name.parts[name.parts.len() - 2].text.clone());
    Some(ObjectRef::new(schema, last.text.clone()))
}

fn same_session(left: &ResolveCtx, right: &ResolveCtx) -> bool {
    left.connected_schema == right.connected_schema
        && left.current_schema == right.current_schema
        && left.edition == right.edition
        && left.enabled_roles == right.enabled_roles
        && left.generation == right.generation
}

fn same_part(left: &RawNamePart, right: &RawNamePart) -> bool {
    match (left.quoting, right.quoting) {
        (QuoteSemantics::Quoted, QuoteSemantics::Quoted) => left.text == right.text,
        (QuoteSemantics::Unquoted, QuoteSemantics::Unquoted) => {
            left.text.eq_ignore_ascii_case(&right.text)
        }
        _ => false,
    }
}

/// A qualified value must be resolved (or refused) in the nearest scope that
/// binds its qualifier. A failed local column proof is not permission to bind
/// the same spelling to an outer alias: in particular, Oracle forbids
/// `o.id` when `id` belongs to a local `JOIN ... USING (id)`.
fn local_scope_binds_value_qualifier(block: &QueryBlock, name: &RawName) -> bool {
    let [qualifier, ..] = name.parts.as_slice() else {
        return false;
    };
    if name.parts.len() < 2 {
        return false;
    }
    if block
        .statement_scope
        .aliases
        .iter()
        .any(|alias| parts_equal(alias, qualifier))
    {
        return true;
    }
    block.statement_scope.relations.iter().any(|relation| {
        relation
            .alias
            .as_ref()
            .is_some_and(|alias| parts_equal(alias, qualifier))
            || (relation.alias.is_none()
                && relation
                    .name
                    .parts
                    .last()
                    .is_some_and(|part| parts_equal(part, qualifier)))
            || (name.parts.len() >= 3
                && relation.name.parts.len() >= 2
                && parts_equal(&relation.name.parts[0], qualifier)
                && parts_equal(&relation.name.parts[1], &name.parts[1]))
    })
}

fn projected_from_local_source(
    plan: &SemanticReadPlan,
    block: &QueryBlock,
    name: &RawName,
) -> bool {
    let (qualifier, column) = match name.parts.as_slice() {
        [column] => (None, column),
        [qualifier, column] => (Some(qualifier), column),
        _ => return false,
    };
    let mut sources = Vec::new();
    let mut visited_ctes = HashSet::new();
    for cte in &block.cte_refs {
        if !visited_ctes.insert((cte.text.clone(), cte.quoting)) {
            continue;
        }
        let mut scope = Some(block.id);
        while let Some(id) = scope {
            if let Some((_, definition)) = plan.blocks[id.0]
                .cte_definitions
                .iter()
                .find(|(alias, _)| same_part(alias, cte))
            {
                let aliases = block
                    .cte_source_aliases
                    .iter()
                    .filter(|(source, _)| same_part(source, cte))
                    .map(|(_, alias)| alias)
                    .collect::<Vec<_>>();
                for alias in &aliases {
                    sources.push((*alias, *definition));
                }
                let references = block
                    .cte_refs
                    .iter()
                    .filter(|source| same_part(source, cte))
                    .count();
                if references > aliases.len() {
                    sources.push((cte, *definition));
                }
                break;
            }
            scope = plan.blocks[id.0].parent;
        }
    }
    sources.extend(block.derived_sources.iter().map(|(alias, id)| (alias, *id)));
    let matching = sources
        .into_iter()
        .filter(|(alias, id)| {
            qualifier.is_none_or(|part| same_part(part, alias))
                && plan.blocks[id.0]
                    .projected_columns
                    .iter()
                    .any(|part| same_part(part, column))
        })
        .count();
    matching == 1 && (qualifier.is_some() || block.statement_scope.relations.is_empty())
}

/// Resolve the exact base-relation identities needed by EXPLAIN hard-parse
/// effect analysis, without applying the ordinary read-purity decision.
///
/// Callers must still run the complete semantic read proof before executing
/// the submitted SQL. This split lets EXPLAIN report a precise callback or
/// policy refusal before a more general read-purity refusal obscures it.
pub async fn resolve_semantic_read_relations(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    plan: &SemanticReadPlan,
) -> Result<Vec<ResolvedObject>, ReadPlanProofError> {
    if plan.blocks.len() > 128 || plan.relations.len() > 256 {
        return Err(ReadPlanProofError::Unproven("relation_plan_cap_exceeded"));
    }
    if plan
        .blocks
        .iter()
        .any(|block| block.kind == QueryBlockKind::TableFunction)
    {
        return Err(ReadPlanProofError::Unproven(
            "table-function callee has no complete routine effect proof",
        ));
    }

    cache.invalidate(CatalogInvalidation::SemanticProofRefresh);
    let mut session: Option<ResolveCtx> = None;
    let mut contexts = Vec::with_capacity(plan.blocks.len());
    for block in &plan.blocks {
        let mut names = block.relations.clone();
        names.extend(
            block
                .values
                .iter()
                .filter(|name| {
                    !projected_from_local_source(plan, block, name)
                        && !block.correlated_outer_refs.contains(name)
                })
                .cloned(),
        );
        let mut context = None;
        for chunk in names.chunks(MAX_CATALOG_NAMES) {
            let loaded = cache
                .preload(cx, conn, chunk, block.statement_scope.clone())
                .await
                .map_err(ReadPlanProofError::Database)?;
            if session
                .as_ref()
                .is_some_and(|first| !same_session(first, &loaded))
                || context
                    .as_ref()
                    .is_some_and(|first| !same_session(first, &loaded))
            {
                return Err(ReadPlanProofError::Unproven(
                    "session context changed during proof",
                ));
            }
            session.get_or_insert_with(|| loaded.clone());
            context = Some(loaded);
        }
        if context.is_none() {
            let loaded = cache
                .preload(cx, conn, &[], block.statement_scope.clone())
                .await
                .map_err(ReadPlanProofError::Database)?;
            if session
                .as_ref()
                .is_some_and(|first| !same_session(first, &loaded))
            {
                return Err(ReadPlanProofError::Unproven(
                    "session context changed during proof",
                ));
            }
            session.get_or_insert_with(|| loaded.clone());
            context = Some(loaded);
        }
        contexts.push(context.expect("every block has a context"));
    }

    let mut relations = Vec::new();
    for (block, context) in plan.blocks.iter().zip(&contexts) {
        for name in &block.relations {
            let Resolution::Resolved(object) = cache.resolve(name, context) else {
                return Err(ReadPlanProofError::MissingRelation(name.clone()));
            };
            relations.push(*object);
        }
    }
    Ok(relations)
}

/// Resolve every lexical block in its own scope, then bind the recursive
/// classifier's base-object consult to the exact identities just proved.
pub async fn prove_semantic_read_plan(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    plan: &SemanticReadPlan,
    fga_policy: FgaEvidencePolicy,
    trusted_views: &[String],
    policy_functions: Option<&dyn PolicyFunctionProver>,
) -> Result<ReadPlanProof, ReadPlanProofError> {
    let state = Mutex::new(StatementViewProofState::default());
    prove_semantic_read_plan_inner(
        cx,
        conn,
        cache,
        plan,
        TrustedViewProofContext {
            fga_policy,
            trusted_views,
            policy_functions,
            view_depth: 0,
            view_path: &[],
            state: &state,
        },
    )
    .await
}

async fn prove_semantic_read_plan_inner(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    plan: &SemanticReadPlan,
    trusted_view_context: TrustedViewProofContext<'_>,
) -> Result<ReadPlanProof, ReadPlanProofError> {
    if plan.blocks.len() > 128 || plan.relations.len() > 256 {
        return Err(ReadPlanProofError::Unproven("relation_plan_cap_exceeded"));
    }
    if plan
        .blocks
        .iter()
        .any(|block| block.kind == QueryBlockKind::TableFunction)
    {
        return Err(ReadPlanProofError::Unproven(
            "table-function callee has no complete routine effect proof",
        ));
    }
    // Recursive source proof shares only this statement's generation. Clearing
    // it here would erase the outer view's resolved projection columns.
    if trusted_view_context.view_depth == 0 {
        cache.invalidate(CatalogInvalidation::SemanticProofRefresh);
    }
    let mut session: Option<ResolveCtx> = None;
    let mut contexts = Vec::with_capacity(plan.blocks.len());
    for block in &plan.blocks {
        let mut names = block.relations.clone();
        names.extend(
            block
                .values
                .iter()
                .filter(|name| {
                    !projected_from_local_source(plan, block, name)
                        && !block.correlated_outer_refs.contains(name)
                })
                .cloned(),
        );
        let mut context = None;
        for chunk in names.chunks(MAX_CATALOG_NAMES) {
            let loaded = cache
                .preload(cx, conn, chunk, block.statement_scope.clone())
                .await
                .map_err(ReadPlanProofError::Database)?;
            if session
                .as_ref()
                .is_some_and(|first| !same_session(first, &loaded))
                || context
                    .as_ref()
                    .is_some_and(|first| !same_session(first, &loaded))
            {
                return Err(ReadPlanProofError::Unproven(
                    "session context changed during proof",
                ));
            }
            session.get_or_insert_with(|| loaded.clone());
            context = Some(loaded);
        }
        if context.is_none() {
            let loaded = cache
                .preload(cx, conn, &[], block.statement_scope.clone())
                .await
                .map_err(ReadPlanProofError::Database)?;
            if session
                .as_ref()
                .is_some_and(|first| !same_session(first, &loaded))
            {
                return Err(ReadPlanProofError::Unproven(
                    "session context changed during proof",
                ));
            }
            session.get_or_insert_with(|| loaded.clone());
            context = Some(loaded);
        }
        contexts.push(context.expect("every block has a context"));
    }
    let mut relations = Vec::new();
    let mut by_source: HashMap<ObjectRef, Vec<ReadObjectIdentity>> = HashMap::new();
    for (block, context) in plan.blocks.iter().zip(&contexts) {
        for name in &block.relations {
            let Resolution::Resolved(object) = cache.resolve(name, context) else {
                return Err(ReadPlanProofError::MissingRelation(name.clone()));
            };
            let source =
                source_object(name).ok_or(ReadPlanProofError::Unproven("empty relation name"))?;
            by_source
                .entry(source)
                .or_default()
                .push(ReadObjectIdentity::from(object.as_ref()));
            relations.push(*object);
        }
    }
    {
        let mut state = trusted_view_context
            .state
            .lock()
            .map_err(|_| ReadPlanProofError::Unproven("view proof state poisoned"))?;
        for relation in &relations {
            if !state.charge(relation_view_identity_hash(relation)) {
                return Err(ReadPlanProofError::Unproven(
                    "statement_relation_closure_cap_exceeded",
                ));
            }
        }
    }
    let relation_security = observe_relation_security_for_read(cx, conn, &relations)
        .await
        .map_err(|error| ReadPlanProofError::Database(error.into()))?;
    let fga_evidence = match fga_closure(cx, conn, &relations, FgaStatementKind::Select).await {
        FgaClosure::ProvenReadOnly => FgaEvidence::Proven,
        FgaClosure::Autonomous { .. } => return Err(ReadPlanProofError::FgaHandlerAutonomous),
        FgaClosure::Unknown { .. } => return Err(ReadPlanProofError::FgaEvidenceUnknown),
        FgaClosure::Unavailable => match trusted_view_context.fga_policy {
            FgaEvidencePolicy::AdmitUnavailable => FgaEvidence::Unavailable,
            FgaEvidencePolicy::RequireProof => {
                return Err(ReadPlanProofError::FgaEvidenceUnknown);
            }
        },
    };
    let values = plan
        .blocks
        .iter()
        .flat_map(|block| block.values.iter().cloned())
        .collect::<Vec<_>>();
    let purity = resolved_relations_read_purity_with_trusted_views(
        cx,
        conn,
        &relations,
        &values,
        TrustedViewProofPolicy {
            cache,
            context: trusted_view_context,
        },
    )
    .await
    .map_err(ReadPlanProofError::Database)?;
    if !purity.permits_safe() {
        return Err(ReadPlanProofError::Unproven(
            "a relation can invoke an unproven view, policy, or virtual-column dependency",
        ));
    }
    let mut proved_value_columns = HashSet::new();
    for (block, context) in plan.blocks.iter().zip(&contexts) {
        for name in &block.values {
            if projected_from_local_source(plan, block, name) {
                continue;
            }
            let known_outer = block.correlated_outer_refs.contains(name);
            if !known_outer {
                let current = cache.resolve(name, context);
                if let Resolution::Resolved(object) = current {
                    if object.kind == CatalogObjectKind::Column {
                        proved_value_columns.insert(name.clone());
                        continue;
                    }
                    return Err(ReadPlanProofError::Unproven(
                        "a value identifier resolves to executable code rather than a column",
                    ));
                }
                if !matches!(current, Resolution::Unresolved) {
                    return Err(ReadPlanProofError::Unproven(
                        "ambiguous or remote value identifier",
                    ));
                }
            }
            if block.parent.is_some() && !local_scope_binds_value_qualifier(block, name) {
                let mut found = false;
                for id in plan.outer_scopes(block.id) {
                    let outer = &plan.blocks[id.0];
                    if projected_from_local_source(plan, outer, name) {
                        found = true;
                        break;
                    }
                    let outer_context = cache
                        .preload(
                            cx,
                            conn,
                            std::slice::from_ref(name),
                            outer.statement_scope.clone(),
                        )
                        .await
                        .map_err(ReadPlanProofError::Database)?;
                    if !same_session(&contexts[id.0], &outer_context) {
                        return Err(ReadPlanProofError::Unproven(
                            "session context changed during proof",
                        ));
                    }
                    if let Resolution::Resolved(object) = cache.resolve(name, &outer_context)
                        && object.kind == CatalogObjectKind::Column
                    {
                        proved_value_columns.insert(name.clone());
                        found = true;
                        break;
                    }
                }
                if found {
                    continue;
                }
            }
            return Err(ReadPlanProofError::MissingColumn(name.clone()));
        }
    }
    // The names in a view are those of its owner, see `trusted_view_calls_shadowed`.
    if trusted_view_context.view_depth == 0 {
        match find_unproven_routine(cx, conn, &plan.shadowed_calls)
            .await
            .map_err(ReadPlanProofError::Database)?
        {
            UnprovenNameLookup::NoRoutine => {}
            UnprovenNameLookup::Routine(name) => {
                return Err(ReadPlanProofError::ShadowedBuiltin(name.parts.join(".")));
            }
            UnprovenNameLookup::TooMany => {
                return Err(ReadPlanProofError::Unproven(
                    "the lookup of functions named like a built-in was truncated",
                ));
            }
        }
    }
    let by_identity = relations
        .iter()
        .map(|object| (ReadObjectIdentity::from(object), Purity::ProvenReadOnly))
        .collect();
    let view_proofs = {
        let mut state = trusted_view_context
            .state
            .lock()
            .map_err(|_| ReadPlanProofError::Unproven("view proof state poisoned"))?;
        for relation in &relations {
            if relation.kind == CatalogObjectKind::Table
                && !state.record(ViewProof {
                    identity: relation_view_identity(relation),
                    identity_hash: relation_view_identity_hash(relation),
                    source_hash: None,
                    dependency_hash: view_dependencies_hash(Vec::new()),
                    basis: ViewProofBasis::ProvenRelation,
                    children: Vec::new(),
                })
            {
                return Err(ReadPlanProofError::Unproven(
                    "statement_relation_closure_cap_exceeded",
                ));
            }
        }
        state.snapshot()
    };
    Ok(ReadPlanProof {
        relations,
        fga_evidence,
        relation_security,
        view_proofs,
        by_source,
        by_identity,
        proved_value_columns,
    })
}

impl OracleCatalogResolver {
    /// Resolve one local routine call against a live, exact session context.
    /// No matching or ambiguous overload yields no identity. The caller must
    /// still obtain an independent complete effect proof for this identity.
    pub async fn resolve_routine_call(
        cx: &Cx,
        conn: &dyn OracleConnection,
        candidate: &RoutineRef,
        arguments: &[RoutineArgument],
        context: &ResolveCtx,
    ) -> Result<Option<RoutineRef>, DbError> {
        if arguments.len() > 128
            || read_catalog_resolve_context(
                cx,
                conn,
                context.generation,
                context.statement_scope.clone(),
            )
            .await?
                != *context
        {
            return Ok(None);
        }
        let lookup = DictionaryLookup { cx, conn, context };
        let current = context.current_schema.as_str();
        let result = match (&candidate.schema, &candidate.package) {
            (Some(owner), Some(package)) => {
                lookup
                    .exact_routine(
                        owner.text.as_str(),
                        Some(package.text.as_str()),
                        candidate.member.text.as_str(),
                        false,
                        arguments,
                    )
                    .await?
            }
            (Some(owner), None) => {
                lookup
                    .exact_routine(
                        owner.text.as_str(),
                        None,
                        candidate.member.text.as_str(),
                        false,
                        arguments,
                    )
                    .await?
            }
            (None, Some(first)) => {
                let first = first.text.as_str();
                let (owner, package) = if lookup.names_a_schema(first).await? {
                    (first, None)
                } else {
                    (current, Some(first))
                };
                lookup
                    .exact_routine(
                        owner,
                        package,
                        candidate.member.text.as_str(),
                        package.is_some(),
                        arguments,
                    )
                    .await?
            }
            (None, None) => {
                lookup
                    .exact_routine(
                        current,
                        None,
                        candidate.member.text.as_str(),
                        true,
                        arguments,
                    )
                    .await?
            }
        };
        Ok(result)
    }

    /// Load bounded dictionary evidence for `names` using `conn`.
    ///
    /// The connection's session user, current schema, edition, and enabled
    /// roles must exactly match `context`. A mismatch produces an empty,
    /// fail-closed snapshot rather than attaching evidence from another
    /// session context. Dictionary query failures are returned to the caller;
    /// incomplete individual answers are stored as [`Resolution::Unresolved`].
    pub async fn load(
        cx: &Cx,
        conn: &dyn OracleConnection,
        names: &[RawName],
        context: &ResolveCtx,
    ) -> Result<Self, DbError> {
        Self::load_for_schema(cx, conn, names, context, &context.current_schema).await
    }

    /// Resolve static names relative to the exact owner of a candidate unit,
    /// validating the authenticated session context before lookup. The returned
    /// snapshot resolves only with a context whose current schema is the chosen
    /// source owner; it cannot be reused for an unqualified caller-session read.
    /// Public/private synonym traversal is the same canonical dictionary path.
    pub async fn load_for_schema(
        cx: &Cx,
        conn: &dyn OracleConnection,
        names: &[RawName],
        context: &ResolveCtx,
        resolution_schema: &str,
    ) -> Result<Self, DbError> {
        if resolution_schema.is_empty()
            || resolution_schema.len() > 128
            || resolution_schema.chars().any(char::is_control)
        {
            return Err(DbError::Query("invalid compile resolution schema".into()));
        }
        if names.len() > MAX_CATALOG_NAMES {
            return Err(DbError::Query(format!(
                "catalog resolver name cap exceeded: {} > {MAX_CATALOG_NAMES}",
                names.len()
            )));
        }

        let live = read_catalog_resolve_context(
            cx,
            conn,
            context.generation,
            context.statement_scope.clone(),
        )
        .await?;
        if live != *context {
            return Ok(Self {
                context: context.clone(),
                entries: HashMap::new(),
            });
        }

        let mut lookup_context = context.clone();
        lookup_context.current_schema = resolution_schema.to_owned();
        let lookup = DictionaryLookup {
            cx,
            conn,
            context: &lookup_context,
        };
        let mut entries = HashMap::with_capacity(names.len());
        for name in names {
            if entries.contains_key(name) {
                continue;
            }
            let resolution = lookup.resolve_name(name).await?;
            entries.insert(name.clone(), resolution);
        }
        Ok(Self {
            context: lookup_context,
            entries,
        })
    }

    /// Number of distinct syntactic names loaded into this snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether this resolver contains no dictionary answers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Negative compile evidence is narrower than `Unresolved`: only the
    /// compiling session user's own schema and a direct local name qualify.
    /// Any object/synonym row (even malformed or ambiguous) remains unknown.
    pub(crate) async fn prove_direct_local_absence(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        name: &RawName,
        context: &ResolveCtx,
    ) -> Result<Option<String>, DbError> {
        if context != &self.context
            || context.connected_schema != context.current_schema
            || name.role != SyntacticRole::FromFactor
            || name.db_link.is_some()
            || !matches!(self.entries.get(name), Some(Resolution::Unresolved))
        {
            return Ok(None);
        }
        let Some(parts) = normalize_parts(&name.parts) else {
            return Ok(None);
        };
        let object = match parts.as_slice() {
            [object] => object,
            [owner, object] if owner == &context.connected_schema => object,
            _ => return Ok(None),
        };
        if read_catalog_resolve_context(
            cx,
            conn,
            context.generation,
            context.statement_scope.clone(),
        )
        .await?
            != *context
        {
            return Ok(None);
        }
        for (query, owner) in [
            (CatalogQueryId::Objects, context.connected_schema.as_str()),
            (CatalogQueryId::Synonyms, context.connected_schema.as_str()),
            (CatalogQueryId::Synonyms, "PUBLIC"),
        ] {
            let rows = run_catalog_query(
                cx,
                conn,
                query,
                &[owner.into(), object.as_str().into(), 2_i64.into()],
            )
            .await?;
            if !rows.is_empty() {
                return Ok(None);
            }
        }
        Ok(Some(format!(
            "\"{}\".\"{}\"",
            context.connected_schema.replace('"', "\"\""),
            object.replace('"', "\"\"")
        )))
    }
}

/// What the catalog says about the names in DML that have no routine proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnprovenNameLookup {
    /// No name can be a routine of this session.
    NoRoutine,
    /// Oracle would call this name, unless it is a column.
    Routine(UnprovenName),
    /// There are more names than the bounded lookup covers.
    TooMany,
}

/// A VARCHAR2 bind holds this many bytes on every supported release.
const MAX_NAME_LIST_BYTES: usize = 4_000;
const MAX_NAME_LISTS: usize = 4;
const UNPROVEN_NAME_ROW_LIMIT: usize = 257;

/// The catalog entries that would make `name` a routine: owner (`None` is the
/// current schema or PUBLIC), name and object types.
fn routine_lookups(name: &UnprovenName) -> Vec<(Option<&str>, &str, &'static [&'static str])> {
    match name.parts.as_slice() {
        [] => Vec::new(),
        [routine] if name.form == UnprovenForm::Call => {
            let callable = &["FUNCTION", "FUNCTION WITH ARGUMENTS", "OPERATOR", "TYPE"];
            vec![(None, routine, callable)]
        }
        // Without parentheses a function with a mandatory parameter is an error.
        [routine] => vec![(None, routine, &["FUNCTION"])],
        [first, second, rest @ ..] => {
            let member: &[&str] = if rest.is_empty() {
                &["FUNCTION"]
            } else {
                &["FUNCTION", "PACKAGE"]
            };
            let mut lookups = vec![(Some(first.as_str()), second.as_str(), member)];
            if !name.is_relation_column {
                lookups.push((None, first, &["PACKAGE"]));
            }
            lookups
        }
    }
}

/// Find a name that Oracle would call as a routine. One query covers all names
/// of an ordinary statement; long lists take up to `MAX_NAME_LISTS`.
pub async fn find_unproven_routine(
    cx: &Cx,
    conn: &dyn OracleConnection,
    names: &[UnprovenName],
) -> Result<UnprovenNameLookup, DbError> {
    // The catalog has nothing to add, or is that of the other database.
    if let Some(certain) = names
        .iter()
        .find(|name| !matches!(name.form, UnprovenForm::Value | UnprovenForm::Call))
    {
        return Ok(UnprovenNameLookup::Routine(certain.clone()));
    }
    let wanted: BTreeSet<_> = names
        .iter()
        .flat_map(routine_lookups)
        .map(|(owner, name, _)| (owner, name))
        .collect();
    let mut lists: Vec<String> = Vec::new();
    for entry in wanted {
        let entry = serde_json::json!([entry.0, entry.1]).to_string();
        match lists.last_mut() {
            // The comma and the brackets around the list.
            Some(list) if list.len() + entry.len() + 3 <= MAX_NAME_LIST_BYTES => {
                list.push(',');
                list.push_str(&entry);
            }
            _ => lists.push(entry),
        }
    }
    if lists.len() > MAX_NAME_LISTS {
        return Ok(UnprovenNameLookup::TooMany);
    }
    for list in lists {
        let rows = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::UnprovenNameRoutines,
            &[
                format!("[{list}]").into(),
                (UNPROVEN_NAME_ROW_LIMIT as i64).into(),
            ],
        )
        .await?;
        let is_routine = |name: &&UnprovenName| {
            routine_lookups(name).iter().any(|(owner, object, types)| {
                rows.iter().any(|row| {
                    row.text("OWNER") == *owner
                        && row.text("NAME") == Some(object)
                        // The target of some synonyms is remote, a synonym or not visible.
                        && row.text("KIND").is_none_or(|kind| {
                            types.contains(&kind) || matches!(kind, "SYNONYM" | "REMOTE")
                        })
                })
            })
        };
        if let Some(name) = names.iter().find(is_routine) {
            return Ok(UnprovenNameLookup::Routine(name.clone()));
        }
        if rows.len() >= UNPROVEN_NAME_ROW_LIMIT {
            return Ok(UnprovenNameLookup::TooMany);
        }
    }
    Ok(UnprovenNameLookup::NoRoutine)
}

impl CatalogResolver for OracleCatalogResolver {
    fn resolve(&self, name: &RawName, context: &ResolveCtx) -> Resolution {
        if context != &self.context {
            return Resolution::Unresolved;
        }
        self.entries
            .get(name)
            .cloned()
            .unwrap_or(Resolution::Unresolved)
    }
}

/// Read the live session inputs needed to construct a truthful resolver
/// context. `generation` remains consumer-owned and `statement_scope` remains
/// parser-owned; every other field is obtained from the Oracle session.
pub async fn read_catalog_resolve_context(
    cx: &Cx,
    conn: &dyn OracleConnection,
    generation: oraclemcp_guard::CatalogGeneration,
    statement_scope: StatementScope,
) -> Result<ResolveCtx, DbError> {
    let session = read_session_security_context(cx, conn).await?;
    Ok(ResolveCtx {
        connected_schema: session.session_user,
        current_schema: session.current_schema,
        edition: session.edition_name,
        enabled_roles: session.enabled_roles.into_iter().collect(),
        statement_scope,
        generation,
    })
}

/// Read the live session security inputs that affect dictionary visibility and
/// VPD/RLS diagnosis.
pub async fn read_session_security_context(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<OracleSessionSecurityContext, DbError> {
    let rows = run_catalog_query(cx, conn, CatalogQueryId::SessionContext, &[]).await?;
    let [row] = rows.as_slice() else {
        return Err(DbError::Query(
            "catalog resolver session context query returned an incomplete answer".to_owned(),
        ));
    };
    let Some(connected_schema) = required_text(row, "SESSION_USER") else {
        return Err(DbError::Query(
            "catalog resolver session user was missing".to_owned(),
        ));
    };
    let Some(current_schema) = required_text(row, "CURRENT_SCHEMA") else {
        return Err(DbError::Query(
            "catalog resolver current schema was missing".to_owned(),
        ));
    };
    let Some(edition) = required_text(row, "EDITION_NAME") else {
        return Err(DbError::Query(
            "catalog resolver current edition was missing".to_owned(),
        ));
    };

    let role_rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::SessionRoles,
        &[OracleBind::from((MAX_SESSION_ROLES + 1) as i64)],
    )
    .await?;
    if role_rows.len() > MAX_SESSION_ROLES {
        return Err(DbError::Query(format!(
            "catalog resolver enabled-role cap exceeded: more than {MAX_SESSION_ROLES}"
        )));
    }
    let mut enabled_roles = Vec::new();
    for row in &role_rows {
        let Some(role) = required_text(row, "ROLE") else {
            return Err(DbError::Query(
                "catalog resolver enabled-role row was incomplete".to_owned(),
            ));
        };
        enabled_roles.push(role);
    }
    enabled_roles.sort();
    enabled_roles.dedup();
    Ok(OracleSessionSecurityContext {
        session_user: connected_schema,
        current_schema,
        edition_name: Some(edition),
        enabled_roles,
    })
}

enum PolicyObservationTarget<'a> {
    Schema(&'a str),
    Relations(&'a [ResolvedObject]),
    Probe,
}

fn unavailable_policy_probe(detail: String) -> OraclePolicyCatalogProbe {
    OraclePolicyCatalogProbe {
        visibility: OraclePolicyCatalogVisibility::Unavailable,
        visible_policy_rows_probe: None,
        detail,
    }
}

/// Read observer-only context and roles together. The primary's independent
/// authorization/name-resolution context keeps its existing query contract.
async fn read_policy_observation_session_context(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<OracleSessionSecurityContext, DbError> {
    let rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::PolicyObservationSessionContext,
        &[OracleBind::from((MAX_SESSION_ROLES + 1) as i64)],
    )
    .await?;
    policy_observation_context_from_rows(&rows)
}

fn policy_observation_context_from_rows(
    rows: &[OracleRow],
) -> Result<OracleSessionSecurityContext, DbError> {
    if rows.is_empty() || rows.len() > MAX_SESSION_ROLES {
        return Err(DbError::Query(
            "observation context returned no snapshot or exceeded the role cap".to_owned(),
        ));
    }
    let first = &rows[0];
    let context = |key| {
        required_text(first, key)
            .ok_or_else(|| DbError::Query(format!("observation context missing {key}")))
    };
    let session_user = context("SESSION_USER")?;
    let current_schema = context("CURRENT_SCHEMA")?;
    let edition_name = context("EDITION_NAME")?;
    let mut enabled_roles = Vec::new();
    for row in rows {
        if required_text(row, "SESSION_USER").as_ref() != Some(&session_user)
            || required_text(row, "CURRENT_SCHEMA").as_ref() != Some(&current_schema)
            || required_text(row, "EDITION_NAME").as_ref() != Some(&edition_name)
        {
            return Err(DbError::Query(
                "observation context changed within its snapshot".to_owned(),
            ));
        }
        if let Some(role) = required_text(row, "ROLE") {
            enabled_roles.push(role);
        } else if rows.len() != 1 || !matches!(row.cell("ROLE"), Some(cell) if cell.value.is_none())
        {
            return Err(DbError::Query(
                "observation enabled-role row was incomplete".to_owned(),
            ));
        }
    }
    enabled_roles.sort();
    enabled_roles.dedup();
    Ok(OracleSessionSecurityContext {
        session_user,
        current_schema,
        edition_name: Some(edition_name),
        enabled_roles,
    })
}

async fn query_policy_observation_snapshot(
    cx: &Cx,
    conn: &dyn OracleConnection,
    id: CatalogQueryId,
    binds: &[OracleBind],
) -> VpdRlsRelationInputs {
    let mut context_rows = Vec::new();
    let mut policies = Vec::new();
    let result = run_catalog_query(cx, conn, id, binds)
        .await
        .and_then(|rows| {
            if rows.len() > MAX_SESSION_ROLES + 1 + MAX_VPD_RLS_POLICY_ROWS + 1 {
                return Err(DbError::Query(
                    "policy observation snapshot exceeded its row cap".to_owned(),
                ));
            }
            for row in rows {
                match required_text(&row, "ROW_KIND").as_deref() {
                    Some("CONTEXT") => context_rows.push(row),
                    Some("POLICY") => {
                        let policy = vpd_rls_policy_from_row(&row).ok_or_else(|| {
                            DbError::Query("incomplete policy observation row".to_owned())
                        })?;
                        if policies.len() < MAX_VPD_RLS_POLICY_ROWS {
                            policies.push(policy);
                        }
                    }
                    _ => {
                        return Err(DbError::Query(
                            "unknown policy observation row kind".to_owned(),
                        ));
                    }
                }
            }
            policy_observation_context_from_rows(&context_rows)
        });
    match result {
        Ok(session) => VpdRlsRelationInputs {
            session: Some(session),
            policies,
            policy_error: None,
        },
        Err(error) => VpdRlsRelationInputs {
            session: None,
            policies,
            policy_error: Some(error.to_string()),
        },
    }
}

/// Acquisition has its own bounded source deadline. Retain the physical
/// session outside that future: dropping a socket does not stop Oracle's call.
/// A timeout must interrupt the abandoned call and permanently close its transport.
async fn isolated_policy_observation(
    cx: &Cx,
    primary: &dyn OracleConnection,
    target: PolicyObservationTarget<'_>,
    cached_probe: Option<OraclePolicyCatalogProbe>,
) -> OracleVpdRlsObservation {
    let fallback_scope = match target {
        PolicyObservationTarget::Schema(_) => "schema:unavailable",
        PolicyObservationTarget::Relations(_) => "relations",
        PolicyObservationTarget::Probe => "catalog",
    };
    let acquired = primary.open_policy_observation_session(cx).await;
    let isolated = match acquired {
        Ok(conn) => Some(conn),
        Err(error) => {
            let detail = format!(
                "isolated policy observation unavailable: {error}; policy absence is not proven"
            );
            return build_vpd_rls_observation(
                fallback_scope.to_owned(),
                None,
                unavailable_policy_probe(detail.clone()),
                Vec::new(),
                Some(detail),
            );
        }
    };
    let work = async {
        let conn = isolated.as_deref().expect("acquired observation session");
        let (scope, session, policies, policy_error) = match target {
            PolicyObservationTarget::Schema(schema) => {
                let inputs = query_policy_observation_snapshot(
                    cx,
                    conn,
                    CatalogQueryId::PolicyObservationBySchema,
                    &[
                        OracleBind::from(schema.to_ascii_uppercase()),
                        OracleBind::from((MAX_VPD_RLS_POLICY_ROWS + 1) as i64),
                        OracleBind::from((MAX_SESSION_ROLES + 1) as i64),
                    ],
                )
                .await;
                let schema = if schema.trim().is_empty() {
                    inputs
                        .session
                        .as_ref()
                        .map(|session| session.current_schema.as_str())
                        .unwrap_or("")
                } else {
                    schema
                };
                let scope = format!("schema:{}", schema.to_ascii_uppercase());
                (scope, inputs.session, inputs.policies, inputs.policy_error)
            }
            PolicyObservationTarget::Relations(relations) => {
                let inputs = collect_vpd_rls_relation_inputs_inner(cx, conn, relations).await;
                (
                    "relations".to_owned(),
                    inputs.session,
                    inputs.policies,
                    inputs.policy_error,
                )
            }
            PolicyObservationTarget::Probe => ("catalog".to_owned(), None, Vec::new(), None),
        };
        let probe = match cached_probe {
            Some(probe) => probe,
            None => query_policy_catalog_probe(cx, conn).await,
        };
        Ok::<_, DbError>(build_vpd_rls_observation(
            scope,
            session,
            probe,
            policies,
            policy_error,
        ))
    };
    let result = asupersync::time::timeout(cx.now(), RLS_VPD_VISIBILITY_PROBE_TIMEOUT, work).await;
    let mut cleanup_detail = String::new();
    if let Some(conn) = isolated.as_deref() {
        let cleanup = if result.is_err() {
            conn.cancel_and_close(cx).await
        } else {
            conn.close(cx).await
        };
        if let Err(error) = cleanup {
            cleanup_detail.push_str(&format!("; diagnostic session cleanup failed: {error}"));
        }
    }
    let mut detail = match result {
        Ok(Ok(mut observation)) => {
            observation.detail.push_str(&cleanup_detail);
            return observation;
        }
        Ok(Err(error)) => format!(
            "isolated policy observation unavailable: {error}; policy absence is not proven"
        ),
        Err(_) => format!(
            "isolated policy observation exceeded its {} ms deadline; policy absence is not proven; server cancellation is unconfirmed and the abandoned slot stays quarantined until reconnect",
            RLS_VPD_VISIBILITY_PROBE_TIMEOUT.as_millis()
        ),
    };
    detail.push_str(&cleanup_detail);
    build_vpd_rls_observation(
        fallback_scope.to_owned(),
        None,
        unavailable_policy_probe(detail.clone()),
        Vec::new(),
        Some(detail),
    )
}

/// Observe schema policies on a separate profile session. Its session context
/// is diagnostic-only and does not describe mutable state on the pinned wire.
pub async fn observe_vpd_rls_for_schema(
    cx: &Cx,
    conn: &dyn OracleConnection,
    schema: &str,
) -> OracleVpdRlsObservation {
    isolated_policy_observation(cx, conn, PolicyObservationTarget::Schema(schema), None).await
}

/// Observe policies for the exact read relations on a disposable session.
pub async fn observe_vpd_rls_for_relations(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> OracleVpdRlsObservation {
    isolated_policy_observation(
        cx,
        conn,
        PolicyObservationTarget::Relations(relations),
        None,
    )
    .await
}

/// Use caller-supplied diagnostic visibility without turning it into authority.
pub async fn observe_vpd_rls_for_relations_with_probe(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    probe: OraclePolicyCatalogProbe,
) -> OracleVpdRlsObservation {
    isolated_policy_observation(
        cx,
        conn,
        PolicyObservationTarget::Relations(relations),
        Some(probe),
    )
    .await
}

/// Cache visibility per generation, with a one-second retry TTL for failures.
/// Relation observations lease a separate session from the bounded source.
pub async fn observe_vpd_rls_for_relations_with_cached_bounded_probe(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
    cache: &OracleCatalogResolverCache,
) -> OracleVpdRlsObservation {
    let observation = isolated_policy_observation(
        cx,
        conn,
        PolicyObservationTarget::Relations(relations),
        cache.policy_catalog_probe(),
    )
    .await;
    cache.cache_policy_catalog_probe(observation.all_policies_probe.clone());
    observation
}

struct VpdRlsRelationInputs {
    session: Option<OracleSessionSecurityContext>,
    policies: Vec<OracleVpdRlsPolicy>,
    policy_error: Option<String>,
}

async fn collect_vpd_rls_relation_inputs_inner(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> VpdRlsRelationInputs {
    let mut session = None;
    let mut policies = Vec::new();
    let mut policy_error = None;
    let mut seen = BTreeSet::new();
    for relation in relations {
        if relation.db_link.is_some()
            || !seen.insert((relation.owner.clone(), relation.name.clone()))
        {
            continue;
        }
        let (mut rows, error) = if session.is_none() {
            let inputs = query_policy_observation_snapshot(
                cx,
                conn,
                CatalogQueryId::PolicyObservationByObject,
                &[
                    OracleBind::from(relation.owner.as_str()),
                    OracleBind::from(relation.name.as_str()),
                    OracleBind::from((MAX_VPD_RLS_POLICY_ROWS + 1) as i64),
                    OracleBind::from((MAX_SESSION_ROLES + 1) as i64),
                ],
            )
            .await;
            session = inputs.session;
            (inputs.policies, inputs.policy_error)
        } else {
            query_vpd_rls_policies(
                cx,
                conn,
                CatalogQueryId::VpdRlsPoliciesByObject,
                &[
                    OracleBind::from(relation.owner.as_str()),
                    OracleBind::from(relation.name.as_str()),
                    OracleBind::from((MAX_VPD_RLS_POLICY_ROWS + 1) as i64),
                ],
            )
            .await
        };
        policies.append(&mut rows);
        if error.is_some() {
            policy_error = error;
            break;
        }
        if policies.len() > MAX_VPD_RLS_POLICY_ROWS {
            policies.truncate(MAX_VPD_RLS_POLICY_ROWS);
            break;
        }
    }
    if session.is_none() && policy_error.is_none() {
        session = read_policy_observation_session_context(cx, conn).await.ok();
    }
    VpdRlsRelationInputs {
        session,
        policies,
        policy_error,
    }
}

/// Bound the non-authorizing catalog probe on an owned separate session.
pub async fn bounded_policy_catalog_probe(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> OraclePolicyCatalogProbe {
    isolated_policy_observation(cx, conn, PolicyObservationTarget::Probe, None)
        .await
        .all_policies_probe
}

struct DictionaryLookup<'a> {
    cx: &'a Cx,
    conn: &'a dyn OracleConnection,
    context: &'a ResolveCtx,
}

impl DictionaryLookup<'_> {
    /// Whether Oracle takes `name` in `name.routine(…)` for a schema. A package,
    /// a type or a synonym of the current schema comes first, whether or not it
    /// has that routine; a table or sequence does not count.
    async fn names_a_schema(&self, name: &str) -> Result<bool, DbError> {
        let current = self.context.current_schema.as_str();
        let facts = self.object_rows(current, name).await?;
        if facts.incomplete || !facts.objects.is_empty() {
            return Ok(!facts.incomplete
                && facts.objects.iter().all(|object| {
                    matches!(
                        object.kind,
                        CatalogObjectKind::Table
                            | CatalogObjectKind::View
                            | CatalogObjectKind::MaterializedView
                            | CatalogObjectKind::Sequence
                    )
                }));
        }
        for owner in [current, "PUBLIC"] {
            let binds = [owner.into(), name.into(), 2_i64.into()];
            // Any row counts, also an invalid synonym: Oracle compiles it on use.
            if !run_catalog_query(self.cx, self.conn, CatalogQueryId::Synonyms, &binds)
                .await?
                .is_empty()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn exact_routine(
        &self,
        owner: &str,
        package: Option<&str>,
        member: &str,
        allow_public: bool,
        arguments: &[RoutineArgument],
    ) -> Result<Option<RoutineRef>, DbError> {
        let object_name = package.unwrap_or(member);
        let walked = self
            .walk_synonyms(owner, object_name, allow_public, |kind| {
                if package.is_some() {
                    matches!(kind, CatalogObjectKind::Package)
                } else {
                    matches!(
                        kind,
                        CatalogObjectKind::Procedure | CatalogObjectKind::Function
                    )
                }
            })
            .await?;
        let WalkResult::Objects { objects, .. } = walked else {
            return Ok(None);
        };
        let [object] = objects.as_slice() else {
            return Ok(None);
        };
        let binds = if package.is_some() {
            vec![
                OracleBind::from(object.owner.as_str()),
                OracleBind::from(object.name.as_str()),
                OracleBind::from(member),
                OracleBind::from((MAX_CANDIDATES + 1) as i64),
            ]
        } else {
            vec![
                OracleBind::from(object.owner.as_str()),
                OracleBind::from(object.name.as_str()),
                OracleBind::from((MAX_CANDIDATES + 1) as i64),
            ]
        };
        let query = if package.is_some() {
            CatalogQueryId::MemberProcedures
        } else {
            CatalogQueryId::StandaloneProcedures
        };
        let rows = run_catalog_query(self.cx, self.conn, query, &binds).await?;
        if rows.is_empty() || rows.len() > MAX_CANDIDATES {
            return Ok(None);
        }
        let Some(facts) = self
            .argument_rows(
                &object.owner,
                package.map(|_| object.name.as_str()),
                if package.is_some() {
                    member
                } else {
                    &object.name
                },
            )
            .await?
        else {
            return Ok(None);
        };
        let mut matches = Vec::new();
        for row in &rows {
            let Some(id) = row
                .parse_i64("SUBPROGRAM_ID")
                .and_then(|id| u32::try_from(id).ok())
            else {
                return Ok(None);
            };
            let overload = optional_text(row, "OVERLOAD");
            let params: Vec<_> = facts
                .iter()
                .filter(|fact| fact.subprogram_id == id && fact.overload == overload)
                .collect();
            if routine_arguments_match(&params, arguments) {
                matches.push(id);
            }
        }
        if matches.len() != 1 {
            return Ok(None);
        }
        Ok(Some(RoutineRef {
            schema: Some(RoutineIdentifier::new(&object.owner, true)),
            package: package.map(|_| RoutineIdentifier::new(&object.name, true)),
            member: RoutineIdentifier::new(
                if package.is_some() {
                    member
                } else {
                    &object.name
                },
                true,
            ),
            overload: Some(matches[0]),
        }))
    }

    async fn resolve_name(&self, raw: &RawName) -> Result<Resolution, DbError> {
        if let Some(db_link) = &raw.db_link {
            return Ok(Resolution::Remote {
                db_link: db_link.clone(),
            });
        }
        let Some(parts) = normalize_parts(&raw.parts) else {
            return Ok(Resolution::Unresolved);
        };
        if parts.is_empty() {
            return Ok(Resolution::Unresolved);
        }

        match raw.role {
            SyntacticRole::FromFactor if !self.references_statement_scope(raw) => {
                self.resolve_from(raw, &parts).await
            }
            SyntacticRole::CallWithArgs if !self.references_statement_scope(raw) => {
                self.resolve_callable(raw, &parts, false).await
            }
            SyntacticRole::ValuePosition => self.resolve_value(raw, &parts).await,
            _ => Ok(Resolution::Unresolved),
        }
    }

    async fn resolve_value(&self, raw: &RawName, parts: &[String]) -> Result<Resolution, DbError> {
        let relations = &self.context.statement_scope.relations;
        if parts.len() >= 3 {
            let aliased = relations
                .iter()
                .filter(|relation| {
                    relation.alias.is_some() && relation_matches_qualifier(relation, &parts[0])
                })
                .collect::<Vec<_>>();
            if !aliased.is_empty() {
                return if let [relation] = aliased.as_slice() {
                    self.resolve_dotted_value_path(relation, raw, parts).await
                } else {
                    Ok(Resolution::Unresolved)
                };
            }
        }
        let (candidate_relations, column, relation_qualified) = match parts {
            [column] => (relations.iter().collect::<Vec<_>>(), column.as_str(), false),
            [qualifier, column] => {
                let matching = relations
                    .iter()
                    .filter(|relation| relation_matches_qualifier(relation, qualifier))
                    .collect::<Vec<_>>();
                let relation_qualified = !matching.is_empty();
                (matching, column.as_str(), relation_qualified)
            }
            [owner, relation_name, column] => {
                let mut matching = Vec::new();
                let explicit = RawName::new(raw.parts[..2].to_vec(), SyntacticRole::FromFactor);
                let Some(explicit_parts) = normalize_parts(&explicit.parts) else {
                    return Ok(Resolution::Unresolved);
                };
                let explicit_identity = match self.resolve_from(&explicit, &explicit_parts).await? {
                    Resolution::Resolved(object) => Some(*object),
                    _ => None,
                };
                for relation in relations {
                    if relation.alias.is_some() {
                        continue;
                    }
                    if relation.name.parts.len() == 2
                        && !relation_matches_owner_name(relation, owner, relation_name)
                    {
                        continue;
                    }
                    let Some(relation_parts) = normalize_parts(&relation.name.parts) else {
                        continue;
                    };
                    if let (Some(expected), Resolution::Resolved(actual)) = (
                        explicit_identity.as_ref(),
                        self.resolve_from(&relation.name, &relation_parts).await?,
                    ) && resolved_relation_identity_matches(expected, &actual)
                    {
                        matching.push(relation);
                    }
                }
                let relation_qualified = !matching.is_empty();
                (matching, column.as_str(), relation_qualified)
            }
            _ => (Vec::new(), "", false),
        };
        let qualified_merge = parts.len() > 1
            && self
                .context
                .statement_scope
                .merged_joins
                .iter()
                .any(|merge| {
                    merge.using_columns.is_some()
                        && merged_join_contains_column(merge, column)
                        && candidate_relations
                            .iter()
                            .any(|relation| **relation == merge.left || **relation == merge.right)
                });
        if qualified_merge {
            return Ok(Resolution::Unresolved);
        }
        let mut columns = Vec::new();
        for relation in &candidate_relations {
            if let Some(column) = self.resolve_relation_column(relation, column, raw).await? {
                columns.push(((*relation).clone(), column));
            }
        }
        for merge in self
            .context
            .statement_scope
            .merged_joins
            .iter()
            .filter(|merge| merged_join_contains_column(merge, column))
        {
            let left = columns
                .iter()
                .position(|(relation, _)| *relation == merge.left);
            let right = columns
                .iter()
                .position(|(relation, _)| *relation == merge.right);
            if parts.len() == 1
                && let (Some(left), Some(_right)) = (left, right)
                && columns.len() == 2
            {
                return Ok(Resolution::Resolved(Box::new(columns.remove(left).1)));
            }
            if merge.using_columns.is_some()
                && parts.len() == 1
                && (left.is_some() || right.is_some())
            {
                return Ok(Resolution::Unresolved);
            }
            if merge.using_columns.is_none() && parts.len() > 1 {
                let counterpart = if left.is_some() {
                    Some(&merge.right)
                } else if right.is_some() {
                    Some(&merge.left)
                } else {
                    None
                };
                if let Some(counterpart) = counterpart
                    && self
                        .resolve_relation_column(counterpart, column, raw)
                        .await?
                        .is_some()
                {
                    return Ok(Resolution::Unresolved);
                }
            }
        }
        match columns.len() {
            1 => return Ok(Resolution::Resolved(Box::new(columns.remove(0).1))),
            2.. => {
                return Ok(Resolution::Ambiguous {
                    candidates: columns
                        .into_iter()
                        .map(|(_, column)| column.identity)
                        .collect(),
                });
            }
            _ => {}
        }
        if relation_qualified {
            // A visible relation qualifier shadows a package/schema name. A
            // missing column is not permission to reinterpret `alias.member`
            // as a zero-argument routine.
            return Ok(Resolution::Unresolved);
        }
        if parts.len() == 1 && self.has_column_conflict(&parts[0]).await? {
            return Ok(Resolution::Unresolved);
        }
        self.resolve_callable(raw, parts, true).await
    }

    async fn resolve_dotted_value_path(
        &self,
        relation: &oraclemcp_guard::StatementRelation,
        raw: &RawName,
        parts: &[String],
    ) -> Result<Resolution, DbError> {
        let Some(column) = self
            .resolve_relation_column(relation, &parts[1], raw)
            .await?
        else {
            return Ok(Resolution::Unresolved);
        };
        let Some(container) = column.container.as_ref() else {
            return Ok(Resolution::Unresolved);
        };
        let type_rows = run_catalog_query(
            self.cx,
            self.conn,
            CatalogQueryId::ColumnPathType,
            &[
                OracleBind::from(column.owner.as_str()),
                OracleBind::from(container.name.as_str()),
                OracleBind::from(column.name.as_str()),
            ],
        )
        .await?;
        let [type_row] = type_rows.as_slice() else {
            return Ok(Resolution::Unresolved);
        };
        let Some(data_type) = required_text(type_row, "DATA_TYPE") else {
            return Ok(Resolution::Unresolved);
        };
        if data_type == "JSON" {
            return Ok(Resolution::Resolved(Box::new(column)));
        }
        if matches!(data_type.as_str(), "VARCHAR2" | "CLOB" | "BLOB") {
            let binds = [
                OracleBind::from(column.owner.as_str()),
                OracleBind::from(container.name.as_str()),
                OracleBind::from(column.name.as_str()),
            ];
            let json_rows =
                run_catalog_query(self.cx, self.conn, CatalogQueryId::JsonColumn, &binds).await?;
            if json_rows.len() != 1
                || json_rows[0].text("COLUMN_NAME") != Some(column.name.as_str())
            {
                return Ok(Resolution::Unresolved);
            }
            // ALL_JSON_COLUMNS retains a text column after its check is
            // disabled. Require a separate enabled, validated exact check.
            let constraints =
                run_catalog_query(self.cx, self.conn, CatalogQueryId::JsonConstraint, &binds)
                    .await?;
            return if constraints.len() < 65
                && constraints.iter().any(|row| {
                    row.text("SEARCH_CONDITION_VC")
                        .is_some_and(|condition| exact_is_json_check(condition, &column.name))
                }) {
                Ok(Resolution::Resolved(Box::new(column)))
            } else {
                Ok(Resolution::Unresolved)
            };
        }
        let Some(mut type_owner) = required_text(type_row, "DATA_TYPE_OWNER") else {
            return Ok(Resolution::Unresolved);
        };
        let mut type_name = data_type;
        for (index, attribute) in parts[2..].iter().enumerate() {
            let rows = run_catalog_query(
                self.cx,
                self.conn,
                CatalogQueryId::TypeAttribute,
                &[
                    OracleBind::from(type_owner.as_str()),
                    OracleBind::from(type_name.as_str()),
                    OracleBind::from(attribute.as_str()),
                ],
            )
            .await?;
            let [attr_row] = rows.as_slice() else {
                return Ok(Resolution::Unresolved);
            };
            if attr_row.text("ATTR_NAME") != Some(attribute.as_str())
                || optional_text(attr_row, "ATTR_TYPE_MOD").is_some()
            {
                // REF attributes and any unknown modifier may dereference or
                // invoke code; neither is a plain stored attribute chain.
                return Ok(Resolution::Unresolved);
            }
            if index + 1 < parts.len() - 2 {
                let Some(next_owner) = required_text(attr_row, "ATTR_TYPE_OWNER") else {
                    return Ok(Resolution::Unresolved);
                };
                let Some(next_type) = required_text(attr_row, "ATTR_TYPE_NAME") else {
                    return Ok(Resolution::Unresolved);
                };
                type_owner = next_owner;
                type_name = next_type;
            }
        }
        Ok(Resolution::Resolved(Box::new(column)))
    }

    async fn resolve_relation_column(
        &self,
        relation: &oraclemcp_guard::StatementRelation,
        column: &str,
        raw: &RawName,
    ) -> Result<Option<ResolvedObject>, DbError> {
        let Some(relation_parts) = normalize_parts(&relation.name.parts) else {
            return Ok(None);
        };
        let Resolution::Resolved(object) =
            self.resolve_from(&relation.name, &relation_parts).await?
        else {
            return Ok(None);
        };
        let rows = run_catalog_query(
            self.cx,
            self.conn,
            CatalogQueryId::RelationColumn,
            &[
                OracleBind::from(object.owner.as_str()),
                OracleBind::from(object.name.as_str()),
                OracleBind::from(column),
            ],
        )
        .await?;
        if rows.len() != 1 || rows[0].parse_i64("COLUMN_ID").is_none() {
            return Ok(None);
        }
        Ok(Some(ResolvedObject {
            owner: object.owner.clone(),
            name: column.to_owned(),
            kind: CatalogObjectKind::Column,
            container: Some(ResolvedContainer {
                name: object.name.clone(),
                kind: object.kind.clone(),
            }),
            member: None,
            overloads: Vec::new(),
            quote_exact: raw
                .parts
                .last()
                .is_some_and(|part| part.quoting == QuoteSemantics::Quoted),
            synonym_chain: object.synonym_chain.clone(),
            db_link: None,
            identity: object.identity.clone(),
        }))
    }

    fn references_statement_scope(&self, raw: &RawName) -> bool {
        let Some(first) = raw.parts.first() else {
            return false;
        };
        self.context
            .statement_scope
            .aliases
            .iter()
            .chain(self.context.statement_scope.common_table_expressions.iter())
            .any(|local| parts_equal(first, local))
    }

    async fn resolve_from(&self, raw: &RawName, parts: &[String]) -> Result<Resolution, DbError> {
        let (owner, name, allow_public) = match parts {
            [name] => (self.context.current_schema.as_str(), name.as_str(), true),
            [owner, name] => (owner.as_str(), name.as_str(), false),
            _ => return Ok(Resolution::Unresolved),
        };
        self.resolve_object(owner, name, raw, allow_public, ObjectPurpose::From)
            .await
    }

    async fn resolve_callable(
        &self,
        raw: &RawName,
        parts: &[String],
        zero_arg_only: bool,
    ) -> Result<Resolution, DbError> {
        match parts {
            [name] => {
                self.resolve_object(
                    &self.context.current_schema,
                    name,
                    raw,
                    true,
                    ObjectPurpose::Callable { zero_arg_only },
                )
                .await
            }
            [first, second] => {
                let standalone = self
                    .resolve_object(
                        first,
                        second,
                        raw,
                        false,
                        ObjectPurpose::Callable { zero_arg_only },
                    )
                    .await?;
                let member = self
                    .resolve_member(
                        &self.context.current_schema,
                        first,
                        second,
                        raw,
                        true,
                        zero_arg_only,
                    )
                    .await?;
                Ok(merge_alternatives(standalone, member))
            }
            [owner, container, member] => {
                self.resolve_member(owner, container, member, raw, false, zero_arg_only)
                    .await
            }
            _ => Ok(Resolution::Unresolved),
        }
    }

    async fn resolve_object(
        &self,
        owner: &str,
        name: &str,
        raw: &RawName,
        allow_public: bool,
        purpose: ObjectPurpose,
    ) -> Result<Resolution, DbError> {
        let walked = self
            .walk_synonyms(owner, name, allow_public, |kind| purpose.accepts(kind))
            .await?;
        let WalkResult::Objects {
            objects,
            synonym_chain,
        } = walked
        else {
            return Ok(walked.into_resolution());
        };
        self.finish_objects(objects, synonym_chain, raw, purpose)
            .await
    }

    async fn resolve_member(
        &self,
        owner: &str,
        container: &str,
        member: &str,
        raw: &RawName,
        allow_public: bool,
        zero_arg_only: bool,
    ) -> Result<Resolution, DbError> {
        let walked = self
            .walk_synonyms(owner, container, allow_public, |kind| {
                matches!(kind, CatalogObjectKind::Package | CatalogObjectKind::Type)
            })
            .await?;
        let WalkResult::Objects {
            objects,
            synonym_chain,
        } = walked
        else {
            return Ok(walked.into_resolution());
        };
        if objects.len() != 1 {
            return Ok(ambiguous_objects(&objects));
        }
        let object = &objects[0];
        let Some(arguments) = self
            .argument_rows(&object.owner, Some(&object.name), member)
            .await?
        else {
            return Ok(Resolution::Unresolved);
        };
        let Some(callable) = callable_overloads(&arguments, zero_arg_only) else {
            return Ok(Resolution::Unresolved);
        };
        if callable.overloads.is_empty() {
            return Ok(Resolution::Unresolved);
        }
        Ok(Resolution::Resolved(Box::new(ResolvedObject {
            owner: object.owner.clone(),
            name: member.to_owned(),
            kind: callable.kind,
            container: Some(ResolvedContainer {
                name: object.name.clone(),
                kind: object.kind.clone(),
            }),
            member: Some(member.to_owned()),
            overloads: callable.overloads,
            quote_exact: raw
                .parts
                .iter()
                .any(|part| part.quoting == QuoteSemantics::Quoted),
            synonym_chain,
            db_link: None,
            identity: object.identity.clone(),
        })))
    }

    async fn finish_objects(
        &self,
        objects: Vec<ObjectFact>,
        synonym_chain: Vec<SynonymHop>,
        raw: &RawName,
        purpose: ObjectPurpose,
    ) -> Result<Resolution, DbError> {
        if objects.len() != 1 {
            return Ok(ambiguous_objects(&objects));
        }
        let object = &objects[0];
        let overloads = if let ObjectPurpose::Callable { zero_arg_only } = purpose {
            let Some(arguments) = self
                .argument_rows(&object.owner, None, &object.name)
                .await?
            else {
                return Ok(Resolution::Unresolved);
            };
            let Some(callable) = callable_overloads(&arguments, zero_arg_only) else {
                return Ok(Resolution::Unresolved);
            };
            if callable.kind != object.kind || (zero_arg_only && callable.overloads.is_empty()) {
                return Ok(Resolution::Unresolved);
            }
            callable.overloads
        } else {
            Vec::new()
        };
        Ok(Resolution::Resolved(Box::new(ResolvedObject {
            owner: object.owner.clone(),
            name: object.name.clone(),
            kind: object.kind.clone(),
            container: None,
            member: None,
            overloads,
            quote_exact: raw
                .parts
                .iter()
                .any(|part| part.quoting == QuoteSemantics::Quoted),
            synonym_chain,
            db_link: None,
            identity: object.identity.clone(),
        })))
    }

    async fn walk_synonyms<F>(
        &self,
        owner: &str,
        name: &str,
        allow_public: bool,
        accepts: F,
    ) -> Result<WalkResult, DbError>
    where
        F: Fn(&CatalogObjectKind) -> bool,
    {
        let mut owner = owner.to_owned();
        let mut name = name.to_owned();
        let mut permit_public = allow_public;
        let mut chain = Vec::new();
        let mut visited = HashSet::new();

        loop {
            if !record_synonym_visit(&mut visited, &owner, &name, chain.len()) {
                return Ok(WalkResult::Unresolved);
            }
            let facts = self.object_rows(&owner, &name).await?;
            if facts.incomplete {
                return Ok(WalkResult::Unresolved);
            }
            if !facts.objects.is_empty() {
                let accepted: Vec<_> = facts
                    .objects
                    .into_iter()
                    .filter(|object| accepts(&object.kind))
                    .collect();
                if accepted.is_empty() {
                    return Ok(WalkResult::Unresolved);
                }
                return Ok(WalkResult::Objects {
                    objects: accepted,
                    synonym_chain: chain,
                });
            }

            let mut synonym = self.synonym_row(&owner, &name).await?;
            if synonym.is_none() && permit_public && owner != "PUBLIC" {
                synonym = self.synonym_row("PUBLIC", &name).await?;
            }
            permit_public = false;
            let Some(synonym) = synonym else {
                return Ok(WalkResult::Unresolved);
            };
            let Some(identity) = synonym.identity else {
                return Ok(WalkResult::Unresolved);
            };
            chain.push(SynonymHop {
                owner: synonym.owner,
                name: synonym.name,
                identity,
            });
            if let Some(db_link) = synonym.db_link {
                return Ok(WalkResult::Remote {
                    db_link: RawNamePart::quoted(db_link),
                });
            }
            owner = synonym.target_owner;
            name = synonym.target_name;
        }
    }

    async fn object_rows(&self, owner: &str, name: &str) -> Result<ObjectFacts, DbError> {
        let rows = run_catalog_query(
            self.cx,
            self.conn,
            CatalogQueryId::Objects,
            &[
                OracleBind::from(owner),
                OracleBind::from(name),
                OracleBind::from((MAX_CANDIDATES + 1) as i64),
            ],
        )
        .await?;
        if rows.len() > MAX_CANDIDATES {
            return Ok(ObjectFacts {
                objects: Vec::new(),
                incomplete: true,
            });
        }
        let mut objects = Vec::new();
        for row in &rows {
            let Some(object) = ObjectFact::from_row(row, self.context) else {
                return Ok(ObjectFacts {
                    objects: Vec::new(),
                    incomplete: true,
                });
            };
            if object.kind != CatalogObjectKind::Synonym {
                objects.push(object);
            }
        }
        Ok(ObjectFacts {
            objects,
            incomplete: false,
        })
    }

    async fn synonym_row(&self, owner: &str, name: &str) -> Result<Option<SynonymFact>, DbError> {
        let rows = run_catalog_query(
            self.cx,
            self.conn,
            CatalogQueryId::Synonyms,
            &[
                OracleBind::from(owner),
                OracleBind::from(name),
                OracleBind::from(2_i64),
            ],
        )
        .await?;
        if rows.len() != 1 {
            return Ok(None);
        }
        Ok(SynonymFact::from_row(&rows[0], self.context))
    }

    async fn argument_rows(
        &self,
        owner: &str,
        package: Option<&str>,
        name: &str,
    ) -> Result<Option<Vec<ArgumentFact>>, DbError> {
        let (id, binds) = if let Some(package) = package {
            (
                CatalogQueryId::MemberArguments,
                vec![
                    OracleBind::from(owner),
                    OracleBind::from(package),
                    OracleBind::from(name),
                    OracleBind::from((MAX_ARGUMENT_ROWS + 1) as i64),
                ],
            )
        } else {
            (
                CatalogQueryId::StandaloneArguments,
                vec![
                    OracleBind::from(owner),
                    OracleBind::from(name),
                    OracleBind::from((MAX_ARGUMENT_ROWS + 1) as i64),
                ],
            )
        };
        let rows = run_catalog_query(self.cx, self.conn, id, &binds).await?;
        if rows.len() > MAX_ARGUMENT_ROWS {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let Some(argument) = ArgumentFact::from_row(row) else {
                return Ok(None);
            };
            out.push(argument);
        }
        Ok(Some(out))
    }

    async fn has_column_conflict(&self, name: &str) -> Result<bool, DbError> {
        let rows = run_catalog_query(
            self.cx,
            self.conn,
            CatalogQueryId::ColumnConflict,
            &[
                OracleBind::from(name),
                OracleBind::from((MAX_CANDIDATES + 1) as i64),
            ],
        )
        .await?;
        Ok(!rows.is_empty())
    }
}

#[derive(Clone, Copy)]
enum ObjectPurpose {
    From,
    Callable { zero_arg_only: bool },
}

impl ObjectPurpose {
    fn accepts(self, kind: &CatalogObjectKind) -> bool {
        match self {
            Self::From => matches!(
                kind,
                CatalogObjectKind::Table
                    | CatalogObjectKind::View
                    | CatalogObjectKind::MaterializedView
            ),
            Self::Callable {
                zero_arg_only: true,
            } => matches!(kind, CatalogObjectKind::Function),
            Self::Callable {
                zero_arg_only: false,
            } => matches!(
                kind,
                CatalogObjectKind::Function | CatalogObjectKind::Procedure
            ),
        }
    }
}

struct ObjectFacts {
    objects: Vec<ObjectFact>,
    incomplete: bool,
}

#[derive(Clone)]
struct ObjectFact {
    owner: String,
    name: String,
    kind: CatalogObjectKind,
    identity: ResolvedIdentity,
}

impl ObjectFact {
    fn from_row(row: &OracleRow, context: &ResolveCtx) -> Option<Self> {
        let owner = required_text(row, "OWNER")?;
        let name = required_text(row, "OBJECT_NAME")?;
        let object_type = required_text(row, "OBJECT_TYPE")?;
        let object_id = u64::try_from(row.parse_i64("OBJECT_ID")?).ok()?;
        if row.text("STATUS")? != "VALID" {
            return None;
        }
        let edition = optional_text(row, "EDITION_NAME");
        if edition.is_some() && edition != context.edition {
            return None;
        }
        Some(Self {
            owner,
            name,
            kind: object_kind(&object_type),
            identity: ResolvedIdentity { object_id, edition },
        })
    }
}

struct SynonymFact {
    owner: String,
    name: String,
    target_owner: String,
    target_name: String,
    db_link: Option<String>,
    identity: Option<ResolvedIdentity>,
}

impl SynonymFact {
    fn from_row(row: &OracleRow, context: &ResolveCtx) -> Option<Self> {
        let status = row.text("STATUS")?;
        if status != "VALID" {
            return None;
        }
        let edition = optional_text(row, "EDITION_NAME");
        if edition.is_some() && edition != context.edition {
            return None;
        }
        Some(Self {
            owner: required_text(row, "OWNER")?,
            name: required_text(row, "SYNONYM_NAME")?,
            target_owner: required_text(row, "TABLE_OWNER")?,
            target_name: required_text(row, "TABLE_NAME")?,
            db_link: optional_text(row, "DB_LINK"),
            identity: Some(ResolvedIdentity {
                object_id: u64::try_from(row.parse_i64("OBJECT_ID")?).ok()?,
                edition,
            }),
        })
    }
}

#[derive(Clone)]
struct ArgumentFact {
    subprogram_id: u32,
    overload: Option<String>,
    position: u32,
    data_level: u32,
    in_out: String,
    defaulted: bool,
    argument_name: Option<String>,
    data_type: Option<String>,
}

impl ArgumentFact {
    fn from_row(row: &OracleRow) -> Option<Self> {
        Some(Self {
            subprogram_id: u32::try_from(row.parse_i64("SUBPROGRAM_ID")?).ok()?,
            overload: optional_text(row, "OVERLOAD"),
            position: u32::try_from(row.parse_i64("POSITION")?).ok()?,
            data_level: u32::try_from(row.parse_i64("DATA_LEVEL")?).ok()?,
            in_out: required_text(row, "IN_OUT")?,
            defaulted: row.text("DEFAULTED")? == "Y",
            argument_name: optional_text(row, "ARGUMENT_NAME"),
            data_type: optional_text(row, "DATA_TYPE"),
        })
    }
}

fn routine_arguments_match(params: &[&ArgumentFact], arguments: &[RoutineArgument]) -> bool {
    if params.iter().any(|p| p.data_level > 0) {
        return false;
    }
    let params: Vec<_> = params
        .iter()
        .copied()
        .filter(|p| p.data_level == 0 && p.position > 0)
        .collect();
    let mut positions = HashSet::new();
    if params.iter().any(|p| !positions.insert(p.position)) {
        return false;
    }
    let mut supplied = HashSet::new();
    let mut next_pos = 1_u32;
    for argument in arguments {
        let position = if let Some(name) = &argument.name {
            let Some(param) = params
                .iter()
                .find(|p| p.argument_name.as_deref() == Some(name.text.as_str()))
            else {
                return false;
            };
            param.position
        } else {
            let position = next_pos;
            next_pos += 1;
            position
        };
        let Some(param) = params.iter().find(|p| p.position == position) else {
            return false;
        };
        if !supplied.insert(position) || !argument_type_matches(param, &argument.value) {
            return false;
        }
    }
    params
        .iter()
        .all(|p| p.defaulted || supplied.contains(&p.position))
}

fn argument_type_matches(param: &ArgumentFact, value: &RoutineArgumentValue) -> bool {
    let Some(data_type) = param.data_type.as_deref() else {
        return false;
    };
    if !matches!(value, RoutineArgumentValue::Bind) && param.in_out != "IN" {
        return false;
    }
    match value {
        RoutineArgumentValue::Bind | RoutineArgumentValue::Null => true,
        RoutineArgumentValue::Number => matches!(
            data_type,
            "NUMBER"
                | "INTEGER"
                | "BINARY_INTEGER"
                | "PLS_INTEGER"
                | "BINARY_FLOAT"
                | "BINARY_DOUBLE"
                | "FLOAT"
        ),
        RoutineArgumentValue::Text => matches!(
            data_type,
            "VARCHAR2" | "VARCHAR" | "CHAR" | "NVARCHAR2" | "NCHAR" | "CLOB" | "NCLOB"
        ),
    }
}

enum WalkResult {
    Objects {
        objects: Vec<ObjectFact>,
        synonym_chain: Vec<SynonymHop>,
    },
    Remote {
        db_link: RawNamePart,
    },
    Unresolved,
}

impl WalkResult {
    fn into_resolution(self) -> Resolution {
        match self {
            Self::Remote { db_link } => Resolution::Remote { db_link },
            Self::Objects { objects, .. } => ambiguous_objects(&objects),
            Self::Unresolved => Resolution::Unresolved,
        }
    }
}

struct CallableFacts {
    kind: CatalogObjectKind,
    overloads: Vec<ResolvedOverload>,
}

fn callable_overloads(rows: &[ArgumentFact], zero_arg_only: bool) -> Option<CallableFacts> {
    if rows.is_empty() {
        return Some(CallableFacts {
            kind: CatalogObjectKind::Procedure,
            overloads: Vec::new(),
        });
    }
    let mut grouped: HashMap<(u32, Option<String>), (bool, bool)> = HashMap::new();
    for row in rows {
        let required_input =
            row.data_level == 0 && row.position > 0 && row.in_out.contains("IN") && !row.defaulted;
        let is_function = row.data_level == 0 && row.position == 0;
        grouped
            .entry((row.subprogram_id, row.overload.clone()))
            .and_modify(|(has_required, has_return)| {
                *has_required |= required_input;
                *has_return |= is_function;
            })
            .or_insert((required_input, is_function));
    }
    if grouped.len() > MAX_CANDIDATES {
        return None;
    }
    let has_function = grouped.values().any(|(_, has_return)| *has_return);
    let has_procedure = grouped.values().any(|(_, has_return)| !*has_return);
    if has_function && has_procedure {
        return None;
    }
    let mut out: Vec<_> = grouped
        .into_iter()
        .filter(|(_, (has_required, has_return))| !zero_arg_only || (!*has_required && *has_return))
        .map(|((subprogram_id, overload), _)| ResolvedOverload {
            subprogram_id,
            overload,
        })
        .collect();
    out.sort_by(|left, right| {
        left.subprogram_id
            .cmp(&right.subprogram_id)
            .then_with(|| left.overload.cmp(&right.overload))
    });
    Some(CallableFacts {
        kind: if has_function {
            CatalogObjectKind::Function
        } else {
            CatalogObjectKind::Procedure
        },
        overloads: out,
    })
}

fn merge_alternatives(left: Resolution, right: Resolution) -> Resolution {
    match (left, right) {
        (Resolution::Unresolved, resolution) | (resolution, Resolution::Unresolved) => resolution,
        (Resolution::Resolved(left), Resolution::Resolved(right)) => Resolution::Ambiguous {
            candidates: vec![left.identity.clone(), right.identity.clone()],
        },
        (Resolution::Ambiguous { candidates }, _) | (_, Resolution::Ambiguous { candidates }) => {
            Resolution::Ambiguous { candidates }
        }
        (Resolution::Remote { .. }, Resolution::Resolved(_))
        | (Resolution::Resolved(_), Resolution::Remote { .. })
        | (Resolution::Remote { .. }, Resolution::Remote { .. }) => Resolution::Unresolved,
    }
}

fn record_synonym_visit(
    visited: &mut HashSet<(String, String)>,
    owner: &str,
    name: &str,
    completed_hops: usize,
) -> bool {
    completed_hops < MAX_SYNONYM_HOPS && visited.insert((owner.to_owned(), name.to_owned()))
}

fn ambiguous_objects(objects: &[ObjectFact]) -> Resolution {
    if objects.is_empty() {
        Resolution::Unresolved
    } else if objects.len() == 1 {
        Resolution::Ambiguous {
            candidates: vec![objects[0].identity.clone()],
        }
    } else {
        Resolution::Ambiguous {
            candidates: objects
                .iter()
                .take(MAX_CANDIDATES)
                .map(|object| object.identity.clone())
                .collect(),
        }
    }
}

fn normalize_parts(parts: &[RawNamePart]) -> Option<Vec<String>> {
    parts
        .iter()
        .map(|part| {
            if part.text.is_empty()
                || part.text.len() > MAX_IDENTIFIER_BYTES
                || part.text.chars().any(char::is_control)
            {
                return None;
            }
            Some(match part.quoting {
                // Another spelling can be a column while Oracle calls a function.
                QuoteSemantics::Unquoted if !ascii_fold_is_exact(&part.text) => return None,
                QuoteSemantics::Unquoted => part.text.to_ascii_uppercase(),
                QuoteSemantics::Quoted => part.text.clone(),
            })
        })
        .collect()
}

fn parts_equal(left: &RawNamePart, right: &RawNamePart) -> bool {
    match (left.quoting, right.quoting) {
        (QuoteSemantics::Quoted, QuoteSemantics::Quoted) => left.text == right.text,
        (QuoteSemantics::Quoted, QuoteSemantics::Unquoted) => {
            left.text == right.text.to_ascii_uppercase()
        }
        (QuoteSemantics::Unquoted, QuoteSemantics::Quoted) => {
            left.text.to_ascii_uppercase() == right.text
        }
        (QuoteSemantics::Unquoted, QuoteSemantics::Unquoted) => {
            left.text.eq_ignore_ascii_case(&right.text)
        }
    }
}

fn relation_matches_qualifier(
    relation: &oraclemcp_guard::StatementRelation,
    qualifier: &str,
) -> bool {
    relation
        .alias
        .as_ref()
        .or_else(|| relation.name.parts.last())
        .is_some_and(|part| match part.quoting {
            QuoteSemantics::Unquoted => part.text.to_ascii_uppercase() == qualifier,
            QuoteSemantics::Quoted => part.text == qualifier,
        })
}

fn relation_matches_owner_name(
    relation: &oraclemcp_guard::StatementRelation,
    owner: &str,
    name: &str,
) -> bool {
    let Some(parts) = normalize_parts(&relation.name.parts) else {
        return false;
    };
    matches!(parts.as_slice(), [relation_owner, relation_name] if relation_owner == owner && relation_name == name)
}

fn merged_join_contains_column(
    merge: &oraclemcp_guard::resolver::MergedJoin,
    column: &str,
) -> bool {
    match &merge.using_columns {
        None => true,
        Some(parts) => parts.iter().any(|part| {
            normalize_parts(std::slice::from_ref(part)).is_some_and(|name| name[0] == column)
        }),
    }
}

fn resolved_relation_identity_matches(expected: &ResolvedObject, actual: &ResolvedObject) -> bool {
    expected.identity == actual.identity
        && expected.owner == actual.owner
        && expected.name == actual.name
        && expected.kind == actual.kind
}

fn object_kind(value: &str) -> CatalogObjectKind {
    match value {
        "TABLE" => CatalogObjectKind::Table,
        "VIEW" | "EDITIONING VIEW" => CatalogObjectKind::View,
        "MATERIALIZED VIEW" => CatalogObjectKind::MaterializedView,
        "SEQUENCE" => CatalogObjectKind::Sequence,
        "FUNCTION" => CatalogObjectKind::Function,
        "PROCEDURE" => CatalogObjectKind::Procedure,
        "PACKAGE" => CatalogObjectKind::Package,
        "TYPE" => CatalogObjectKind::Type,
        "SYNONYM" => CatalogObjectKind::Synonym,
        other => CatalogObjectKind::Other(other.to_owned()),
    }
}

fn required_text(row: &OracleRow, name: &str) -> Option<String> {
    let value = row.text(name)?;
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

fn optional_text(row: &OracleRow, name: &str) -> Option<String> {
    row.text(name)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn exact_is_json_check(condition: &str, column: &str) -> bool {
    if condition.len() >= 4000 || column.is_empty() {
        return false;
    }
    let compact = condition
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && *ch != '(' && *ch != ')')
        .collect::<String>();
    compact == format!("\"{column}\"ISJSON") || compact == format!("{column}ISJSON")
}

/// Prove the principal can read `ALL_POLICIES`.
///
/// The determinant is Ok-vs-error, never row count. `ALL_POLICIES` is a PUBLIC
/// data dictionary view listing every VPD policy on objects accessible to the
/// current user, so a *successful* read — including one that returns zero rows —
/// is positive proof of catalog visibility and, given the caller's empty
/// object-scoped policy probe, of the absence of any VPD policy. Genuine
/// blindness (the view is unreadable) surfaces as an Oracle error, which the
/// `?` propagates to a fail-closed refusal. Treating a successful empty read as
/// blindness (the pre-fix behavior) refused every read on any database with no
/// VPD policies; treating an error as absence would be a fail-open. This keeps
/// the error=refuse path exactly as fail-closed as before.
async fn prove_policy_catalog_readable(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<(), DbError> {
    run_catalog_query(cx, conn, CatalogQueryId::PolicyCatalogProof, &[]).await?;
    Ok(())
}

/// Prove the principal can read `ALL_TAB_COLS` for `relation`.
///
/// Same Ok-vs-error determinant as [`prove_policy_catalog_readable`]: a
/// successful read proves the column dictionary is visible, so the empty
/// `virtual_column = 'YES'` result above is trustworthy absence rather than
/// blindness; an unreadable view errors and fails closed via `?`.
async fn prove_target_column_catalog_readable(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relation: &ResolvedObject,
) -> Result<(), DbError> {
    run_catalog_query(
        cx,
        conn,
        CatalogQueryId::TargetColumnCatalogProof,
        &[
            OracleBind::from(relation.owner.as_str()),
            OracleBind::from(relation.name.as_str()),
        ],
    )
    .await?;
    Ok(())
}

async fn query_policy_catalog_probe(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> OraclePolicyCatalogProbe {
    match run_catalog_query(cx, conn, CatalogQueryId::AllPoliciesVisibility, &[]).await {
        Ok(rows) => {
            let visible = rows
                .first()
                .and_then(|row| row.parse_i64("VISIBLE_POLICY_ROWS"))
                .is_some_and(|count| count > 0);
            if visible {
                OraclePolicyCatalogProbe {
                    visibility: OraclePolicyCatalogVisibility::PolicyRowsVisible,
                    visible_policy_rows_probe: Some(true),
                    detail: "ALL_POLICIES returned at least one row visible to this principal"
                        .to_owned(),
                }
            } else {
                OraclePolicyCatalogProbe {
                    visibility: OraclePolicyCatalogVisibility::NoPolicyRowsVisible,
                    visible_policy_rows_probe: Some(false),
                    detail: "ALL_POLICIES returned zero visible rows; this may be a catalog-blind principal and is not proof that no policy exists".to_owned(),
                }
            }
        }
        Err(error) => OraclePolicyCatalogProbe {
            visibility: OraclePolicyCatalogVisibility::Unavailable,
            visible_policy_rows_probe: None,
            detail: format!("ALL_POLICIES visibility probe failed: {error}"),
        },
    }
}

async fn query_vpd_rls_policies(
    cx: &Cx,
    conn: &dyn OracleConnection,
    id: CatalogQueryId,
    binds: &[OracleBind],
) -> (Vec<OracleVpdRlsPolicy>, Option<String>) {
    match run_catalog_query(cx, conn, id, binds).await {
        Ok(rows) => (
            rows.iter()
                .take(MAX_VPD_RLS_POLICY_ROWS)
                .filter_map(vpd_rls_policy_from_row)
                .collect(),
            None,
        ),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

fn vpd_rls_policy_from_row(row: &OracleRow) -> Option<OracleVpdRlsPolicy> {
    let object_owner = required_text(row, "OBJECT_OWNER")?;
    let object_name = required_text(row, "OBJECT_NAME")?;
    let policy_name = required_text(row, "POLICY_NAME")?;
    Some(OracleVpdRlsPolicy {
        object_owner,
        object_name,
        policy_name,
        function_owner: optional_text(row, "PF_OWNER"),
        package_name: optional_text(row, "PACKAGE"),
        function_name: optional_text(row, "FUNCTION"),
        statement_types: policy_statement_types(row),
        enabled: is_yes(row.text("ENABLE")),
    })
}

fn policy_statement_types(row: &OracleRow) -> Vec<String> {
    [
        ("SEL", "select"),
        ("INS", "insert"),
        ("UPD", "update"),
        ("DEL", "delete"),
    ]
    .into_iter()
    .filter_map(|(column, label)| is_yes(row.text(column)).then_some(label.to_owned()))
    .collect()
}

fn is_yes(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.eq_ignore_ascii_case("YES") || value.eq_ignore_ascii_case("Y"))
}

fn build_vpd_rls_observation(
    scope: String,
    session: Option<OracleSessionSecurityContext>,
    all_policies_probe: OraclePolicyCatalogProbe,
    policies: Vec<OracleVpdRlsPolicy>,
    policy_error: Option<String>,
) -> OracleVpdRlsObservation {
    let (status, detail) = if let Some(error) = policy_error {
        (
            OracleVpdRlsObservationStatus::VisibilityUnavailable,
            format!("could not inspect VPD/RLS policies for {scope}: {error}"),
        )
    } else if !policies.is_empty() {
        (
            OracleVpdRlsObservationStatus::PoliciesObserved,
            format!(
                "{} visible VPD/RLS polic{} observed for {scope}",
                policies.len(),
                if policies.len() == 1 { "y" } else { "ies" }
            ),
        )
    } else {
        match all_policies_probe.visibility {
            OraclePolicyCatalogVisibility::PolicyRowsVisible => (
                OracleVpdRlsObservationStatus::NoVisibleMatchingPolicies,
                format!(
                    "ALL_POLICIES is readable, but no matching VPD/RLS policies were visible for {scope}; this is observed catalog evidence only"
                ),
            ),
            OraclePolicyCatalogVisibility::NoPolicyRowsVisible => (
                OracleVpdRlsObservationStatus::NoVisiblePolicyCatalogRows,
                format!(
                    "no ALL_POLICIES rows are visible to this principal while inspecting {scope}; a filtered read may still be silent"
                ),
            ),
            OraclePolicyCatalogVisibility::Unavailable => (
                OracleVpdRlsObservationStatus::VisibilityUnavailable,
                format!(
                    "ALL_POLICIES visibility is unavailable while inspecting {scope}; policy absence is not proven"
                ),
            ),
        }
    };
    OracleVpdRlsObservation {
        status,
        scope,
        session,
        all_policies_probe,
        policies,
        detail,
    }
}

fn cache_lock_error<T>(_error: std::sync::PoisonError<T>) -> DbError {
    DbError::Query("catalog resolver cache lock poisoned".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthAdapter, OracleBackend, OracleCell, OracleConnectOptions, OracleConnectionInfo,
        RustOracleConnection,
    };
    use asupersync::runtime::RuntimeBuilder;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;

    fn synthetic_object(owner: &str, name: &str) -> OracleRow {
        row(&[
            ("OWNER", Some(owner)),
            ("OBJECT_NAME", Some(name)),
            ("OBJECT_TYPE", Some("PROCEDURE")),
            ("OBJECT_ID", Some("91")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ])
    }

    fn synthetic_synonym(owner: &str, target_owner: &str) -> OracleRow {
        row(&[
            ("OWNER", Some(owner)),
            ("SYNONYM_NAME", Some("P")),
            ("TABLE_OWNER", Some(target_owner)),
            ("TABLE_NAME", Some("RUN")),
            ("DB_LINK", None),
            ("OBJECT_ID", Some("31")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ])
    }

    #[test]
    fn call_ambiguous_overload_is_unknown() {
        let args = [RoutineArgument {
            name: None,
            value: RoutineArgumentValue::Bind,
        }];
        let a = ArgumentFact {
            subprogram_id: 1,
            overload: Some("1".to_owned()),
            position: 1,
            data_level: 0,
            in_out: "IN".to_owned(),
            defaulted: false,
            argument_name: Some("VALUE".to_owned()),
            data_type: Some("NUMBER".to_owned()),
        };
        let b = ArgumentFact {
            subprogram_id: 2,
            overload: Some("2".to_owned()),
            data_type: Some("VARCHAR2".to_owned()),
            ..a.clone()
        };
        assert!(routine_arguments_match(&[&a], &args));
        assert!(routine_arguments_match(&[&b], &args));
        // Both candidates fit an untyped bind. The catalog path must return
        // None rather than arbitrarily selecting either subprogram.
        run_with_cx(|cx| async move {
            let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
            let conn = ScriptedRows::new([
                vec![synthetic_object("APP", "RUN")],
                vec![
                    row(&[("SUBPROGRAM_ID", Some("1")), ("OVERLOAD", Some("1"))]),
                    row(&[("SUBPROGRAM_ID", Some("2")), ("OVERLOAD", Some("2"))]),
                ],
                vec![
                    row(&[
                        ("SUBPROGRAM_ID", Some("1")),
                        ("OVERLOAD", Some("1")),
                        ("POSITION", Some("1")),
                        ("DATA_LEVEL", Some("0")),
                        ("IN_OUT", Some("IN")),
                        ("DEFAULTED", Some("N")),
                        ("ARGUMENT_NAME", Some("VALUE")),
                        ("DATA_TYPE", Some("NUMBER")),
                    ]),
                    row(&[
                        ("SUBPROGRAM_ID", Some("2")),
                        ("OVERLOAD", Some("2")),
                        ("POSITION", Some("1")),
                        ("DATA_LEVEL", Some("0")),
                        ("IN_OUT", Some("IN")),
                        ("DEFAULTED", Some("N")),
                        ("ARGUMENT_NAME", Some("VALUE")),
                        ("DATA_TYPE", Some("VARCHAR2")),
                    ]),
                ],
            ]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert_eq!(
                lookup
                    .exact_routine("APP", None, "RUN", false, &args)
                    .await
                    .unwrap(),
                None
            );
        });
    }

    #[test]
    fn named_notation_and_literal_type_select_only_one_overload() {
        let numeric = ArgumentFact {
            subprogram_id: 1,
            overload: Some("1".to_owned()),
            position: 1,
            data_level: 0,
            in_out: "IN".to_owned(),
            defaulted: false,
            argument_name: Some("VALUE".to_owned()),
            data_type: Some("NUMBER".to_owned()),
        };
        let textual = ArgumentFact {
            subprogram_id: 2,
            overload: Some("2".to_owned()),
            data_type: Some("VARCHAR2".to_owned()),
            ..numeric.clone()
        };
        let named = [RoutineArgument {
            name: Some(RoutineIdentifier::new("value", false)),
            value: RoutineArgumentValue::Text,
        }];
        assert!(!routine_arguments_match(&[&numeric], &named));
        assert!(routine_arguments_match(&[&textual], &named));
        let wrong_case = [RoutineArgument {
            name: Some(RoutineIdentifier::new("value", true)),
            value: RoutineArgumentValue::Text,
        }];
        assert!(!routine_arguments_match(&[&textual], &wrong_case));
        assert!(!routine_arguments_match(&[&textual, &textual], &named));
        let nested = ArgumentFact {
            data_level: 1,
            ..textual.clone()
        };
        assert!(!routine_arguments_match(&[&textual, &nested], &named));
    }

    #[test]
    fn unproven_names_match_only_the_catalog_entries_oracle_would_call() {
        run_with_cx(|cx| async move {
            let names = |sql: &str| oraclemcp_guard::classifier::dml_unproven_names(sql).unwrap();
            let entry = |owner: Option<&str>, name: &str, kind: &str| {
                row(&[("OWNER", owner), ("NAME", Some(name)), ("KIND", Some(kind))])
            };
            for (value, found, is_routine) in [
                ("fx", entry(None, "FX", "FUNCTION"), true),
                ("fx", entry(None, "FX", "SYNONYM"), true),
                ("fx", entry(None, "FX", "REMOTE"), true),
                // A package alone is no value, and another owner's function is not visible.
                ("fx", entry(None, "FX", "PACKAGE"), false),
                ("fx", entry(Some("APP"), "FX", "FUNCTION"), false),
                ("\"fx\"", entry(None, "FX", "FUNCTION"), false),
                ("\"fx\"", entry(None, "fx", "FUNCTION"), true),
                ("fx", entry(None, "FX", "TYPE"), false),
                ("fx", entry(None, "FX", "OPERATOR"), false),
                (
                    "substring('1', '1')",
                    entry(None, "SUBSTRING", "FUNCTION"),
                    true,
                ),
                (
                    "substring('1', '1')",
                    entry(None, "SUBSTRING", "TYPE"),
                    true,
                ),
                (
                    "substring('1', '1')",
                    entry(None, "SUBSTRING", "OPERATOR"),
                    true,
                ),
                (
                    "substring('1', '1')",
                    entry(None, "SUBSTRING", "SYNONYM"),
                    true,
                ),
                (
                    "substring('1', '1')",
                    entry(None, "SUBSTRING", "PACKAGE"),
                    false,
                ),
                ("app.fx", entry(Some("APP"), "FX", "FUNCTION"), true),
                ("app.fx", entry(None, "APP", "PACKAGE"), true),
                ("app.fx", entry(None, "APP", "REMOTE"), true),
                ("app.fx", entry(None, "APP", "FUNCTION"), false),
                ("app.fx", entry(Some("APP"), "FX", "PACKAGE"), false),
                ("app.pkg.fx", entry(Some("APP"), "PKG", "PACKAGE"), true),
                ("app.pkg.fx", entry(None, "APP", "PACKAGE"), true),
                ("app.pkg.fx", entry(None, "PKG", "PACKAGE"), false),
                // TA is the table of the statement, whatever its synonym points to.
                ("ta.fx", entry(None, "TA", "REMOTE"), false),
                ("ta.fx", entry(Some("TA"), "FX", "FUNCTION"), true),
            ] {
                let names = names(&format!("UPDATE ta SET id = {value} WHERE n = 1"));
                let conn = ScriptedRows::new([vec![found]]);
                let lookup = find_unproven_routine(&cx, &conn, &names).await.unwrap();
                assert_eq!(
                    matches!(lookup, UnprovenNameLookup::Routine(_)),
                    is_routine,
                    "{value}: {lookup:?}"
                );
                assert_eq!(conn.queries.lock().unwrap().len(), 1, "{value}");
            }
        });
    }

    #[test]
    fn a_function_with_a_mandatory_parameter_is_a_routine_only_with_parentheses() {
        run_with_cx(|cx| async move {
            for (value, kind, is_routine) in [
                ("left", "FUNCTION WITH ARGUMENTS", false),
                ("app.left", "FUNCTION WITH ARGUMENTS", false),
                ("left", "FUNCTION", true),
                ("substring('1', '1')", "FUNCTION WITH ARGUMENTS", true),
            ] {
                let sql = format!("UPDATE ta SET id = {value} WHERE 1 = 1");
                let names = oraclemcp_guard::classifier::dml_unproven_names(&sql).unwrap();
                let parts = &names[0].parts;
                let (owner, name) = match parts.as_slice() {
                    [owner, name] => (Some(owner.as_str()), name),
                    [name] => (None, name),
                    _ => panic!("{names:?}"),
                };
                let found = row(&[("OWNER", owner), ("NAME", Some(name)), ("KIND", Some(kind))]);
                let conn = ScriptedRows::new([vec![found]]);
                let lookup = find_unproven_routine(&cx, &conn, &names).await.unwrap();
                assert_eq!(
                    matches!(lookup, UnprovenNameLookup::Routine(_)),
                    is_routine,
                    "{value} {kind}: {lookup:?}"
                );
            }
        });
        // What the query answers is only seen on a database. It has to keep these
        // two parts: proof of a mandatory parameter, and a synonym without a target.
        let sql = CatalogQueryId::UnprovenNameRoutines.spec().sql;
        assert!(sql.contains("o.status = 'VALID' AND EXISTS (SELECT 1 FROM SYS.all_arguments a"));
        assert!(sql.contains("c.is_synonym = 1 AND NOT EXISTS (SELECT 1 FROM SYS.all_objects o"));
    }

    #[test]
    fn letters_that_oracle_folds_and_ascii_does_not_are_never_looked_up() {
        run_with_cx(|cx| async move {
            // `gä` is GÄ in Oracle, which can be a function next to a column "Gä".
            let context = issue32_context(None);
            for name in ["gä", "ƛ"] {
                let conn = ScriptedRows::new([]);
                let lookup = DictionaryLookup {
                    cx: &cx,
                    conn: &conn,
                    context: &context,
                };
                assert!(matches!(
                    lookup.resolve_name(&issue32_value(&[name])).await.unwrap(),
                    Resolution::Unresolved
                ));
                assert!(conn.queries.lock().unwrap().is_empty(), "{name}");
                assert!(normalize_parts(&[RawNamePart::quoted(name)]).is_some());
            }
            assert_eq!(
                normalize_parts(&[RawNamePart::unquoted("GÄß_a")]).unwrap(),
                ["GÄß_A"]
            );
        });
    }

    #[test]
    fn a_qualifier_is_a_schema_only_if_the_current_schema_has_nothing_to_call_there() {
        run_with_cx(|cx| async move {
            let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
            let object = |kind: &str| {
                row(&[
                    ("OWNER", Some("APP")),
                    ("OBJECT_NAME", Some("T")),
                    ("OBJECT_TYPE", Some(kind)),
                    ("OBJECT_ID", Some("91")),
                    ("STATUS", Some("VALID")),
                    ("EDITION_NAME", None),
                ])
            };
            let synonym = |owner: &str| vec![synthetic_synonym(owner, "OWNER")];
            for (rows, is_schema) in [
                (vec![vec![], vec![], vec![]], true),
                (vec![vec![object("TABLE")]], true),
                (vec![vec![object("VIEW")]], true),
                (vec![vec![object("SEQUENCE")]], true),
                (vec![vec![object("PACKAGE")]], false),
                (vec![vec![object("TYPE")]], false),
                (vec![vec![object("FUNCTION")]], false),
                (vec![vec![object("TABLE"), object("TYPE")]], false),
                (vec![vec![], synonym("APP")], false),
                (vec![vec![], vec![], synonym("PUBLIC")], false),
                // An unreadable row is no proof.
                (vec![vec![row(&[("OWNER", Some("APP"))])]], false),
            ] {
                let conn = ScriptedRows::new(rows.clone());
                let lookup = DictionaryLookup {
                    cx: &cx,
                    conn: &conn,
                    context: &context,
                };
                assert_eq!(
                    lookup.names_a_schema("T").await.unwrap(),
                    is_schema,
                    "{rows:?}"
                );
            }
        });
    }

    #[test]
    fn unproven_name_lookup_is_one_bounded_query_and_never_guesses() {
        run_with_cx(|cx| async move {
            let names = |sql: &str| oraclemcp_guard::classifier::dml_unproven_names(sql).unwrap();
            let conn = ScriptedRows::new([Vec::new()]);
            let plain = names("UPDATE ta t SET a = t.b, b = c WHERE id = 1");
            assert_eq!(
                find_unproven_routine(&cx, &conn, &plain).await.unwrap(),
                UnprovenNameLookup::NoRoutine
            );
            assert_eq!(
                conn.queries.lock().unwrap()[0].1,
                [
                    OracleBind::from(r#"[[null,"C"],[null,"ID"],[null,"T"],["T","B"]]"#),
                    OracleBind::I64(257)
                ]
            );

            // Nothing to ask, and nothing the local catalog could answer.
            let conn = ScriptedRows::new([]);
            let binds = names("INSERT INTO ta (a, b) VALUES (:1, SYSDATE)");
            assert_eq!(
                find_unproven_routine(&cx, &conn, &binds).await.unwrap(),
                UnprovenNameLookup::NoRoutine
            );
            let remote = names("UPDATE ta SET id = fx@lnk WHERE id = 1");
            assert!(matches!(
                find_unproven_routine(&cx, &conn, &remote).await.unwrap(),
                UnprovenNameLookup::Routine(name) if name.parts == ["FX"]
            ));
            let table_function = names("INSERT INTO ta SELECT * FROM pkg.fx()");
            assert!(matches!(
                find_unproven_routine(&cx, &conn, &table_function).await.unwrap(),
                UnprovenNameLookup::Routine(name) if name.parts == ["PKG", "FX"]
            ));
            assert!(conn.queries.lock().unwrap().is_empty());

            let wide = |columns: usize| {
                let columns: Vec<_> = (0..columns).map(|n| format!("s.column_{n:04}")).collect();
                names(&format!(
                    "INSERT INTO ta SELECT {} FROM tb s",
                    columns.join(",")
                ))
            };
            let conn = ScriptedRows::new((0..4).map(|_| Vec::new()));
            assert_eq!(
                find_unproven_routine(&cx, &conn, &wide(500)).await.unwrap(),
                UnprovenNameLookup::NoRoutine
            );
            for (_, binds) in conn.queries.lock().unwrap().iter() {
                assert!(matches!(&binds[0], OracleBind::String(list)
                    if list.len() <= 4000 && serde_json::from_str::<Vec<(Option<String>, String)>>(list).is_ok()));
            }
            let conn = ScriptedRows::new([]);
            assert_eq!(
                find_unproven_routine(&cx, &conn, &wide(2000))
                    .await
                    .unwrap(),
                UnprovenNameLookup::TooMany
            );
            assert!(conn.queries.lock().unwrap().is_empty());

            let conn = ScriptedRows::results([Err(DbError::Query("ORA-01031".into()))]);
            assert!(find_unproven_routine(&cx, &conn, &plain).await.is_err());
            let other = row(&[
                ("OWNER", None),
                ("NAME", Some("OTHER")),
                ("KIND", Some("PACKAGE")),
            ]);
            let conn = ScriptedRows::new([vec![other; 257]]);
            assert_eq!(
                find_unproven_routine(&cx, &conn, &plain).await.unwrap(),
                UnprovenNameLookup::TooMany
            );
        });
    }

    #[test]
    fn call_synonym_resolves_to_exact_target() {
        run_with_cx(|cx| async move {
            let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
            let conn = ScriptedRows::new([
                Vec::new(),
                vec![synthetic_synonym("APP", "OWNER")],
                vec![synthetic_object("OWNER", "RUN")],
                vec![row(&[("SUBPROGRAM_ID", Some("7")), ("OVERLOAD", None)])],
                Vec::new(),
            ]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            let exact = lookup
                .exact_routine("APP", None, "P", true, &[])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(exact.schema.unwrap().text, "OWNER");
            assert_eq!(exact.member.text, "RUN");
            assert_eq!(exact.overload, Some(7));
            assert_eq!(conn.queries.lock().unwrap().len(), 5);
        });
    }

    #[test]
    fn call_remote_synonym_refused() {
        run_with_cx(|cx| async move {
            let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
            let conn = ScriptedRows::new([
                Vec::new(),
                vec![row(&[
                    ("OWNER", Some("APP")),
                    ("SYNONYM_NAME", Some("P")),
                    ("TABLE_OWNER", Some("OWNER")),
                    ("TABLE_NAME", Some("RUN")),
                    ("DB_LINK", Some("REMOTE")),
                    ("OBJECT_ID", Some("31")),
                    ("STATUS", Some("VALID")),
                    ("EDITION_NAME", None),
                ])],
            ]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert_eq!(
                lookup
                    .exact_routine("APP", None, "P", true, &[])
                    .await
                    .unwrap(),
                None
            );
            assert_eq!(conn.queries.lock().unwrap().len(), 2);
        });
    }

    #[test]
    fn call_public_synonym_after_private() {
        run_with_cx(|cx| async move {
            let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
            let conn = ScriptedRows::new([
                Vec::new(),
                Vec::new(),
                vec![synthetic_synonym("PUBLIC", "OWNER")],
                vec![synthetic_object("OWNER", "RUN")],
                vec![row(&[("SUBPROGRAM_ID", Some("7")), ("OVERLOAD", None)])],
                Vec::new(),
            ]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            let exact = lookup
                .exact_routine("APP", None, "P", true, &[])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(exact.schema.unwrap().text, "OWNER");
            assert_eq!(exact.overload, Some(7));
            let queries = conn.queries.lock().unwrap();
            assert_eq!(queries[2].0, SYNONYMS_SQL);
            assert_eq!(queries.len(), 6);
        });
    }

    fn write_catalog_test_artifact(name: &str, cases: &[serde_json::Value]) {
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let dir = target.join("test-artifacts/read_executor");
        std::fs::create_dir_all(&dir).expect("create catalog test artifact dir");
        let mut jsonl = cases
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        jsonl.push('\n');
        std::fs::write(dir.join(format!("{name}.jsonl")), jsonl)
            .expect("write catalog test artifact");
    }

    fn run_with_cx<F, Fut, T>(body: F) -> T
    where
        F: FnOnce(Cx) -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
        runtime.block_on(async move {
            let cx = Cx::current().expect("runtime installs Cx");
            body(cx).await
        })
    }

    type ScriptedResponses = VecDeque<Result<Vec<OracleRow>, DbError>>;
    type RecordedQueries = Vec<(String, Vec<OracleBind>)>;

    #[derive(Clone)]
    struct ScriptedRows {
        responses: Arc<Mutex<ScriptedResponses>>,
        queries: Arc<Mutex<RecordedQueries>>,
        acquisition_delay: Duration,
        write_only_ras: bool,
    }

    impl ScriptedRows {
        fn new(responses: impl IntoIterator<Item = Vec<OracleRow>>) -> Self {
            Self::results(responses.into_iter().map(Ok))
        }

        fn results(responses: impl IntoIterator<Item = Result<Vec<OracleRow>, DbError>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into_iter().collect())),
                queries: Arc::new(Mutex::new(Vec::new())),
                acquisition_delay: Duration::ZERO,
                write_only_ras: false,
            }
        }
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for ScriptedRows {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn open_policy_observation_session(
            &self,
            cx: &Cx,
        ) -> Result<Box<dyn OracleConnection>, DbError> {
            if !self.acquisition_delay.is_zero() {
                asupersync::time::sleep(cx.now(), self.acquisition_delay).await;
            }
            Ok(Box::new(self.clone()))
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo::default())
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            sql: &str,
            binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.queries
                .lock()
                .expect("queries lock")
                .push((sql.to_owned(), binds.to_vec()));
            if self.write_only_ras {
                if sql == CatalogQueryId::ReadRasPolicies.spec().sql {
                    return Ok(Vec::new());
                }
                if sql == CatalogQueryId::MutationRasPolicies.spec().sql {
                    return Ok(vec![row(&[
                        ("POLICY_OWNER", Some("APP")),
                        ("POLICY", Some("WRITE_ONLY_RAS")),
                        ("SEL", Some("NO")),
                        ("INS", Some("YES")),
                        ("UPD", Some("YES")),
                        ("DEL", Some("YES")),
                        ("IDX", Some("NO")),
                        ("ROW_ACL", Some("NO")),
                        ("OWNER_BYPASS", Some("NO")),
                        ("STATUS", Some("ENABLED")),
                    ])]);
                }
            }
            self.responses
                .lock()
                .expect("responses lock")
                .pop_front()
                .unwrap_or_else(|| Err(DbError::Query("unexpected dictionary query".to_owned())))
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Err(DbError::Execute("unexpected execute".to_owned()))
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Err(DbError::Execute("unexpected commit".to_owned()))
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Err(DbError::Execute("unexpected rollback".to_owned()))
        }
    }

    #[derive(Default)]
    struct StalledPolicyProbe {
        isolated: bool,
        retired: Arc<std::sync::atomic::AtomicUsize>,
        cleanup: Arc<Mutex<Vec<&'static str>>>,
        cancel_fails: bool,
    }

    impl Drop for StalledPolicyProbe {
        fn drop(&mut self) {
            if self.isolated {
                self.retired
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for StalledPolicyProbe {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn open_policy_observation_session(
            &self,
            _cx: &Cx,
        ) -> Result<Box<dyn OracleConnection>, DbError> {
            Ok(Box::new(Self {
                isolated: true,
                retired: Arc::clone(&self.retired),
                cleanup: Arc::clone(&self.cleanup),
                cancel_fails: self.cancel_fails,
            }))
        }
        async fn cancel(&self, _cx: &Cx) -> Result<(), DbError> {
            assert!(self.isolated, "never cancel the pinned session");
            self.cleanup.lock().unwrap().push("cancel");
            if self.cancel_fails {
                Err(DbError::Query("cancel failed".to_owned()))
            } else {
                Ok(())
            }
        }
        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            assert!(self.isolated, "never close the pinned session");
            self.cleanup.lock().unwrap().push("close");
            Ok(())
        }
        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo::default())
        }
        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            assert!(
                self.isolated,
                "diagnostics must never query the pinned session"
            );
            std::future::pending().await
        }
        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Err(DbError::Execute("unexpected execute".to_owned()))
        }
        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Err(DbError::Execute("unexpected commit".to_owned()))
        }
        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Err(DbError::Execute("unexpected rollback".to_owned()))
        }
    }

    fn row(columns: &[(&str, Option<&str>)]) -> OracleRow {
        OracleRow {
            columns: columns
                .iter()
                .map(|(name, value)| {
                    (
                        (*name).to_owned(),
                        OracleCell::new("VARCHAR2", value.map(str::to_owned)),
                    )
                })
                .collect(),
        }
    }

    fn fga_row(
        enabled: &str,
        flags: [&str; 4],
        handler: Option<&str>,
        condition: Option<&str>,
    ) -> OracleRow {
        row(&[
            ("OBJECT_SCHEMA", Some("APP")),
            ("OBJECT_NAME", Some("ORDERS")),
            ("POLICY_NAME", Some("AUDIT_ORDERS")),
            ("POLICY_TEXT", condition),
            ("PF_SCHEMA", handler.map(|_| "APP")),
            ("PF_PACKAGE", None),
            ("PF_FUNCTION", handler),
            ("ENABLED", Some(enabled)),
            ("SEL", Some(flags[0])),
            ("INS", Some(flags[1])),
            ("UPD", Some(flags[2])),
            ("DEL", Some(flags[3])),
        ])
    }

    fn fga_test_connection(rows: Vec<OracleRow>) -> ScriptedRows {
        ScriptedRows::new([rows, Vec::new()])
    }

    #[test]
    fn fga_enabled_select_policy_with_handler_is_autonomous() {
        run_with_cx(|cx| async move {
            let conn = fga_test_connection(vec![fga_row(
                "YES",
                ["YES", "NO", "NO", "NO"],
                Some("AUDIT_HANDLER"),
                None,
            )]);
            let result = fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await;
            assert_eq!(result.purity(), Purity::ProvenSideEffecting);
            let FgaClosure::Autonomous { policy } = result else {
                panic!("enabled handler must refuse")
            };
            assert_eq!(policy.policy_name, "AUDIT_ORDERS");
            assert_eq!(
                policy.handler,
                Some(("APP".to_owned(), None, "AUDIT_HANDLER".to_owned()))
            );
            assert_eq!(conn.queries.lock().unwrap().len(), 1);
        });
    }

    #[test]
    fn fga_disabled_policy_does_not_refuse() {
        run_with_cx(|cx| async move {
            let conn = fga_test_connection(vec![fga_row(
                "NO",
                ["YES", "NO", "NO", "NO"],
                Some("AUDIT_HANDLER"),
                None,
            )]);
            assert_eq!(
                fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await,
                FgaClosure::ProvenReadOnly
            );
        });
    }

    #[test]
    fn fga_insert_only_policy_does_not_refuse_select() {
        run_with_cx(|cx| async move {
            let conn = fga_test_connection(vec![fga_row(
                "YES",
                ["NO", "YES", "NO", "NO"],
                Some("AUDIT_HANDLER"),
                None,
            )]);
            assert_eq!(
                fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await,
                FgaClosure::ProvenReadOnly
            );
        });
    }

    #[test]
    fn fga_policy_on_view_in_closure_refuses() {
        run_with_cx(|cx| async move {
            let conn = fga_test_connection(vec![fga_row(
                "YES",
                ["YES", "NO", "NO", "NO"],
                Some("AUDIT_HANDLER"),
                None,
            )]);
            let view = ResolvedObject {
                kind: CatalogObjectKind::View,
                ..table_object()
            };
            assert!(matches!(
                fga_closure(&cx, &conn, &[view], FgaStatementKind::Select).await,
                FgaClosure::Autonomous { .. }
            ));
        });
    }

    #[test]
    fn fga_ambiguous_handler_identity_is_unknown() {
        run_with_cx(|cx| async move {
            let mut ambiguous = fga_row(
                "YES",
                ["YES", "NO", "NO", "NO"],
                Some("AUDIT_HANDLER"),
                None,
            );
            let (_, function) = ambiguous
                .columns
                .iter_mut()
                .find(|(name, _)| name == "PF_FUNCTION")
                .expect("handler function column");
            *function = OracleCell::new("VARCHAR2", None);
            let conn = fga_test_connection(vec![ambiguous]);
            assert!(matches!(
                fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await,
                FgaClosure::Unknown { .. }
            ));
        });
    }

    #[test]
    fn fga_audit_condition_with_user_function_is_unknown() {
        run_with_cx(|cx| async move {
            let conn = fga_test_connection(vec![fga_row(
                "YES",
                ["YES", "NO", "NO", "NO"],
                None,
                Some("APP.CANARY_FN(id) = 1"),
            )]);
            assert_eq!(
                fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await,
                FgaClosure::Unknown {
                    reason: "fga_audit_condition_unknown"
                }
            );
        });
    }

    /// R36: Oracle's own "no such view" / "insufficient privileges" answer on
    /// either FGA catalog read means the principal cannot read the catalog.
    #[test]
    fn fga_catalog_invisible_is_unknown() {
        // R36 distinguishes unavailable evidence for profile policy, but it
        // must never become proven purity. Preserve the original named check
        // at the purity boundary as well as the Unavailable-variant check below.
        run_with_cx(|cx| async move {
            for code in ["ORA-00942", "ORA-01031"] {
                let conn = ScriptedRows::results([Err(DbError::Query(format!(
                    "{code}: catalog inaccessible"
                )))]);
                let evidence =
                    fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await;
                assert_eq!(evidence.purity(), Purity::Unknown, "{code}: {evidence:?}");
            }
        });
    }

    #[test]
    fn fga_catalog_invisible_is_unavailable() {
        run_with_cx(|cx| async move {
            for code in ["ORA-00942", "ORA-01031"] {
                for server_owned in [false, true] {
                    let message = format!("{code}: table or view does not exist");
                    let error = if server_owned {
                        DbError::ServerQuery(message.clone())
                    } else {
                        DbError::Query(message.clone())
                    };
                    let proof_fails = ScriptedRows::results([Ok(Vec::new()), Err(error.clone())]);
                    assert_eq!(
                        fga_closure(
                            &cx,
                            &proof_fails,
                            &[table_object()],
                            FgaStatementKind::Select
                        )
                        .await,
                        FgaClosure::Unavailable,
                        "{code} on the catalog proof, server_owned={server_owned}"
                    );
                    let policies_fail = ScriptedRows::results([Err(error)]);
                    assert_eq!(
                        fga_closure(
                            &cx,
                            &policies_fail,
                            &[table_object()],
                            FgaStatementKind::Select
                        )
                        .await,
                        FgaClosure::Unavailable,
                        "{code} on the policy rows, server_owned={server_owned}"
                    );
                }
            }
        });
    }

    /// Only the two privilege answers relax. Any other failure of either FGA
    /// catalog read is unknown evidence and refuses, whatever the profile says.
    #[test]
    fn fga_catalog_failures_other_than_privilege_stay_unknown() {
        run_with_cx(|cx| async move {
            for error in [
                DbError::Query("ORA-03113: end-of-file on communication channel".to_owned()),
                DbError::Query("adapter decode failure".to_owned()),
                DbError::Cancelled("request deadline".to_owned()),
                DbError::ConnectionLost("socket closed".to_owned()),
            ] {
                let policies_fail = ScriptedRows::results([Err(error)]);
                assert_eq!(
                    fga_closure(
                        &cx,
                        &policies_fail,
                        &[table_object()],
                        FgaStatementKind::Select
                    )
                    .await,
                    FgaClosure::Unknown {
                        reason: "fga_catalog_query_failed"
                    }
                );
            }
            let proof_fails = ScriptedRows::results([
                Ok(Vec::new()),
                Err(DbError::Cancelled("request deadline".to_owned())),
            ]);
            assert_eq!(
                fga_closure(
                    &cx,
                    &proof_fails,
                    &[table_object()],
                    FgaStatementKind::Select
                )
                .await,
                FgaClosure::Unknown {
                    reason: "fga_catalog_query_failed"
                }
            );
        });
    }

    #[test]
    fn fga_relationless_read_needs_no_catalog_probe() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([]);
            assert_eq!(
                fga_closure(&cx, &conn, &[], FgaStatementKind::Select).await,
                FgaClosure::ProvenReadOnly
            );
            assert!(conn.queries.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn fga_sys_owned_local_relation_needs_no_catalog_probe() {
        // LIVE FREE23 23.0.0.0.0: DBMS_FGA.ADD_POLICY on SYS.DUAL returned
        // ORA-46399 (FGA policy cannot be applied to a SYS-owned object);
        // DBA_AUDIT_POLICIES contained zero rows for the unique probe policy.
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([]);
            let dual = ResolvedObject {
                owner: "SYS".to_owned(),
                name: "DUAL".to_owned(),
                ..table_object()
            };
            for kind in [
                FgaStatementKind::Select,
                FgaStatementKind::Insert,
                FgaStatementKind::Update,
                FgaStatementKind::Delete,
            ] {
                assert_eq!(
                    fga_closure(&cx, &conn, std::slice::from_ref(&dual), kind).await,
                    FgaClosure::ProvenReadOnly
                );
            }
            assert!(conn.queries.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn fga_mixed_sys_and_non_sys_relations_still_probe_non_sys() {
        run_with_cx(|cx| async move {
            let dual = ResolvedObject {
                owner: "SYS".to_owned(),
                name: "DUAL".to_owned(),
                ..table_object()
            };
            let relations = [dual, table_object()];
            let conn = ScriptedRows::results([
                Ok(Vec::new()),
                Err(DbError::Query("ORA-00942".to_owned())),
            ]);
            assert_eq!(
                fga_closure(&cx, &conn, &relations, FgaStatementKind::Select).await,
                FgaClosure::Unavailable
            );
            let queries = conn.queries.lock().unwrap();
            assert_eq!(queries.len(), 2);
            assert_eq!(queries[0].1[0], OracleBind::from("APP"));
            assert_eq!(queries[0].1[1], OracleBind::from("ORDERS"));
            assert_eq!(queries[1].0, FGA_CATALOG_PROOF_SQL);
        });
    }

    #[test]
    fn fga_owner_spelled_like_sys_is_not_the_sys_owner_proof() {
        run_with_cx(|cx| async move {
            let quoted_other_owner = ResolvedObject {
                owner: "sys".to_owned(),
                ..table_object()
            };
            let conn = ScriptedRows::results([
                Ok(Vec::new()),
                Err(DbError::Query("ORA-00942".to_owned())),
            ]);
            assert_eq!(
                fga_closure(&cx, &conn, &[quoted_other_owner], FgaStatementKind::Select).await,
                FgaClosure::Unavailable
            );
            assert_eq!(
                conn.queries.lock().unwrap()[0].1[0],
                OracleBind::from("sys")
            );
        });
    }

    #[test]
    fn fga_sys_owner_without_exact_local_identity_stays_unknown() {
        run_with_cx(|cx| async move {
            for relation in [
                ResolvedObject {
                    owner: "SYS".to_owned(),
                    identity: ResolvedIdentity {
                        object_id: 0,
                        edition: None,
                    },
                    ..table_object()
                },
                ResolvedObject {
                    owner: "SYS".to_owned(),
                    db_link: Some("REMOTE".to_owned()),
                    ..table_object()
                },
            ] {
                let conn = ScriptedRows::new([]);
                assert_eq!(
                    fga_closure(&cx, &conn, &[relation], FgaStatementKind::Select).await,
                    FgaClosure::Unknown {
                        reason: "fga_relation_identity_unknown"
                    }
                );
                assert!(conn.queries.lock().unwrap().is_empty());
            }
        });
    }

    #[test]
    fn fga_truncated_evidence_is_unknown() {
        run_with_cx(|cx| async move {
            let row = fga_row("NO", ["YES", "NO", "NO", "NO"], None, None);
            let conn = fga_test_connection(vec![row; 257]);
            assert_eq!(
                fga_closure(&cx, &conn, &[table_object()], FgaStatementKind::Select).await,
                FgaClosure::Unknown {
                    reason: "fga_evidence_truncated"
                }
            );
        });
    }

    #[test]
    fn fga_statement_kind_keying_serves_dml_kinds() {
        run_with_cx(|cx| async move {
            for kind in [
                FgaStatementKind::Insert,
                FgaStatementKind::Update,
                FgaStatementKind::Delete,
            ] {
                let conn = fga_test_connection(vec![fga_row(
                    "YES",
                    ["NO", "YES", "YES", "YES"],
                    Some("AUDIT_HANDLER"),
                    None,
                )]);
                assert!(matches!(
                    fga_closure(&cx, &conn, &[table_object()], kind).await,
                    FgaClosure::Autonomous { .. }
                ));
            }
        });
    }

    fn relation_security_identity_row() -> OracleRow {
        row(&[
            ("DBID", Some("424242")),
            ("CONTAINER_NAME", Some("FREEPDB1")),
            ("EDITION_NAME", Some("ORA$BASE")),
        ])
    }

    fn relation_security_clear_prefix(ols_installed: bool) -> Vec<Vec<OracleRow>> {
        vec![
            vec![relation_security_identity_row()],
            vec![row(&[(
                "VALUE",
                Some(if ols_installed { "TRUE" } else { "FALSE" }),
            )])],
        ]
    }

    #[test]
    fn unprotected_view_has_current_relation_security_evidence() {
        run_with_cx(|cx| async move {
            let mut view = table_object();
            view.kind = CatalogObjectKind::View;
            let mut responses = relation_security_clear_prefix(false);
            responses.extend([Vec::new(), vec![row(&[("DATA_REDACTION", Some("FALSE"))])]]);
            let conn = ScriptedRows::new(responses);
            let evidence = observe_relation_security(&cx, &conn, &[view])
                .await
                .expect("readable empty RAS and redaction catalogs prove no view policy");
            assert_eq!(evidence[0].ols, RelationSecurityState::NotInstalled);
            assert_eq!(evidence[0].ras, RelationSecurityState::Absent);
            assert_eq!(evidence[0].redaction, RelationSecurityState::NotInstalled);
        });
    }

    #[test]
    fn ols_policy_on_relation_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(true);
            responses.extend([
                vec![row(&[("POLICY_NAME", Some("SYNTHETIC_OLS"))])],
                Vec::new(),
            ]);
            let conn = ScriptedRows::new(responses);
            let error = observe_relation_security(&cx, &conn, &[table_object()])
                .await
                .expect_err("enabled OLS table policy refuses");
            assert!(matches!(
                error,
                RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Ols,
                    observation: RelationSecurityObservation {
                        ols: RelationSecurityState::Protected,
                        ..
                    }
                }
            ));
        });
    }

    #[test]
    fn ols_schema_policy_on_relation_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(true);
            responses.extend([
                Vec::new(),
                vec![row(&[("POLICY_NAME", Some("SYNTHETIC_OLS_SCHEMA"))])],
            ]);
            let conn = ScriptedRows::new(responses);
            assert!(matches!(
                observe_relation_security(&cx, &conn, &[table_object()]).await,
                Err(RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Ols,
                    observation: RelationSecurityObservation {
                        ols: RelationSecurityState::Protected,
                        ..
                    }
                })
            ));
        });
    }

    #[test]
    fn mutation_security_observes_write_only_ras_while_read_probe_stays_statement_specific() {
        run_with_cx(|cx| async move {
            let connection = || {
                let mut responses = relation_security_clear_prefix(false);
                responses.push(vec![row(&[("DATA_REDACTION", Some("FALSE"))])]);
                let mut conn = ScriptedRows::new(responses);
                conn.write_only_ras = true;
                conn
            };
            let conn = connection();
            assert!(matches!(
                observe_relation_security(&cx, &conn, &[table_object()]).await,
                Err(RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Ras,
                    ..
                })
            ));
            let conn = connection();
            let evidence = observe_relation_security_for_read(&cx, &conn, &[table_object()])
                .await
                .unwrap();
            assert_eq!(evidence[0].ras, RelationSecurityState::Absent);
        });
    }

    #[test]
    fn ras_realm_on_relation_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false);
            responses.push(vec![row(&[("POLICY", Some("SYNTHETIC_RAS_REALM"))])]);
            let conn = ScriptedRows::new(responses);
            let error = observe_relation_security(&cx, &conn, &[table_object()])
                .await
                .expect_err("enabled RAS policy refuses");
            assert!(matches!(
                error,
                RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Ras,
                    observation: RelationSecurityObservation {
                        ras: RelationSecurityState::Protected,
                        ..
                    }
                }
            ));
        });
    }

    #[test]
    fn redaction_policy_on_relation_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false);
            responses.extend([
                Vec::new(),
                vec![row(&[("DATA_REDACTION", Some("TRUE"))])],
                vec![row(&[("POLICY_NAME", Some("SYNTHETIC_REDACTION"))])],
            ]);
            let conn = ScriptedRows::new(responses);
            let error = observe_relation_security(&cx, &conn, &[table_object()])
                .await
                .expect_err("enabled redaction policy refuses");
            match error {
                RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Redaction,
                    observation,
                } => {
                    assert_eq!(observation.redaction, RelationSecurityState::Protected);
                    assert_eq!(observation.key.dbid.as_deref(), Some("424242"));
                    assert_eq!(observation.key.container.as_deref(), Some("FREEPDB1"));
                    assert_eq!(observation.key.edition.as_deref(), Some("ORA$BASE"));
                    assert_eq!(observation.key.owner, "APP");
                    assert_eq!(observation.key.name, "ORDERS");
                    assert_eq!(observation.key.object_id, 42);
                }
                other => panic!("expected redaction refusal, got {other:?}"),
            }
            let queries = conn.queries.lock().expect("query log");
            assert!(
                !queries
                    .iter()
                    .any(|(sql, _)| sql.to_ascii_lowercase().contains("from sys.all_policies")),
                "an ALL_POLICIES-only proof cannot clear the redaction feature"
            );
            assert!(queries.iter().any(|(sql, binds)| {
                sql.to_ascii_lowercase()
                    .contains("from sys.redaction_policies")
                    && binds
                        == &[
                            OracleBind::from("APP"),
                            OracleBind::from("ORDERS"),
                            OracleBind::I64(2),
                        ]
            }));
            assert!(queries.iter().any(|(sql, binds)| {
                sql.contains("parameter = 'Data Redaction'")
                    && sql.to_ascii_lowercase().contains("as data_redaction")
                    && binds.is_empty()
            }));
        });
    }

    #[test]
    fn relation_security_refusal_envelope_preserves_typed_reason_and_strict_key() {
        run_with_cx(|_cx| async move {
            let observation = RelationSecurityObservation {
                key: RelationSecurityKey {
                    dbid: Some("424242".to_owned()),
                    container: Some("FREEPDB1".to_owned()),
                    edition: Some("ORA$BASE".to_owned()),
                    owner: "APP".to_owned(),
                    name: "ORDERS".to_owned(),
                    object_id: 42,
                    object_edition: None,
                },
                ols: RelationSecurityState::NotInstalled,
                ras: RelationSecurityState::Absent,
                redaction: RelationSecurityState::Protected,
            };
            let protected = DbError::from(RelationSecurityProofError::Protected {
                feature: RelationSecurityFeature::Redaction,
                observation: observation.clone(),
            })
            .into_envelope();
            assert_eq!(protected.error_class, ErrorClass::ForbiddenStatement);
            let reason = protected.structured_reason.expect("typed reason");
            assert_eq!(reason.category, ReasonCategory::ProtectedByRedaction);
            assert_eq!(
                reason.offending_construct.as_deref(),
                Some("protected_by_redaction")
            );
            let key = &reason.relation_security_observation.expect("observation")["key"];
            assert_eq!(key["dbid"], "424242");
            assert_eq!(key["container"], "FREEPDB1");
            assert_eq!(key["edition"], "ORA$BASE");
            assert_eq!(key["owner"], "APP");
            assert_eq!(key["name"], "ORDERS");
            assert_eq!(key["object_id"], 42);

            let unknown = DbError::from(RelationSecurityProofError::VisibilityUnknown {
                feature: RelationSecurityFeature::Ras,
                observation,
            })
            .into_envelope();
            assert_eq!(unknown.error_class, ErrorClass::ForbiddenStatement);
            let reason = unknown.structured_reason.expect("typed unknown reason");
            assert_eq!(
                reason.category,
                ReasonCategory::SecurityFeatureVisibilityUnknown
            );
            assert_eq!(
                reason.offending_construct.as_deref(),
                Some("security_feature_visibility_unknown")
            );
            assert_eq!(
                reason.relation_security_observation.expect("observation")["key"]["object_id"],
                42
            );
        });
    }

    #[test]
    fn nested_subquery_relation_with_redaction_refused() {
        run_with_cx(|cx| async move {
            let sql = "SELECT p.ID FROM APP.PARENT p WHERE EXISTS \
                (SELECT 1 FROM APP.REDACTED_ONLY r WHERE r.ID = p.ID)";
            let plan = oraclemcp_guard::semantic_read_plan_checked(sql)
                .expect("nested read has a semantic plan");
            assert!(
                plan.blocks.iter().any(|block| {
                    block.relations.iter().any(|name| {
                        name.parts
                            .last()
                            .is_some_and(|part| part.text.eq_ignore_ascii_case("REDACTED_ONLY"))
                    })
                }),
                "nested block must contribute its own relation proof"
            );

            let nested = ResolvedObject {
                name: "REDACTED_ONLY".to_owned(),
                identity: ResolvedIdentity {
                    object_id: 43,
                    edition: None,
                },
                ..table_object()
            };
            let mut responses = vec![vec![relation_security_identity_row()]];
            for policy in [None, Some("SYNTHETIC_REDACTION")] {
                responses.push(vec![row(&[("VALUE", Some("FALSE"))])]);
                responses.push(Vec::new());
                responses.push(vec![row(&[(
                    "DATA_REDACTION",
                    Some(if policy.is_some() { "TRUE" } else { "FALSE" }),
                )])]);
                if let Some(name) = policy {
                    responses.push(vec![row(&[("POLICY_NAME", Some(name))])]);
                }
            }
            let conn = ScriptedRows::new(responses);
            let outcome = observe_relation_security(&cx, &conn, &[table_object(), nested]).await;
            assert!(
                matches!(
                    &outcome,
                    Err(RelationSecurityProofError::Protected {
                        feature: RelationSecurityFeature::Redaction,
                        observation: RelationSecurityObservation {
                            key: RelationSecurityKey { object_id: 43, .. },
                            redaction: RelationSecurityState::Protected,
                            ..
                        }
                    })
                ),
                "got {outcome:?}"
            );
        });
    }

    #[test]
    fn security_view_unreadable_is_unknown_refused_when_strict() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false)
                .into_iter()
                .map(Ok)
                .collect::<Vec<_>>();
            responses.push(Err(DbError::Query(
                "ORA-00942: table or view does not exist".to_owned(),
            )));
            let conn = ScriptedRows::results(responses);
            match observe_relation_security(&cx, &conn, &[table_object()]).await {
                Err(RelationSecurityProofError::VisibilityUnknown {
                    feature: RelationSecurityFeature::Ras,
                    observation,
                }) => {
                    assert_eq!(observation.ras, RelationSecurityState::Unavailable);
                    assert_eq!(observation.key.dbid.as_deref(), Some("424242"));
                    assert_eq!(observation.key.container.as_deref(), Some("FREEPDB1"));
                    assert_eq!(observation.key.edition.as_deref(), Some("ORA$BASE"));
                    assert_eq!(observation.key.object_id, 42);
                }
                other => panic!("expected unknown RAS evidence, got {other:?}"),
            }
        });
    }

    #[test]
    fn security_view_unreadable_is_unknown_available_to_default_read_policy() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false)
                .into_iter()
                .map(Ok)
                .collect::<Vec<_>>();
            responses.push(Err(DbError::ServerQuery(
                "ORA-00942: table or view does not exist".to_owned(),
            )));
            responses.push(Ok(vec![row(&[("DATA_REDACTION", Some("FALSE"))])]));
            let conn = ScriptedRows::results(responses);
            let observations = observe_relation_security_for_read(&cx, &conn, &[table_object()])
                .await
                .expect("default read policy retains unknown evidence as an observation");
            assert_eq!(observations.len(), 1);
            assert_eq!(observations[0].ras, RelationSecurityState::Unavailable);
            assert_eq!(observations[0].key.owner, "APP");
            assert_eq!(observations[0].key.name, "ORDERS");
            assert_eq!(observations[0].key.object_id, 42);
        });
    }

    #[test]
    fn protected_relation_refuses_even_when_another_relation_is_unknown() {
        run_with_cx(|cx| async move {
            let mut responses = vec![Ok(vec![relation_security_identity_row()])];
            responses.extend([
                Ok(vec![row(&[("VALUE", Some("FALSE"))])]),
                Err(DbError::ServerQuery("ORA-01031: denied".to_owned())),
                Ok(vec![row(&[("DATA_REDACTION", Some("FALSE"))])]),
                Ok(vec![row(&[("VALUE", Some("FALSE"))])]),
                Ok(Vec::new()),
                Ok(vec![row(&[("DATA_REDACTION", Some("TRUE"))])]),
                Ok(vec![row(&[("POLICY_NAME", Some("SYNTHETIC"))])]),
            ]);
            let nested = ResolvedObject {
                name: "REDACTED_INNER".to_owned(),
                identity: ResolvedIdentity {
                    object_id: 43,
                    edition: None,
                },
                ..table_object()
            };
            let conn = ScriptedRows::results(responses);
            assert!(matches!(
                observe_relation_security_for_read(&cx, &conn, &[table_object(), nested]).await,
                Err(RelationSecurityProofError::Protected {
                    feature: RelationSecurityFeature::Redaction,
                    observation: RelationSecurityObservation {
                        key: RelationSecurityKey { object_id: 43, .. },
                        redaction: RelationSecurityState::Protected,
                        ..
                    }
                })
            ));
        });
    }

    #[test]
    fn redaction_option_unreadable_is_unknown_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false)
                .into_iter()
                .map(Ok)
                .collect::<Vec<_>>();
            responses.push(Ok(Vec::new()));
            responses.push(Err(DbError::ServerQuery(
                "ORA-01031: insufficient privileges".to_owned(),
            )));
            responses.push(Ok(Vec::new()));
            let conn = ScriptedRows::results(responses);
            match observe_relation_security(&cx, &conn, &[table_object()]).await {
                Err(RelationSecurityProofError::VisibilityUnknown {
                    feature: RelationSecurityFeature::Redaction,
                    observation,
                }) => {
                    assert_eq!(observation.redaction, RelationSecurityState::Unavailable);
                    assert_eq!(observation.key.object_id, 42);
                }
                other => panic!("expected unknown redaction option evidence, got {other:?}"),
            }
            let queries = conn.queries.lock().expect("query log");
            assert!(queries.iter().any(|(sql, _)| {
                sql == CatalogQueryId::RedactionInstallationEvidence.spec().sql
            }));
            assert!(queries.iter().any(|(sql, _)| {
                sql.to_ascii_lowercase()
                    .contains("from sys.redaction_policies")
            }));
        });
    }

    #[test]
    fn redaction_view_unreadable_is_unknown_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false)
                .into_iter()
                .map(Ok)
                .collect::<Vec<_>>();
            responses.push(Ok(Vec::new()));
            responses.push(Ok(vec![row(&[("DATA_REDACTION", Some("TRUE"))])]));
            responses.push(Err(DbError::ServerQuery(
                "ORA-01031: insufficient privileges".to_owned(),
            )));
            let conn = ScriptedRows::results(responses);
            match observe_relation_security(&cx, &conn, &[table_object()]).await {
                Err(RelationSecurityProofError::VisibilityUnknown {
                    feature: RelationSecurityFeature::Redaction,
                    observation,
                }) => {
                    assert_eq!(observation.redaction, RelationSecurityState::Unavailable);
                    assert_eq!(observation.key.object_id, 42);
                }
                other => panic!("expected unknown redaction policy evidence, got {other:?}"),
            }
        });
    }

    #[test]
    fn security_identity_unreadable_refuses_with_partial_strict_key() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::results(vec![Err(DbError::Query(
                "ORA-01031: identity unavailable".to_owned(),
            ))]);
            match observe_relation_security(&cx, &conn, &[table_object()]).await {
                Err(RelationSecurityProofError::VisibilityUnknown {
                    feature: RelationSecurityFeature::Ols,
                    observation,
                }) => {
                    assert_eq!(observation.key.dbid, None);
                    assert_eq!(observation.key.container, None);
                    assert_eq!(observation.key.edition, None);
                    assert_eq!(observation.key.owner, "APP");
                    assert_eq!(observation.key.name, "ORDERS");
                    assert_eq!(observation.key.object_id, 42);
                    assert_eq!(observation.ols, RelationSecurityState::Unavailable);
                    assert_eq!(observation.ras, RelationSecurityState::Unavailable);
                    assert_eq!(observation.redaction, RelationSecurityState::Unavailable);
                }
                other => panic!("expected unknown identity, got {other:?}"),
            }
        });
    }

    #[test]
    fn ols_option_unreadable_is_unknown_refused() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::results([
                Ok(vec![relation_security_identity_row()]),
                Err(DbError::ServerQuery(
                    "ORA-01031: insufficient privileges".to_owned(),
                )),
            ]);
            match observe_relation_security(&cx, &conn, &[table_object()]).await {
                Err(RelationSecurityProofError::VisibilityUnknown {
                    feature: RelationSecurityFeature::Ols,
                    observation,
                }) => {
                    assert_eq!(observation.ols, RelationSecurityState::Unavailable);
                    assert_eq!(observation.key.dbid.as_deref(), Some("424242"));
                    assert_eq!(observation.key.container.as_deref(), Some("FREEPDB1"));
                    assert_eq!(observation.key.edition.as_deref(), Some("ORA$BASE"));
                    assert_eq!(observation.key.object_id, 42);
                }
                other => panic!("expected unknown OLS option evidence, got {other:?}"),
            }
        });
    }

    #[test]
    fn feature_not_installed_evidence_allows() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false);
            responses.extend([Vec::new(), vec![row(&[("DATA_REDACTION", Some("FALSE"))])]]);
            let conn = ScriptedRows::new(responses);
            let evidence = observe_relation_security(&cx, &conn, &[table_object()])
                .await
                .expect(
                    "uninstalled OLS, readable empty RAS, and explicit disabled Data Redaction",
                );
            assert_eq!(evidence[0].ols, RelationSecurityState::NotInstalled);
            assert_eq!(evidence[0].ras, RelationSecurityState::Absent);
            assert_eq!(evidence[0].redaction, RelationSecurityState::NotInstalled);
            let queries = conn.queries.lock().expect("query log");
            assert!(
                !queries
                    .iter()
                    .any(|(sql, _)| sql.contains("all_sa_table_policies"))
            );
            assert!(!queries.iter().any(|(sql, _)| {
                sql.to_ascii_lowercase()
                    .contains("from sys.redaction_policies")
            }));
        });
    }

    #[test]
    fn redaction_option_missing_is_unknown_refused() {
        run_with_cx(|cx| async move {
            let mut responses = relation_security_clear_prefix(false);
            responses.extend([Vec::new(), Vec::new(), Vec::new()]);
            let conn = ScriptedRows::new(responses);
            assert!(matches!(
                observe_relation_security(&cx, &conn, &[table_object()]).await,
                Err(RelationSecurityProofError::VisibilityUnknown {
                    feature: RelationSecurityFeature::Redaction,
                    observation: RelationSecurityObservation {
                        redaction: RelationSecurityState::Unavailable,
                        ..
                    }
                })
            ));
            let queries = conn.queries.lock().expect("query log");
            assert!(queries.iter().any(|(sql, _)| {
                sql.to_ascii_lowercase()
                    .contains("from sys.redaction_policies")
            }));
        });
    }

    #[test]
    fn fga_catalog_batches_1_10_100_relations_with_one_visibility_probe() {
        run_with_cx(|cx| async move {
            for count in [1_usize, 10, 100] {
                let chunks = count.div_ceil(32);
                let conn = ScriptedRows::new(vec![Vec::new(); chunks + 1]);
                let relations = (0..count)
                    .map(|index| ResolvedObject {
                        name: format!("T{index}"),
                        ..table_object()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    fga_closure(&cx, &conn, &relations, FgaStatementKind::Select).await,
                    FgaClosure::ProvenReadOnly
                );
                let queries = conn.queries.lock().unwrap();
                assert_eq!(queries.len(), chunks + 1);
                assert!(
                    queries
                        .iter()
                        .take(chunks)
                        .all(|(_, binds)| binds.len() == 64)
                );
                assert_eq!(queries.last().unwrap().0, FGA_CATALOG_PROOF_SQL);
            }
        });
    }

    #[test]
    fn dictionary_queries_bind_every_dynamic_identifier_and_bound_every_result() {
        assert!(OBJECTS_SQL.contains("owner = :1 AND object_name = :2"));
        assert!(OBJECTS_SQL.contains("subobject_name IS NULL"));
        assert!(OBJECTS_SQL.contains("ROWNUM <= :3"));
        assert!(SYNONYMS_SQL.contains("s.owner = :1 AND s.synonym_name = :2"));
        assert!(SYNONYMS_SQL.contains("ROWNUM <= :3"));
        assert!(STANDALONE_ARGUMENTS_SQL.contains("owner = :1"));
        assert!(STANDALONE_ARGUMENTS_SQL.contains("object_name = :2"));
        assert!(MEMBER_ARGUMENTS_SQL.contains("package_name = :2 AND object_name = :3"));
        assert!(MEMBER_ARGUMENTS_SQL.contains("ROWNUM <= :4"));
        assert!(COLUMN_CONFLICT_SQL.contains("column_name = :1"));
        assert!(COLUMN_CONFLICT_SQL.contains("ROWNUM <= :2"));
        for sql in [
            OBJECTS_SQL,
            SYNONYMS_SQL,
            STANDALONE_ARGUMENTS_SQL,
            MEMBER_ARGUMENTS_SQL,
            STANDALONE_PROCEDURES_SQL,
            MEMBER_PROCEDURES_SQL,
            COLUMN_CONFLICT_SQL,
            RELATION_COLUMN_SQL,
            SELECT_POLICY_SQL,
            VPD_RLS_POLICY_BY_SCHEMA_SQL,
            VPD_RLS_POLICY_BY_OBJECT_SQL,
            ALL_POLICIES_VISIBILITY_SQL,
            POLICY_CATALOG_PROOF_SQL,
            VIRTUAL_COLUMN_SQL,
            TARGET_COLUMN_CATALOG_PROOF_SQL,
        ] {
            assert!(!sql.contains("{}"));
        }
    }

    #[test]
    fn hidden_effect_dependency_needs_one_exact_dba_object() {
        use crate::mutation_closure::complete_effect_dependency_identity;
        use oraclemcp_guard::mutation_closure::MutationUnavailableReason;
        let hidden = row(&[
            ("REFERENCED_OWNER", Some("SYS")),
            ("REFERENCED_NAME", Some("PKG")),
            ("REFERENCED_TYPE", Some("PACKAGE")),
            ("REFERENCED_LINK_NAME", None),
            ("TARGET_STATUS", None),
            ("TARGET_LAST_DDL_TIME", None),
            ("TARGET_OBJECT_ID", None),
        ]);
        let object = row(&[
            ("OWNER", Some("SYS")),
            ("OBJECT_NAME", Some("PKG")),
            ("OBJECT_TYPE", Some("PACKAGE")),
            ("STATUS", Some("VALID")),
            ("OBJECT_ID", Some("34")),
            ("LAST_DDL_TIME", Some("2026-01-01T10:00:00")),
        ]);
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([vec![object.clone()]]);
            let mut observed = hidden.clone();
            assert_eq!(
                complete_effect_dependency_identity(&cx, &conn, &mut observed).await,
                Ok(true)
            );
            assert_eq!(observed.parse_i64("TARGET_OBJECT_ID"), Some(34));
            assert_eq!(observed.text("TARGET_STATUS"), Some("VALID"));
            assert_eq!(
                observed.text("TARGET_LAST_DDL_TIME"),
                Some("2026-01-01T10:00:00")
            );
            assert_eq!(
                complete_effect_dependency_identity(&cx, &conn, &mut observed).await,
                Ok(false)
            );
            let queries = conn.queries.lock().unwrap().clone();
            assert_eq!(
                queries,
                [(
                    CatalogQueryId::EffectDependencyObject.spec().sql.to_owned(),
                    vec!["SYS".into(), "PKG".into(), "PACKAGE".into()]
                )]
            );
            for response in [
                Ok(vec![]),
                Ok(vec![object.clone(), object]),
                Err(DbError::Internal("DBA_OBJECTS unavailable".into())),
            ] {
                let mut missing = hidden.clone();
                let conn = ScriptedRows::results([response]);
                assert_eq!(
                    complete_effect_dependency_identity(&cx, &conn, &mut missing).await,
                    Err(MutationUnavailableReason::CatalogIncomplete)
                );
                assert_eq!(missing, hidden);
            }
        });
    }

    #[test]
    fn catalog_query_sql_is_const_for_every_variant() {
        let specs = CatalogQueryId::ALL.map(CatalogQueryId::spec);
        assert_eq!(specs.len(), 229);
        let physical = CatalogQueryId::ExecutionIdentity.spec();
        let names_only = CatalogQueryId::ExecutionIdentityNames.spec();
        for identity in [physical, names_only] {
            assert!(identity.sql.ends_with("FROM SYS.dual"));
            for attribute in [
                "DB_UNIQUE_NAME",
                "CON_ID",
                "CON_NAME",
                "INSTANCE_NAME",
                "INSTANCE",
            ] {
                assert!(
                    identity
                        .sql
                        .contains(&format!("SYS_CONTEXT('USERENV','{attribute}')"))
                );
            }
        }
        assert!(physical.sql.contains("CON_ID_TO_DBID(1)"));
        assert!(!names_only.sql.contains("CON_ID_TO_DBID"));
        let edition = CatalogQueryId::EditionConnectionState.spec();
        for source in [
            "SYS.v_$database",
            "SYS.v_$containers",
            "SYS.database_properties",
            "SYS.all_services",
            "'SESSION_EDITION_NAME'",
            "'CURRENT_EDITION_NAME'",
        ] {
            assert!(
                edition.sql.contains(source),
                "missing edition context source {source}"
            );
        }
        for (id, source, bind_count) in [
            (
                CatalogQueryId::EditionStageEffectiveObject,
                "FROM SYS.dba_objects WHERE",
                3,
            ),
            (
                CatalogQueryId::EditionStageActualObject,
                "FROM SYS.dba_objects_ae WHERE",
                4,
            ),
            (
                CatalogQueryId::EditionStageCompilerSettings,
                "FROM SYS.all_plsql_object_settings",
                3,
            ),
            (
                CatalogQueryId::EditionStageAuthid,
                "FROM SYS.all_procedures",
                3,
            ),
            (CatalogQueryId::EditionStageView, "FROM SYS.dba_views", 2),
            (
                CatalogQueryId::EditionStageViewColumns,
                "FROM SYS.dba_tab_cols",
                3,
            ),
            (
                CatalogQueryId::EditionStageViewConstraints,
                "FROM SYS.dba_constraints",
                2,
            ),
            (
                CatalogQueryId::EditionStageTypeDependents,
                "FROM SYS.dba_dependencies",
                3,
            ),
        ] {
            let stage = id.spec();
            assert!(CatalogQueryId::ALL.contains(&id));
            assert!(stage.sql.contains(source), "{id:?}");
            assert_eq!(stage.binds.0.len(), bind_count, "{id:?}");
        }
        let branch = CatalogQueryId::EditionBranchState.spec();
        assert!(branch.sql.contains("FROM SYS.dba_editions"));
        assert!(
            branch
                .sql
                .contains("edition_name IN (:1, :2) OR parent_edition_name = :3")
        );
        let drop_identity = CatalogQueryId::DdlDropTriggerIdentity.spec();
        assert!(
            drop_identity.sql.contains(
                "FROM SYS.DBA_OBJECTS o LEFT JOIN SYS.ALL_USERS u ON u.username = o.owner"
            )
        );
        assert!(
            drop_identity
                .sql
                .contains("o.owner = :1 AND o.object_name = :2 AND o.object_type = 'TRIGGER'")
        );
        assert!(
            drop_identity
                .sql
                .contains("o.subobject_name IS NULL AND ROWNUM <= 2")
        );
        let rows_scn = CatalogQueryId::DmlRowsCurrentScn.spec();
        assert_eq!(
            rows_scn.sql,
            "SELECT CURRENT_SCN AS OBSERVED_SCN FROM SYS.V_$DATABASE"
        );
        assert!(rows_scn.binds.0.is_empty());
        let stats = CatalogQueryId::MutationColumnGroup.spec();
        assert_eq!(stats.binds.0.len(), 3);
        assert!(stats.sql.contains("e.extension_name=c.column_name"));
        assert!(stats.sql.ends_with("c.column_name=:3 AND ROWNUM <= 2"));
        let mut cases = Vec::new();
        for (id, spec) in CatalogQueryId::ALL.into_iter().zip(specs) {
            let _: &'static str = spec.sql;
            assert!(spec.sql.starts_with("SELECT "));
            assert!(!spec.sql.contains("{}"));
            assert!(!spec.purpose.is_empty());
            cases.push(serde_json::json!({"case_id": format!("catalog_sql_{id:?}"), "expected": {"is_select": true, "has_format_markers": false, "purpose_present": true}, "actual": {"is_select": spec.sql.starts_with("SELECT "), "has_format_markers": spec.sql.contains("{}"), "purpose_present": !spec.purpose.is_empty()}}));
        }
        write_catalog_test_artifact("catalog_sql", &cases);
    }

    #[test]
    fn create_target_lookups_use_bounded_owner_authoritative_catalogs() {
        let own = CatalogQueryId::CreateTargetUserObject.spec();
        assert_eq!(own.binds.0.len(), 2);
        assert!(own.sql.ends_with(
            "FROM SYS.user_objects WHERE object_name = :1 AND object_type = :2 AND ROWNUM <= 2"
        ));
        let other = CatalogQueryId::CreateTargetDbaObject.spec();
        assert_eq!(other.binds.0.len(), 3);
        assert!(other.sql.ends_with("FROM SYS.dba_objects WHERE owner = :1 AND object_name = :2 AND object_type = :3 AND ROWNUM <= 2"));
    }

    #[test]
    fn describe_columns_23ai_projection_uses_bounded_default_text() {
        let id = CatalogQueryId::describe_columns_query(true);
        assert_eq!(id, CatalogQueryId::DescribeColumns);
        let sql = id.spec().sql.to_ascii_lowercase();
        assert!(sql.contains("data_default_vc as data_default"));
        assert!(sql.contains("from sys.all_tab_cols"));
        assert!(sql.contains("virtual_column, hidden_column, user_generated"));
        assert!(!sql.contains(", data_default "));
    }

    #[test]
    fn describe_columns_18c_and_21c_projection_avoids_default_long() {
        let id = CatalogQueryId::describe_columns_query(false);
        assert_eq!(id, CatalogQueryId::DescribeColumnsLegacy);
        let sql = id.spec().sql.to_ascii_lowercase();
        assert!(sql.contains("cast(null as varchar2(4000)) as data_default"));
        assert!(sql.contains("from sys.all_tab_cols"));
        assert!(sql.contains("virtual_column, hidden_column, user_generated"));
        assert!(!sql.contains("data_default_vc"));
        assert!(!sql.contains(", data_default "));
    }

    #[test]
    fn describe_default_vc_probe_uses_only_supported_all_dictionary_metadata() {
        let sql = CatalogQueryId::DescribeDefaultVcProbe
            .spec()
            .sql
            .to_ascii_lowercase();
        assert!(sql.contains("from sys.all_tab_columns"));
        assert!(sql.contains("table_name = 'all_tab_cols'"));
        assert!(sql.contains("column_name = 'data_default_vc'"));
        assert!(sql.contains("rownum = 1"));
        assert!(!sql.contains("data_default "));
    }

    #[test]
    fn catalog_query_runner_refuses_bind_arity_mismatch_without_executing() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([]);
            let err = run_catalog_query(&cx, &conn, CatalogQueryId::Objects, &[])
                .await
                .expect_err("missing binds must fail");
            let arity_internal = matches!(err, DbError::Internal(_));
            assert!(arity_internal);
            let err = run_catalog_query(
                &cx,
                &conn,
                CatalogQueryId::SessionRoles,
                &[OracleBind::from("wrong type")],
            )
            .await
            .expect_err("wrong bind type must fail");
            let type_internal = matches!(err, DbError::Internal(_));
            assert!(type_internal);
            let query_count = conn.queries.lock().expect("queries lock").len();
            assert_eq!(query_count, 0);
            write_catalog_test_artifact(
                "catalog_binds",
                &[
                    serde_json::json!({"case_id": "catalog_wrong_arity", "expected": {"internal": true, "query_count": 0}, "actual": {"internal": arity_internal, "query_count": query_count}}),
                    serde_json::json!({"case_id": "catalog_wrong_type", "expected": {"internal": true, "query_count": 0}, "actual": {"internal": type_internal, "query_count": query_count}}),
                ],
            );
        });
    }

    #[test]
    fn catalog_query_nullable_filter_accepts_only_text_or_null() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([Vec::new()]);
            run_catalog_query(
                &cx,
                &conn,
                CatalogQueryId::ListObjects,
                &[
                    OracleBind::Null,
                    OracleBind::Null,
                    OracleBind::Null,
                    OracleBind::I64(5),
                ],
            )
            .await
            .expect("absent optional text filters are represented by SQL NULL");
            let accepted = conn.queries.lock().expect("queries lock").len();
            assert_eq!(accepted, 1);
            let error = run_catalog_query(
                &cx,
                &conn,
                CatalogQueryId::ListObjects,
                &[
                    OracleBind::I64(1),
                    OracleBind::Null,
                    OracleBind::Null,
                    OracleBind::I64(5),
                ],
            )
            .await
            .expect_err("an integer cannot be an optional text filter");
            assert!(matches!(error, DbError::Internal(_)));
            let actual_queries = conn.queries.lock().expect("queries lock").len();
            assert_eq!(actual_queries, 1);
            write_catalog_test_artifact(
                "catalog_nullable_text",
                &[serde_json::json!({
                    "case_id": "catalog_nullable_text",
                    "expected": {"accepted_queries": 1, "wrong_type_refused_without_query": true},
                    "actual": {"accepted_queries": accepted, "wrong_type_refused_without_query": actual_queries == 1},
                })],
            );
        });
    }

    #[test]
    fn policy_observation_context_snapshot_is_bounded_and_complete() {
        run_with_cx(|cx| async move {
            let context_row = |role| {
                row(&[
                    ("SESSION_USER", Some("APP")),
                    ("CURRENT_SCHEMA", Some("APP")),
                    ("EDITION_NAME", Some("ORA$BASE")),
                    ("ROLE", role),
                ])
            };
            let conn = ScriptedRows::new([vec![
                context_row(Some("Z")),
                context_row(Some("A")),
                context_row(Some("Z")),
            ]]);
            let snapshot = read_policy_observation_session_context(&cx, &conn)
                .await
                .unwrap();
            assert_eq!(snapshot.enabled_roles, ["A", "Z"]);
            {
                let queries = conn.queries.lock().unwrap();
                assert_eq!(queries.len(), 1);
                assert_eq!(
                    queries[0].0,
                    CatalogQueryId::PolicyObservationSessionContext.spec().sql
                );
                assert_eq!(queries[0].1, [OracleBind::from(257_i64)]);
            }
            let conn = ScriptedRows::new([vec![context_row(None)]]);
            assert!(
                read_policy_observation_session_context(&cx, &conn)
                    .await
                    .unwrap()
                    .enabled_roles
                    .is_empty()
            );
            for invalid in [
                Vec::new(),
                vec![context_row(Some("A")); MAX_SESSION_ROLES + 1],
                vec![context_row(None), context_row(Some("A"))],
                vec![row(&[
                    ("SESSION_USER", Some("APP")),
                    ("CURRENT_SCHEMA", Some("APP")),
                    ("EDITION_NAME", Some("ORA$BASE")),
                ])],
                vec![
                    context_row(Some("A")),
                    row(&[
                        ("SESSION_USER", Some("OTHER")),
                        ("CURRENT_SCHEMA", Some("APP")),
                        ("EDITION_NAME", Some("ORA$BASE")),
                        ("ROLE", Some("B")),
                    ]),
                ],
            ] {
                let conn = ScriptedRows::new([invalid]);
                assert!(
                    read_policy_observation_session_context(&cx, &conn)
                        .await
                        .is_err()
                );
            }
        });
    }

    #[test]
    fn vpd_rls_schema_observation_names_visible_policy() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![
                    row(&[
                        ("ROW_KIND", Some("CONTEXT")),
                        ("SESSION_USER", Some("ORACLEMCP_D3_SIGHTED")),
                        ("CURRENT_SCHEMA", Some("ORACLEMCP_D3_OWNER")),
                        ("EDITION_NAME", Some("ORA$BASE")),
                        ("ROLE", Some("SELECT_CATALOG_ROLE")),
                    ]),
                    row(&[
                        ("ROW_KIND", Some("POLICY")),
                        ("OBJECT_OWNER", Some("ORACLEMCP_D3_OWNER")),
                        ("OBJECT_NAME", Some("ORACLEMCP_D3_PROTECTED")),
                        ("POLICY_NAME", Some("ORACLEMCP_D3_VPD")),
                        ("PF_OWNER", Some("ORACLEMCP_D3_OWNER")),
                        ("PACKAGE", None),
                        ("FUNCTION", Some("ORACLEMCP_D3_VPD")),
                        ("SEL", Some("YES")),
                        ("INS", Some("NO")),
                        ("UPD", Some("NO")),
                        ("DEL", Some("NO")),
                        ("ENABLE", Some("YES")),
                    ]),
                ],
                vec![row(&[("VISIBLE_POLICY_ROWS", Some("1"))])],
            ]);
            let observation = observe_vpd_rls_for_schema(&cx, &conn, "").await;
            assert_eq!(
                observation.status,
                OracleVpdRlsObservationStatus::PoliciesObserved
            );
            assert_eq!(observation.scope, "schema:ORACLEMCP_D3_OWNER");
            assert_eq!(
                observation
                    .session
                    .as_ref()
                    .map(|session| session.session_user.as_str()),
                Some("ORACLEMCP_D3_SIGHTED")
            );
            assert_eq!(
                observation.session.as_ref().unwrap().enabled_roles,
                ["SELECT_CATALOG_ROLE"]
            );
            assert_eq!(observation.policies.len(), 1);
            assert_eq!(observation.policies[0].policy_name, "ORACLEMCP_D3_VPD");
            assert_eq!(
                observation.policies[0].statement_types,
                vec!["select".to_owned()]
            );
            let queries = conn.queries.lock().expect("queries lock");
            assert_eq!(
                queries[0].0,
                CatalogQueryId::PolicyObservationBySchema.spec().sql
            );
            assert_eq!(queries[0].1[0], OracleBind::from(""));
            assert_eq!(queries[0].1[1], OracleBind::from(65_i64));
            assert_eq!(queries[0].1[2], OracleBind::from(257_i64));
        });
    }

    #[test]
    fn vpd_rls_relation_observation_uses_bound_closed_catalog_query() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![row(&[
                    ("ROW_KIND", Some("CONTEXT")),
                    ("SESSION_USER", Some("APP")),
                    ("CURRENT_SCHEMA", Some("APP")),
                    ("EDITION_NAME", Some("ORA$BASE")),
                    ("ROLE", None),
                ])],
                vec![row(&[("VISIBLE_POLICY_ROWS", Some("0"))])],
            ]);
            let observation = observe_vpd_rls_for_relations(&cx, &conn, &[table_object()]).await;
            assert_eq!(
                observation.status,
                OracleVpdRlsObservationStatus::NoVisiblePolicyCatalogRows
            );
            let queries = conn.queries.lock().expect("queries lock");
            assert_eq!(queries.len(), 2);
            assert_eq!(
                queries[0].0,
                CatalogQueryId::PolicyObservationByObject.spec().sql
            );
            assert_eq!(
                queries[0].1,
                vec![
                    OracleBind::from("APP"),
                    OracleBind::from("ORDERS"),
                    OracleBind::from(65_i64),
                    OracleBind::from(257_i64),
                ]
            );
        });
    }

    #[test]
    fn vpd_rls_observation_treats_empty_all_policies_as_blind_risk() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![row(&[
                    ("ROW_KIND", Some("CONTEXT")),
                    ("SESSION_USER", Some("ORACLEMCP_D3_BLIND")),
                    ("CURRENT_SCHEMA", Some("ORACLEMCP_D3_OWNER")),
                    ("EDITION_NAME", Some("ORA$BASE")),
                    ("ROLE", None),
                ])],
                vec![row(&[("VISIBLE_POLICY_ROWS", Some("0"))])],
            ]);
            let observation = observe_vpd_rls_for_schema(&cx, &conn, "").await;
            assert_eq!(
                observation.status,
                OracleVpdRlsObservationStatus::NoVisiblePolicyCatalogRows
            );
            assert!(
                observation
                    .detail
                    .contains("filtered read may still be silent"),
                "empty ALL_POLICIES must be a warning boundary: {observation:?}"
            );
            assert!(observation.policies.is_empty());
        });
    }

    #[test]
    fn quote_normalization_and_scope_matching_follow_oracle_rules() {
        let normalized = normalize_parts(&[
            RawNamePart::unquoted("mixed_case"),
            RawNamePart::quoted("MixedCase"),
        ])
        .expect("valid names");
        assert_eq!(normalized, ["MIXED_CASE", "MixedCase"]);
        assert!(parts_equal(
            &RawNamePart::unquoted("orders"),
            &RawNamePart::quoted("ORDERS")
        ));
        assert!(!parts_equal(
            &RawNamePart::unquoted("orders"),
            &RawNamePart::quoted("orders")
        ));

        let relation = oraclemcp_guard::StatementRelation {
            name: RawName::new(
                [RawNamePart::unquoted("app"), RawNamePart::quoted("Orders")],
                SyntacticRole::FromFactor,
            ),
            alias: Some(RawNamePart::quoted("o")),
        };
        assert!(relation_matches_qualifier(&relation, "o"));
        assert!(!relation_matches_qualifier(&relation, "O"));
        assert!(relation_matches_owner_name(&relation, "APP", "Orders"));
        assert!(!relation_matches_owner_name(&relation, "APP", "ORDERS"));
    }

    fn table_object() -> ResolvedObject {
        ResolvedObject {
            owner: "APP".to_owned(),
            name: "ORDERS".to_owned(),
            kind: CatalogObjectKind::Table,
            container: None,
            member: None,
            overloads: Vec::new(),
            quote_exact: false,
            synonym_chain: Vec::new(),
            db_link: None,
            identity: ResolvedIdentity {
                object_id: 42,
                edition: None,
            },
        }
    }

    fn table_catalog_row(owner: &str, name: &str, object_id: &str) -> OracleRow {
        row(&[
            ("OWNER", Some(owner)),
            ("OBJECT_NAME", Some(name)),
            ("OBJECT_TYPE", Some("TABLE")),
            ("OBJECT_ID", Some(object_id)),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ])
    }

    #[test]
    fn issue31_three_part_column_binds_unqualified_from_by_identity() {
        run_with_cx(|cx| async move {
            let mut context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
            context
                .statement_scope
                .relations
                .push(oraclemcp_guard::StatementRelation {
                    name: RawName::new(
                        [RawNamePart::unquoted("orders")],
                        SyntacticRole::FromFactor,
                    ),
                    alias: None,
                });
            let conn = ScriptedRows::new([
                vec![table_catalog_row("APP", "ORDERS", "42")],
                vec![table_catalog_row("APP", "ORDERS", "42")],
                vec![table_catalog_row("APP", "ORDERS", "42")],
                vec![row(&[("COLUMN_ID", Some("1"))])],
            ]);
            let raw = RawName::new(
                [
                    RawNamePart::unquoted("app"),
                    RawNamePart::unquoted("orders"),
                    RawNamePart::unquoted("id"),
                ],
                SyntacticRole::ValuePosition,
            );
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            let resolved = lookup.resolve_name(&raw).await.expect("catalog proof");
            let Resolution::Resolved(column) = resolved else {
                panic!("the owner-qualified column must bind the unaliased FROM identity")
            };
            assert_eq!(column.kind, CatalogObjectKind::Column);
            assert_eq!(column.owner, "APP");
            assert_eq!(column.name, "ID");
            assert_eq!(column.identity.object_id, 42);
            assert_eq!(conn.queries.lock().unwrap().len(), 4);
        });
    }

    #[test]
    fn issue31_three_part_column_with_other_owner_stays_refused() {
        let expected = table_object();
        let different_owner = ResolvedObject {
            owner: "OTHER".to_owned(),
            ..expected.clone()
        };
        let different_identity = ResolvedObject {
            identity: ResolvedIdentity {
                object_id: 43,
                edition: None,
            },
            ..expected.clone()
        };
        assert!(!resolved_relation_identity_matches(
            &expected,
            &different_owner
        ));
        assert!(!resolved_relation_identity_matches(
            &expected,
            &different_identity
        ));
    }

    fn issue32_context(alias: Option<&str>) -> ResolveCtx {
        let mut context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
        context
            .statement_scope
            .relations
            .push(oraclemcp_guard::StatementRelation {
                name: RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor),
                alias: alias.map(RawNamePart::unquoted),
            });
        context
    }

    fn issue32_value(parts: &[&str]) -> RawName {
        RawName::new(
            parts.iter().map(|part| RawNamePart::unquoted(*part)),
            SyntacticRole::ValuePosition,
        )
    }

    #[test]
    fn issue32_json_dot_path_resolves_to_json_column() {
        run_with_cx(|cx| async move {
            for (data_type, json_rows) in [
                ("JSON", None),
                ("CLOB", Some(vec![row(&[("COLUMN_NAME", Some("DOC"))])])),
            ] {
                let mut responses = vec![
                    vec![table_catalog_row("APP", "ORDERS", "42")],
                    vec![row(&[("COLUMN_ID", Some("2"))])],
                    vec![row(&[
                        ("DATA_TYPE", Some(data_type)),
                        ("DATA_TYPE_OWNER", None),
                    ])],
                ];
                if let Some(json_rows) = json_rows {
                    responses.push(json_rows);
                    responses.push(vec![row(&[(
                        "SEARCH_CONDITION_VC",
                        Some("\"DOC\" IS JSON"),
                    )])]);
                }
                let conn = ScriptedRows::new(responses);
                let context = issue32_context(Some("j"));
                let raw = issue32_value(&["j", "doc", "customer", "id"]);
                let lookup = DictionaryLookup {
                    cx: &cx,
                    conn: &conn,
                    context: &context,
                };
                let Resolution::Resolved(column) =
                    lookup.resolve_name(&raw).await.expect("JSON catalog proof")
                else {
                    panic!("aliased JSON path must bind to its exact column");
                };
                assert_eq!(column.name, "DOC");
                assert_eq!(column.identity.object_id, 42);
            }
        });
    }

    #[test]
    fn issue32_text_json_path_requires_enabled_exact_constraint() {
        run_with_cx(|cx| async move {
            for constraints in [
                Vec::new(),
                vec![row(&[(
                    "SEARCH_CONDITION_VC",
                    Some("\"DOC\" IS JSON OR 1 = 1"),
                )])],
            ] {
                let conn = ScriptedRows::new([
                    vec![table_catalog_row("APP", "ORDERS", "42")],
                    vec![row(&[("COLUMN_ID", Some("2"))])],
                    vec![row(&[("DATA_TYPE", Some("CLOB"))])],
                    vec![row(&[("COLUMN_NAME", Some("DOC"))])],
                    constraints,
                ]);
                let context = issue32_context(Some("j"));
                let raw = issue32_value(&["j", "doc", "customer", "id"]);
                let lookup = DictionaryLookup {
                    cx: &cx,
                    conn: &conn,
                    context: &context,
                };
                assert!(matches!(
                    lookup.resolve_name(&raw).await.expect("check evidence"),
                    Resolution::Unresolved
                ));
            }
        });
    }

    #[test]
    fn issue32_object_attribute_chain_resolves() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![table_catalog_row("APP", "ORDERS", "42")],
                vec![row(&[("COLUMN_ID", Some("3"))])],
                vec![row(&[
                    ("DATA_TYPE", Some("ADDRESS_T")),
                    ("DATA_TYPE_OWNER", Some("APP")),
                ])],
                vec![row(&[
                    ("ATTR_NAME", Some("CITY")),
                    ("ATTR_TYPE_OWNER", None),
                    ("ATTR_TYPE_NAME", Some("VARCHAR2")),
                    ("ATTR_TYPE_MOD", None),
                ])],
            ]);
            let context = issue32_context(Some("e"));
            let raw = issue32_value(&["e", "address", "city"]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            let Resolution::Resolved(column) = lookup.resolve_name(&raw).await.expect("type proof")
            else {
                panic!("plain object attribute must bind to the leading column");
            };
            assert_eq!(column.name, "ADDRESS");
        });
    }

    #[test]
    fn issue32_object_method_call_stays_refused() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![table_catalog_row("APP", "ORDERS", "42")],
                vec![row(&[("COLUMN_ID", Some("3"))])],
                vec![row(&[
                    ("DATA_TYPE", Some("ADDRESS_T")),
                    ("DATA_TYPE_OWNER", Some("APP")),
                ])],
                Vec::new(),
            ]);
            let context = issue32_context(Some("e"));
            let raw = issue32_value(&["e", "address", "get_city"]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert!(matches!(
                lookup
                    .resolve_name(&raw)
                    .await
                    .expect("missing method attribute"),
                Resolution::Unresolved
            ));
        });
    }

    #[test]
    fn issue32_ref_attribute_stays_refused() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![table_catalog_row("APP", "ORDERS", "42")],
                vec![row(&[("COLUMN_ID", Some("3"))])],
                vec![row(&[
                    ("DATA_TYPE", Some("ADDRESS_T")),
                    ("DATA_TYPE_OWNER", Some("APP")),
                ])],
                vec![row(&[
                    ("ATTR_NAME", Some("CITY")),
                    ("ATTR_TYPE_OWNER", Some("APP")),
                    ("ATTR_TYPE_NAME", Some("CITY_T")),
                    ("ATTR_TYPE_MOD", Some("REF")),
                ])],
            ]);
            let context = issue32_context(Some("e"));
            let raw = issue32_value(&["e", "address", "city"]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert!(matches!(
                lookup
                    .resolve_name(&raw)
                    .await
                    .expect("REF attribute evidence"),
                Resolution::Unresolved
            ));
        });
    }

    #[test]
    fn issue32_unaliased_dotted_path_keeps_owner_table_column_meaning() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new(vec![Vec::new(); 16]);
            let context = issue32_context(None);
            let raw = issue32_value(&["orders", "doc", "customer"]);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert!(matches!(
                lookup
                    .resolve_name(&raw)
                    .await
                    .expect("unaliased resolution"),
                Resolution::Unresolved
            ));
            assert!(conn.queries.lock().unwrap().iter().all(|(sql, _)| {
                !sql.contains("all_json_columns") && !sql.contains("all_type_attrs")
            }));
        });
    }

    fn merged_join_context(natural: bool) -> ResolveCtx {
        let left = oraclemcp_guard::StatementRelation {
            name: RawName::new([RawNamePart::unquoted("t1")], SyntacticRole::FromFactor),
            alias: None,
        };
        let right = oraclemcp_guard::StatementRelation {
            name: RawName::new([RawNamePart::unquoted("t2")], SyntacticRole::FromFactor),
            alias: None,
        };
        let mut context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(1));
        context.statement_scope.relations = vec![left.clone(), right.clone()];
        context
            .statement_scope
            .merged_joins
            .push(oraclemcp_guard::resolver::MergedJoin {
                left,
                right,
                using_columns: (!natural).then(|| vec![RawNamePart::unquoted("id")]),
            });
        context
    }

    fn merged_id_catalog() -> ScriptedRows {
        ScriptedRows::new([
            vec![table_catalog_row("APP", "T1", "42")],
            vec![row(&[("COLUMN_ID", Some("1"))])],
            vec![table_catalog_row("APP", "T2", "43")],
            vec![row(&[("COLUMN_ID", Some("1"))])],
        ])
    }

    #[test]
    fn issue29_using_column_resolves_once() {
        run_with_cx(|cx| async move {
            let context = merged_join_context(false);
            let conn = merged_id_catalog();
            let raw = RawName::new([RawNamePart::unquoted("id")], SyntacticRole::ValuePosition);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            let Resolution::Resolved(column) =
                lookup.resolve_name(&raw).await.expect("catalog proof")
            else {
                panic!("USING must merge two proved ID columns into one output")
            };
            assert_eq!(column.kind, CatalogObjectKind::Column);
            assert_eq!(column.name, "ID");
            assert_eq!(conn.queries.lock().unwrap().len(), 4);
        });
    }

    #[test]
    fn issue29_natural_join_merges_shared_columns() {
        run_with_cx(|cx| async move {
            let context = merged_join_context(true);
            let conn = merged_id_catalog();
            let raw = RawName::new([RawNamePart::unquoted("id")], SyntacticRole::ValuePosition);
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert!(matches!(
                lookup.resolve_name(&raw).await.expect("catalog proof"),
                Resolution::Resolved(_)
            ));
            assert_eq!(conn.queries.lock().unwrap().len(), 4);
        });
    }

    #[test]
    fn issue29_qualified_using_column_stays_refused() {
        run_with_cx(|cx| async move {
            let context = merged_join_context(false);
            let conn = ScriptedRows::new([]);
            let raw = RawName::new(
                [RawNamePart::unquoted("t1"), RawNamePart::unquoted("id")],
                SyntacticRole::ValuePosition,
            );
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };
            assert!(matches!(
                lookup.resolve_name(&raw).await.expect("merge refusal"),
                Resolution::Unresolved
            ));
            assert!(conn.queries.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn nested_qualified_using_stays_bound_to_its_local_query_block() {
        for sql in [
            "SELECT o.ID FROM APP.ORDERS o WHERE EXISTS (SELECT o.ID FROM APP.ORDERS o JOIN APP.ORDERS p USING (ID))",
            "SELECT o.ID FROM APP.ORDERS o WHERE EXISTS (SELECT m.ID FROM APP.ORDERS m WHERE EXISTS (SELECT o.ID FROM APP.ORDERS o JOIN APP.ORDERS p USING (ID)))",
            "SELECT \"O\".ID FROM APP.ORDERS \"O\" WHERE EXISTS (SELECT o.ID FROM APP.ORDERS \"O\" JOIN APP.ORDERS p USING (ID))",
        ] {
            let plan = oraclemcp_guard::semantic_read_plan_checked(sql).expect("nested plan");
            let inner = plan
                .blocks
                .iter()
                .find(|block| !block.statement_scope.merged_joins.is_empty())
                .expect("USING block");
            let qualified_using = inner
                .values
                .iter()
                .find(|name| name.parts.len() == 2 && name.parts[1].text.eq_ignore_ascii_case("ID"))
                .expect("qualified USING value");
            assert!(
                local_scope_binds_value_qualifier(inner, qualified_using),
                "local qualifier must shadow every outer alias: {sql}"
            );
            assert!(
                !inner.correlated_outer_refs.contains(qualified_using),
                "local USING value is not a correlated reference: {sql}"
            );
        }
    }

    #[test]
    fn genuine_correlated_reference_retains_outer_resolution_path() {
        let sql = "SELECT o.ID FROM APP.ORDERS o WHERE EXISTS (SELECT 1 FROM APP.ORDERS i WHERE i.ID = o.ID)";
        let plan = oraclemcp_guard::semantic_read_plan_checked(sql).expect("correlated plan");
        let inner = plan
            .blocks
            .iter()
            .find(|block| matches!(block.kind, QueryBlockKind::ExistsSubquery))
            .expect("inner EXISTS block");
        let outer_value = inner
            .values
            .iter()
            .find(|name| name.parts.len() == 2 && name.parts[0].text.eq_ignore_ascii_case("O"))
            .expect("outer alias reference");
        assert!(
            !local_scope_binds_value_qualifier(inner, outer_value),
            "local i alias cannot shadow outer o"
        );
        assert!(
            inner.correlated_outer_refs.contains(outer_value),
            "outer o reference remains eligible for ancestor resolution"
        );
    }

    #[test]
    fn hard_parse_relation_resolution_precedes_read_purity_veto() {
        run_with_cx(|cx| async move {
            let plan = oraclemcp_guard::semantic_read_plan_checked("SELECT 1 FROM APP.ORDERS")
                .expect("bounded semantic plan");
            let session = || {
                vec![row(&[
                    ("SESSION_USER", Some("APP")),
                    ("CURRENT_SCHEMA", Some("APP")),
                    ("EDITION_NAME", Some("ORA$BASE")),
                ])]
            };
            let conn = ScriptedRows::new([
                session(),
                Vec::new(),
                session(),
                Vec::new(),
                vec![table_catalog_row("APP", "ORDERS", "42")],
            ]);
            let relations = resolve_semantic_read_relations(
                &cx,
                &conn,
                &OracleCatalogResolverCache::default(),
                &plan,
            )
            .await
            .expect("relation identity is available independently of purity");
            assert_eq!(relations, vec![table_object()]);
        });
    }

    #[test]
    fn resolved_relation_purity_answers_unknown_for_unproven_object() {
        let object = table_object();
        let source = ObjectRef::new(Some("app".to_owned()), "orders");
        let proof = ReadPlanProof {
            relations: vec![object.clone()],
            fga_evidence: FgaEvidence::Proven,
            relation_security: Vec::new(),
            view_proofs: Vec::new(),
            by_source: HashMap::from([(source.clone(), vec![ReadObjectIdentity::from(&object)])]),
            by_identity: HashMap::from([(
                ReadObjectIdentity::from(&object),
                Purity::ProvenReadOnly,
            )]),
            proved_value_columns: HashSet::new(),
        };
        assert_eq!(
            proof.statement_purity(std::slice::from_ref(&source)),
            Purity::ProvenReadOnly
        );
        assert_eq!(proof.statement_purity(&[]), Purity::Unknown);
        assert_eq!(
            proof.statement_purity(&[source, ObjectRef::new(Some("app".to_owned()), "secret")]),
            Purity::Unknown
        );
        let substituted = ReadPlanProof {
            by_identity: HashMap::new(),
            ..proof
        };
        assert_eq!(
            substituted.statement_purity(&[ObjectRef::new(Some("app".to_owned()), "orders")]),
            Purity::Unknown
        );
    }

    #[test]
    fn batched_proof_query_count_at_1_10_100_relations() {
        run_with_cx(|cx| async move {
            let mut cases = Vec::new();
            for count in [1_usize, 10, 100] {
                let chunks = count.div_ceil(32);
                let conn = ScriptedRows::new(vec![Vec::new(); 2 * chunks + 2]);
                let relations = (0..count)
                    .map(|index| ResolvedObject {
                        name: format!("T{index}"),
                        identity: ResolvedIdentity {
                            object_id: 1_000 + index as u64,
                            edition: None,
                        },
                        ..table_object()
                    })
                    .collect::<Vec<_>>();
                let started = std::time::Instant::now();
                assert_eq!(
                    resolved_relations_read_purity(&cx, &conn, &relations, &[])
                        .await
                        .expect("clean batched proof"),
                    Purity::ProvenReadOnly
                );
                let queries = conn.queries.lock().expect("queries lock");
                assert_eq!(queries.len(), 2 + 2 * chunks);
                for (_, binds) in queries.iter().take(2 * chunks) {
                    assert_eq!(binds.len(), 64, "fixed-width padded batch binds");
                }
                cases.push(serde_json::json!({
                    "relations": count,
                    "queries": queries.len(),
                    "elapsed_ms": started.elapsed().as_millis(),
                }));
            }
            write_catalog_test_artifact("batched_purity_1_10_100", &cases);
        });
    }

    #[test]
    fn relation_purity_requires_plain_policy_free_non_virtual_tables() {
        run_with_cx(|cx| async move {
            // Every catalog probe SUCCEEDS with zero rows: no object-scoped VPD
            // policy, no virtual column, and — the fix — empty-but-successful
            // ALL_POLICIES / ALL_TAB_COLS visibility probes. A successful empty
            // read is positive proof of no VPD (0 policies = nothing to prove
            // around), not blindness, so the proof is satisfied.
            let clean = ScriptedRows::new([Vec::new(), Vec::new(), Vec::new(), Vec::new()]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &clean, &[table_object()], &[])
                    .await
                    .expect("clean table proof"),
                oraclemcp_guard::Purity::ProvenReadOnly
            );
            {
                let queries = clean.queries.lock().expect("queries lock");
                assert_eq!(queries.len(), 4);
                assert_eq!(queries[0].0, POLICY_ROWS_FOR_RELATIONS_32_SQL);
                assert_eq!(queries[1].0, VIRTUAL_COLUMNS_FOR_RELATIONS_32_SQL);
                assert_eq!(queries[2].0, POLICY_CATALOG_PROOF_SQL);
                assert_eq!(queries[3].0, TARGET_COLUMN_CATALOG_PROOF_SQL);
            }

            let policy = ScriptedRows::new([vec![row(&[("POLICY_NAME", Some("P"))])]]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &policy, &[table_object()], &[])
                    .await
                    .expect("policy evidence"),
                oraclemcp_guard::Purity::Unknown
            );

            let virtual_column =
                ScriptedRows::new([Vec::new(), vec![row(&[("COLUMN_NAME", Some("TOTAL"))])]]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &virtual_column, &[table_object()], &[])
                    .await
                    .expect("virtual-column evidence"),
                oraclemcp_guard::Purity::Unknown
            );

            for object in [
                ResolvedObject {
                    kind: CatalogObjectKind::View,
                    ..table_object()
                },
                ResolvedObject {
                    db_link: Some("REMOTE".to_owned()),
                    ..table_object()
                },
                ResolvedObject {
                    identity: ResolvedIdentity {
                        object_id: 0,
                        edition: None,
                    },
                    ..table_object()
                },
            ] {
                let no_io = ScriptedRows::new([]);
                assert_eq!(
                    resolved_relations_read_purity(&cx, &no_io, std::slice::from_ref(&object), &[])
                        .await
                        .expect("unsupported relation fails closed"),
                    oraclemcp_guard::Purity::Unknown
                );
                assert!(no_io.queries.lock().expect("queries lock").is_empty());
            }
        });
    }

    fn dictionary_view_object(name: &str) -> ResolvedObject {
        ResolvedObject {
            owner: "SYS".to_owned(),
            name: name.to_owned(),
            kind: CatalogObjectKind::View,
            container: None,
            member: None,
            overloads: Vec::new(),
            quote_exact: false,
            synonym_chain: vec![SynonymHop {
                owner: "PUBLIC".to_owned(),
                name: name.to_owned(),
                identity: ResolvedIdentity {
                    object_id: 77,
                    edition: None,
                },
            }],
            db_link: None,
            identity: ResolvedIdentity {
                object_id: 88,
                edition: None,
            },
        }
    }

    fn dictionary_dependency_row() -> OracleRow {
        row(&[
            ("REFERENCED_OWNER", Some("SYS")),
            ("REFERENCED_NAME", Some("OBJ$")),
            ("REFERENCED_TYPE", Some("TABLE")),
            ("REFERENCED_LINK_NAME", None),
            ("OWNER_ORACLE_MAINTAINED", Some("Y")),
            ("DEPENDENCY_DEPTH", Some("1")),
            ("DEPENDENCY_CYCLE", Some("0")),
        ])
    }

    #[test]
    fn issue35_untrusted_and_quote_exact_application_views_are_not_eligible() {
        let mut view = dictionary_view_object("REPORTING_VIEW");
        view.owner = "APP".to_owned();
        view.synonym_chain.clear();
        assert!(trusted_view_identity_is_eligible(
            &view,
            &["APP.REPORTING_VIEW".to_owned()]
        ));
        assert!(!trusted_view_identity_is_eligible(&view, &[]));
        view.quote_exact = true;
        view.name = "reporting_view".to_owned();
        assert!(!trusted_view_identity_is_eligible(
            &view,
            &["APP.REPORTING_VIEW".to_owned()]
        ));
        assert!(trusted_view_identity_is_eligible(
            &view,
            &["app.\"reporting_view\"".to_owned()]
        ));
    }

    /// Run the trusted-view relation proof for one application view whose
    /// definition is pure; only `trusted_views` differs between calls.
    async fn application_view_purity(cx: &Cx, trusted_views: &[String]) -> (Purity, Vec<String>) {
        let source = "SELECT 1 AS N FROM DUAL";
        let source_length = source.chars().count().to_string();
        let conn = ScriptedRows::new([vec![row(&[
            ("TEXT_VC", Some(source)),
            ("TEXT_LENGTH", Some(source_length.as_str())),
            ("EDITIONING_VIEW", Some("N")),
        ])]]);
        let mut view = dictionary_view_object("REPORTING_VIEW");
        view.owner = "APP".to_owned();
        view.synonym_chain.clear();
        let cache = OracleCatalogResolverCache::new();
        let purity = resolved_relations_read_purity_with_trusted_views(
            cx,
            &conn,
            &[view],
            &[],
            TrustedViewProofPolicy {
                cache: &cache,
                context: TrustedViewProofContext {
                    fga_policy: FgaEvidencePolicy::RequireProof,
                    trusted_views,
                    policy_functions: None,
                    view_depth: 0,
                    view_path: &[],
                    state: &Mutex::new(StatementViewProofState::default()),
                },
            },
        )
        .await
        .expect("an unfinished view proof is an ordinary unproven result");
        let queries = conn
            .queries
            .lock()
            .expect("queries lock")
            .iter()
            .map(|(sql, _)| sql.clone())
            .collect();
        (purity, queries)
    }

    /// h16xc: eligibility, not source purity, gates the trusted-view proof.
    /// An unconfigured view with a pure definition must stay Unknown without
    /// reading its source; naming it in `trusted_views` is what starts the
    /// source proof. (Complete positive proofs are the live W4 issue35 cases.)
    #[test]
    fn issue35_untrusted_view_with_pure_source_stays_unknown() {
        run_with_cx(|cx| async move {
            let (_, trusted_queries) =
                application_view_purity(&cx, &["APP.REPORTING_VIEW".to_owned()]).await;
            assert_eq!(
                trusted_queries.first().map(String::as_str),
                Some(CatalogQueryId::TrustedViewText.spec().sql),
                "a configured view must start its source proof"
            );
            for untrusted in [Vec::new(), vec!["APP.OTHER_VIEW".to_owned()]] {
                let (purity, queries) = application_view_purity(&cx, &untrusted).await;
                assert_eq!(purity, Purity::Unknown, "{untrusted:?}");
                assert!(
                    queries.is_empty(),
                    "an ineligible view must not reach source proof: {queries:#?}"
                );
            }
        });
    }

    #[test]
    fn issue35_dictionary_identity_drift_refuses_before_dependency_io() {
        run_with_cx(|cx| async move {
            for (object_id, edition) in [("89", None), ("88", Some("OTHER_EDITION"))] {
                let conn = ScriptedRows::new([vec![row(&[
                    ("ORACLE_MAINTAINED", Some("Y")),
                    ("OBJECT_ID", Some(object_id)),
                    ("EDITION_NAME", edition),
                ])]]);
                assert!(
                    !dictionary_view_closure_is_proven(
                        &cx,
                        &conn,
                        &dictionary_view_object("USER_OBJECTS"),
                        &Mutex::new(StatementViewProofState::default())
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(conn.queries.lock().unwrap().len(), 1);
            }
        });
    }

    #[test]
    fn issue35_dictionary_dependency_object_flag_vetoes_maintained_owner() {
        run_with_cx(|cx| async move {
            for (flag, expected) in [("N", false), ("Y", true)] {
                let conn = ScriptedRows::new([
                    vec![row(&[
                        ("ORACLE_MAINTAINED", Some("Y")),
                        ("OBJECT_ID", Some("88")),
                        ("EDITION_NAME", None),
                    ])],
                    vec![row(&[
                        ("REFERENCED_OWNER", Some("SYSTEM")),
                        ("REFERENCED_NAME", Some("USER_VIEW")),
                        ("REFERENCED_TYPE", Some("VIEW")),
                        ("REFERENCED_LINK_NAME", None),
                        ("OBJECT_ID", Some("99")),
                        ("OBJECT_ORACLE_MAINTAINED", Some(flag)),
                        ("OWNER_ORACLE_MAINTAINED", Some("Y")),
                        ("DEPENDENCY_DEPTH", Some("1")),
                        ("DEPENDENCY_CYCLE", Some("0")),
                    ])],
                ]);
                let state = Mutex::new(StatementViewProofState::default());
                assert_eq!(
                    dictionary_view_closure_is_proven(
                        &cx,
                        &conn,
                        &dictionary_view_object("USER_OBJECTS"),
                        &state
                    )
                    .await
                    .unwrap(),
                    expected
                );
                if expected {
                    assert!(
                        state
                            .lock()
                            .unwrap()
                            .snapshot()
                            .iter()
                            .all(|proof| proof.basis == ViewProofBasis::ObjectOracleMaintained)
                    );
                }
            }
        });
    }

    #[test]
    fn issue35_dictionary_closure_consumes_the_shared_statement_budget() {
        run_with_cx(|cx| async move {
            for (previous, expected) in [(254, true), (255, false)] {
                let conn = ScriptedRows::new([
                    vec![row(&[
                        ("ORACLE_MAINTAINED", Some("Y")),
                        ("OBJECT_ID", Some("88")),
                        ("EDITION_NAME", None),
                    ])],
                    vec![dictionary_dependency_row()],
                ]);
                let mut previous_branch = StatementViewProofState::default();
                for index in 0..previous {
                    assert!(previous_branch.charge(format!("previous-branch-{index}")));
                }
                let state = Mutex::new(previous_branch);
                assert_eq!(
                    dictionary_view_closure_is_proven(
                        &cx,
                        &conn,
                        &dictionary_view_object("USER_OBJECTS"),
                        &state
                    )
                    .await
                    .unwrap(),
                    expected
                );
                if expected {
                    assert_eq!(state.lock().unwrap().identities.len(), 256);
                    assert!(
                        state
                            .lock()
                            .unwrap()
                            .snapshot()
                            .iter()
                            .any(|proof| proof.basis == ViewProofBasis::OwnerOracleMaintained)
                    );
                }
            }
        });
    }

    #[test]
    fn issue35_truncated_view_text_refused_before_recursive_proof() {
        run_with_cx(|cx| async move {
            let text = row(&[
                ("TEXT_VC", Some("SELECT 1 FROM APP.T")),
                ("TEXT_LENGTH", Some("5000")),
                ("EDITIONING_VIEW", Some("N")),
            ]);
            let conn = ScriptedRows::new([vec![text]]);
            let mut view = dictionary_view_object("REPORTING_VIEW");
            view.owner = "APP".to_owned();
            view.synonym_chain.clear();
            let cache = OracleCatalogResolverCache::new();
            let trusted_views = ["APP.REPORTING_VIEW".to_owned()];
            assert!(
                !trusted_view_source_is_proven(
                    &cx,
                    &conn,
                    &view,
                    TrustedViewProofPolicy {
                        cache: &cache,
                        context: TrustedViewProofContext {
                            fga_policy: FgaEvidencePolicy::RequireProof,
                            trusted_views: &trusted_views,
                            policy_functions: None,
                            view_depth: 0,
                            view_path: &[],
                            state: &Mutex::new(StatementViewProofState::default()),
                        },
                    },
                )
                .await
                .expect("truncated text is a normal unproven result")
            );
            assert_eq!(conn.queries.lock().expect("queries lock").len(), 1);
        });
    }

    #[test]
    fn issue35_trusted_view_with_user_function_is_refused_before_recursive_proof() {
        run_with_cx(|cx| async move {
            // This is the W4 disposable-owner shape: an owner-qualified
            // autonomous function appears in a configured trusted view.
            let source = "SELECT APP.F35_SIDE(ID) AS SIDE_ID FROM APP.T_PARENT";
            let source_length = source.chars().count().to_string();
            let text = row(&[
                ("TEXT_VC", Some(source)),
                ("TEXT_LENGTH", Some(source_length.as_str())),
                ("EDITIONING_VIEW", Some("N")),
            ]);
            let conn = ScriptedRows::new([vec![text]]);
            let mut view = dictionary_view_object("REPORTING_VIEW");
            view.owner = "APP".to_owned();
            view.synonym_chain.clear();
            let cache = OracleCatalogResolverCache::new();
            let trusted_views = ["APP.REPORTING_VIEW".to_owned()];

            assert!(
                !trusted_view_source_is_proven(
                    &cx,
                    &conn,
                    &view,
                    TrustedViewProofPolicy {
                        cache: &cache,
                        context: TrustedViewProofContext {
                            fga_policy: FgaEvidencePolicy::RequireProof,
                            trusted_views: &trusted_views,
                            policy_functions: None,
                            view_depth: 0,
                            view_path: &[],
                            state: &Mutex::new(StatementViewProofState::default()),
                        },
                    },
                )
                .await
                .expect("user-defined source call is an ordinary refusal")
            );
            assert_eq!(conn.queries.lock().expect("queries lock").len(), 1);
        });
    }

    /// The view runs with the rights of its owner, whose routines this user need not
    /// see. Its dependencies tell whether `REMAINDER` is one of them.
    #[test]
    fn a_trusted_view_is_no_proof_for_a_routine_named_like_a_built_in() {
        run_with_cx(|cx| async move {
            let remainder = "SELECT REMAINDER(ID, 2) AS R FROM APP.ORDERS";
            let argument = "SELECT REF(P.ID) AS R FROM APP.ORDERS P";
            let text = |source: &str| {
                let source_length = source.chars().count().to_string();
                vec![row(&[
                    ("TEXT_VC", Some(source)),
                    ("TEXT_LENGTH", Some(source_length.as_str())),
                    ("EDITIONING_VIEW", Some("N")),
                ])]
            };
            let dependency = |name, kind| {
                row(&[
                    ("REFERENCED_NAME", Some(name)),
                    ("REFERENCED_TYPE", Some(kind)),
                ])
            };
            let orders = || dependency("ORDERS", "TABLE");
            let dependencies = CatalogQueryId::DictionaryViewDependencies.spec().sql;
            for (source, answer, goes_on) in [
                (remainder, vec![orders()], true),
                (remainder, vec![dependency("REMAINDER", "TABLE")], true),
                (
                    remainder,
                    vec![orders(), dependency("REMAINDER", "OPERATOR")],
                    false,
                ),
                (
                    remainder,
                    vec![orders(), dependency("REMAINDER", "SYNONYM")],
                    false,
                ),
                (remainder, vec![], false),
                (
                    remainder,
                    vec![orders(); MAX_DICTIONARY_VIEW_DEPENDENCIES + 1],
                    false,
                ),
                (argument, vec![orders()], true),
                (argument, vec![orders(), dependency("P", "PACKAGE")], false),
                (
                    argument,
                    vec![orders(), dependency("ID", "FUNCTION")],
                    false,
                ),
            ] {
                let conn = ScriptedRows::new([text(source), answer]);
                let mut view = dictionary_view_object("REPORTING_VIEW");
                view.owner = "APP".to_owned();
                view.synonym_chain.clear();
                let proven = trusted_view_source_is_proven(
                    &cx,
                    &conn,
                    &view,
                    TrustedViewProofPolicy {
                        cache: &OracleCatalogResolverCache::new(),
                        context: TrustedViewProofContext {
                            fga_policy: FgaEvidencePolicy::RequireProof,
                            trusted_views: &["APP.REPORTING_VIEW".to_owned()],
                            policy_functions: None,
                            view_depth: 0,
                            view_path: &[],
                            state: &Mutex::new(StatementViewProofState::default()),
                        },
                    },
                )
                .await;
                assert!(
                    !matches!(proven, Ok(true)),
                    "the script ends before a proof"
                );
                let queries = conn.queries.lock().expect("queries lock");
                assert_eq!(queries[1].0, dependencies);
                // The relations of the view are only read for a clean answer.
                assert_eq!(queries.len() > 2, goes_on, "{}", queries.len());
            }
        });
    }

    #[test]
    fn issue35_legacy_text_vc_absence_refuses_without_reading_long_source() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::results([
                Err(DbError::Query(
                    "ORA-00904: \"TEXT_VC\": invalid identifier".to_owned(),
                )),
                Ok(vec![row(&[
                    ("TEXT_LENGTH", Some("19")),
                    ("EDITIONING_VIEW", Some("N")),
                ])]),
            ]);
            let mut view = dictionary_view_object("REPORTING_VIEW");
            view.owner = "APP".to_owned();
            view.synonym_chain.clear();
            let cache = OracleCatalogResolverCache::new();
            let trusted_views = ["APP.REPORTING_VIEW".to_owned()];

            assert!(
                !trusted_view_source_is_proven(
                    &cx,
                    &conn,
                    &view,
                    TrustedViewProofPolicy {
                        cache: &cache,
                        context: TrustedViewProofContext {
                            fga_policy: FgaEvidencePolicy::RequireProof,
                            trusted_views: &trusted_views,
                            policy_functions: None,
                            view_depth: 0,
                            view_path: &[],
                            state: &Mutex::new(StatementViewProofState::default()),
                        },
                    },
                )
                .await
                .expect("legacy source metadata is an honest refusal")
            );
            let queries = conn.queries.lock().expect("queries lock");
            assert_eq!(queries.len(), 2);
            assert_eq!(queries[0].0, CatalogQueryId::TrustedViewText.spec().sql);
            assert_eq!(
                queries[1].0,
                CatalogQueryId::TrustedViewTextLegacyMetadata.spec().sql
            );
            assert!(!queries[1].0.contains(" text "));
        });
    }

    #[test]
    fn issue35_nested_view_cycle_refused_before_view_source_io() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([]);
            let mut view = dictionary_view_object("REPORTING_VIEW");
            view.owner = "APP".to_owned();
            view.synonym_chain.clear();
            let view_path = vec![ReadObjectIdentity::from(&view)];
            let cache = OracleCatalogResolverCache::new();
            let trusted_views = ["APP.REPORTING_VIEW".to_owned()];

            assert!(
                !trusted_view_source_is_proven(
                    &cx,
                    &conn,
                    &view,
                    TrustedViewProofPolicy {
                        cache: &cache,
                        context: TrustedViewProofContext {
                            fga_policy: FgaEvidencePolicy::RequireProof,
                            trusted_views: &trusted_views,
                            policy_functions: None,
                            view_depth: 1,
                            view_path: &view_path,
                            state: &Mutex::new(StatementViewProofState::default()),
                        },
                    },
                )
                .await
                .expect("cycle is a normal unproven result")
            );
            assert!(conn.queries.lock().expect("queries lock").is_empty());
        });
    }

    #[test]
    fn issue35_view_depth_cap_refused_before_view_source_io() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([]);
            let mut view = dictionary_view_object("REPORTING_VIEW");
            view.owner = "APP".to_owned();
            view.synonym_chain.clear();
            let cache = OracleCatalogResolverCache::new();
            let trusted_views = ["APP.REPORTING_VIEW".to_owned()];

            assert!(
                !trusted_view_source_is_proven(
                    &cx,
                    &conn,
                    &view,
                    TrustedViewProofPolicy {
                        cache: &cache,
                        context: TrustedViewProofContext {
                            fga_policy: FgaEvidencePolicy::RequireProof,
                            trusted_views: &trusted_views,
                            policy_functions: None,
                            view_depth: MAX_TRUSTED_VIEW_DEPTH,
                            view_path: &[],
                            state: &Mutex::new(StatementViewProofState::default()),
                        },
                    },
                )
                .await
                .expect("depth cap is a normal unproven result")
            );
            assert!(conn.queries.lock().expect("queries lock").is_empty());
        });
    }

    #[test]
    fn issue35_dictionary_view_admitted_only_with_oracle_maintained_closure() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                vec![row(&[
                    ("ORACLE_MAINTAINED", Some("Y")),
                    ("OBJECT_ID", Some("88")),
                    ("EDITION_NAME", None),
                ])],
                vec![dictionary_dependency_row()],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ]);
            assert_eq!(
                resolved_relations_read_purity(
                    &cx,
                    &conn,
                    &[dictionary_view_object("USER_OBJECTS")],
                    &[],
                )
                .await
                .expect("complete Oracle-maintained closure"),
                Purity::ProvenReadOnly
            );
            let queries = conn.queries.lock().expect("queries lock");
            assert_eq!(queries.len(), 6);
            assert_eq!(
                queries[0].0,
                CatalogQueryId::DictionaryViewIdentity.spec().sql
            );
            assert_eq!(
                queries[1].0,
                CatalogQueryId::DictionaryViewDependencies.spec().sql
            );
        });
    }

    #[test]
    fn issue35_local_object_named_like_dictionary_view_is_not_eligible() {
        run_with_cx(|cx| async move {
            let mut local = dictionary_view_object("USER_OBJECTS");
            local.owner = "APP".to_owned();
            local.synonym_chain.clear();
            let conn = ScriptedRows::new([]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &conn, &[local], &[])
                    .await
                    .expect("ineligible view stays unknown"),
                Purity::Unknown
            );
            assert!(conn.queries.lock().expect("queries lock").is_empty());
        });
    }

    #[test]
    fn issue35_private_synonym_shadow_is_not_eligible() {
        run_with_cx(|cx| async move {
            let mut private = dictionary_view_object("USER_OBJECTS");
            private.synonym_chain[0].owner = "APP".to_owned();
            let conn = ScriptedRows::new([]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &conn, &[private], &[])
                    .await
                    .expect("private synonym remains unproven"),
                Purity::Unknown
            );
            assert!(conn.queries.lock().expect("queries lock").is_empty());
        });
    }

    #[test]
    fn issue35_free23_dictionary_views_live_e2e_oracle() {
        if std::env::var("ORACLEMCP_ISSUE35_LIVE").as_deref() != Ok("1") {
            eprintln!("[issue35-live] SKIP; set ORACLEMCP_ISSUE35_LIVE=1");
            return;
        }
        run_with_cx(|cx| async move {
            let password = std::env::var("ORACLE_MATRIX_FREE23_PASSWORD")
                .expect("FREE23 E2E_ORACLE password missing");
            let dsn = std::env::var("ORACLE_MATRIX_FREE23_DSN")
                .unwrap_or_else(|_| "localhost:1523/FREEPDB1".to_owned());
            assert!(
                dsn.starts_with("localhost:") || dsn.starts_with("127.0.0.1:"),
                "issue35 live proof runs only against the local FREE23 lab"
            );
            let conn = RustOracleConnection::connect(
                &cx,
                OracleConnectOptions {
                    connect_string: dsn,
                    username: Some("E2E_ORACLE".to_owned()),
                    password: Some(password),
                    auth_adapter: AuthAdapter::Password,
                    ..Default::default()
                },
            )
            .await
            .expect("FREE23 E2E_ORACLE connection");
            let cache = OracleCatalogResolverCache::default();
            for name in ["USER_OBJECTS", "USER_TAB_COLUMNS", "USER_SEQUENCES"] {
                let plan = oraclemcp_guard::semantic_read_plan_checked(&format!(
                    "SELECT * FROM {name} WHERE 1 = 0"
                ))
                .expect("dictionary read has a bounded semantic plan");
                let relations = resolve_semantic_read_relations(&cx, &conn, &cache, &plan)
                    .await
                    .expect("dictionary identity resolves through PUBLIC");
                assert_eq!(relations.len(), 1, "exact dictionary relation: {name}");
                let purity = resolved_relations_read_purity(&cx, &conn, &relations, &[])
                    .await
                    .expect("dictionary closure catalog query succeeds");
                println!(
                    "{}",
                    serde_json::json!({
                        "case_id": format!("issue35_{name}").to_ascii_lowercase(),
                        "purity": format!("{purity:?}"),
                    })
                );
                assert_eq!(purity, Purity::ProvenReadOnly, "{name} closure");
            }
        });
    }

    fn issue30_virtual_column_row(
        column: &str,
        hidden: &str,
        generated: &str,
        expression: &str,
    ) -> OracleRow {
        row(&[
            ("OWNER", Some("APP")),
            ("TABLE_NAME", Some("ORDERS")),
            ("COLUMN_NAME", Some(column)),
            ("HIDDEN_COLUMN", Some(hidden)),
            ("USER_GENERATED", Some(generated)),
            ("DATA_DEFAULT", Some(expression)),
        ])
    }

    #[test]
    fn issue30_hidden_system_virtual_column_is_ignored_when_unreferenced() {
        run_with_cx(|cx| async move {
            for (column, expression) in [
                ("SYS_NC00003$", "UPPER(\"LABEL\")"),
                ("SYS_STU$123", "SYS_OP_COMBINED_HASH(\"LABEL\",\"ID\")"),
                (
                    "SYS_IME_OSON_123",
                    "OSON(\"DOC\" FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR)",
                ),
            ] {
                let conn = ScriptedRows::new([
                    Vec::new(),
                    vec![issue30_virtual_column_row(column, "YES", "NO", expression)],
                    Vec::new(),
                    Vec::new(),
                ]);
                assert_eq!(
                    resolved_relations_read_purity(&cx, &conn, &[table_object()], &[])
                        .await
                        .expect("bounded complete built-in expression"),
                    Purity::ProvenReadOnly,
                );
            }
        });
    }

    #[test]
    fn issue30_user_visible_virtual_column_stays_unknown() {
        run_with_cx(|cx| async move {
            for (hidden, generated, values) in [
                ("NO", "YES", Vec::new()),
                (
                    "YES",
                    "NO",
                    vec![RawName::new(
                        [RawNamePart::unquoted("SYS_NC00003$")],
                        SyntacticRole::ValuePosition,
                    )],
                ),
            ] {
                let conn = ScriptedRows::new([
                    Vec::new(),
                    vec![issue30_virtual_column_row(
                        "SYS_NC00003$",
                        hidden,
                        generated,
                        "UPPER(\"LABEL\")",
                    )],
                ]);
                assert_eq!(
                    resolved_relations_read_purity(&cx, &conn, &[table_object()], &values)
                        .await
                        .expect("visible or referenced virtual column"),
                    Purity::Unknown,
                );
            }
        });
    }

    #[test]
    fn user_virtual_arithmetic_is_readable_but_callable_expression_refuses() {
        run_with_cx(|cx| async move {
            for (expression, expected) in [
                ("\"N_VAL\"+1", Purity::ProvenReadOnly),
                ("APP.CANARY_FN(\"N_VAL\")", Purity::Unknown),
                ("\"N_VAL\"+APP.CANARY_FN(1)", Purity::Unknown),
            ] {
                let conn = ScriptedRows::new([
                    Vec::new(),
                    vec![issue30_virtual_column_row(
                        "VIRTUAL_VAL",
                        "NO",
                        "YES",
                        expression,
                    )],
                    Vec::new(),
                    Vec::new(),
                ]);
                let values = [RawName::new(
                    [RawNamePart::unquoted("N_VAL")],
                    SyntacticRole::ValuePosition,
                )];
                assert_eq!(
                    resolved_relations_read_purity(&cx, &conn, &[table_object()], &values)
                        .await
                        .expect("complete virtual-column metadata"),
                    expected,
                    "{expression}"
                );
            }
        });
    }

    #[test]
    fn issue30_hidden_column_calling_user_function_stays_unknown() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                Vec::new(),
                vec![issue30_virtual_column_row(
                    "SYS_NC00003$",
                    "YES",
                    "NO",
                    "APP.CANARY_FN(\"LABEL\")",
                )],
            ]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &conn, &[table_object()], &[])
                    .await
                    .expect("user routine evidence"),
                Purity::Unknown,
            );
        });
    }

    #[test]
    fn issue30_truncated_data_default_stays_unknown() {
        run_with_cx(|cx| async move {
            let truncated = " ".repeat(4000);
            let conn = ScriptedRows::new([
                Vec::new(),
                vec![issue30_virtual_column_row(
                    "SYS_NC00003$",
                    "YES",
                    "NO",
                    &truncated,
                )],
            ]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &conn, &[table_object()], &[])
                    .await
                    .expect("truncated expression evidence"),
                Purity::Unknown,
            );
            let mut capped =
                issue30_virtual_column_row("SYS_NC00004$", "YES", "NO", "UPPER(\"LABEL\")");
            capped
                .columns
                .iter_mut()
                .find(|(name, _)| name == "DATA_DEFAULT")
                .expect("synthetic expression cell")
                .1
                .source_length = Some(5000);
            let conn = ScriptedRows::new([Vec::new(), vec![capped]]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &conn, &[table_object()], &[])
                    .await
                    .expect("driver capped expression evidence"),
                Purity::Unknown,
            );
        });
    }

    struct FixedPolicyProver {
        proves: bool,
        calls: Mutex<Vec<PolicyFunctionRef>>,
    }

    #[async_trait::async_trait(?Send)]
    impl PolicyFunctionProver for FixedPolicyProver {
        async fn proves_policy_function(
            &self,
            _cx: &Cx,
            _conn: &dyn OracleConnection,
            function: &PolicyFunctionRef,
        ) -> Result<bool, DbError> {
            self.calls.lock().unwrap().push(function.clone());
            Ok(self.proves)
        }
    }

    fn policy_row(object: &str, owner: Option<&str>, function: Option<&str>) -> OracleRow {
        row(&[
            ("OBJECT_OWNER", Some("APP")),
            ("OBJECT_NAME", Some(object)),
            ("POLICY_NAME", Some("SYNTHETIC_VPD")),
            ("PF_OWNER", owner),
            ("PACKAGE", None),
            ("FUNCTION", function),
        ])
    }

    /// The port only narrows a refusal: without a prover, or when it does not
    /// prove every policy function, a VPD table stays Unknown.
    #[test]
    fn vpd_policy_rows_are_proven_only_through_the_policy_function_prover() {
        run_with_cx(|cx| async move {
            let purity = |rows: Vec<OracleRow>, prover: Option<&'static FixedPolicyProver>| {
                let cx = cx.clone();
                async move {
                    let conn = ScriptedRows::new([rows, Vec::new(), Vec::new(), Vec::new()]);
                    let state = Mutex::new(StatementViewProofState::default());
                    resolved_relations_read_purity_inner(
                        &cx,
                        &conn,
                        &[table_object()],
                        &[],
                        &state,
                        prover.map(|prover| prover as &dyn PolicyFunctionProver),
                    )
                    .await
                    .expect("policy evidence")
                }
            };
            let yes: &'static FixedPolicyProver = Box::leak(Box::new(FixedPolicyProver {
                proves: true,
                calls: Mutex::new(Vec::new()),
            }));
            let no: &'static FixedPolicyProver = Box::leak(Box::new(FixedPolicyProver {
                proves: false,
                calls: Mutex::new(Vec::new()),
            }));
            let proven = vec![policy_row("ORDERS", Some("APP"), Some("POLICY_FN"))];
            assert_eq!(purity(proven.clone(), None).await, Purity::Unknown);
            assert_eq!(purity(proven.clone(), Some(no)).await, Purity::Unknown);
            assert_eq!(
                purity(proven.clone(), Some(yes)).await,
                Purity::ProvenReadOnly
            );
            assert_eq!(
                yes.calls.lock().unwrap().as_slice(),
                [PolicyFunctionRef {
                    owner: "APP".into(),
                    package: None,
                    function: "POLICY_FN".into(),
                }]
            );
            // Two policies naming one function are proven once.
            yes.calls.lock().unwrap().clear();
            let twice = vec![proven[0].clone(), proven[0].clone()];
            assert_eq!(purity(twice, Some(yes)).await, Purity::ProvenReadOnly);
            assert_eq!(yes.calls.lock().unwrap().len(), 1);
            // Uncertain rows are refused before the prover is consulted.
            yes.calls.lock().unwrap().clear();
            for rows in [
                vec![policy_row("ORDERS", None, Some("POLICY_FN"))],
                vec![policy_row("ORDERS", Some("APP"), None)],
                vec![policy_row("OTHER", Some("APP"), Some("POLICY_FN"))],
                vec![proven[0].clone(); 257],
            ] {
                assert_eq!(purity(rows, Some(yes)).await, Purity::Unknown);
            }
            assert!(yes.calls.lock().unwrap().is_empty());
        });
    }

    /// Default-build differential for the VPD and virtual-column metadata
    /// boundary.  Only a complete, successful clean snapshot earns the
    /// `READ_ONLY`-permitting purity proof.  A visible VPD policy is
    /// deliberately `Unknown`; unavailable policy or column metadata aborts
    /// the proof, which the dispatcher turns into its fail-closed refusal.
    #[test]
    fn default_resolver_vpd_metadata_never_grants_read_only_on_uncertainty() {
        run_with_cx(|cx| async move {
            let clean = ScriptedRows::new([Vec::new(), Vec::new(), Vec::new(), Vec::new()]);
            assert_eq!(
                resolved_relations_read_purity(&cx, &clean, &[table_object()], &[])
                    .await
                    .expect("complete clean metadata proves read-only"),
                oraclemcp_guard::Purity::ProvenReadOnly
            );

            let vpd = ScriptedRows::new([vec![row(&[("POLICY_NAME", Some("SYNTHETIC_VPD"))])]]);
            let vpd_purity = resolved_relations_read_purity(&cx, &vpd, &[table_object()], &[])
                .await
                .expect("visible VPD is a normal, non-error metadata answer");
            assert_eq!(vpd_purity, oraclemcp_guard::Purity::Unknown);
            assert!(
                !vpd_purity.permits_safe(),
                "a table with a SELECT VPD policy must not be admitted at READ_ONLY"
            );

            for (name, responses, expected_probe) in [
                (
                    "policy catalog",
                    vec![Err(DbError::Query(
                        "ORA-00942: ALL_POLICIES unavailable".to_owned(),
                    ))],
                    POLICY_ROWS_FOR_RELATIONS_32_SQL,
                ),
                (
                    "column catalog",
                    vec![
                        Ok(Vec::new()),
                        Err(DbError::Query(
                            "ORA-00942: ALL_TAB_COLS unavailable".to_owned(),
                        )),
                    ],
                    VIRTUAL_COLUMNS_FOR_RELATIONS_32_SQL,
                ),
            ] {
                let blind = ScriptedRows::results(responses);
                let refusal =
                    resolved_relations_read_purity(&cx, &blind, &[table_object()], &[]).await;
                assert!(
                    refusal.is_err(),
                    "unavailable {name} metadata must abort the proof so dispatch refuses; got {refusal:?}"
                );
                assert!(
                    blind
                        .queries
                        .lock()
                        .expect("queries lock")
                        .iter()
                        .any(|(sql, _)| sql == expected_probe),
                    "the intended {name} boundary must be queried before refusal"
                );
            }

            // The object-scoped probes above are not sufficient evidence by
            // themselves: both readability proofs must run and must propagate
            // their own errors.  Keep these separate from the earlier cases so
            // deleting either proof cannot be masked by an earlier query
            // failure.
            for (name, responses, expected_proof) in [
                (
                    "ALL_POLICIES readability proof",
                    vec![
                        Ok(Vec::new()),
                        Ok(Vec::new()),
                        Err(DbError::Query(
                            "ORA-00942: ALL_POLICIES readability proof unavailable".to_owned(),
                        )),
                    ],
                    POLICY_CATALOG_PROOF_SQL,
                ),
                (
                    "ALL_TAB_COLS readability proof",
                    vec![
                        Ok(Vec::new()),
                        Ok(Vec::new()),
                        Ok(Vec::new()),
                        Err(DbError::Query(
                            "ORA-00942: ALL_TAB_COLS readability proof unavailable".to_owned(),
                        )),
                    ],
                    TARGET_COLUMN_CATALOG_PROOF_SQL,
                ),
            ] {
                let blind = ScriptedRows::results(responses);
                let refusal =
                    resolved_relations_read_purity(&cx, &blind, &[table_object()], &[]).await;
                assert!(
                    refusal.is_err(),
                    "unavailable {name} must abort the proof so dispatch refuses; got {refusal:?}"
                );
                assert!(
                    blind
                        .queries
                        .lock()
                        .expect("queries lock")
                        .iter()
                        .any(|(sql, _)| sql == expected_proof),
                    "the {name} query itself must be reached before refusal"
                );
            }
        });
    }

    #[test]
    fn object_rows_reject_invalid_and_wrong_edition_evidence() {
        let mut context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(7));
        context.edition = Some("BLUE".to_owned());
        let valid = row(&[
            ("OWNER", Some("APP")),
            ("OBJECT_NAME", Some("ORDERS")),
            ("OBJECT_TYPE", Some("TABLE")),
            ("OBJECT_ID", Some("42")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ]);
        assert!(ObjectFact::from_row(&valid, &context).is_some());
        let wrong_edition = row(&[
            ("OWNER", Some("APP")),
            ("OBJECT_NAME", Some("F")),
            ("OBJECT_TYPE", Some("FUNCTION")),
            ("OBJECT_ID", Some("43")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", Some("GREEN")),
        ]);
        assert!(ObjectFact::from_row(&wrong_edition, &context).is_none());
    }

    #[test]
    fn zero_arg_filter_keeps_only_overloads_without_required_inputs() {
        let rows = vec![
            ArgumentFact {
                subprogram_id: 1,
                overload: Some("1".to_owned()),
                position: 0,
                data_level: 0,
                in_out: "OUT".to_owned(),
                defaulted: false,
                argument_name: None,
                data_type: None,
            },
            ArgumentFact {
                subprogram_id: 2,
                overload: Some("2".to_owned()),
                position: 0,
                data_level: 0,
                in_out: "OUT".to_owned(),
                defaulted: false,
                argument_name: None,
                data_type: None,
            },
            ArgumentFact {
                subprogram_id: 2,
                overload: Some("2".to_owned()),
                position: 1,
                data_level: 0,
                in_out: "IN".to_owned(),
                defaulted: false,
                argument_name: None,
                data_type: None,
            },
            ArgumentFact {
                subprogram_id: 3,
                overload: Some("3".to_owned()),
                position: 0,
                data_level: 0,
                in_out: "OUT".to_owned(),
                defaulted: false,
                argument_name: None,
                data_type: None,
            },
            ArgumentFact {
                subprogram_id: 3,
                overload: Some("3".to_owned()),
                position: 1,
                data_level: 0,
                in_out: "IN".to_owned(),
                defaulted: true,
                argument_name: None,
                data_type: None,
            },
        ];
        let overloads = callable_overloads(&rows, true).expect("bounded overload set");
        assert_eq!(
            overloads
                .overloads
                .iter()
                .map(|item| item.subprogram_id)
                .collect::<Vec<_>>(),
            [1, 3]
        );
    }

    #[test]
    fn unshadowed_qualified_value_resolves_as_zero_arg_package_member() {
        run_with_cx(|cx| async move {
            let conn = ScriptedRows::new([
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![row(&[
                    ("OWNER", Some("APP")),
                    ("SYNONYM_NAME", Some("PKG_ALIAS")),
                    ("TABLE_OWNER", Some("APP")),
                    ("TABLE_NAME", Some("PKG")),
                    ("DB_LINK", None),
                    ("OBJECT_ID", Some("101")),
                    ("STATUS", Some("VALID")),
                    ("EDITION_NAME", None),
                ])],
                vec![row(&[
                    ("OWNER", Some("APP")),
                    ("OBJECT_NAME", Some("PKG")),
                    ("OBJECT_TYPE", Some("PACKAGE")),
                    ("OBJECT_ID", Some("102")),
                    ("STATUS", Some("VALID")),
                    ("EDITION_NAME", None),
                ])],
                vec![row(&[
                    ("SUBPROGRAM_ID", Some("1")),
                    ("OVERLOAD", None),
                    ("POSITION", Some("0")),
                    ("DATA_LEVEL", Some("0")),
                    ("IN_OUT", Some("OUT")),
                    ("DEFAULTED", Some("N")),
                ])],
            ]);
            let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(11));
            let raw = RawName::new(
                [
                    RawNamePart::unquoted("pkg_alias"),
                    RawNamePart::unquoted("zero"),
                ],
                SyntacticRole::ValuePosition,
            );
            let lookup = DictionaryLookup {
                cx: &cx,
                conn: &conn,
                context: &context,
            };

            let Resolution::Resolved(resolved) = lookup
                .resolve_value(&raw, &["PKG_ALIAS".to_owned(), "ZERO".to_owned()])
                .await
                .expect("dictionary resolution")
            else {
                panic!("unshadowed package.member must resolve");
            };
            assert_eq!(resolved.kind, CatalogObjectKind::Function);
            assert_eq!(resolved.name, "ZERO");
            assert_eq!(resolved.container.as_ref().unwrap().name, "PKG");
            assert_eq!(resolved.synonym_chain.len(), 1);
            assert_eq!(resolved.overloads.len(), 1);
        });
    }

    #[test]
    fn snapshot_rejects_generation_role_scope_or_name_misses() {
        let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(4));
        let loaded = RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor);
        let mut entries = HashMap::new();
        entries.insert(
            loaded.clone(),
            Resolution::Resolved(Box::new(ResolvedObject {
                owner: "APP".to_owned(),
                name: "ORDERS".to_owned(),
                kind: CatalogObjectKind::Table,
                container: None,
                member: None,
                overloads: Vec::new(),
                quote_exact: false,
                synonym_chain: Vec::new(),
                db_link: None,
                identity: ResolvedIdentity {
                    object_id: 44,
                    edition: None,
                },
            })),
        );
        let resolver = OracleCatalogResolver {
            context: context.clone(),
            entries,
        };
        assert!(matches!(
            resolver.resolve(&loaded, &context),
            Resolution::Resolved(_)
        ));
        let mut stale = context.clone();
        stale.generation = oraclemcp_guard::CatalogGeneration(5);
        assert_eq!(resolver.resolve(&loaded, &stale), Resolution::Unresolved);
        let mut role_drift = context.clone();
        role_drift.enabled_roles.insert("REPORTER".to_owned());
        assert_eq!(
            resolver.resolve(&loaded, &role_drift),
            Resolution::Unresolved
        );
        let mut scope_drift = context.clone();
        scope_drift
            .statement_scope
            .aliases
            .push(RawNamePart::unquoted("o"));
        assert_eq!(
            resolver.resolve(&loaded, &scope_drift),
            Resolution::Unresolved
        );
        let missing = RawName::new(
            [RawNamePart::unquoted("customers")],
            SyntacticRole::FromFactor,
        );
        assert_eq!(resolver.resolve(&missing, &context), Resolution::Unresolved);
    }

    #[test]
    fn synonym_walk_rejects_cycles_and_overlong_chains() {
        let mut visited = HashSet::new();
        assert!(record_synonym_visit(&mut visited, "APP", "A", 0));
        assert!(record_synonym_visit(&mut visited, "APP", "B", 1));
        assert!(!record_synonym_visit(&mut visited, "APP", "A", 2));

        let mut fresh = HashSet::new();
        assert!(!record_synonym_visit(
            &mut fresh,
            "APP",
            "TOO_DEEP",
            MAX_SYNONYM_HOPS
        ));
    }

    #[test]
    fn remote_alternative_never_becomes_a_resolved_identity() {
        let local = Resolution::Resolved(Box::new(ResolvedObject {
            owner: "APP".to_owned(),
            name: "P".to_owned(),
            kind: CatalogObjectKind::Procedure,
            container: None,
            member: None,
            overloads: Vec::new(),
            quote_exact: false,
            synonym_chain: Vec::new(),
            db_link: None,
            identity: ResolvedIdentity {
                object_id: 9,
                edition: None,
            },
        }));
        let remote = Resolution::Remote {
            db_link: RawNamePart::unquoted("REMOTE_DB"),
        };
        assert_eq!(
            merge_alternatives(local.clone(), remote.clone()),
            Resolution::Unresolved
        );
        assert_eq!(merge_alternatives(remote, local), Resolution::Unresolved);
    }

    fn resolved_table(object_id: u64) -> Resolution {
        Resolution::Resolved(Box::new(ResolvedObject {
            owner: "APP".to_owned(),
            name: "ORDERS".to_owned(),
            kind: CatalogObjectKind::Table,
            container: None,
            member: None,
            overloads: Vec::new(),
            quote_exact: false,
            synonym_chain: Vec::new(),
            db_link: None,
            identity: ResolvedIdentity {
                object_id,
                edition: None,
            },
        }))
    }

    fn cache_context(cache: &OracleCatalogResolverCache) -> ResolveCtx {
        let mut context = ResolveCtx::new("APP", "APP", cache.generation());
        context.edition = Some("ORA$BASE".to_owned());
        context
    }

    fn publish_one(
        cache: &OracleCatalogResolverCache,
        name: &RawName,
        context: &ResolveCtx,
        resolution: Resolution,
    ) -> bool {
        cache.publish(
            context.generation,
            context,
            HashMap::from([(name.clone(), resolution)]),
        )
    }

    #[test]
    fn every_catalog_mutation_reason_advances_monotonically_and_clears_entries() {
        let cache = OracleCatalogResolverCache::new();
        let name = RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor);
        let reasons = [
            CatalogInvalidation::Ddl,
            CatalogInvalidation::Synonym,
            CatalogInvalidation::Package,
            CatalogInvalidation::Overload,
            CatalogInvalidation::CurrentSchema,
            CatalogInvalidation::Edition,
            CatalogInvalidation::Roles,
            CatalogInvalidation::Reconnect,
            CatalogInvalidation::SessionContextChanged,
            CatalogInvalidation::SemanticProofRefresh,
        ];
        let mut prior = cache.generation().0;
        for reason in reasons {
            let context = cache_context(&cache);
            assert!(publish_one(&cache, &name, &context, resolved_table(prior)));
            assert_eq!(cache.len(), 1);
            let next = cache.invalidate(reason).0;
            assert_eq!(next, prior + 1);
            assert_eq!(
                cache.catalog_change_generation().0,
                if reason == CatalogInvalidation::SemanticProofRefresh {
                    prior
                } else {
                    next
                }
            );
            assert!(cache.is_empty());
            assert_eq!(cache.resolve(&name, &context), Resolution::Unresolved);
            prior = next;
        }
    }

    #[test]
    fn policy_catalog_probe_is_generation_scoped_and_non_authorizing() {
        let cache = OracleCatalogResolverCache::new();
        let probe = OraclePolicyCatalogProbe {
            visibility: OraclePolicyCatalogVisibility::Unavailable,
            visible_policy_rows_probe: None,
            detail: "ALL_POLICIES visibility probe exceeded its 1000 ms observation deadline; policy absence is not proven".to_owned(),
        };
        cache.cache_policy_catalog_probe(probe.clone());
        assert_eq!(cache.policy_catalog_probe(), Some(probe));

        cache.invalidate(CatalogInvalidation::Reconnect);
        assert_eq!(cache.policy_catalog_probe(), None);
    }

    #[test]
    fn unavailable_policy_catalog_probe_expires_without_reconnecting() {
        let cache = OracleCatalogResolverCache::new();
        cache.cache_policy_catalog_probe(unavailable_policy_probe(
            "transient connect failure".to_owned(),
        ));
        assert!(
            cache.policy_catalog_probe().is_some(),
            "failure has a bounded retry cooldown"
        );
        cache
            .state
            .write()
            .unwrap()
            .policy_catalog_probe_recorded_at =
            Some(std::time::Instant::now() - Duration::from_secs(2));
        assert_eq!(
            cache.policy_catalog_probe(),
            None,
            "retry after TTL, without invalidating the generation"
        );
        let recovered = OraclePolicyCatalogProbe {
            visibility: OraclePolicyCatalogVisibility::NoPolicyRowsVisible,
            visible_policy_rows_probe: Some(false),
            detail: "visibility recovered".to_owned(),
        };
        cache.cache_policy_catalog_probe(recovered.clone());
        assert_eq!(cache.policy_catalog_probe(), Some(recovered));
    }

    #[test]
    fn observation_catalog_deadline_starts_after_bounded_acquisition() {
        run_with_cx(|cx| async move {
            let mut conn = ScriptedRows::new([vec![OracleRow {
                columns: vec![(
                    "VISIBLE_POLICY_ROWS".to_owned(),
                    OracleCell::new("NUMBER", Some("1".to_owned())),
                )],
            }]]);
            conn.acquisition_delay = Duration::from_millis(1100);
            let probe = bounded_policy_catalog_probe(&cx, &conn).await;
            assert_eq!(
                probe.visibility,
                OraclePolicyCatalogVisibility::PolicyRowsVisible,
                "a successful logon longer than the catalog budget must still permit catalog observation"
            );
            assert_eq!(conn.queries.lock().unwrap().len(), 1);
        });
    }

    #[test]
    fn stalled_policy_catalog_probe_degrades_to_a_typed_observation() {
        run_with_cx(|cx| async move {
            let conn = StalledPolicyProbe::default();
            let probe = bounded_policy_catalog_probe(&cx, &conn).await;
            assert_eq!(conn.retired.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(*conn.cleanup.lock().unwrap(), ["cancel", "close"]);
            assert_eq!(probe.visibility, OraclePolicyCatalogVisibility::Unavailable);
            assert_eq!(probe.visible_policy_rows_probe, None);
            assert!(
                probe.detail.contains("1000 ms deadline"),
                "timeout must be visible to the caller: {probe:?}"
            );
        });
    }

    #[test]
    fn timed_out_observation_closes_even_when_cancel_fails() {
        run_with_cx(|cx| async move {
            let mut conn = StalledPolicyProbe::default();
            conn.cancel_fails = true;
            let probe = bounded_policy_catalog_probe(&cx, &conn).await;
            assert_eq!(probe.visibility, OraclePolicyCatalogVisibility::Unavailable);
            assert_eq!(*conn.cleanup.lock().unwrap(), ["cancel", "close"]);
            assert!(probe.detail.contains("cancel failed"));
            assert_eq!(conn.retired.load(std::sync::atomic::Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn stalled_relation_policy_and_session_observation_degrades_without_refusal() {
        run_with_cx(|cx| async move {
            let conn = StalledPolicyProbe::default();
            let observation = observe_vpd_rls_for_relations(&cx, &conn, &[table_object()]).await;
            assert_eq!(
                observation.status,
                OracleVpdRlsObservationStatus::VisibilityUnavailable
            );
            assert_eq!(
                observation.all_policies_probe.visibility,
                OraclePolicyCatalogVisibility::Unavailable
            );
            assert!(
                observation.detail.contains("1000 ms deadline"),
                "the bounded relation/session observation must remain explicit: {observation:?}"
            );
            assert!(observation.policies.is_empty());
            assert_eq!(conn.retired.load(std::sync::atomic::Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn cache_key_is_exact_for_schema_edition_roles_scope_and_quote_identity() {
        let cache = OracleCatalogResolverCache::new();
        let unquoted = RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor);
        let quoted = RawName::new([RawNamePart::quoted("ORDERS")], SyntacticRole::FromFactor);
        let context = cache_context(&cache);
        assert!(publish_one(&cache, &unquoted, &context, resolved_table(71)));
        assert!(matches!(
            cache.resolve(&unquoted, &context),
            Resolution::Resolved(_)
        ));
        assert_eq!(cache.resolve(&quoted, &context), Resolution::Unresolved);

        let mut changed = context.clone();
        changed.current_schema = "OTHER".to_owned();
        assert_eq!(cache.resolve(&unquoted, &changed), Resolution::Unresolved);
        changed = context.clone();
        changed.edition = Some("BLUE".to_owned());
        assert_eq!(cache.resolve(&unquoted, &changed), Resolution::Unresolved);
        changed = context.clone();
        changed.enabled_roles.insert("REPORTER".to_owned());
        assert_eq!(cache.resolve(&unquoted, &changed), Resolution::Unresolved);
        changed = context.clone();
        changed
            .statement_scope
            .aliases
            .push(RawNamePart::unquoted("o"));
        assert_eq!(cache.resolve(&unquoted, &changed), Resolution::Unresolved);
    }

    #[test]
    fn stale_publication_cannot_cross_an_invalidation_race() {
        let cache = Arc::new(OracleCatalogResolverCache::new());
        let context = cache_context(&cache);
        let name = RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor);
        let barrier = Arc::new(Barrier::new(2));
        let invalidator_cache = Arc::clone(&cache);
        let invalidator_barrier = Arc::clone(&barrier);
        let invalidator = thread::spawn(move || {
            invalidator_barrier.wait();
            invalidator_cache.invalidate(CatalogInvalidation::Ddl)
        });
        barrier.wait();
        let new_generation = invalidator.join().expect("invalidation thread");
        assert!(new_generation > context.generation);
        assert!(!publish_one(&cache, &name, &context, resolved_table(72)));
        assert!(cache.is_empty());
        assert_eq!(cache.resolve(&name, &context), Resolution::Unresolved);
    }

    #[test]
    fn concurrent_readers_never_accept_old_context_after_invalidation_completes() {
        let cache = Arc::new(OracleCatalogResolverCache::new());
        let context = cache_context(&cache);
        let name = RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor);
        assert!(publish_one(&cache, &name, &context, resolved_table(73)));
        let start = Arc::new(Barrier::new(17));
        let mut readers = Vec::new();
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            let context = context.clone();
            let name = name.clone();
            let start = Arc::clone(&start);
            readers.push(thread::spawn(move || {
                start.wait();
                while cache.generation() == context.generation {
                    let _ = cache.resolve(&name, &context);
                }
                for _ in 0..1_000 {
                    assert_eq!(cache.resolve(&name, &context), Resolution::Unresolved);
                }
            }));
        }
        start.wait();
        cache.invalidate(CatalogInvalidation::Reconnect);
        for reader in readers {
            reader.join().expect("reader thread");
        }
    }

    #[test]
    fn negative_entries_are_cached_only_in_their_generation() {
        let cache = OracleCatalogResolverCache::new();
        let name = RawName::new(
            [RawNamePart::unquoted("missing")],
            SyntacticRole::FromFactor,
        );
        let old = cache_context(&cache);
        assert!(publish_one(&cache, &name, &old, Resolution::Unresolved));
        assert_eq!(cache.len(), 1);
        cache.invalidate(CatalogInvalidation::Ddl);
        assert!(cache.is_empty());
        let current = cache_context(&cache);
        assert_ne!(old.generation, current.generation);
        assert_eq!(cache.resolve(&name, &old), Resolution::Unresolved);
        assert_eq!(cache.resolve(&name, &current), Resolution::Unresolved);
    }

    #[test]
    fn generation_exhaustion_is_terminal_and_never_wraps_to_old_evidence() {
        let cache = OracleCatalogResolverCache::new();
        {
            let mut state = cache.state.write().expect("cache state");
            state.generation = u64::MAX - 1;
        }
        assert_eq!(
            cache.invalidate(CatalogInvalidation::Ddl),
            oraclemcp_guard::CatalogGeneration(u64::MAX)
        );
        assert_eq!(
            cache.invalidate(CatalogInvalidation::Ddl),
            oraclemcp_guard::CatalogGeneration(u64::MAX)
        );
        let context = ResolveCtx::new("APP", "APP", oraclemcp_guard::CatalogGeneration(u64::MAX));
        let name = RawName::new([RawNamePart::unquoted("orders")], SyntacticRole::FromFactor);
        assert!(!publish_one(&cache, &name, &context, resolved_table(74)));
        assert_eq!(cache.resolve(&name, &context), Resolution::Unresolved);
    }

    // ---------------------------------------------------------------------
    // C8 fixture — a blind catalog probe is not evidence of absence.
    // Plan §4-C8 / §A.2.3 / §A.10 S1,
    // bead oraclemcp-091-c8-blind-catalog-refuse-w9iie.
    // ---------------------------------------------------------------------

    /// A connection whose dictionary visibility is a property of the
    /// *principal*, not of the object being asked about.
    ///
    /// Both purity probes return empty either way — that is the whole point.
    /// Two principals to tell apart: one that can genuinely read the data
    /// dictionary and sees a clean table (no SELECT VPD policy, no virtual
    /// column), and one that cannot read `ALL_POLICIES` / `ALL_TAB_COLS` at
    /// all. On these PUBLIC dictionary views the difference is Ok-vs-error, NOT
    /// row count: the sighted principal's every probe SUCCEEDS with zero rows,
    /// while the blind principal's probe ERRORS (ORA-00942 / insufficient
    /// privilege). Modeling blindness as an empty success — the pre-fix
    /// assumption — is simply wrong for Oracle's dictionary views, and it is
    /// what made the guard refuse every read on any VPD-free database.
    struct CatalogVisibility {
        readable: bool,
        queries: Mutex<Vec<String>>,
    }

    impl CatalogVisibility {
        fn blind() -> Self {
            Self {
                readable: false,
                queries: Mutex::new(Vec::new()),
            }
        }

        fn sighted() -> Self {
            Self {
                readable: true,
                queries: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for CatalogVisibility {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo::default())
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.queries
                .lock()
                .expect("queries lock")
                .push(sql.to_owned());
            if !self.readable {
                // A principal that cannot read the data dictionary gets an
                // Oracle error, never an empty success. This is the only honest
                // model of catalog blindness on these PUBLIC views, and it is
                // what makes the probe's Ok-vs-error determinant meaningful:
                // the error propagates out of the proof and fails closed.
                return Err(DbError::Query(
                    "ORA-00942: table or view does not exist".to_owned(),
                ));
            }
            // Sighted principal, genuinely clean table: no VPD policy, no
            // virtual column, and the visibility probes succeed with zero rows.
            // Empty here is proven absence, not blindness.
            Ok(Vec::new())
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Err(DbError::Execute("unexpected execute".to_owned()))
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Err(DbError::Execute("unexpected commit".to_owned()))
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Err(DbError::Execute("unexpected rollback".to_owned()))
        }
    }

    /// The allow half of C8, and it must stay allowed: a principal that can
    /// genuinely read the dictionary, asking about a genuinely clean table,
    /// earns a read-only proof from a SUCCESSFUL-BUT-EMPTY catalog probe. An
    /// empty `ALL_POLICIES` read is positive proof of no VPD (0 policies =
    /// nothing to prove around), the case that dominates real databases.
    ///
    /// Without this, the fix has a trivial wrong answer available — return
    /// `Unknown` on every empty probe and call the fail-open closed. That is
    /// exactly the regression this change repairs: it refused every ordinary
    /// table on every VPD-free database.
    #[test]
    fn c8_a_sighted_principal_on_a_clean_table_still_proves_read_only() {
        run_with_cx(|cx| async move {
            let sighted = CatalogVisibility::sighted();
            assert_eq!(
                resolved_relations_read_purity(&cx, &sighted, &[table_object()], &[])
                    .await
                    .expect("clean table proof"),
                oraclemcp_guard::Purity::ProvenReadOnly,
                "a readable dictionary plus a clean table is a real read-only proof"
            );
            // Both gates are reached, so the red case below is about both of
            // them and not merely the first one short-circuiting.
            let asked = sighted.queries.lock().expect("queries lock");
            assert!(
                asked
                    .iter()
                    .any(|sql| sql == POLICY_ROWS_FOR_RELATIONS_32_SQL),
                "the SELECT VPD policy probe must run: {asked:?}"
            );
            assert!(
                asked
                    .iter()
                    .any(|sql| sql == VIRTUAL_COLUMNS_FOR_RELATIONS_32_SQL),
                "the virtual-column probe must run: {asked:?}"
            );
        });
    }

    /// The failing-closed half of C8: genuine catalog blindness must refuse.
    ///
    /// A principal that cannot read `ALL_POLICIES` / `ALL_TAB_COLS` gets an
    /// Oracle error, never an empty success (these are PUBLIC views; losing
    /// access is ORA-00942, not zero rows). That error propagates out of the
    /// read-purity proof and the caller maps it to a fail-closed refusal, so a
    /// blind principal never earns a read-only verdict. This is the correct
    /// distinction the guard now draws: an *error* is blindness (refuse); a
    /// *successful empty* read is proven absence (see the sighted companion).
    /// Treating an unreadable catalog as "no policy" would certify a
    /// VPD-protected table as side-effect-free and hand back silently filtered
    /// rows with exit-success — the one thing AGENTS.md forbids.
    ///
    /// Test-shape rule §A.8-4: an *error* from a privileged catalog query is
    /// not evidence of absence; a *successful empty* read is.
    #[test]
    fn c8_a_catalog_blind_principal_must_not_yield_a_read_only_proof() {
        run_with_cx(|cx| async move {
            let blind = CatalogVisibility::blind();
            let refused = resolved_relations_read_purity(&cx, &blind, &[table_object()], &[]).await;
            assert!(
                refused.is_err(),
                "a catalog-blind principal (probe errors) must fail the read-purity proof \
                 closed, never earn a read-only verdict; got {refused:?}"
            );
        });
    }
}
