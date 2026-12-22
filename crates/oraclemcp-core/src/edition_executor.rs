//! Operator-only default-edition execution. No agent SQL or MCP tool reaches
//! this path: its only input is an edition name loaded from a reviewed proposal.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use oraclemcp_guard::impact_binding::{
    DecisiveFieldMatrixV1, DecisiveMatrixContext, DecisiveRevalidationRefusal, ImpactBindingV1,
    check_decisive, check_decisive_revalidation,
};
use oraclemcp_guard::{ActionKind, OperatingLevel, OperatorStatementClass};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::{
    DispatchContext, DispatchOutcome, OracleMcpServer,
    change_proposal::{
        ChangeRequestState, EditionProposal, validate_dictionary_edition_identifier,
    },
};

const CONFIRMATION_TTL: Duration = Duration::from_secs(120);
const MAX_PENDING_CONFIRMATIONS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditionFlipTarget {
    Merge,
    Rollback,
}

impl EditionFlipTarget {
    pub const fn action(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Rollback => "rollback",
        }
    }

    fn edition(self, proposal: &EditionProposal) -> &str {
        match self {
            Self::Merge => &proposal.child_edition,
            Self::Rollback => &proposal.parent_edition,
        }
    }
}

/// Service-owned source of fresh evidence for the exact reviewed request and lane.
/// The HTTP request cannot supply a binding. A service without a producer refuses the flip.
pub trait EditionBindingProducer: Send + Sync {
    fn current(
        &self,
        proposal: &EditionProposal,
        target: EditionFlipTarget,
        context: DispatchContext<'_>,
    ) -> Result<ImpactBindingV1, oraclemcp_error::ErrorEnvelope>;
}

fn edition_fields() -> &'static [oraclemcp_guard::impact_binding::DecisiveField] {
    DecisiveFieldMatrixV1::required(
        &ActionKind::ChangeRequestPromote,
        DecisiveMatrixContext {
            has_ddl_event: false,
            ..Default::default()
        },
    )
}

/// This key comes from the authenticated operator transport, never a request
/// field. A default value is deliberately unauthenticated for testability.
#[derive(Clone, Debug, Default)]
pub struct OperatorAuth {
    subject_key: Option<String>,
}

impl OperatorAuth {
    pub(crate) fn authenticated(subject_key: String) -> Self {
        Self {
            subject_key: Some(subject_key),
        }
    }

    fn key(&self) -> Result<&str, EditionExecutorRefusal> {
        self.subject_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .ok_or(EditionExecutorRefusal::Unauthenticated)
    }
}

/// Current lane facts, obtained afresh from the dispatcher before preview and
/// again before apply. The dispatcher repeats the same checks at the DB call.
#[derive(Clone, Debug)]
pub struct OperatorLanePolicy {
    pub profile: String,
    pub max_level: OperatingLevel,
    pub effective_ceiling: OperatingLevel,
    pub current_level: OperatingLevel,
    pub protected: bool,
    pub edition_change_requests: bool,
}

impl OperatorLanePolicy {
    pub(crate) fn require_admin(
        &self,
        proposal: &EditionProposal,
    ) -> Result<(), EditionExecutorRefusal> {
        if proposal.status != ChangeRequestState::Reviewing
            || proposal.stage_revision == 0
            || proposal.verification_revision != Some(proposal.stage_revision)
            || proposal.review_revision != Some(proposal.stage_revision)
            || proposal.database_identity.is_none()
        {
            return Err(EditionExecutorRefusal::ProposalNotReviewed);
        }
        if !self.edition_change_requests {
            return Err(EditionExecutorRefusal::ChangeRequestsDisabled);
        }
        if self.protected {
            return Err(EditionExecutorRefusal::ProtectedProfile);
        }
        if self.max_level != OperatingLevel::Admin
            || self.effective_ceiling != OperatingLevel::Admin
            || self.current_level != OperatingLevel::Admin
        {
            return Err(EditionExecutorRefusal::AdminRequired);
        }
        if self.profile != proposal.profile {
            return Err(EditionExecutorRefusal::ProfileMismatch);
        }
        Ok(())
    }
}

/// A proposal-derived Oracle identifier. Callers cannot construct one from
/// arbitrary SQL, and the quoted rendering cannot escape the fixed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedEditionIdent(String);

impl ValidatedEditionIdent {
    fn from_proposal(
        proposal: &EditionProposal,
        target: EditionFlipTarget,
    ) -> Result<Self, EditionExecutorRefusal> {
        let value = target.edition(proposal);
        if validate_dictionary_edition_identifier(value).is_err() {
            return Err(EditionExecutorRefusal::InvalidIdentifier);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn rendered_sql(&self) -> Result<String, EditionExecutorRefusal> {
        let sql = format!("ALTER DATABASE DEFAULT EDITION = \"{}\"", self.0);
        if OperatorStatementClass::from_exact_rendered_sql(&sql)
            != Some(OperatorStatementClass::DefaultEditionFlip)
        {
            return Err(EditionExecutorRefusal::TemplateMismatch);
        }
        Ok(sql)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditionExecutorRefusal {
    Unauthenticated,
    ProtectedProfile,
    ChangeRequestsDisabled,
    DecisiveBindingRequired,
    Decisive(DecisiveRevalidationRefusal),
    AdminRequired,
    ProfileMismatch,
    ProposalNotReviewed,
    InvalidIdentifier,
    TemplateMismatch,
    ConfirmationRequired,
    ConfirmationMismatch,
    ConfirmationCapacity,
    RandomUnavailable,
}

impl EditionExecutorRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unauthenticated => "operator_auth_required",
            Self::DecisiveBindingRequired => "edition_decisive_binding_required",
            Self::Decisive(DecisiveRevalidationRefusal::Changed { .. }) => "repreview_required",
            Self::Decisive(_) => "edition_decisive_binding_required",
            Self::ChangeRequestsDisabled => "edition_change_requests_disabled",
            Self::ProtectedProfile => "protected_profile",
            Self::AdminRequired => "operator_admin_required",
            Self::ProfileMismatch => "edition_profile_mismatch",
            Self::ProposalNotReviewed => "edition_proposal_not_reviewed",
            Self::InvalidIdentifier => "invalid_edition_identifier",
            Self::TemplateMismatch => "operator_edition_template_mismatch",
            Self::ConfirmationRequired => "edition_default_confirmation_required",
            Self::ConfirmationMismatch => "edition_default_confirmation_mismatch",
            Self::ConfirmationCapacity => "edition_confirmation_capacity",
            Self::RandomUnavailable => "edition_confirmation_random_unavailable",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OperatorConfirmation {
    pub token: String,
    pub sql_sha256: String,
}

/// The one-use operator approval, including the reviewed manifest commitments.
/// Only the executor can attach this record to an internal dispatch context.
#[derive(Clone, Debug)]
pub struct ConfirmedEditionReview {
    pub proposal_id: String,
    pub proposal_revision: u64,
    pub stage_revision: u64,
    pub target: EditionFlipTarget,
    pub binding: ImpactBindingV1,
}

#[derive(Clone, Debug)]
struct PendingConfirmation {
    subject_key: String,
    review: ConfirmedEditionReview,
    edition: ValidatedEditionIdent,
    lane_id: Option<String>,
    lane_generation: Option<u64>,
    expires_at: Instant,
}

/// One-use confirmation store shared by all operator HTTP requests in this
/// transport. A consumed token is never restored after a database failure.
#[derive(Debug, Default)]
pub struct OperatorEditionExecutor {
    pending: Mutex<HashMap<String, PendingConfirmation>>,
}

/// The route supplies server-derived authority and a live lane context; no SQL
/// or caller-selected edition can enter the executor.
pub(crate) struct EditionConfirmationFacts<'a> {
    pub lane_id: Option<&'a str>,
    pub lane_generation: Option<u64>,
    pub binding: &'a ImpactBindingV1,
}

pub(crate) struct EditionApplyInput<'a> {
    pub auth: &'a OperatorAuth,
    pub confirmation: &'a str,
    pub proposal: &'a EditionProposal,
    pub target: EditionFlipTarget,
    pub facts: EditionConfirmationFacts<'a>,
    pub policy: &'a OperatorLanePolicy,
    pub server: &'a OracleMcpServer,
    pub context: DispatchContext<'a>,
}

impl OperatorEditionExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn preview(
        &self,
        auth: &OperatorAuth,
        proposal: &EditionProposal,
        target: EditionFlipTarget,
        facts: EditionConfirmationFacts<'_>,
        policy: &OperatorLanePolicy,
    ) -> Result<OperatorConfirmation, EditionExecutorRefusal> {
        let subject_key = auth.key()?;
        policy.require_admin(proposal)?;
        check_decisive(facts.binding, edition_fields())
            .map_err(|e| EditionExecutorRefusal::Decisive(e.into()))?;
        let edition = ValidatedEditionIdent::from_proposal(proposal, target)?;
        let sql = edition.rendered_sql()?;
        let mut pending = self.pending.lock();
        let now = Instant::now();
        pending.retain(|_, entry| entry.expires_at > now);
        if pending.len() >= MAX_PENDING_CONFIRMATIONS {
            return Err(EditionExecutorRefusal::ConfirmationCapacity);
        }
        let mut random = [0u8; 32];
        getrandom::getrandom(&mut random).map_err(|_| EditionExecutorRefusal::RandomUnavailable)?;
        let token = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let digest = Sha256::digest(sql.as_bytes());
        let digest_hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        pending.insert(
            token.clone(),
            PendingConfirmation {
                subject_key: subject_key.to_owned(),
                review: ConfirmedEditionReview {
                    proposal_id: proposal.proposal_id.clone(),
                    proposal_revision: proposal.proposal_revision,
                    stage_revision: proposal.stage_revision,
                    target,
                    binding: facts.binding.clone(),
                },
                edition,
                lane_id: facts.lane_id.map(str::to_owned),
                lane_generation: facts.lane_generation,
                expires_at: now + CONFIRMATION_TTL,
            },
        );
        Ok(OperatorConfirmation {
            token,
            sql_sha256: format!("sha256:{digest_hex}"),
        })
    }

    pub(crate) fn apply(
        &self,
        input: EditionApplyInput<'_>,
    ) -> Result<DispatchOutcome, EditionExecutorRefusal> {
        let confirmed = self.consume_confirmation(
            input.auth,
            input.confirmation,
            input.proposal,
            input.target,
            input.facts,
            input.policy,
        )?;
        Ok(input.server.run_operator_edition_blocking_with_context(
            input
                .context
                .with_confirmed_edition_review(&confirmed.review),
            confirmed.edition,
            &input.proposal.profile,
        ))
    }

    fn consume_confirmation(
        &self,
        auth: &OperatorAuth,
        token: &str,
        proposal: &EditionProposal,
        target: EditionFlipTarget,
        facts: EditionConfirmationFacts<'_>,
        policy: &OperatorLanePolicy,
    ) -> Result<PendingConfirmation, EditionExecutorRefusal> {
        let subject_key = auth.key()?;
        policy.require_admin(proposal)?;
        if token.is_empty() {
            return Err(EditionExecutorRefusal::ConfirmationRequired);
        }
        let edition = ValidatedEditionIdent::from_proposal(proposal, target)?;
        let _ = edition.rendered_sql()?;
        let mut pending = self.pending.lock();
        let now = Instant::now();
        pending.retain(|_, entry| entry.expires_at > now);
        let Some(entry) = pending.get(token) else {
            return Err(EditionExecutorRefusal::ConfirmationMismatch);
        };
        if entry.subject_key != subject_key
            || entry.review.proposal_id != proposal.proposal_id
            || entry.review.proposal_revision != proposal.proposal_revision
            || entry.review.stage_revision != proposal.stage_revision
            || entry.review.target != target
            || entry.edition != edition
            || entry.lane_id.as_deref() != facts.lane_id
            || entry.lane_generation != facts.lane_generation
        {
            return Err(EditionExecutorRefusal::ConfirmationMismatch);
        }
        let entry = pending
            .remove(token)
            .expect("confirmation matched under lock");
        check_decisive(facts.binding, edition_fields())
            .map_err(|e| EditionExecutorRefusal::Decisive(e.into()))?;
        check_decisive_revalidation(&entry.review.binding, facts.binding, edition_fields())
            .map_err(EditionExecutorRefusal::Decisive)?;
        Ok(entry)
    }
}

#[cfg(test)]
fn test_execution_identity(instance: &str) -> [u8; 32] {
    use oraclemcp_db::{OracleCell, OracleRow};
    let columns = [
        ("DBID", "NUMBER", "42"),
        ("CON_DBID", "NUMBER", "73"),
        ("CON_ID", "NUMBER", "3"),
        ("CON_NAME", "VARCHAR2", "TESTPDB"),
        ("DB_UNIQUE_NAME", "VARCHAR2", "TESTDB"),
        ("INSTANCE_NAME", "VARCHAR2", instance),
        ("INSTANCE_NUMBER", "NUMBER", "1"),
    ]
    .map(|(name, ty, value)| (name.to_owned(), OracleCell::new(ty, Some(value.to_owned()))))
    .into();
    oraclemcp_db::catalog_facts::execution_identity(&[OracleRow { columns }])
        .expect("complete synthetic execution identity")
}

#[cfg(test)]
pub(crate) fn test_edition_binding() -> ImpactBindingV1 {
    use oraclemcp_guard::FieldStatus::Computed;
    use oraclemcp_guard::impact_binding::{DbIdentity, DecisiveField};
    let mut binding = ImpactBindingV1::default();
    binding.decisive.envelope_digest = Computed { value: [1; 32] };
    binding.decisive.db_identity = Computed {
        value: DbIdentity {
            dbid: 42,
            con_uid: 9001,
        },
    };
    binding.decisive.profile_generation = Computed { value: 1 };
    binding.decisive.lane_generation = Computed { value: 7 };
    for (field, byte) in [
        (DecisiveField::EditionManifest, 2),
        (DecisiveField::ChangedEditionManifest, 3),
        (DecisiveField::DefaultEqualsBase, 4),
        (DecisiveField::EditionParentage, 5),
        (DecisiveField::EditionExposure, 6),
        (DecisiveField::ServiceEditions, 7),
    ] {
        binding
            .decisive
            .action_fields
            .insert(field, Computed { value: [byte; 32] });
    }
    binding.decisive.action_fields.insert(
        DecisiveField::ExecutionIdentity,
        Computed {
            value: test_execution_identity("instance-a"),
        },
    );
    binding
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(generation: Option<u64>) -> EditionConfirmationFacts<'static> {
        static BINDING: std::sync::LazyLock<ImpactBindingV1> =
            std::sync::LazyLock::new(test_edition_binding);
        EditionConfirmationFacts {
            lane_id: None,
            lane_generation: generation,
            binding: &BINDING,
        }
    }

    fn proposal() -> EditionProposal {
        let root = tempfile::tempdir().unwrap();
        let store =
            crate::change_proposal::ChangeProposalStore::open(root.path().join("state")).unwrap();
        let view = crate::change_proposal::test_reviewed_edition_request(
            &store,
            "synthetic-admin",
            "CHILD_V2",
            "ORA$BASE",
        );
        store.edition_proposal(&view.proposal_id).unwrap()
    }

    fn policy() -> OperatorLanePolicy {
        OperatorLanePolicy {
            profile: "synthetic-admin".to_owned(),
            max_level: OperatingLevel::Admin,
            effective_ceiling: OperatingLevel::Admin,
            current_level: OperatingLevel::Admin,
            protected: false,
            edition_change_requests: true,
        }
    }

    #[test]
    fn executor_opt_out_refuses_persisted_review_and_unconsumed_confirmation() {
        let proposal = proposal();
        let auth = OperatorAuth::authenticated("operator".into());
        let executor = OperatorEditionExecutor::new();
        let mut lane = policy();
        let confirmation = executor
            .preview(
                &auth,
                &proposal,
                EditionFlipTarget::Merge,
                facts(None),
                &lane,
            )
            .unwrap();
        lane.edition_change_requests = false;
        assert_eq!(
            executor
                .preview(
                    &auth,
                    &proposal,
                    EditionFlipTarget::Merge,
                    facts(None),
                    &lane
                )
                .unwrap_err(),
            EditionExecutorRefusal::ChangeRequestsDisabled
        );
        assert_eq!(
            executor
                .consume_confirmation(
                    &auth,
                    &confirmation.token,
                    &proposal,
                    EditionFlipTarget::Merge,
                    facts(None),
                    &lane
                )
                .unwrap_err(),
            EditionExecutorRefusal::ChangeRequestsDisabled
        );
    }

    #[test]
    fn executor_refuses_max_level_below_admin() {
        let mut lane = policy();
        lane.max_level = OperatingLevel::Ddl;
        assert_eq!(
            OperatorEditionExecutor::new()
                .preview(
                    &OperatorAuth::authenticated("operator-a".to_owned()),
                    &proposal(),
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &lane,
                )
                .unwrap_err(),
            EditionExecutorRefusal::AdminRequired
        );
    }

    #[test]
    fn executor_refuses_protected_profile() {
        let mut lane = policy();
        lane.protected = true;
        assert_eq!(
            OperatorEditionExecutor::new()
                .preview(
                    &OperatorAuth::authenticated("operator-a".to_owned()),
                    &proposal(),
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &lane,
                )
                .unwrap_err(),
            EditionExecutorRefusal::ProtectedProfile
        );
    }

    #[test]
    fn executor_refuses_unauthenticated() {
        assert_eq!(
            OperatorEditionExecutor::new()
                .preview(
                    &OperatorAuth::default(),
                    &proposal(),
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &policy(),
                )
                .unwrap_err(),
            EditionExecutorRefusal::Unauthenticated
        );
    }

    #[test]
    fn executor_refuses_a_different_physical_destination_at_confirmation() {
        use oraclemcp_guard::impact_binding::{DecisiveField, FieldStatus};
        let executor = OperatorEditionExecutor::new();
        let proposal = proposal();
        let operator = OperatorAuth::authenticated("operator".into());
        let policy = policy();
        let field = DecisiveField::ExecutionIdentity;
        let mut moved = test_edition_binding();
        moved.decisive.action_fields.insert(
            field,
            FieldStatus::Computed {
                value: test_execution_identity("instance-b"),
            },
        );

        for target in [EditionFlipTarget::Merge, EditionFlipTarget::Rollback] {
            let confirmation = executor
                .preview(&operator, &proposal, target, facts(Some(7)), &policy)
                .unwrap();
            let current = EditionConfirmationFacts {
                binding: &moved,
                ..facts(Some(7))
            };
            assert_eq!(
                executor
                    .consume_confirmation(
                        &operator,
                        &confirmation.token,
                        &proposal,
                        target,
                        current,
                        &policy
                    )
                    .unwrap_err(),
                EditionExecutorRefusal::Decisive(DecisiveRevalidationRefusal::Changed { field })
            );
        }
    }

    #[test]
    fn executor_refuses_lane_generation_mismatch() {
        let executor = OperatorEditionExecutor::new();
        let auth = OperatorAuth::authenticated("operator-a".to_owned());
        let proposal = proposal();
        let preview = executor
            .preview(
                &auth,
                &proposal,
                EditionFlipTarget::Merge,
                facts(Some(7)),
                &policy(),
            )
            .expect("preview");
        assert_eq!(
            executor
                .consume_confirmation(
                    &auth,
                    &preview.token,
                    &proposal,
                    EditionFlipTarget::Merge,
                    facts(Some(8)),
                    &policy()
                )
                .unwrap_err(),
            EditionExecutorRefusal::ConfirmationMismatch
        );
    }

    #[test]
    fn executor_confirmation_is_one_use() {
        let executor = OperatorEditionExecutor::new();
        let auth = OperatorAuth::authenticated("operator-a".to_owned());
        let proposal = proposal();
        let preview = executor
            .preview(
                &auth,
                &proposal,
                EditionFlipTarget::Merge,
                facts(Some(7)),
                &policy(),
            )
            .expect("preview");
        assert_eq!(
            executor
                .consume_confirmation(
                    &auth,
                    &preview.token,
                    &proposal,
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &policy()
                )
                .expect("first use")
                .edition
                .as_str(),
            "CHILD_V2"
        );
        assert_eq!(
            executor
                .consume_confirmation(
                    &auth,
                    &preview.token,
                    &proposal,
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &policy()
                )
                .unwrap_err(),
            EditionExecutorRefusal::ConfirmationMismatch
        );
    }

    #[test]
    fn executor_refuses_confirmation_after_restaging_even_when_reviewed_again() {
        let root = tempfile::tempdir().unwrap();
        let store =
            crate::change_proposal::ChangeProposalStore::open(root.path().join("state")).unwrap();
        let mut view = crate::change_proposal::test_reviewed_edition_request(
            &store,
            "synthetic-admin",
            "CHILD_V2",
            "ORA$BASE",
        );
        let executor = OperatorEditionExecutor::new();
        let auth = OperatorAuth::authenticated("operator-a".into());
        let first = store.edition_proposal(&view.proposal_id).unwrap();
        let confirmation = executor
            .preview(
                &auth,
                &first,
                EditionFlipTarget::Merge,
                facts(Some(7)),
                &policy(),
            )
            .unwrap();
        for state in [
            ChangeRequestState::Staged,
            ChangeRequestState::Verified,
            ChangeRequestState::Reviewing,
        ] {
            view = store
                .transition_edition_proposal(crate::change_proposal::test_edition_transition(
                    &view,
                    state,
                    &format!("restage-{state:?}"),
                ))
                .unwrap();
        }
        let current = store.edition_proposal(&view.proposal_id).unwrap();
        assert_eq!(current.stage_revision, 2);
        assert_eq!(
            executor
                .consume_confirmation(
                    &auth,
                    &confirmation.token,
                    &current,
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &policy()
                )
                .unwrap_err(),
            EditionExecutorRefusal::ConfirmationMismatch
        );
        let fresh = executor
            .preview(
                &auth,
                &current,
                EditionFlipTarget::Merge,
                facts(Some(7)),
                &policy(),
            )
            .unwrap();
        assert_eq!(
            executor
                .consume_confirmation(
                    &auth,
                    &fresh.token,
                    &current,
                    EditionFlipTarget::Merge,
                    facts(Some(7)),
                    &policy()
                )
                .unwrap()
                .edition
                .as_str(),
            "CHILD_V2"
        );
    }

    #[test]
    fn executor_rejects_identifier_with_quote_or_nul() {
        for identifier in ["CHILD\"V2", "CHILD\0V2"] {
            let mut proposal = proposal();
            proposal.child_edition = identifier.to_owned();
            assert_eq!(
                ValidatedEditionIdent::from_proposal(&proposal, EditionFlipTarget::Merge)
                    .unwrap_err(),
                EditionExecutorRefusal::InvalidIdentifier
            );
        }
    }

    #[test]
    fn executor_preserves_quoted_dictionary_edition_identifiers() {
        let root = tempfile::tempdir().unwrap();
        let store =
            crate::change_proposal::ChangeProposalStore::open(root.path().join("state")).unwrap();
        let view = crate::change_proposal::test_reviewed_edition_request(
            &store,
            "synthetic-admin",
            "\"Child v2\"",
            "\"Base v1\"",
        );
        let proposal = store.edition_proposal(&view.proposal_id).unwrap();
        for (target, expected) in [
            (EditionFlipTarget::Merge, "Child v2"),
            (EditionFlipTarget::Rollback, "Base v1"),
        ] {
            let ident = ValidatedEditionIdent::from_proposal(&proposal, target).unwrap();
            assert_eq!(ident.as_str(), expected);
            assert_eq!(
                ident.rendered_sql().unwrap(),
                format!("ALTER DATABASE DEFAULT EDITION = \"{expected}\"")
            );
        }
    }

    #[test]
    fn executor_rendered_sql_is_exact_template() {
        let edition = ValidatedEditionIdent::from_proposal(&proposal(), EditionFlipTarget::Merge)
            .expect("validated identifier");
        assert_eq!(
            edition.rendered_sql().expect("fixed rendering"),
            "ALTER DATABASE DEFAULT EDITION = \"CHILD_V2\""
        );
    }

    #[test]
    fn operator_statement_class_rejects_any_other_text() {
        let exact = "ALTER DATABASE DEFAULT EDITION = \"CHILD_V2\"";
        assert_eq!(
            OperatorStatementClass::from_exact_rendered_sql(exact),
            Some(OperatorStatementClass::DefaultEditionFlip)
        );
        for sql in [
            "ALTER DATABASE DEFAULT EDITION = CHILD_V2",
            "ALTER PLUGGABLE DATABASE DEFAULT EDITION = \"CHILD_V2\"",
            "ALTER DATABASE DEFAULT EDITION = \"CHILD_V2\";",
            "ALTER DATABASE DEFAULT EDITION = \"CHILD_V2\" /* extra */",
            "alter database default edition = \"CHILD_V2\"",
            "ALTER DATABASE DEFAULT EDITION = \"CHILD_V2\"\nDROP TABLE T",
        ] {
            assert_eq!(
                OperatorStatementClass::from_exact_rendered_sql(sql),
                None,
                "operator executor must reject {sql:?}"
            );
        }
    }
}
