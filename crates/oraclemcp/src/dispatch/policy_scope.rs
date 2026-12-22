//! The SQL policy against the objects a statement really reaches.
//!
//! The policy gate matches the name a statement wrote. Only the catalog knows
//! what a synonym, a view or the current schema makes of that name, so the
//! checks here run after it has been resolved.

use super::*;
use oraclemcp_guard::{
    CatalogResolver, Resolution, SqlPolicyEvaluationContext, StatementPolicyFacts, StatementScope,
    exact_dml_target, policy_selects_a_target, policy_targets,
};

#[derive(Clone, Copy)]
pub(super) struct PolicyScope<'a> {
    pub(super) policy: Option<&'a SqlPolicyConfig>,
    pub(super) current_schema: Option<&'a str>,
    pub(super) principal: Option<&'a str>,
}

impl PolicyScope<'_> {
    /// Apply the policy to a read, its `require_level` floor included.
    pub(super) fn admit_read(
        &self,
        classifier: &Classifier,
        base: &GuardDecision,
        sql: &str,
        session: &SessionLevelState,
    ) -> Result<PolicyGateAdmission, ErrorEnvelope> {
        let admission = apply_sql_policy(
            self.policy,
            self.current_schema,
            self.principal,
            classifier,
            base,
            sql,
        )?;
        // It carries no rules, and the read gate gives the reason.
        if base.danger == DangerLevel::Forbidden {
            return Ok(admission);
        }
        // Only the policy's own floor is checked here. The read gate refuses a
        // statement that needs more than READ_ONLY by itself.
        let floor = sql_policy_level_floor(self.policy, &admission)?;
        let gate = session.evaluate(Some(floor));
        if floor > OperatingLevel::ReadOnly && !matches!(gate, LevelDecision::Allow) {
            let mut decision = admission.effective_decision.clone();
            decision.required_level = Some(floor);
            return Err(execute_gate_error(&decision, gate, session));
        }
        Ok(admission)
    }

    /// Refuse a proven read that reaches a governed object the policy did not
    /// see in the statement: through a synonym or a view, or in another schema.
    pub(super) fn ensure_read_seen(
        &self,
        sql: &str,
        read: &read_executor::ResolvedRead,
    ) -> Result<(), ErrorEnvelope> {
        self.ensure_seen(sql, &read.relations, &read.view_objects)
    }

    /// [`Self::ensure_read_seen`] for objects a caller resolved itself.
    pub(super) fn ensure_seen(
        &self,
        sql: &str,
        relations: &[ResolvedObject],
        view_objects: &[(String, String)],
    ) -> Result<(), ErrorEnvelope> {
        let Some(policy) = self.policy.filter(|policy| policy_selects_a_target(policy)) else {
            return Ok(());
        };
        // Always present: the policy refuses a statement without facts.
        let Some(facts) = StatementPolicyFacts::derive(sql, self.current_schema) else {
            return Err(unresolved_semantic_read("the policy target is not exact"));
        };
        let governed = |owner: &str, name: &str| {
            policy_targets(
                policy,
                &SqlPolicyEvaluationContext::new(
                    Some(owner.to_owned()),
                    Some(name.to_owned()),
                    facts.verb,
                    self.principal.map(str::to_owned),
                ),
            )
        };
        let was_named = |owner: &str, name: &str| {
            facts.schema.as_deref() == Some(owner) && facts.object.as_deref() == Some(name)
        };
        let hidden = relations.iter().any(|relation| {
            (!relation.synonym_chain.is_empty() || !was_named(&relation.owner, &relation.name))
                && (governed(&relation.owner, &relation.name)
                    || relation
                        .synonym_chain
                        .iter()
                        .any(|hop| governed(&hop.owner, &hop.name)))
        }) || view_objects
            .iter()
            .any(|(owner, name)| !was_named(owner, name) && governed(owner, name));
        if hidden { Err(hidden_object()) } else { Ok(()) }
    }

    /// Refuse a statement whose functions read a governed object. No rule can
    /// narrow what a function reads, so it does not matter whether the statement
    /// names the object as well.
    pub(super) fn ensure_routine_reads_seen(
        &self,
        proof: &served_classifier::PreparedClassifier,
    ) -> Result<(), ErrorEnvelope> {
        let Some(policy) = self.policy else {
            return Ok(());
        };
        let governed = proof.routine_reads().any(|(owner, name)| {
            policy_targets(
                policy,
                &SqlPolicyEvaluationContext::new(
                    Some(owner.clone()),
                    Some(name.clone()),
                    oraclemcp_guard::SqlPolicyVerb::Select,
                    self.principal.map(str::to_owned),
                ),
            )
        });
        if governed {
            Err(ErrorEnvelope::new(
                ErrorClass::PolicyDenied,
                "a function in the statement reads an object governed by the active profile's SQL policy",
            )
            .with_next_step("leave the function out of the statement: no rule can narrow what it reads"))
        } else {
            Ok(())
        }
    }

    /// An UPDATE or DELETE under a policy with schema/object rules must write the
    /// table it names: through a view or a synonym the rules would match the wrong
    /// name.
    pub(super) async fn ensure_dml_target_seen(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        cache: &OracleCatalogResolverCache,
        sql: &str,
    ) -> Result<(), ErrorEnvelope> {
        if !self.policy.is_some_and(policy_selects_a_target) {
            return Ok(());
        }
        let not_a_table = || {
            ErrorEnvelope::new(
                ErrorClass::PolicyDenied,
                "the active profile's SQL policy has schema or object rules, and the statement's target is not a table visible to this session",
            )
            .with_next_step("write to the table itself, not through a view or a database link")
        };
        let name = exact_dml_target(sql).ok_or_else(not_a_table)?;
        cache.invalidate(CatalogInvalidation::SemanticProofRefresh);
        let context = cache
            .preload(
                cx,
                conn,
                std::slice::from_ref(&name),
                StatementScope::default(),
            )
            .await
            .map_err(DbError::into_envelope)?;
        let target = match cache.resolve(&name, &context) {
            Resolution::Resolved(object) if object.kind == CatalogObjectKind::Table => *object,
            _ => return Err(not_a_table()),
        };
        self.ensure_seen(sql, &[target], &[])
    }
}

fn hidden_object() -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        "the statement reaches an object governed by the active profile's SQL policy under another name",
    )
    .with_next_step("name the object itself, as OWNER.OBJECT, so that the policy can be applied")
}
