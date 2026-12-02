//! Diagnostics shared by package activation, doctor and the current service view.

use crate::custom_tools::LoadError;
use oraclemcp_error::CustomToolQuarantine;
use oraclemcp_guard::RoutineEffect;
use serde::{Deserialize, Serialize};

/// Stable classifications, independent of Oracle error text and SQL source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum CustomToolReason {
    DirectoryUnreadable,
    FileUnreadable,
    AuditHistoryUnavailable,
    MalformedFile,
    InvalidDefinition,
    CatalogNameConflict,
    CatalogRejected,
    BadSignature,
    UnsignedWrite,
    SignatureRequired,
    LegacySignature,
    VerificationKeyUnavailable,
    ProfileUnavailable,
    ForbiddenBody,
    AboveMaxLevel,
    ActivationPending,
    ActivationBudgetExhausted,
    ConnectionUnavailable,
    EngineUnavailable,
    ClosureUnproven,
    ClosureHashMismatch {
        observed_sha256: String,
    },
    UnresolvedOverload,
    AmbiguousOverload,
    InvalidMember,
    NameCapture,
    RefusedEffect {
        effect: RoutineEffect,
    },
    MixedDmlDdl,
    OutputUnavailable,
    MaskedOutput,
    Quarantined {
        quarantine: CustomToolQuarantine,
    },
    QuarantineUnknown {
        online: bool,
    },
    LastRecordedQuarantine {
        audit_seq: u64,
        quarantine: CustomToolQuarantine,
    },
}

impl CustomToolReason {
    /// Exhaustive mapping stays in the crate that owns the non-exhaustive load error.
    pub fn from_load(error: &LoadError) -> Self {
        match error {
            LoadError::Parse(_) => Self::MalformedFile,
            LoadError::ActivationRequired { .. } => Self::ActivationPending,
            LoadError::OutputUnavailable { .. } => Self::OutputUnavailable,
            LoadError::Invalid { .. } => Self::InvalidDefinition,
            LoadError::Forbidden { .. } => Self::ForbiddenBody,
            LoadError::OverCeiling { .. } => Self::AboveMaxLevel,
            LoadError::SignatureRequired { .. } => Self::SignatureRequired,
            LoadError::SignatureInvalid { .. } => Self::BadSignature,
            LoadError::SignatureVersionUnsupported { .. } => Self::LegacySignature,
        }
    }

    fn fix(&self) -> &'static str {
        match self {
            Self::DirectoryUnreadable | Self::FileUnreadable => {
                "Check the tools.d path and read permissions."
            }
            Self::AuditHistoryUnavailable => {
                "Check read access and run oraclemcp audit verify on the configured ledger."
            }
            Self::MalformedFile | Self::InvalidDefinition => {
                "Check the TOML fields against the tools.d examples in the configuration guide."
            }
            Self::CatalogNameConflict => {
                "Give each definition a unique name outside the built-in tool namespace."
            }
            Self::CatalogRejected => {
                "Correct the other rejected definition and reload the catalogue."
            }
            Self::BadSignature => {
                "Review the definition and signing key before signing the intended bytes again."
            }
            Self::UnsignedWrite | Self::SignatureRequired | Self::LegacySignature => {
                "Review the definition and sign it with oraclemcp sign-tool FILE --write."
            }
            Self::VerificationKeyUnavailable => {
                "Supply the matching ORACLEMCP_CUSTOM_TOOLS_HMAC_KEY of at least 32 bytes."
            }
            Self::ProfileUnavailable => {
                "Correct the configuration or select an existing profile with --profile."
            }
            Self::ForbiddenBody => "Remove the forbidden operation from the tool body.",
            Self::AboveMaxLevel => {
                "Limit the routine and its declared level to the intended profile ceiling."
            }
            Self::ActivationBudgetExhausted => {
                "Check the profile timeout and catalogue latency, then repeat the activation check."
            }
            Self::ActivationPending => {
                "Run doctor --online for the target profile to check the signed package."
            }
            Self::ConnectionUnavailable => {
                "Resolve the connectivity finding and rerun doctor --online."
            }
            Self::EngineUnavailable => "Use an oraclemcp build with PL/SQL intelligence enabled.",
            Self::ClosureUnproven => {
                "Check catalogue visibility and the complete dependency closure for this profile."
            }
            Self::ClosureHashMismatch { .. } => {
                "Review the changed source and dependencies before signing the verified closure hash."
            }
            Self::UnresolvedOverload => {
                "Verify the schema, package, member, subprogram ID and overload in the target database."
            }
            Self::AmbiguousOverload => "Pin a single overload and its exact argument signature.",
            Self::InvalidMember => {
                "Check validity and definer rights of the package member and recompile if needed."
            }
            Self::NameCapture => "Resolve the object or synonym that shadows the schema qualifier.",
            Self::RefusedEffect { .. } => {
                "Remove the refused effect from the routine and its dependencies."
            }
            Self::MixedDmlDdl => "Separate DML and DDL into independently reviewed routines.",
            Self::OutputUnavailable => {
                "Use an explicit output type and bounds supported by this backend."
            }
            Self::MaskedOutput => "Remove the output channel whose masking cannot be proven.",
            Self::Quarantined { .. } => {
                "Review the changed closure and reactivate the reviewed definition in a new service generation."
            }
            Self::QuarantineUnknown { .. } => {
                "Check oracle_capabilities on the running service for this profile."
            }
            Self::LastRecordedQuarantine { .. } => {
                "Check the running service for the current state of this recorded event."
            }
        }
    }
}

/// One named observation and its actionable remediation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CustomToolFinding {
    pub name: String,
    #[serde(flatten)]
    pub reason: CustomToolReason,
    pub fix: &'static str,
}

impl CustomToolFinding {
    pub fn new(name: impl Into<String>, reason: CustomToolReason) -> Self {
        Self {
            name: name.into(),
            fix: reason.fix(),
            reason,
        }
    }

    pub(super) fn detail(&self) -> String {
        let value = serde_json::to_value(&self.reason).expect("custom tool diagnostic serializes");
        let reason = value["reason"].as_str().expect("tagged diagnostic");
        let detail = match &self.reason {
            CustomToolReason::LastRecordedQuarantine {
                audit_seq,
                quarantine,
            } => format!(
                " (audit record {audit_seq}, {:?}, {:?})",
                quarantine.reason, quarantine.component
            ),
            CustomToolReason::Quarantined { quarantine } => {
                format!(" ({:?}, {:?})", quarantine.reason, quarantine.component)
            }
            CustomToolReason::RefusedEffect { effect } => format!(" ({effect:?})"),
            CustomToolReason::ClosureHashMismatch { observed_sha256 } => {
                format!(" (observed closure_sha256={observed_sha256})")
            }
            CustomToolReason::QuarantineUnknown { online: false } => " (offline)".into(),
            CustomToolReason::QuarantineUnknown { online: true } => {
                " (no matching service observation)".into()
            }
            _ => String::new(),
        };
        format!("{}: {reason}{detail}. {}", self.name, self.fix)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DoctorContext, check_virtual_tools};
    use super::*;
    use oraclemcp_error::{ClosureComponent, ClosureDriftReason};
    use serde_json::json;

    #[test]
    fn doctor_reports_each_custom_tool_refusal_reason() {
        use CustomToolReason::*;
        let quarantine = CustomToolQuarantine {
            reason: ClosureDriftReason::Unknown,
            component: ClosureComponent::Dependency,
        };
        for (reason, code) in [
            (BadSignature, "bad_signature"),
            (UnsignedWrite, "unsigned_write"),
            (AboveMaxLevel, "above_max_level"),
            (
                ClosureHashMismatch {
                    observed_sha256: "a".repeat(64),
                },
                "closure_hash_mismatch",
            ),
            (UnresolvedOverload, "unresolved_overload"),
            (AmbiguousOverload, "ambiguous_overload"),
            (InvalidMember, "invalid_member"),
            (NameCapture, "name_capture"),
            (
                RefusedEffect {
                    effect: RoutineEffect::TxnControl,
                },
                "refused_effect",
            ),
            (
                RefusedEffect {
                    effect: RoutineEffect::Autonomous,
                },
                "refused_effect",
            ),
            (
                RefusedEffect {
                    effect: RoutineEffect::DynamicSql,
                },
                "refused_effect",
            ),
            (MixedDmlDdl, "mixed_dml_ddl"),
            (MaskedOutput, "masked_output"),
            (Quarantined { quarantine }, "quarantined"),
        ] {
            let finding = CustomToolFinding::new("workshop_test", reason);
            let ctx = DoctorContext {
                custom_tool_findings: vec![finding.clone()],
                ..Default::default()
            };
            let check = check_virtual_tools(&ctx);
            assert!(check.detail.contains("workshop_test"));
            assert!(check.detail.contains(code));
            assert!(check.detail.contains(finding.fix));
            let row = &serde_json::to_value(check).unwrap()["custom_tool_findings"][0];
            assert_eq!(row["reason"], code);
            assert_eq!(row["fix"], finding.fix);
            if let RefusedEffect { effect } = finding.reason {
                assert!(
                    ctx.custom_tool_findings[0]
                        .detail()
                        .contains(&format!("{effect:?}"))
                );
            }
        }
    }

    #[test]
    fn doctor_json_custom_tool_findings_schema() {
        for reason in [ClosureDriftReason::Unknown, ClosureDriftReason::Stale] {
            for component in [
                ClosureComponent::Catalog,
                ClosureComponent::DatabaseIdentity,
                ClosureComponent::Member,
                ClosureComponent::Dependency,
                ClosureComponent::Trigger,
                ClosureComponent::NameCapture,
                ClosureComponent::ExecutionPlan,
            ] {
                let quarantine = CustomToolQuarantine { reason, component };
                let finding = CustomToolFinding::new(
                    "workshop_test",
                    CustomToolReason::Quarantined { quarantine },
                );
                assert_eq!(
                    serde_json::to_value(&finding).unwrap(),
                    json!({"name":"workshop_test","reason":"quarantined","quarantine":{"reason":reason,"component":component},"fix":finding.fix})
                );
            }
        }
    }
}
