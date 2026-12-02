use oraclemcp_audit::{
    AuditDecision, AuditEntryDraft, AuditOutcome, AuditRecord, AuditSubject, GENESIS_HASH,
    SigningKey,
};
use std::sync::Arc;

use oraclemcp_guard::{
    Classifier, ClassifierConfig, DangerLevel, ObjectRef, OperatingLevel, Purity, SideEffectOracle,
    VerdictCertificate,
};
use oraclemcp_verifier::{VerdictEvidence, VerdictVerificationError, verify_verdict};

fn test_key() -> SigningKey {
    SigningKey::new(
        "external-test",
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .expect("test key must be valid")
}

fn evidence_for_certificate(
    sql: &str,
    certificate: VerdictCertificate,
) -> (VerdictCertificate, AuditRecord, SigningKey) {
    let certificate = certificate.clone().with_observed_scn(Some(42_000_001));
    let key = test_key();
    let audit_record =
        AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash(
            &AuditEntryDraft {
                subject: AuditSubject::new("external", "verifier-test"),
                db_evidence: None,
                cancel: None,
                result_masking: None,
                tool: "oracle_query".to_owned(),
                sql: sql.to_owned(),
                danger_level: "SAFE".to_owned(),
                decision: AuditDecision::Allowed,
                rows_affected: None,
                outcome: AuditOutcome::Succeeded,
            },
            1,
            GENESIS_HASH,
            "2026-07-13T00:00:00Z".to_owned(),
            &key,
            None,
            Some(42_000_001),
            Some(certificate.core_hash()),
        );
    let certificate = certificate
        .bind_to_persisted_audit(
            &audit_record.sql_sha256,
            audit_record.verdict_certificate_core_hash.as_deref(),
            &audit_record.entry_hash,
        )
        .expect("matching signed audit evidence must bind");
    (certificate, audit_record, key)
}

fn evidence_for(sql: &str) -> (VerdictCertificate, AuditRecord, SigningKey) {
    let certificate = Classifier::engine_free_baseline(ClassifierConfig::new())
        .classify(sql)
        .verdict_certificate()
        .clone();
    evidence_for_certificate(sql, certificate)
}

struct ProvenReadOnlyStatement;

impl SideEffectOracle for ProvenReadOnlyStatement {
    fn statement_purity(&self, _base_objects: &[ObjectRef]) -> Purity {
        Purity::ProvenReadOnly
    }
}

#[test]
fn externally_rederives_a_sample_verdict_and_confirms_its_bound_audit_hash() {
    let sql = "SELECT 1 FROM dual";
    let (certificate, audit_record, key) = evidence_for(sql);

    let verified = verify_verdict(VerdictEvidence {
        sql,
        certificate: &certificate,
        audit_record: &audit_record,
        audit_keys: std::slice::from_ref(&key),
    })
    .expect("independent verifier must accept matching evidence");

    assert_eq!(verified.danger, DangerLevel::Safe);
    assert_eq!(verified.required_level, Some(OperatingLevel::ReadOnly));
    assert_eq!(verified.audit_entry_hash, audit_record.entry_hash);
    assert_eq!(verified.observed_scn, Some(42_000_001));
}

#[test]
fn verifies_pre_quarantine_schema_certificate() {
    let sql = "SELECT 1 FROM dual";
    let (certificate, mut record, key) = evidence_for(sql);
    // Signed by the v14 writer at 930ef73a for the deterministic input above.
    record.schema_version = 14;
    record.entry_hash =
        "sha256:48b2809bd601e0da772a7165e81854e5a577ad4072cde569555633df190b79e3".into();
    record.signature =
        Some("hmac-sha256:a594278b5ecb3718f85546a9cfccc3d5b9e586b17ea26f87a8651de01aac69c1".into());
    let certificate = certificate
        .bind_to_persisted_audit(
            &record.sql_sha256,
            record.verdict_certificate_core_hash.as_deref(),
            &record.entry_hash,
        )
        .unwrap();
    let verified = verify_verdict(VerdictEvidence {
        sql,
        certificate: &certificate,
        audit_record: &record,
        audit_keys: &[key],
    })
    .unwrap();
    assert_eq!(verified.audit_entry_hash, record.entry_hash);
}

#[test]
fn verifies_schema_15_certificate_after_scoped_grant_schema_upgrade() {
    let sql = "SELECT 1 FROM dual";
    let (certificate, mut record, key) = evidence_for(sql);
    // v15 binds the v14 record above and the absent custom-tool evidence.
    record.schema_version = 15;
    record.entry_hash =
        "sha256:175bf6d822786ee9973dbb2f7f5c8039f876aa33f47eed36be05c7c81fb5044a".into();
    record.signature =
        Some("hmac-sha256:4d83611d58afa353d6649d71cc589b3b9cf90ca715916b2dbc2515555ba0a9db".into());
    let certificate = certificate
        .bind_to_persisted_audit(
            &record.sql_sha256,
            record.verdict_certificate_core_hash.as_deref(),
            &record.entry_hash,
        )
        .unwrap();
    verify_verdict(VerdictEvidence {
        sql,
        certificate: &certificate,
        audit_record: &record,
        audit_keys: &[key],
    })
    .unwrap();
}

#[test]
fn externally_rederives_a_live_proven_base_read_without_weakening_admission() {
    let sql = "SELECT id FROM app.orders";
    let certificate = Classifier::default()
        .with_oracle(Arc::new(ProvenReadOnlyStatement))
        .classify(sql)
        .verdict_certificate()
        .clone();
    assert_eq!(certificate.verdict, DangerLevel::Safe);
    let (certificate, audit_record, key) = evidence_for_certificate(sql, certificate);

    let verified = verify_verdict(VerdictEvidence {
        sql,
        certificate: &certificate,
        audit_record: &audit_record,
        audit_keys: std::slice::from_ref(&key),
    })
    .expect("offline verification must reproduce a dispatch certificate after live proof");

    assert_eq!(verified.danger, DangerLevel::Safe);
    assert_eq!(verified.required_level, Some(OperatingLevel::ReadOnly));
}

#[test]
fn rejects_a_tampered_certificate_without_trusting_the_server() {
    let sql = "SELECT 1 FROM dual";
    let (mut certificate, audit_record, key) = evidence_for(sql);
    certificate.derivation[0].construct = "final_verdict:FORBIDDEN".to_owned();

    let result = verify_verdict(VerdictEvidence {
        sql,
        certificate: &certificate,
        audit_record: &audit_record,
        audit_keys: std::slice::from_ref(&key),
    });

    assert_eq!(result, Err(VerdictVerificationError::DerivationMismatch));
}

#[test]
fn rejects_a_legacy_audit_schema_that_does_not_hash_certificate_evidence() {
    let sql = "SELECT 1 FROM dual";
    let (certificate, mut audit_record, key) = evidence_for(sql);
    audit_record.schema_version = 9;

    let result = verify_verdict(VerdictEvidence {
        sql,
        certificate: &certificate,
        audit_record: &audit_record,
        audit_keys: std::slice::from_ref(&key),
    });

    assert_eq!(
        result,
        Err(VerdictVerificationError::UnsupportedAuditSchema)
    );
}
