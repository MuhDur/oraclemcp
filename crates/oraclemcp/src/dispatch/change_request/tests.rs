use super::*;

fn profile(enabled: bool, protected: bool, max_level: OperatingLevel) -> ConnectionProfile {
    serde_json::from_value(
        json!({"name":"development","connect_string":"synthetic:1521/pdb",
        "edition_change_requests":enabled,"protected":protected,"max_level":max_level}),
    )
    .unwrap()
}

fn ddl_session() -> SessionLevelState {
    let mut level = SessionLevelState::new(OperatingLevel::Ddl, false);
    level.set_current_level(OperatingLevel::Ddl).unwrap();
    level
}

fn assert_category(result: Result<(), ErrorEnvelope>, expected: ReasonCategory) {
    let err = result.unwrap_err();
    assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
    assert_eq!(err.structured_reason.unwrap().category, expected);
}

#[test]
fn change_request_requires_the_same_observed_execution_identity() {
    let mut binding = oraclemcp_guard::ImpactBindingV1::default();
    let destination = [13; 32];
    let unavailable = require_same_destination(&binding, destination).unwrap_err();
    assert_eq!(
        unavailable.error_class,
        ErrorClass::ImpactDecisiveUnavailable
    );
    assert_eq!(
        unavailable.statement_outcome,
        Some(StatementOutcome::NotStarted)
    );
    assert_eq!(
        unavailable.impact_decisive.unwrap().field,
        "execution_identity"
    );

    binding.decisive.action_fields.insert(
        DecisiveField::ExecutionIdentity,
        FieldStatus::Computed { value: destination },
    );
    require_same_destination(&binding, destination).unwrap();
    let changed = require_same_destination(&binding, [17; 32]).unwrap_err();
    assert_eq!(changed.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(
        changed.statement_outcome,
        Some(StatementOutcome::NotStarted)
    );
    let detail = changed.impact_decisive.unwrap();
    assert_eq!(detail.field, "execution_identity");
    assert_eq!(detail.reason, "changed");
}

#[test]
fn w12_open_protected_profile_refused() {
    assert_category(
        check_open_profile(&profile(true, true, OperatingLevel::Ddl), &ddl_session()),
        ReasonCategory::EditionCrProtected,
    );
}

#[test]
fn w12_open_not_opted_in_refused() {
    assert_category(
        check_open_profile(&profile(false, false, OperatingLevel::Ddl), &ddl_session()),
        ReasonCategory::EditionCrNotEnabled,
    );
}

#[test]
fn w12_open_max_level_below_ddl_refused() {
    assert_category(
        check_open_profile(
            &profile(true, false, OperatingLevel::ReadWrite),
            &ddl_session(),
        ),
        ReasonCategory::EditionCrLevel,
    );
    assert_category(
        check_open_profile(
            &profile(true, false, OperatingLevel::Ddl),
            &SessionLevelState::new(OperatingLevel::Ddl, false),
        ),
        ReasonCategory::EditionCrLevel,
    );
    check_open_profile(&profile(true, false, OperatingLevel::Ddl), &ddl_session()).unwrap();
}

#[test]
fn change_request_arguments_admit_only_implemented_agent_actions() {
    for action in [
        "promote", "rollback", "retire", "submit", "verify", "withdraw",
    ] {
        assert!(serde_json::from_value::<Request>(json!({"action":action})).is_err());
    }
    for body in [
        json!({"action":"open","base_edition":"BASE","child_edition":"C","sql":"select 1 from dual"}),
        json!({"action":"status","change_request_id":"id","confirm":"unused"}),
        json!({"action":"open","child_edition":"ONLY"}),
    ] {
        assert!(serde_json::from_value::<Request>(body).is_err());
    }
    let (parent, child, sql) = lifecycle_names("base", "\"Build 1\"").unwrap();
    assert_eq!(
        (parent.as_str(), child.as_str(), sql.as_str()),
        (
            "BASE",
            "Build 1",
            "CREATE EDITION \"Build 1\" AS CHILD OF \"BASE\""
        )
    );
    assert!(lifecycle_names("BASE", "base").is_err());
}

#[test]
fn change_request_status_rejects_malformed_ids_before_store_lookup() {
    let status =
        |id: &str| parse_args::<Request>(TOOL, json!({"action":"status","change_request_id":id}));
    for id in ["", "  ", "bad/id", ".."] {
        let error = status(id).err().expect("invalid request ID");
        assert_eq!(error.error_class, ErrorClass::InvalidArguments, "{id:?}");
    }
    assert!(matches!(
        status("edition-unknown"),
        Ok(Request::Status { .. })
    ));
}

#[test]
fn change_request_open_requires_each_argument_to_be_one_edition_name() {
    for (base, child) in [
        ("BASE;", "CHILD"),
        ("BASE", "CHILD;"),
        ("BASE /*note*/", "CHILD"),
        ("BASE", "CHILD /*note*/"),
        ("\"Base Name\";", "CHILD"),
    ] {
        assert_eq!(
            lifecycle_names(base, child).unwrap_err().error_class,
            ErrorClass::InvalidArguments
        );
    }
    let (parent, child, _) = lifecycle_names(" \"Base; Name\" ", "child_v2").unwrap();
    assert_eq!(
        (parent.as_str(), child.as_str()),
        ("Base; Name", "CHILD_V2")
    );
}
