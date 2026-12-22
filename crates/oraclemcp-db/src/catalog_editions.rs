//! Version-aware Edition-Based Redefinition catalog proofs.
//!
//! The caller loads [`EditionsCatalogCapabilities`] once for a connection and
//! reuses that snapshot for each owner/type pair it checks. Dictionary queries
//! are selected only after their columns have been observed in
//! `ALL_TAB_COLUMNS`; this avoids naming version-specific columns in SQL sent
//! to older Oracle releases.

use asupersync::Cx;
use oraclemcp_error::{
    ErrorClass, ErrorEnvelope, ReasonCategory, StatementOutcome, StructuredReason,
};
use serde::{Deserialize, Serialize};

use crate::catalog_query::{CatalogAuditClass, CatalogQueryId, run_catalog_query};
use crate::{DbError, OracleBind, OracleConnection, OracleRow, PdbIdentity};

/// Edition facts from one Oracle session. A service can explicitly select an
/// edition or inherit the database default. Both are distinct from a client
/// selecting its own initial edition during logon.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EditionConnectionState {
    /// DB_UNIQUE_NAME from the database, independent of the service alias.
    pub db_unique_name: String,
    /// Database identifier and stable container UID.
    pub pdb: PdbIdentity,
    /// Name of the container owning the observed UID.
    pub container_name: String,
    /// Current schema on this session.
    pub current_schema: String,
    /// Service name reported by USERENV.
    pub service_name: String,
    /// DEFAULT_EDITION in the current container's DATABASE_PROPERTIES.
    pub database_default: String,
    /// Explicit edition selected by the service, if configured.
    pub service_override: Option<String>,
    /// Session edition as reported by USERENV.
    pub session_edition: String,
    /// Edition active at the point where the observation ran.
    pub current_edition: String,
}

impl EditionConnectionState {
    /// The initial edition selected by this service in the absence of a client override.
    pub fn service_initial_edition(&self) -> &str {
        self.service_override
            .as_deref()
            .unwrap_or(&self.database_default)
    }

    fn from_rows(rows: &[OracleRow]) -> Result<Self, DbError> {
        let [row] = rows else {
            return Err(DbError::ServerQuery(
                "edition context requires one matching database, PDB and service".into(),
            ));
        };
        let number = |column| {
            let value = catalog_name(row, column)?;
            value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0 && n.to_string() == value)
                .map(|_| value)
                .ok_or_else(|| incomplete_edition_field(column))
        };
        Ok(Self {
            db_unique_name: catalog_name(row, "DB_UNIQUE_NAME")?,
            pdb: PdbIdentity {
                dbid: number("DBID")?,
                con_uid: number("CON_UID")?,
            },
            container_name: catalog_name(row, "CONTAINER_NAME")?,
            current_schema: catalog_name(row, "CURRENT_SCHEMA")?,
            service_name: catalog_name(row, "SERVICE_NAME")?,
            database_default: catalog_name(row, "DEFAULT_EDITION")?,
            service_override: optional_catalog_name(row, "SERVICE_EDITION")?,
            session_edition: catalog_name(row, "SESSION_EDITION")?,
            current_edition: catalog_name(row, "CURRENT_EDITION")?,
        })
    }
}

fn incomplete_edition_field(column: &str) -> DbError {
    DbError::ServerQuery(format!("incomplete edition catalog field {column}"))
}

fn optional_catalog_name(row: &OracleRow, column: &str) -> Result<Option<String>, DbError> {
    let cell = row
        .cell(column)
        .ok_or_else(|| incomplete_edition_field(column))?;
    if cell.bytes.is_some()
        || cell.structured.is_some()
        || cell.nested_result.is_some()
        || cell
            .source_length
            .is_some_and(|len| cell.text().is_none_or(|value| len > value.chars().count()))
        || cell
            .text()
            .is_some_and(|name| name.is_empty() || name.chars().any(char::is_control))
    {
        return Err(incomplete_edition_field(column));
    }
    Ok(cell.text().map(str::to_owned))
}

fn catalog_name(row: &OracleRow, column: &str) -> Result<String, DbError> {
    optional_catalog_name(row, column)?.ok_or_else(|| incomplete_edition_field(column))
}

/// Read connection identity and edition settings on the caller's actual session.
pub async fn read_edition_connection_state(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<EditionConnectionState, DbError> {
    let rows = run_catalog_query(cx, conn, CatalogQueryId::EditionConnectionState, &[])
        .await
        .map_err(|error| edition_catalog_error(error, "service_editions"))?;
    EditionConnectionState::from_rows(&rows)
}

/// One DBA_EDITIONS row. A root edition has no parent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EditionBranchEntry {
    /// Exact dictionary spelling of this edition.
    pub edition_name: String,
    /// Parent dictionary name, or SQL NULL for the root.
    pub parent_edition: Option<String>,
    /// Whether Oracle currently marks the edition usable.
    pub usable: bool,
}

/// Read the exact requested editions and any other child already owned by the
/// requested parent. DBA_EDITIONS is necessary to prove absence across grants.
pub async fn read_edition_branch(
    cx: &Cx,
    conn: &dyn OracleConnection,
    parent: &str,
    child: &str,
) -> Result<Vec<EditionBranchEntry>, DbError> {
    let binds = [parent, child, parent].map(|s| OracleBind::String(s.to_owned()));
    let rows = run_catalog_query(cx, conn, CatalogQueryId::EditionBranchState, &binds)
        .await
        .map_err(|error| edition_catalog_error(error, "edition_parentage"))?;
    decode_edition_branch(&rows, parent, child)
}

/// AUDSID names one session of a database, except that SYSDBA and background
/// sessions share 0 and 4294967295.
fn unique_session(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|id| id > 0 && id < u64::from(u32::MAX) && id.to_string() == value)
}

/// The session that runs an edition operation, and the instance it runs on.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditionSession {
    /// AUDSID, unique in the whole database.
    pub audit_id: String,
    /// Instance number. A cluster database has several.
    pub instance: String,
}

impl EditionSession {
    /// Whether both parts can identify one session of a database.
    #[must_use]
    pub fn is_unique(&self) -> bool {
        unique_session(&self.audit_id)
            && self
                .instance
                .parse::<u32>()
                .is_ok_and(|n| n > 0 && n.to_string() == self.instance)
    }
}

/// Name the caller's session, so that a later request can prove it has ended.
/// `None` means that this session has no identifier of its own.
pub async fn read_edition_operation_session(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<Option<EditionSession>, DbError> {
    let rows = run_catalog_query(cx, conn, CatalogQueryId::EditionOperationSession, &[]).await?;
    let [row] = rows.as_slice() else {
        return Err(incomplete_edition_field("AUDSID"));
    };
    let Some(audit_id) = optional_catalog_name(row, "AUDSID")? else {
        return Ok(None);
    };
    let session = EditionSession {
        audit_id,
        instance: catalog_name(row, "INSTANCE")?,
    };
    Ok(Some(session).filter(EditionSession::is_unique))
}

/// Whether Oracle proves that a call of `session` can no longer be running:
/// the session is gone, or it is the caller's own, which runs one call at a
/// time. The caller must see itself in the same result, because a view that
/// hides sessions proves nothing about a missing one. The instance the session
/// ran on must have answered too: a cluster view silently omits one that did
/// not. An instance always shows its background sessions, even inside a PDB.
pub async fn edition_session_has_ended(
    cx: &Cx,
    conn: &dyn OracleConnection,
    session: &EditionSession,
) -> Result<bool, DbError> {
    if !session.is_unique() {
        return Ok(false);
    }
    let rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::EditionSessionPresence,
        &[session.audit_id.as_str().into()],
    )
    .await
    .map_err(|error| edition_catalog_error(error, "prior_session"))?;
    let (mut observer_visible, mut answered, mut present) = (false, false, false);
    for row in &rows {
        let own = catalog_name(row, "OWN_AUDSID")?;
        if !unique_session(&own) {
            return Ok(false);
        }
        answered |= catalog_name(row, "INSTANCE")? == session.instance;
        observer_visible |= catalog_name(row, "OBSERVER")? == "Y";
        present |= catalog_name(row, "RECORDED")? != "N" && own != session.audit_id;
    }
    Ok(observer_visible && answered && !present)
}

fn edition_catalog_error(error: DbError, field: &'static str) -> DbError {
    let code = match &error {
        DbError::Query(message) | DbError::ServerQuery(message) => {
            oraclemcp_error::parse_ora_code(message)
        }
        DbError::Refused(envelope) => envelope.ora_code,
        _ => None,
    };
    match code {
        Some(code @ (942 | 1031)) => DbError::Refused(Box::new(
            ErrorEnvelope::new(
                ErrorClass::ImpactDecisiveUnavailable,
                "required Oracle edition catalog is not visible to this session",
            )
            .with_impact_decisive(field, "no_privilege")
            .with_ora_code(code)
            .with_statement_outcome(StatementOutcome::NotStarted),
        )),
        _ => error,
    }
}

fn decode_edition_branch(
    rows: &[OracleRow],
    parent: &str,
    child: &str,
) -> Result<Vec<EditionBranchEntry>, DbError> {
    let invalid =
        || DbError::ServerQuery("ambiguous or incomplete edition branch observation".into());
    if parent == child || rows.len() >= 4 {
        return Err(invalid());
    }
    let mut branch = Vec::with_capacity(rows.len());
    for row in rows {
        let edition_name = catalog_name(row, "EDITION_NAME")?;
        let parent_edition = optional_catalog_name(row, "PARENT_EDITION_NAME")?;
        let usable = match row.text("USABLE") {
            Some("YES") => true,
            Some("NO") => false,
            _ => return Err(invalid()),
        };
        if (edition_name != parent
            && edition_name != child
            && parent_edition.as_deref() != Some(parent))
            || parent_edition.as_deref() == Some(&edition_name)
            || branch
                .iter()
                .any(|e: &EditionBranchEntry| e.edition_name == edition_name)
        {
            return Err(invalid());
        }
        branch.push(EditionBranchEntry {
            edition_name,
            parent_edition,
            usable,
        });
    }
    branch.sort_by(|a, b| a.edition_name.cmp(&b.edition_name));
    Ok(branch)
}

/// Bound for the object types returned when checking an owner's editioned
/// types. If the cap is reached, absence of a requested type remains unknown.
pub const MAX_EDITIONED_TYPES: usize = 128;

const EBR_COLUMNS: &[(&str, &str)] = &[
    ("USER_USERS", "EDITIONS_ENABLED"),
    ("DBA_USERS", "USERNAME"),
    ("DBA_USERS", "EDITIONS_ENABLED"),
    ("USER_EDITIONED_TYPES", "OBJECT_TYPE"),
    ("DBA_EDITIONED_TYPES", "SCHEMA"),
    ("DBA_EDITIONED_TYPES", "OBJECT_TYPE"),
    ("V_$EDITIONABLE_TYPES", "EDITIONABLE_TYPE"),
];

/// Strength of one editions-enabled proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditionsProofStatus {
    /// Oracle metadata directly proved the requested fact.
    Proven,
    /// A readable catalog directly proved the requested fact false.
    Disabled,
    /// Required metadata was absent, unreadable, or inconclusive.
    Unknown,
}

/// One observed view-column availability fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditionsCatalogColumn {
    /// Oracle dictionary view name, such as `DBA_USERS`.
    pub view: String,
    /// Column name in that view.
    pub column: String,
    /// Whether the column appeared in the live metadata probe.
    pub present: bool,
}

/// One database action observed while running the editions probe.
///
/// Catalog reads retain their closed query identity, SQL text, and audit
/// classification. A statement attempt is represented separately so the
/// probe audit can explicitly reject any non-catalog action, including DDL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditionsProbeAuditRecord {
    /// A fixed query issued through the closed catalog runner.
    CatalogRead {
        /// Closed catalog query identifier.
        query_id: String,
        /// Fixed SQL text; bind values are intentionally excluded.
        sql: String,
        /// Audit class assigned to the query by its fixed specification.
        audit_class: String,
    },
    /// Any attempted statement outside the closed catalog query path.
    StatementAttempt {
        /// SQL text for the attempted statement.
        statement: String,
    },
}

impl EditionsProbeAuditRecord {
    fn is_catalog_read(&self) -> bool {
        match self {
            Self::CatalogRead {
                query_id,
                sql,
                audit_class,
            } => {
                let allowed_query = [
                    "EditionsCatalogColumns",
                    "SessionContext",
                    "EditionsProbeServerVersion",
                    "EditionsEnabledOwnerSelf",
                    "EditionsEnabledOwnerDba",
                    "EditionedTypesSelf",
                    "EditionedTypesDba",
                    "EditionableTypesCapability",
                ]
                .iter()
                .any(|allowed| query_id == allowed);
                allowed_query
                    && !audit_class.is_empty()
                    && sql.trim_start().to_ascii_uppercase().starts_with("SELECT ")
                    && !sql.to_ascii_uppercase().contains("ALTER USER")
            }
            Self::StatementAttempt { .. } => false,
        }
    }
}

/// Capability snapshot for one Oracle connection.
///
/// The version string and column observations are captured together and can be
/// reused for all checks on the same physical connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditionsCatalogCapabilities {
    /// Server version reported by the connection, when available.
    pub server_version: Option<String>,
    /// Connected session user, when available.
    pub session_user: Option<String>,
    /// Whether `ALL_TAB_COLUMNS` itself could be read.
    pub metadata_visible: bool,
    /// The supported view-column set and observed availability.
    pub columns: Vec<EditionsCatalogColumn>,
    /// Actions observed while loading the version and column snapshot.
    pub audit_records: Vec<EditionsProbeAuditRecord>,
}

impl EditionsCatalogCapabilities {
    /// Return whether a required view column was observed.
    #[must_use]
    pub fn has_column(&self, view: &str, column: &str) -> bool {
        self.metadata_visible
            && self.columns.iter().any(|item| {
                item.present
                    && item.view.eq_ignore_ascii_case(view)
                    && item.column.eq_ignore_ascii_case(column)
            })
    }
}

/// Typed evidence for one exact `(owner, object_type)` pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditionsEnabledProof {
    /// Requested schema owner.
    pub owner: String,
    /// Requested Oracle object type.
    pub object_type: String,
    /// Whether the owner has editions enabled.
    pub owner_enabled: EditionsProofStatus,
    /// Whether this exact owner/type pair has editions enabled.
    pub type_enabled: EditionsProofStatus,
    /// Database-wide support for editioning this type. This never proves that
    /// the owner or owner/type pair is enabled.
    pub database_type_capability: EditionsProofStatus,
    /// View that supplied owner-level evidence, when one was readable.
    pub owner_evidence_view: Option<String>,
    /// View that supplied the owner/type evidence, when one was readable.
    pub type_evidence_view: Option<String>,
    /// View that supplied database-level capability evidence, when readable.
    pub capability_evidence_view: Option<String>,
    /// Catalog actions observed while producing this owner/type proof,
    /// including the capability snapshot used to select version-safe reads.
    pub audit_records: Vec<EditionsProbeAuditRecord>,
}

impl EditionsEnabledProof {
    /// Whether both required owner and owner/type proofs are positive.
    #[must_use]
    pub fn is_proven(&self) -> bool {
        self.owner_enabled == EditionsProofStatus::Proven
            && self.type_enabled == EditionsProofStatus::Proven
    }

    /// Whether every recorded probe action was one of the fixed SELECT-only
    /// editions catalog reads.
    #[must_use]
    pub fn audit_contains_only_catalog_reads(&self) -> bool {
        !self.audit_records.is_empty()
            && self
                .audit_records
                .iter()
                .all(EditionsProbeAuditRecord::is_catalog_read)
    }

    /// Build the typed refusal used when the required editions proof is not
    /// positive. No DDL is issued by this helper.
    #[must_use]
    pub fn refusal_envelope(&self) -> ErrorEnvelope {
        let owner = quote_identifier(&self.owner);
        let object_type = self.object_type.to_ascii_uppercase();
        let remediation = format!("ALTER USER {owner} ENABLE EDITIONS FOR {object_type}");
        let message = if self.owner_enabled == EditionsProofStatus::Unknown
            || self.type_enabled == EditionsProofStatus::Unknown
        {
            format!(
                "Could not prove editions are enabled for {}.{}; catalog evidence is unavailable or incomplete. The server never runs ALTER USER. An operator can verify or apply: {remediation}.",
                self.owner, self.object_type
            )
        } else {
            format!(
                "Editions are not enabled for {}.{}; the server never runs ALTER USER. An operator can verify or apply: {remediation}.",
                self.owner, self.object_type
            )
        };
        ErrorEnvelope::new(ErrorClass::PolicyDenied, message)
            .with_statement_outcome(StatementOutcome::NotStarted)
            .with_structured_reason(
                StructuredReason::new(ReasonCategory::EditionsNotEnabled)
                    .with_offending_construct(format!("{}.{}", self.owner, self.object_type)),
            )
            .with_next_step(format!(
                "Ask an authorized operator to verify editions for {}. The server will not execute ALTER USER.",
                self.owner
            ))
    }
}

/// Probe server version, session identity, and supported EBR view columns.
/// Call once per connection and reuse the returned snapshot for owner/type
/// probes.
pub async fn probe_editions_catalog(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> EditionsCatalogCapabilities {
    let mut audit_records = Vec::new();
    let session_rows = run_editions_catalog_query(
        cx,
        conn,
        CatalogQueryId::SessionContext,
        &[],
        &mut audit_records,
    )
    .await
    .unwrap_or_default();
    let version_rows = run_editions_catalog_query(
        cx,
        conn,
        CatalogQueryId::EditionsProbeServerVersion,
        &[],
        &mut audit_records,
    )
    .await
    .unwrap_or_default();
    let (metadata_visible, rows) = match run_editions_catalog_query(
        cx,
        conn,
        CatalogQueryId::EditionsCatalogColumns,
        &[],
        &mut audit_records,
    )
    .await
    {
        Ok(rows) => (true, rows),
        Err(_) => (false, Vec::new()),
    };
    let columns = EBR_COLUMNS
        .iter()
        .map(|(view, column)| EditionsCatalogColumn {
            view: (*view).to_owned(),
            column: (*column).to_owned(),
            present: rows.iter().any(|row| {
                row.text("TABLE_NAME")
                    .is_some_and(|value| value.eq_ignore_ascii_case(view))
                    && row
                        .text("COLUMN_NAME")
                        .is_some_and(|value| value.eq_ignore_ascii_case(column))
            }),
        })
        .collect();

    EditionsCatalogCapabilities {
        server_version: version_rows
            .first()
            .and_then(|row| row.text("VERSION_FULL"))
            .map(str::to_owned),
        session_user: session_rows
            .first()
            .and_then(|row| row.text("SESSION_USER"))
            .map(str::to_owned),
        metadata_visible,
        columns,
        audit_records,
    }
}

/// Prove editions enablement for one exact owner and object type.
///
/// Direct owner flags are preferred when present. `*_EDITIONED_TYPES` rows
/// prove the requested type and may positively prove owner enablement; empty
/// or capped results are never widened into stronger claims.
pub async fn probe_editions_enabled(
    cx: &Cx,
    conn: &dyn OracleConnection,
    capabilities: &EditionsCatalogCapabilities,
    owner: &str,
    object_type: &str,
) -> EditionsEnabledProof {
    let owner = owner.trim().to_owned();
    let object_type = object_type.trim().to_ascii_uppercase();
    let self_owner = capabilities
        .session_user
        .as_deref()
        .is_some_and(|session_user| session_user == owner);
    let mut audit_records = capabilities.audit_records.clone();

    let owner_flag = if self_owner && capabilities.has_column("USER_USERS", "EDITIONS_ENABLED") {
        Some((
            CatalogQueryId::EditionsEnabledOwnerSelf,
            Vec::new(),
            "USER_USERS",
        ))
    } else if !self_owner
        && capabilities.has_column("DBA_USERS", "USERNAME")
        && capabilities.has_column("DBA_USERS", "EDITIONS_ENABLED")
    {
        Some((
            CatalogQueryId::EditionsEnabledOwnerDba,
            vec![OracleBind::String(owner.clone())],
            "DBA_USERS",
        ))
    } else {
        None
    };
    let mut owner_enabled = EditionsProofStatus::Unknown;
    let mut owner_evidence_view = None;
    if let Some((query, binds, view)) = owner_flag
        && let Ok(rows) =
            run_editions_catalog_query(cx, conn, query, &binds, &mut audit_records).await
    {
        owner_evidence_view = Some(view.to_owned());
        owner_enabled = rows
            .first()
            .and_then(|row| row.text("EDITIONS_ENABLED"))
            .map(parse_enabled_flag)
            .unwrap_or(EditionsProofStatus::Unknown);
    }

    let type_catalog =
        if self_owner && capabilities.has_column("USER_EDITIONED_TYPES", "OBJECT_TYPE") {
            Some((
                CatalogQueryId::EditionedTypesSelf,
                vec![OracleBind::I64(MAX_EDITIONED_TYPES as i64)],
                "USER_EDITIONED_TYPES",
            ))
        } else if !self_owner
            && capabilities.has_column("DBA_EDITIONED_TYPES", "SCHEMA")
            && capabilities.has_column("DBA_EDITIONED_TYPES", "OBJECT_TYPE")
        {
            Some((
                CatalogQueryId::EditionedTypesDba,
                vec![
                    OracleBind::String(owner.clone()),
                    OracleBind::I64(MAX_EDITIONED_TYPES as i64),
                ],
                "DBA_EDITIONED_TYPES",
            ))
        } else {
            None
        };

    let mut type_enabled = EditionsProofStatus::Unknown;
    let mut type_evidence_view = None;
    if let Some((query, binds, view)) = type_catalog
        && let Ok(rows) =
            run_editions_catalog_query(cx, conn, query, &binds, &mut audit_records).await
    {
        type_evidence_view = Some(view.to_owned());
        let type_present = rows.iter().any(|row| {
            row.text("OBJECT_TYPE")
                .is_some_and(|actual| actual.eq_ignore_ascii_case(&object_type))
        });
        type_enabled = if type_present {
            EditionsProofStatus::Proven
        } else if rows.len() < MAX_EDITIONED_TYPES {
            EditionsProofStatus::Disabled
        } else {
            EditionsProofStatus::Unknown
        };
        if owner_enabled == EditionsProofStatus::Unknown && !rows.is_empty() {
            owner_enabled = EditionsProofStatus::Proven;
            owner_evidence_view = Some(view.to_owned());
        }
    }

    if owner_enabled == EditionsProofStatus::Disabled {
        type_enabled = EditionsProofStatus::Disabled;
    }

    let (database_type_capability, capability_evidence_view) =
        if capabilities.has_column("V_$EDITIONABLE_TYPES", "EDITIONABLE_TYPE") {
            match run_editions_catalog_query(
                cx,
                conn,
                CatalogQueryId::EditionableTypesCapability,
                &[OracleBind::String(object_type.clone()), OracleBind::I64(1)],
                &mut audit_records,
            )
            .await
            {
                Ok(rows) => (
                    if rows.is_empty() {
                        EditionsProofStatus::Disabled
                    } else {
                        EditionsProofStatus::Proven
                    },
                    Some("V$EDITIONABLE_TYPES".to_owned()),
                ),
                Err(_) => (EditionsProofStatus::Unknown, None),
            }
        } else {
            (EditionsProofStatus::Unknown, None)
        };

    EditionsEnabledProof {
        owner,
        object_type,
        owner_enabled,
        type_enabled,
        database_type_capability,
        owner_evidence_view,
        type_evidence_view,
        capability_evidence_view,
        audit_records,
    }
}

async fn run_editions_catalog_query(
    cx: &Cx,
    conn: &dyn OracleConnection,
    query_id: CatalogQueryId,
    binds: &[OracleBind],
    audit_records: &mut Vec<EditionsProbeAuditRecord>,
) -> Result<Vec<crate::OracleRow>, crate::DbError> {
    let spec = query_id.spec();
    audit_records.push(EditionsProbeAuditRecord::CatalogRead {
        query_id: format!("{query_id:?}"),
        sql: spec.sql.to_owned(),
        audit_class: match spec.audit_class {
            CatalogAuditClass::ReadPurity => "read_purity",
            CatalogAuditClass::NameResolution => "name_resolution",
            CatalogAuditClass::Diagnostic => "diagnostic",
        }
        .to_owned(),
    });
    run_catalog_query(cx, conn, query_id, binds).await
}

fn parse_enabled_flag(value: &str) -> EditionsProofStatus {
    match value.trim().to_ascii_uppercase().as_str() {
        "Y" => EditionsProofStatus::Proven,
        "N" => EditionsProofStatus::Disabled,
        _ => EditionsProofStatus::Unknown,
    }
}

fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers with fixed rows; an empty catalog name stands for SQL NULL.
    struct SessionRows(Vec<Vec<(&'static str, &'static str)>>);
    impl SessionRows {
        /// Instance, whether it shows the recorded session and the observer,
        /// and the observer's own identifier.
        fn instances(rows: &[[&'static str; 4]]) -> Self {
            let columns = ["INSTANCE", "RECORDED", "OBSERVER", "OWN_AUDSID"];
            Self(
                rows.iter()
                    .map(|row| columns.into_iter().zip(*row).collect())
                    .collect(),
            )
        }
    }
    #[async_trait::async_trait(?Send)]
    impl OracleConnection for SessionRows {
        fn backend(&self) -> crate::OracleBackend {
            crate::OracleBackend::RustOracle
        }
        async fn query_rows(
            &self,
            _: &Cx,
            _: &str,
            _: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            let text = |value: &str| {
                crate::OracleCell::new("VARCHAR2", (!value.is_empty()).then(|| value.to_owned()))
            };
            Ok(self
                .0
                .iter()
                .map(|row| OracleRow {
                    columns: row
                        .iter()
                        .map(|(name, value)| ((*name).to_owned(), text(value)))
                        .collect(),
                })
                .collect())
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn describe(&self, _: &Cx) -> Result<crate::OracleConnectionInfo, DbError> {
            unreachable!()
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            unreachable!()
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
    }

    #[test]
    fn a_session_counts_as_ended_only_for_an_observer_that_sees_itself() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let session = |audit_id: &str, instance: &str| EditionSession {
                audit_id: audit_id.into(),
                instance: instance.into(),
            };
            let recorded = session("4711", "2");
            for (rows, ended) in [
                (vec![["2", "N", "Y", "900"]], true),
                (vec![["1", "N", "Y", "900"], ["2", "N", "N", "900"]], true),
                // The session is there, or it is the observer itself.
                (vec![["2", "Y", "Y", "900"]], false),
                (vec![["1", "N", "Y", "900"], ["2", "Y", "N", "900"]], false),
                (vec![["1", "Y", "Y", "900"], ["2", "N", "N", "900"]], false),
                (vec![["2", "Y", "Y", "4711"]], true),
                // The instance of the session did not answer.
                (vec![["1", "N", "Y", "900"]], false),
                (vec![["1", "N", "Y", "900"], ["3", "N", "N", "900"]], false),
                // The view hides sessions, or the observer cannot be told apart.
                (vec![["2", "N", "N", "900"]], false),
                (vec![], false),
                (vec![["2", "N", "Y", "4294967295"]], false),
                (vec![["2", "N", "Y", "0"]], false),
            ] {
                let label = format!("{rows:?}");
                let conn = SessionRows::instances(&rows);
                assert_eq!(
                    edition_session_has_ended(&cx, &conn, &recorded)
                        .await
                        .unwrap(),
                    ended,
                    "{label}"
                );
                for shared in [
                    session("0", "2"),
                    session("4294967295", "2"),
                    session("", "2"),
                    session("x", "2"),
                    session("04711", "2"),
                    session("4711", ""),
                    session("4711", "0"),
                ] {
                    assert!(
                        !edition_session_has_ended(&cx, &conn, &shared)
                            .await
                            .unwrap()
                    );
                }
            }
            for unreadable in [
                ["2", "N", "Y", ""],
                ["", "N", "Y", "900"],
                ["2", "", "Y", "900"],
            ] {
                assert!(
                    edition_session_has_ended(
                        &cx,
                        &SessionRows::instances(&[unreadable]),
                        &recorded
                    )
                    .await
                    .is_err()
                );
            }
            assert!(
                edition_session_has_ended(&cx, &DeniedCatalog(942), &recorded)
                    .await
                    .is_err()
            );
            for (own, usable) in [
                ("4711", true),
                ("0", false),
                ("4294967295", false),
                ("", false),
            ] {
                let conn = SessionRows(vec![vec![("AUDSID", own), ("INSTANCE", "2")]]);
                assert_eq!(
                    read_edition_operation_session(&cx, &conn).await.unwrap(),
                    usable.then(|| recorded.clone())
                );
            }
        });
    }

    struct DeniedCatalog(i32);
    #[async_trait::async_trait(?Send)]
    impl OracleConnection for DeniedCatalog {
        fn backend(&self) -> crate::OracleBackend {
            crate::OracleBackend::RustOracle
        }
        async fn query_rows(
            &self,
            _: &Cx,
            _: &str,
            _: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            Err(DbError::Query(format!(
                "ORA-{:05}: dictionary read refused",
                self.0
            )))
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn describe(&self, _: &Cx) -> Result<crate::OracleConnectionInfo, DbError> {
            unreachable!()
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            unreachable!()
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
    }

    #[test]
    fn edition_catalog_visibility_is_typed_for_both_fixed_queries() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for code in [942, 1031] {
                let denied = DeniedCatalog(code);
                for (error, field) in [
                    (
                        read_edition_connection_state(&cx, &denied)
                            .await
                            .unwrap_err(),
                        "service_editions",
                    ),
                    (
                        read_edition_branch(&cx, &denied, "BASE", "CHILD")
                            .await
                            .unwrap_err(),
                        "edition_parentage",
                    ),
                ] {
                    let error = error.into_envelope();
                    assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
                    assert_eq!(error.ora_code, Some(code));
                    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
                    let detail = error.impact_decisive.unwrap();
                    assert_eq!(detail.field, field);
                    assert_eq!(detail.reason, "no_privilege");
                }
            }
        });
    }

    fn edition_row(cells: &[(&str, Option<&str>)]) -> OracleRow {
        OracleRow {
            columns: cells
                .iter()
                .map(|(name, value)| {
                    (
                        (*name).into(),
                        crate::OracleCell::new("VARCHAR2", value.map(str::to_owned)),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn edition_connection_distinguishes_all_four_editions_and_unknown_service() {
        let mut row = edition_row(&[
            ("DB_UNIQUE_NAME", Some("TEST")),
            ("DBID", Some("314")),
            ("CON_UID", Some("2718")),
            ("CONTAINER_NAME", Some("PDB")),
            ("CURRENT_SCHEMA", Some("APP")),
            ("SERVICE_NAME", Some("svc")),
            ("DEFAULT_EDITION", Some("BASE")),
            ("SERVICE_EDITION", Some("SERVICE_ED")),
            ("SESSION_EDITION", Some("LOGIN_ED")),
            ("CURRENT_EDITION", Some("CURRENT_ED")),
        ]);
        let decode = |row: &OracleRow| EditionConnectionState::from_rows(std::slice::from_ref(row));
        let ctx = decode(&row).unwrap();
        assert_eq!(
            (
                ctx.database_default.as_str(),
                ctx.service_initial_edition(),
                ctx.session_edition.as_str(),
                ctx.current_edition.as_str()
            ),
            ("BASE", "SERVICE_ED", "LOGIN_ED", "CURRENT_ED")
        );
        assert_eq!(
            (ctx.pdb.dbid.as_str(), ctx.pdb.con_uid.as_str()),
            ("314", "2718")
        );
        assert!(EditionConnectionState::from_rows(&[row.clone(), row.clone()]).is_err());
        assert!(EditionConnectionState::from_rows(&[]).is_err());
        row.columns
            .iter_mut()
            .find(|(n, _)| n == "SERVICE_EDITION")
            .unwrap()
            .1 = crate::OracleCell::new("VARCHAR2", None);
        assert_eq!(decode(&row).unwrap().service_initial_edition(), "BASE");
        row.columns.retain(|(n, _)| n != "SERVICE_EDITION");
        assert!(decode(&row).is_err());
    }

    #[test]
    fn edition_branch_reads_exact_relationships_and_refuses_ambiguous_evidence() {
        let row = |name, parent, usable| {
            edition_row(&[
                ("EDITION_NAME", Some(name)),
                ("PARENT_EDITION_NAME", parent),
                ("USABLE", Some(usable)),
            ])
        };
        let root = row("BASE", None, "YES");
        let sibling = row("OTHER", Some("BASE"), "NO");
        let child = row("CHILD", Some("UNRELATED"), "YES");
        let branch =
            decode_edition_branch(&[sibling.clone(), child, root.clone()], "BASE", "CHILD")
                .unwrap();
        assert_eq!(
            branch
                .iter()
                .map(|e| (
                    e.edition_name.as_str(),
                    e.parent_edition.as_deref(),
                    e.usable
                ))
                .collect::<Vec<_>>(),
            [
                ("BASE", None, true),
                ("CHILD", Some("UNRELATED"), true),
                ("OTHER", Some("BASE"), false)
            ]
        );
        for rows in [
            vec![root.clone(), root],
            vec![row("OTHER", Some("UNRELATED"), "YES")],
            vec![row("BASE", None, "")],
            vec![sibling; 4],
        ] {
            assert!(decode_edition_branch(&rows, "BASE", "CHILD").is_err());
        }
    }

    fn proof(
        owner_enabled: EditionsProofStatus,
        type_enabled: EditionsProofStatus,
    ) -> EditionsEnabledProof {
        EditionsEnabledProof {
            owner: "SYNTH_OWNER".to_owned(),
            object_type: "VIEW".to_owned(),
            owner_enabled,
            type_enabled,
            database_type_capability: EditionsProofStatus::Proven,
            owner_evidence_view: Some("DBA_USERS".to_owned()),
            type_evidence_view: Some("DBA_EDITIONED_TYPES".to_owned()),
            capability_evidence_view: Some("V$EDITIONABLE_TYPES".to_owned()),
            audit_records: vec![EditionsProbeAuditRecord::CatalogRead {
                query_id: "EditionsCatalogColumns".to_owned(),
                sql: "SELECT column_name FROM all_tab_columns".to_owned(),
                audit_class: "diagnostic".to_owned(),
            }],
        }
    }

    #[test]
    fn editions_probe_unknown_refuses() {
        let envelope =
            proof(EditionsProofStatus::Unknown, EditionsProofStatus::Unknown).refusal_envelope();
        assert_eq!(envelope.error_class, ErrorClass::PolicyDenied);
        assert_eq!(
            envelope.statement_outcome,
            Some(StatementOutcome::NotStarted)
        );
        assert_eq!(
            envelope
                .structured_reason
                .as_ref()
                .map(|reason| reason.category),
            Some(ReasonCategory::EditionsNotEnabled)
        );
        assert!(envelope.message.contains("Could not prove editions"));
        assert!(envelope.message.contains("server never runs ALTER USER"));
        assert!(!proof(EditionsProofStatus::Unknown, EditionsProofStatus::Unknown).is_proven());
    }

    #[test]
    fn editions_probe_capability_view_never_proves_enablement() {
        let proof = proof(EditionsProofStatus::Unknown, EditionsProofStatus::Unknown);
        assert_eq!(proof.database_type_capability, EditionsProofStatus::Proven);
        assert!(!proof.is_proven());
        assert_eq!(
            proof.owner_enabled,
            EditionsProofStatus::Unknown,
            "V$ editionability is not an owner proof"
        );
    }

    #[test]
    fn editions_probe_catalog_queries_never_issue_ddl() {
        let query_ids = [
            CatalogQueryId::SessionContext,
            CatalogQueryId::EditionsProbeServerVersion,
            CatalogQueryId::EditionsCatalogColumns,
            CatalogQueryId::EditionsEnabledOwnerSelf,
            CatalogQueryId::EditionsEnabledOwnerDba,
            CatalogQueryId::EditionedTypesSelf,
            CatalogQueryId::EditionedTypesDba,
            CatalogQueryId::EditionableTypesCapability,
        ];
        for query_id in query_ids {
            let sql = query_id.spec().sql.trim_start().to_ascii_uppercase();
            assert!(sql.starts_with("SELECT "), "{query_id:?}: {sql}");
            assert!(!sql.contains("ALTER USER"), "{query_id:?}: {sql}");
        }
    }

    #[test]
    fn editions_probe_audit_accepts_catalog_reads_and_rejects_planted_alter_user() {
        let mut proof = proof(EditionsProofStatus::Proven, EditionsProofStatus::Proven);
        assert!(proof.audit_contains_only_catalog_reads());

        proof
            .audit_records
            .push(EditionsProbeAuditRecord::StatementAttempt {
                statement: "ALTER USER SYNTH_OWNER ENABLE EDITIONS FOR VIEW".to_owned(),
            });
        assert!(
            !proof.audit_contains_only_catalog_reads(),
            "planted ALTER USER must fail the no-DDL audit assertion"
        );
    }

    #[test]
    fn editions_not_enabled_message_names_remediation() {
        let envelope =
            proof(EditionsProofStatus::Proven, EditionsProofStatus::Disabled).refusal_envelope();
        assert!(
            envelope
                .message
                .contains("ALTER USER \"SYNTH_OWNER\" ENABLE EDITIONS FOR VIEW")
        );
        assert!(envelope.message.contains("server never runs ALTER USER"));
    }
}
