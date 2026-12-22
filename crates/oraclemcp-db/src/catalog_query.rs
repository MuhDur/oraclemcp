//! Closed dictionary SQL used by the served read-purity proof.
//!
//! Each query has fixed text and a checked bind schema. Adding a catalog read
//! requires a new enum variant and an explicit output and audit policy.
//! Dictionary references name the owning schema directly: a public synonym can
//! be shadowed by a table in CURRENT_SCHEMA, including ALL_SOURCE/ALL_POLICIES.

use asupersync::Cx;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::Mutex;

use crate::{DbError, OracleBind, OracleConnection, OracleRow};

/// Oracle bind kinds accepted by the closed dictionary runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogBindKind {
    /// A VARCHAR2-style identifier or name.
    Text,
    /// A VARCHAR2-style identifier or name, or SQL NULL for an absent filter.
    NullableText,
    /// An integral row limit.
    Integer,
    /// An integral bound, or SQL NULL for an absent range endpoint.
    NullableInteger,
}

/// Ordered bind kinds required by one fixed query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// The positional bind kinds; values are never interpolated into SQL.
pub struct BindSchema(pub &'static [CatalogBindKind]);

/// Governs whether dictionary rows may leave an internal proof path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogOutputPolicy {
    /// Rows are used only to make an internal guard decision.
    InternalProof,
    /// Rows describe the live session that owns a proof.
    SessionContext,
    /// Rows are diagnostic observations, not proof of absence.
    VisibilityObservation,
    /// Dictionary metadata returned by a governed inspection tool.
    DictionaryMetadata,
}

/// The purpose attached to a dictionary query for audit routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogAuditClass {
    /// Read purity evidence.
    ReadPurity,
    /// Semantic name-resolution evidence.
    NameResolution,
    /// A diagnostic catalog observation.
    Diagnostic,
}

/// Fixed SQL and handling metadata for one catalog query.
#[derive(Debug, Clone, Copy)]
pub struct CatalogReadSpec {
    /// Constant SQL text sent to Oracle.
    pub sql: &'static str,
    /// Ordered positional bind schema.
    pub binds: BindSchema,
    /// Why this query exists.
    pub purpose: &'static str,
    /// Whether returned rows may be surfaced.
    pub output_policy: CatalogOutputPolicy,
    /// Audit classification for this query.
    pub audit_class: CatalogAuditClass,
}

macro_rules! top_sql_live {
    ($order:literal, $filter:literal, $limit:literal) => {
        concat!(
            "SELECT * FROM (SELECT sql_id, SUBSTR(sql_text, 1, 200) AS sql_text, executions, ",
            "elapsed_time, cpu_time, buffer_gets, disk_reads, ",
            "ROUND(RATIO_TO_REPORT(",
            $order,
            ") OVER () * 100, 2) AS pct_of_total ",
            "FROM SYS.v_$sqlstats WHERE (:1 IS NULL OR sql_id = :2) AND (:3 IS NULL OR INSTR(UPPER(sql_text), UPPER(:4)) > 0) ORDER BY ",
            $order,
            " DESC NULLS LAST) WHERE ",
            $filter,
            "rownum <= ",
            $limit
        )
    };
}

macro_rules! top_sql_awr {
    ($order:literal) => {
        concat!(
            "SELECT * FROM (SELECT s.sql_id, ",
            "(SELECT SUBSTR(t.sql_text, 1, 200) FROM SYS.dba_hist_sqltext t ",
            "WHERE t.sql_id = s.sql_id AND rownum = 1) AS sql_text, ",
            "SUM(s.executions_delta) AS executions, SUM(s.elapsed_time_delta) AS elapsed_time, ",
            "SUM(s.cpu_time_delta) AS cpu_time, SUM(s.buffer_gets_delta) AS buffer_gets, ",
            "SUM(s.disk_reads_delta) AS disk_reads FROM SYS.dba_hist_sqlstat s ",
            "GROUP BY s.sql_id ORDER BY ",
            $order,
            " DESC NULLS LAST) WHERE rownum <= :1"
        )
    };
}

macro_rules! top_sql_statspack {
    ($order:literal) => {
        concat!(
            "SELECT * FROM (SELECT old_hash_value AS sql_id, ",
            "SUBSTR(MAX(sql_text), 1, 200) AS sql_text, SUM(executions) AS executions, ",
            "SUM(elapsed_time) AS elapsed_time, SUM(cpu_time) AS cpu_time, ",
            "SUM(buffer_gets) AS buffer_gets, SUM(disk_reads) AS disk_reads ",
            "FROM stats$sql_summary GROUP BY old_hash_value ORDER BY ",
            $order,
            " DESC NULLS LAST) WHERE rownum <= :1"
        )
    };
}

macro_rules! health_invalid_objects_sql {
    ($view:literal) => {
        concat!(
            "SELECT owner, object_type, invalid_count, ",
            // Bound the per-group sample before LISTAGG so a group whose
            // concatenated names exceed the 4000-byte SQL limit (e.g. 456
            // invalid PUBLIC synonyms on 18c XE) cannot raise ORA-01489. The
            // window COUNT(*) keeps the true group count. Portable to 12.1: no
            // 12.2-only `LISTAGG ... ON OVERFLOW`.
            "SUBSTR(LISTAGG(sampled_name, ',') WITHIN GROUP (ORDER BY object_name), 1, 400) AS sample_objects ",
            "FROM (SELECT owner, object_type, object_name, ",
            "CASE WHEN ROW_NUMBER() OVER (PARTITION BY owner, object_type ORDER BY object_name) <= 20 ",
            "THEN object_name END AS sampled_name, ",
            "COUNT(*) OVER (PARTITION BY owner, object_type) AS invalid_count ",
            "FROM ", $view, " WHERE status = 'INVALID') ",
            "GROUP BY owner, object_type, invalid_count ",
            "ORDER BY invalid_count DESC, owner, object_type"
        )
    };
}

macro_rules! health_unusable_indexes_sql {
    ($view:literal) => {
        concat!(
            "SELECT owner, index_name, table_name, status ",
            "FROM ",
            $view,
            " WHERE status = 'UNUSABLE' ",
            "ORDER BY owner, table_name, index_name"
        )
    };
}

macro_rules! health_sequence_ceiling_sql {
    ($view:literal) => {
        concat!(
            "SELECT sequence_owner, sequence_name, last_number, max_value, increment_by, cycle_flag, ",
            "ROUND((last_number / max_value) * 100, 2) AS pct_consumed ",
            "FROM ", $view, " ",
            "WHERE cycle_flag = 'N' AND max_value > 0 AND last_number >= max_value * 0.9 ",
            "ORDER BY pct_consumed DESC, sequence_owner, sequence_name"
        )
    };
}

macro_rules! health_disabled_constraints_sql {
    ($view:literal) => {
        concat!(
            "SELECT owner, table_name, constraint_name, constraint_type, status, validated ",
            "FROM ",
            $view,
            " ",
            "WHERE status = 'DISABLED' OR validated = 'NOT VALIDATED' ",
            "ORDER BY owner, table_name, constraint_name"
        )
    };
}

macro_rules! health_probe_sql {
    ($view:literal) => {
        concat!("SELECT 1 FROM ", $view, " WHERE 1 = 0")
    };
}

macro_rules! extract_owner_sql {
    ($before:literal, $after:literal) => {
        concat!(
            $before,
            ":1, :2, :3, :4, :5, :6, :7, :8, :9, :10, :11, :12, :13, :14, :15, :16, ",
            ":17, :18, :19, :20, :21, :22, :23, :24, :25, :26, :27, :28, :29, :30, :31, :32",
            $after
        )
    };
}

pub(crate) const VPD_RLS_POLICY_BY_SCHEMA_SQL: &str = "SELECT object_owner, object_name, policy_name, \
    pf_owner, package, function, sel, ins, upd, del, enable \
    FROM (SELECT object_owner, object_name, policy_name, pf_owner, package, function, sel, ins, \
                 upd, del, enable \
          FROM SYS.all_policies WHERE object_owner = :1 \
          ORDER BY object_owner, object_name, policy_name) \
    WHERE ROWNUM <= :2";

pub(crate) const VPD_RLS_POLICY_BY_OBJECT_SQL: &str = "SELECT object_owner, object_name, policy_name, \
    pf_owner, package, function, sel, ins, upd, del, enable \
    FROM (SELECT object_owner, object_name, policy_name, pf_owner, package, function, sel, ins, \
                 upd, del, enable \
          FROM SYS.all_policies WHERE object_owner = :1 AND object_name = :2 \
          ORDER BY object_owner, object_name, policy_name) \
    WHERE ROWNUM <= :3";

// Both visibility modes share the bounded frontier and source projection.
macro_rules! dependents_visibility_sql {
    () => {
        r#"  SELECT d.owner, d.name, d.type, d.referenced_owner, d.referenced_name,
         d.referenced_type, d.referenced_link_name, d.dependency_type
  FROM SYS.dba_dependencies d JOIN frontier f
    ON (d.owner = f.owner AND d.name = f.object_name AND d.type = f.object_type)
    OR ((d.referenced_owner = f.owner OR d.referenced_owner IS NULL)
      AND d.referenced_name = f.object_name
      AND (d.referenced_type = f.object_type OR d.referenced_type IS NULL
        OR d.referenced_type = 'NON-EXISTENT'))
  MINUS
  SELECT owner, name, type, referenced_owner, referenced_name,
         referenced_type, referenced_link_name, dependency_type FROM dependencies"#
    };
}

macro_rules! dependents_source_rows_sql {
    // ALL_SOURCE can build every visible source line before this outer join.
    // Split the owning schema from foreign objects so the common case reads
    // only USER_SOURCE/USER_VIEWS, which follow CURRENT_USER. Conservatively
    // retain the original ALL_* path for schema switches and foreign owners.
    (owner_sources) => {
        r#"  SELECT o.owner, o.object_name, o.object_type, o.object_id, s.line, s.text,
         COUNT(s.line) OVER (PARTITION BY o.object_id) AS source_lines,
         LENGTHB(s.text) AS source_length
  FROM objects o LEFT JOIN SYS.user_source s
    ON s.name = o.object_name AND s.type = o.object_type
  WHERE o.object_type IN ('PACKAGE', 'PACKAGE BODY', 'PROCEDURE', 'FUNCTION',
                         'TRIGGER', 'TYPE', 'TYPE BODY', 'JAVA SOURCE')
    AND o.owner = SYS_CONTEXT('USERENV','SESSION_USER')
    AND SYS_CONTEXT('USERENV','CURRENT_SCHEMA') = SYS_CONTEXT('USERENV','SESSION_USER')
  UNION ALL
  SELECT o.owner, o.object_name, o.object_type, o.object_id, s.line, s.text,
         COUNT(s.line) OVER (PARTITION BY o.object_id) AS source_lines,
         LENGTHB(s.text) AS source_length
  FROM objects o LEFT JOIN SYS.all_source s
    ON s.owner = o.owner AND s.name = o.object_name AND s.type = o.object_type
  WHERE o.object_type IN ('PACKAGE', 'PACKAGE BODY', 'PROCEDURE', 'FUNCTION',
                         'TRIGGER', 'TYPE', 'TYPE BODY', 'JAVA SOURCE')
    AND (o.owner <> SYS_CONTEXT('USERENV','SESSION_USER')
      OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') <> SYS_CONTEXT('USERENV','SESSION_USER')
      OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') IS NULL
      OR SYS_CONTEXT('USERENV','SESSION_USER') IS NULL)
    AND EXISTS (SELECT 1 FROM objects f
      WHERE f.object_type IN ('PACKAGE', 'PACKAGE BODY', 'PROCEDURE', 'FUNCTION',
                             'TRIGGER', 'TYPE', 'TYPE BODY', 'JAVA SOURCE')
        AND (f.owner <> SYS_CONTEXT('USERENV','SESSION_USER')
          OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') <> SYS_CONTEXT('USERENV','SESSION_USER')
          OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') IS NULL
          OR SYS_CONTEXT('USERENV','SESSION_USER') IS NULL))
  UNION ALL
  SELECT o.owner, o.object_name, o.object_type, o.object_id, 1, v.text_vc,
         1, v.text_length
  FROM objects o LEFT JOIN SYS.user_views v ON v.view_name = o.object_name
  WHERE o.object_type = 'VIEW'
    AND o.owner = SYS_CONTEXT('USERENV','SESSION_USER')
    AND SYS_CONTEXT('USERENV','CURRENT_SCHEMA') = SYS_CONTEXT('USERENV','SESSION_USER')
  UNION ALL
  SELECT o.owner, o.object_name, o.object_type, o.object_id, 1, v.text_vc,
         1, v.text_length
  FROM objects o LEFT JOIN SYS.all_views v
    ON v.owner = o.owner AND v.view_name = o.object_name
  WHERE o.object_type = 'VIEW'
    AND (o.owner <> SYS_CONTEXT('USERENV','SESSION_USER')
      OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') <> SYS_CONTEXT('USERENV','SESSION_USER')
      OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') IS NULL
      OR SYS_CONTEXT('USERENV','SESSION_USER') IS NULL)
    AND EXISTS (SELECT 1 FROM objects f WHERE f.object_type = 'VIEW'
      AND (f.owner <> SYS_CONTEXT('USERENV','SESSION_USER')
        OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') <> SYS_CONTEXT('USERENV','SESSION_USER')
        OR SYS_CONTEXT('USERENV','CURRENT_SCHEMA') IS NULL
        OR SYS_CONTEXT('USERENV','SESSION_USER') IS NULL))"#
    };
    // A privilege fallback, not an empty-source substitute: every original
    // metadata, source, visibility and truncation fact is still collected.
    (all_sources) => {
        r#"  SELECT o.owner, o.object_name, o.object_type, o.object_id, s.line, s.text,
         COUNT(s.line) OVER (PARTITION BY o.object_id) AS source_lines,
         LENGTHB(s.text) AS source_length
  FROM objects o LEFT JOIN SYS.all_source s
    ON s.owner = o.owner AND s.name = o.object_name AND s.type = o.object_type
  WHERE o.object_type IN ('PACKAGE', 'PACKAGE BODY', 'PROCEDURE', 'FUNCTION',
                         'TRIGGER', 'TYPE', 'TYPE BODY', 'JAVA SOURCE')
  UNION ALL
  SELECT o.owner, o.object_name, o.object_type, o.object_id, 1, v.text_vc,
         1, v.text_length
  FROM objects o LEFT JOIN SYS.all_views v
    ON v.owner = o.owner AND v.view_name = o.object_name
  WHERE o.object_type = 'VIEW'"#
    };
}

macro_rules! dependents_frontier_sql {
    ($visibility:expr) => {
        dependents_frontier_sql!($visibility, owner_sources)
    };
    ($visibility:expr, $sources:ident) => {
        // Keep ID and name lookup branches disjoint. Explicit null guards let
        // Oracle prune the unused dictionary scan for each requested object.
        // Push the bounded name predicates into ALL_OBJECTS rather than
        // materializing the dictionary before joining the requested names.
        concat!(
            r#"SELECT * FROM (WITH requested AS (
  SELECT j.object_id, j.owner, j.name, j.object_type
  FROM JSON_TABLE(:1, '$[*]' COLUMNS (
    object_id NUMBER PATH '$.id', owner VARCHAR2(128) PATH '$.owner',
    name VARCHAR2(128) PATH '$.name', object_type VARCHAR2(30) PATH '$.type'
  )) j
), frontier AS (
  SELECT o.owner, o.object_name, o.object_type, o.object_id, o.status, o.last_ddl_time
  FROM requested r JOIN SYS.all_objects o ON r.object_id = o.object_id
  WHERE r.object_id IS NOT NULL AND o.subobject_name IS NULL
  UNION
  SELECT /*+ PUSH_PRED(o) */ o.owner, o.object_name, o.object_type, o.object_id, o.status, o.last_ddl_time
  FROM requested r JOIN SYS.all_objects o
    ON r.owner = o.owner AND r.name = o.object_name AND r.object_type = o.object_type
  WHERE r.object_id IS NULL AND o.subobject_name IS NULL
), dependency_links AS (
  SELECT d.owner, d.name, d.type, d.referenced_owner, d.referenced_name,
         d.referenced_type, d.referenced_link_name, d.dependency_type
  FROM SYS.all_dependencies d JOIN frontier f
    ON d.owner = f.owner AND d.name = f.object_name AND d.type = f.object_type
  UNION ALL
  SELECT d.owner, d.name, d.type, d.referenced_owner, d.referenced_name,
         d.referenced_type, d.referenced_link_name, d.dependency_type
  FROM SYS.all_dependencies d JOIN frontier f
    ON (d.referenced_owner = f.owner OR d.referenced_owner IS NULL)
      AND d.referenced_name = f.object_name
      AND (d.referenced_type = f.object_type OR d.referenced_type IS NULL
        OR d.referenced_type = 'NON-EXISTENT')
), dependencies AS (
  SELECT DISTINCT d.owner, d.name, d.type, d.referenced_owner, d.referenced_name,
         d.referenced_type, d.referenced_link_name, d.dependency_type,
         t.object_id AS referenced_object_id
  FROM dependency_links d
  LEFT JOIN SYS.all_objects t ON d.referenced_link_name IS NULL
    AND t.owner = d.referenced_owner AND t.object_name = d.referenced_name
    AND t.object_type = d.referenced_type AND t.subobject_name IS NULL
), bounded_dependencies AS (
  SELECT * FROM (SELECT * FROM dependencies
    ORDER BY owner, name, type, referenced_owner, referenced_name,
             referenced_type, referenced_link_name, dependency_type)
  WHERE ROWNUM <= :2
), objects AS (
  SELECT * FROM frontier
  UNION
  SELECT o.owner, o.object_name, o.object_type, o.object_id, o.status, o.last_ddl_time
  FROM bounded_dependencies d JOIN SYS.all_objects o
    ON o.owner = d.owner AND o.object_name = d.name AND o.object_type = d.type
    AND o.subobject_name IS NULL
  WHERE d.referenced_link_name IS NULL AND EXISTS (
    SELECT 1 FROM frontier f
    WHERE d.referenced_owner = f.owner AND d.referenced_name = f.object_name
      AND d.referenced_type = f.object_type)
), sources AS (
"#,
            dependents_source_rows_sql!($sources),
            r#"
), bounded_sources AS (
  SELECT * FROM (SELECT * FROM sources ORDER BY object_id, line)
  WHERE ROWNUM <= :3
), visibility_gaps AS (
"#,
            $visibility,
            r#"
)
SELECT 'object' AS row_kind, o.owner, o.object_name AS name, o.object_type AS type,
       o.object_id, o.status,
       TO_CHAR(o.last_ddl_time, 'YYYY-MM-DD"T"HH24:MI:SS') AS last_ddl_time,
       NULL AS line, NULL AS text, NULL AS source_lines, NULL AS source_length,
       NULL AS referenced_owner, NULL AS referenced_name, NULL AS referenced_type,
       NULL AS referenced_link_name, NULL AS dependency_type, NULL AS referenced_object_id
FROM objects o
UNION ALL
SELECT 'dependency', d.owner, d.name, d.type, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, d.referenced_owner, d.referenced_name,
       d.referenced_type, d.referenced_link_name, d.dependency_type, d.referenced_object_id
FROM bounded_dependencies d
UNION ALL
SELECT 'source', s.owner, s.object_name, s.object_type, s.object_id, NULL, NULL,
       s.line, s.text, s.source_lines, s.source_length, NULL, NULL, NULL, NULL, NULL, NULL
FROM bounded_sources s
UNION ALL
SELECT 'visibility_gap', NULL, NULL, NULL, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM visibility_gaps WHERE ROWNUM <= 1)"#
        )
    };
}

/// The complete catalog-query set used by the current semantic read proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogQueryId {
    /// Session user, current schema and edition.
    SessionContext,
    /// Enabled session roles.
    SessionRoles,
    /// Isolated observer context and enabled roles in one bounded snapshot.
    PolicyObservationSessionContext,
    /// Observer context, roles, and visible relation policies in one bounded snapshot.
    PolicyObservationByObject,
    /// Observer context, roles, and visible schema policies in one bounded snapshot.
    PolicyObservationBySchema,
    /// Exact local object candidates.
    Objects,
    /// Synonym target and identity.
    Synonyms,
    /// Standalone routine signatures.
    StandaloneArguments,
    /// Packaged routine signatures.
    MemberArguments,
    /// Standalone subprogram identities, including zero-argument routines.
    StandaloneProcedures,
    /// Packaged member identities, including zero-argument routines.
    MemberProcedures,
    /// Enabled SELECT policies for up to 32 exact relations.
    PolicyRowsForRelations32,
    /// Fine-grained audit policies for up to 32 exact relations.
    FgaPoliciesForRelations32,
    /// Virtual columns for up to 32 exact relations.
    VirtualColumnsForRelations32,
    /// Ambiguous unqualified column candidates.
    ColumnConflict,
    /// One relation's column identity.
    RelationColumn,
    /// Named columns and wildcard visibility on a compiled routine's relation.
    EffectRelationColumns,
    /// Read the definer identity of a compiled dependency.
    EffectDependencyAuthid,
    /// Read compiler settings of a compiled dependency.
    EffectDependencySettings,
    /// Read complete source lines of a compiled dependency.
    EffectDependencySource,
    /// Read local dependencies of a database-wide compiled source.
    EffectDependencyDependencies,
    /// Count a package specification and every body in the current edition.
    EffectPackageParts,
    /// Exact database-wide identity for an already observed local dependency.
    EffectDependencyObject,
    /// Exact column type before interpreting a dotted value path.
    ColumnPathType,
    /// JSON constraint or native JSON column visibility for one exact column.
    JsonColumn,
    /// Enabled validated IS JSON check on one exact text column.
    JsonConstraint,
    /// One exact attribute of a visible SQL object type.
    TypeAttribute,
    /// Enabled SELECT policies on one relation.
    SelectPolicy,
    /// Enabled Oracle Label Security table policies for a read relation.
    ReadOlsTablePolicies,
    /// Enabled Oracle Label Security schema policies for a read relation.
    ReadOlsSchemaPolicies,
    /// Enabled Real Application Security SELECT policies for a read relation.
    ReadRasPolicies,
    /// Enabled Oracle Data Redaction policies for a read relation.
    ReadRedactionPolicies,
    /// Current OLS enablement evidence used when optional OLS views are absent.
    OlsInstallationEvidence,
    /// Current Data Redaction option evidence used before reading policy catalogs.
    RedactionInstallationEvidence,
    /// Virtual columns on one relation.
    VirtualColumn,
    /// Diagnostic visibility of ALL_POLICIES.
    AllPoliciesVisibility,
    /// Readability of the policy catalog.
    PolicyCatalogProof,
    /// Readability of the fine-grained audit policy catalog.
    FgaCatalogProof,
    /// Readability of the target column catalog.
    TargetColumnCatalogProof,
    /// Diagnostic access to DBA_OBJECTS.
    DbaObjectsProbe,
    /// Diagnostic access to ALL_OBJECTS and presence of optional OLS/RAS catalogs.
    AllObjectsProbe,
    /// Whether the Diagnostics Pack is enabled for this database.
    DiagnosticsPackProbe,
    /// Diagnostic access to PL/Scope identifiers.
    AllIdentifiersProbe,
    /// Effective privileges of the current session.
    SessionPrivileges,
    /// Whether Oracle Advanced Security is available for native redaction.
    NativeRedactionOption,
    /// Whether the free Statspack catalog can be read.
    StatspackProbe,
    /// Licensed AWR plan-cost history for one SQL ID.
    PlanCostTimeline,
    /// Bounded PL/Scope identifier map.
    PlscopeIdentifiers,
    /// Bounded PL/Scope statement map.
    PlscopeStatements,
    /// Stable database, container and edition identity for persisted facts.
    ClosureIdentity,
    /// Stable database and PDB identity for service-local coordination.
    PdbIdentity,
    /// Physical database, container and instance observed on the executing connection.
    ExecutionIdentity,
    /// Documented USERENV identity when the optional numeric functions are unavailable.
    ExecutionIdentityNames,
    /// Exact Oracle-maintained marker for one eligible dictionary view.
    DictionaryViewIdentity,
    /// Bounded dependency closure for one eligible dictionary view.
    DictionaryViewDependencies,
    /// Bounded source text and editioning marker for one exact application view.
    TrustedViewText,
    /// Compatibility metadata when a legacy database does not expose `TEXT_VC`.
    TrustedViewTextLegacyMetadata,
    /// Exact identity and validity for one closure member.
    ClosureMemberObject,
    /// Bounded CREATE target lookup in the session user's own schema.
    CreateTargetUserObject,
    /// Bounded CREATE target lookup when only the database-wide catalog can prove absence.
    CreateTargetDbaObject,
    /// Objects that name a CREATE target although it does not exist yet.
    CreateTargetReferences,
    /// AUTHID of one exact standalone routine or package member.
    ClosureRoutineAuthid,
    /// Compiler settings, including conditional compilation flags.
    ClosureCompilerSettings,
    /// Bounded dependencies and their current target identities.
    ClosureDependencies,
    /// Bounded triggers for one DML target.
    ClosureTriggers,
    /// Bounded source lines for one exact closure object.
    ClosureSource,
    /// Current login schema for SCHEMA-trigger firing semantics.
    DdlSessionContext,
    /// Authoritative bounded SCHEMA/DATABASE-trigger snapshot in this container.
    DdlTriggers,
    /// Object and owner maintenance flags for one exact current-edition trigger.
    DdlDropTriggerIdentity,
    /// Exact target identity for a mutation scope.
    MutationTarget,
    /// All enabled and disabled triggers on one mutation target.
    MutationTriggers,
    /// Complete UPDATE OF column lists for the target's triggers.
    MutationTriggerColumns,
    /// Incoming enabled foreign keys, including otherwise invisible child tables.
    MutationForeignKeys,
    /// Index maintenance and domain callback metadata.
    MutationIndexes,
    /// Full virtual/default expressions and column identities.
    MutationColumns,
    /// Bind one system-generated virtual column to its registered statistics extension.
    MutationColumnGroup,
    /// Full function-based index expressions.
    MutationIndexExpressions,
    /// All statement flags and check options for target VPD policies.
    MutationVpdPolicies,
    /// FGA handlers and audit predicates for one exact target.
    MutationFgaPolicies,
    /// Transactional materialized-view logging on one target.
    MutationMvLogs,
    /// Implementation type behind a domain indextype.
    MutationIndexImplementation,
    /// All enabled RAS policies, including write-only policies invisible to the read probe.
    MutationRasPolicies,
    /// Definer-rights identity of a domain-index implementation type.
    MutationTypeAuthid,
    /// Physical kind of a scoped-grant target: partitioning, organization,
    /// clustering, temporary and external tables.
    GrantTargetTable,
    /// Gathered optimizer statistics for one table.
    TableStats,
    /// Staleness of gathered table statistics.
    TableStatsStale,
    /// Dictionary column count for one table.
    TableColumnCount,
    /// Dictionary comment for one object.
    ObjectComment,
    /// Columns and comments for search results.
    SearchColumns,
    /// Index identities on a table.
    SearchIndexes,
    /// Column identities within one index.
    SearchIndexColumns,
    /// Detailed column metadata for one relation.
    DescribeColumns,
    /// Detailed column metadata without a default expression on older Oracle releases.
    DescribeColumnsLegacy,
    /// Whether ALL_TAB_COLS exposes DATA_DEFAULT_VC in this database release.
    DescribeDefaultVcProbe,
    /// Constraint and constrained-column metadata for one relation.
    DescribeConstraints,
    /// Visible PL/SQL source types for one object.
    SourceTypes,
    /// Primary-key columns for one table.
    PrimaryKeyColumns,
    /// Output from the diagnostic EXPLAIN PLAN just issued.
    ExplainPlanDisplay,
    /// Optimizer estimates scoped to one server-generated plan statement id.
    PlanCostEstimate,
    /// Current DDL locks held on one exact target object.
    ImpactDbaDdlLocksForObject,
    /// Current database access pins on one exact target object.
    ImpactVAccessForObject,
    /// Current-schema objects that could shadow the standard plan table.
    PlanTableCurrentObjects,
    /// Current-schema private synonyms that could shadow the standard plan table.
    PlanTablePrivateSynonym,
    /// The public PLAN_TABLE synonym target.
    PlanTablePublicSynonym,
    /// SYS.PLAN_TABLE$ temporary-table and object identity evidence.
    PlanTableSysTemporary,
    /// A configured server-owned table's temporary-table and object identity evidence.
    PlanTableConfigured,
    /// Enabled triggers that could run on writes to a configured plan table.
    PlanTableTriggers,
    /// Associated statistics callbacks for one exact object, capped at 256 rows.
    HardParseAssociations,
    /// Index identities and domain index metadata for one exact table.
    HardParseIndexes,
    /// Enabled SELECT VPD policies for one exact table.
    HardParseVpdPolicies,
    /// Enabled Oracle Label Security table policies for one exact table.
    HardParseOlsTablePolicies,
    /// Enabled Oracle Label Security schema policies for one exact owner.
    HardParseOlsSchemaPolicies,
    /// Enabled Real Application Security policies for one exact table.
    HardParseRasPolicies,
    /// Enabled Oracle Data Redaction policies for one exact table.
    HardParseRedactionPolicies,
    /// A visible user-defined operator with the supplied name.
    HardParseOperator,
    /// User-defined SQL types referenced by columns of one exact table.
    HardParseColumnTypes,
    /// Callable objects and unresolved synonyms among a JSON list of `[owner, name]`.
    UnprovenNameRoutines,
    /// Bounded object listing with optional filters.
    ListObjects,
    /// Bounded object listing filtered by a bound list of object types.
    ListObjectsByTypes,
    /// Deterministic object listing page with optional filters.
    ListObjectsPage,
    /// Compact schema projection page with optional filters.
    SchemaProjectionPage,
    /// Bounded schema identity map for orient.
    OrientSchemaPage,
    /// Bounded newest-first DDL feed for orient.
    OrientRecentDdlPage,
    /// Bounded schema list with an optional name filter.
    ListSchemas,
    /// Bounded foreign-key topology page for orient.
    OrientForeignKeysPage,
    /// Bounded table-change activity page for orient.
    OrientHotObjectsPage,
    /// One bounded frontier of incoming dependencies, source facts and visibility gaps.
    DependentsTransitive,
    /// Session-visible dependency frontier when full visibility cannot be verified.
    DependentsTransitiveVisible,
    /// Full visibility check without relying on USER_SOURCE/USER_VIEWS grants.
    DependentsTransitiveAllSources,
    /// Session-visible facts without relying on USER_SOURCE/USER_VIEWS grants.
    DependentsTransitiveVisibleAllSources,
    /// Metadata for one index.
    IndexMetadata,
    /// Ordered columns of one index.
    IndexColumns,
    /// Ordered expressions of one index.
    IndexExpressions,
    /// Metadata and body for one trigger.
    TriggerMetadata,
    /// Definition metadata for one view.
    ViewMetadata,
    /// Current read-only transaction SCN from DBMS_FLASHBACK.
    CurrentScn,
    /// Current database SCN for bracketing a DML impact count.
    DmlRowsCurrentScn,
    /// Resolve a timestamp to a flashback SCN.
    TimestampToScn,
    /// Bounded compile diagnostics for an optional object name.
    CompileErrors,
    /// Bounded source search with nullable metadata filters.
    SearchSource,
    /// Source lines for one object with nullable line bounds.
    GetSource,
    /// Bounded DDL text for one allowlisted object type.
    GetDdl,
    /// Database compatibility setting for in-database vector embedding.
    SemanticSearchCompatible,
    /// Visible local ONNX models for in-database vector embedding.
    SemanticSearchOnnxModel,
    /// Existing child of a named edition before creating another.
    EditionChildren,
    /// Assert the current edition on a newly authenticated staging connection.
    StagingCurrentEdition,
    /// Database, PDB, service and edition observations on the executing session.
    EditionConnectionState,
    /// Complete matching parent, child and sibling rows, including inaccessible editions.
    EditionBranchState,
    /// Effective object visible in this session's edition, including inherited objects.
    EditionStageEffectiveObject,
    /// Actual instance of a single object in a named edition.
    EditionStageActualObject,
    /// Version-specific compiler settings for one editioned object.
    EditionStageCompilerSettings,
    /// Exact AUTHID of a stored routine, package or object type.
    EditionStageAuthid,
    /// Full text and defining properties for one staged view.
    EditionStageView,
    /// Ordered view columns and their physical types.
    EditionStageViewColumns,
    /// CHECK OPTION and READ ONLY constraints on one view.
    EditionStageViewConstraints,
    /// Type dependents, including a table reached through another SQL type.
    EditionStageTypeDependents,
    /// What one staged trigger fires on, and whether it crosses editions.
    EditionStageTrigger,
    /// Audit identifier of the session about to run an edition operation.
    EditionOperationSession,
    /// Sessions still carrying one audit identifier, next to the observer itself.
    EditionSessionPresence,
    /// Oracle server version used to label version-scoped catalog evidence.
    EditionsProbeServerVersion,
    /// Columns exposed for the supported EBR evidence views in this session.
    EditionsCatalogColumns,
    /// Whether the connected schema has editions enabled, when exposed by USER_USERS.
    EditionsEnabledOwnerSelf,
    /// Whether one exact owner has editions enabled.
    EditionsEnabledOwnerDba,
    /// Object types enabled for the connected schema.
    EditionedTypesSelf,
    /// Object types enabled for one exact schema.
    EditionedTypesDba,
    /// Whether one exact object type is editionable in this database.
    EditionableTypesCapability,
    /// Free live cursor cache ranked by elapsed time.
    TopSqlLiveElapsed,
    /// Free live cursor cache ranked by CPU time.
    TopSqlLiveCpu,
    /// Free live cursor cache ranked by logical reads.
    TopSqlLiveBufferGets,
    /// Free live cursor cache ranked by physical reads.
    TopSqlLiveDiskReads,
    /// Live cursor cache ranked by elapsed time with a minimum share.
    TopSqlLiveElapsedPct,
    /// Live cursor cache ranked by CPU time with a minimum share.
    TopSqlLiveCpuPct,
    /// Live cursor cache ranked by logical reads with a minimum share.
    TopSqlLiveBufferGetsPct,
    /// Live cursor cache ranked by physical reads with a minimum share.
    TopSqlLiveDiskReadsPct,
    /// Licensed AWR SQL history ranked by elapsed time.
    TopSqlAwrElapsed,
    /// Licensed AWR SQL history ranked by CPU time.
    TopSqlAwrCpu,
    /// Licensed AWR SQL history ranked by logical reads.
    TopSqlAwrBufferGets,
    /// Licensed AWR SQL history ranked by physical reads.
    TopSqlAwrDiskReads,
    /// Free Statspack SQL history ranked by elapsed time.
    TopSqlStatspackElapsed,
    /// Free Statspack SQL history ranked by CPU time.
    TopSqlStatspackCpu,
    /// Free Statspack SQL history ranked by logical reads.
    TopSqlStatspackBufferGets,
    /// Free Statspack SQL history ranked by physical reads.
    TopSqlStatspackDiskReads,
    /// Invalid objects from the privileged dictionary.
    HealthInvalidObjectsDba,
    /// Invalid objects visible to the session.
    HealthInvalidObjectsAll,
    /// Unusable indexes from the privileged dictionary.
    HealthUnusableIndexesDba,
    /// Unusable indexes visible to the session.
    HealthUnusableIndexesAll,
    /// Tablespace headroom from privileged metrics.
    HealthTablespaceUsage,
    /// Non-cycling sequences near the configured health threshold.
    HealthSequenceCeilingDba,
    /// Visible non-cycling sequences near the configured health threshold.
    HealthSequenceCeilingAll,
    /// Disabled constraints from the privileged dictionary.
    HealthDisabledConstraintsDba,
    /// Disabled constraints visible to the session.
    HealthDisabledConstraintsAll,
    /// Instance buffer cache counters.
    HealthBufferCacheStats,
    /// Zero-row privilege probe for DBA_OBJECTS.
    HealthProbeDbaObjects,
    /// Zero-row privilege probe for ALL_OBJECTS.
    HealthProbeAllObjects,
    /// Zero-row privilege probe for DBA_INDEXES.
    HealthProbeDbaIndexes,
    /// Zero-row privilege probe for ALL_INDEXES.
    HealthProbeAllIndexes,
    /// Zero-row privilege probe for DBA_TABLESPACE_USAGE_METRICS.
    HealthProbeTablespaceUsage,
    /// Zero-row privilege probe for DBA_SEQUENCES.
    HealthProbeDbaSequences,
    /// Zero-row privilege probe for ALL_SEQUENCES.
    HealthProbeAllSequences,
    /// Zero-row privilege probe for DBA_CONSTRAINTS.
    HealthProbeDbaConstraints,
    /// Zero-row privilege probe for ALL_CONSTRAINTS.
    HealthProbeAllConstraints,
    /// Zero-row privilege probe for V$SYSSTAT.
    HealthProbeSysstat,
    /// Column identities and types for one live lineage relation.
    LineageColumns,
    /// Bounded visible VPD policies for one schema, for diagnostic display only.
    VpdRlsPoliciesBySchema,
    /// Bounded visible VPD policies for one relation, for diagnostic display only.
    VpdRlsPoliciesByObject,
    /// Fixed owner-batched catalog snapshot rowsets.
    ExtractObjects,
    /// Snapshot column metadata.
    ExtractColumns,
    /// Snapshot column metadata without a default expression on older Oracle releases.
    ExtractColumnsLegacy,
    /// Snapshot constraint metadata.
    ExtractConstraints,
    /// Snapshot index metadata.
    ExtractIndexes,
    /// Snapshot trigger metadata.
    ExtractTriggers,
    /// Snapshot visible synonyms and PUBLIC synonyms once.
    ExtractSynonyms,
    /// Snapshot routine metadata.
    ExtractRoutines,
    /// Snapshot routine argument metadata.
    ExtractRoutineArguments,
    /// Snapshot view metadata.
    ExtractViews,
    /// Snapshot materialized view metadata.
    ExtractMaterializedViews,
    /// Snapshot sequence metadata.
    ExtractSequences,
    /// Snapshot object type attributes.
    ExtractTypeAttributes,
    /// Snapshot visible users once.
    ExtractUsers,
    /// Snapshot object grants.
    ExtractGrants,
    /// Snapshot database links and PUBLIC links once.
    ExtractDatabaseLinks,
    /// Snapshot table comments.
    ExtractTableComments,
    /// Snapshot column comments.
    ExtractColumnComments,
    /// Snapshot visible editions once.
    ExtractEditions,
    /// Snapshot editioning views.
    ExtractEditioningViews,
    /// Snapshot VPD policy metadata.
    ExtractVpdPolicies,
    /// Snapshot object dependencies.
    ExtractDependencies,
    /// Snapshot PL/Scope availability.
    ExtractPlscopeAvailability,
    /// Snapshot PL/Scope identifiers.
    ExtractPlscopeIdentifiers,
}

/// Typed origin for a query reaching an [`OracleConnection`].
///
/// Caller and server SQL are admitted by the dispatch read executor. Catalog
/// SQL is identified by a closed [`CatalogQueryId`], never by its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadQueryProvenance {
    /// Caller-provided SQL admitted by the semantic read proof.
    CallerRead,
    /// Server-built application SQL admitted by the same semantic proof.
    ServerRead,
    /// Closed server-owned dictionary or diagnostic SQL.
    Catalog(CatalogQueryId),
}

impl CatalogQueryId {
    /// Every query ID, used by exhaustive contract tests.
    pub const ALL: [Self; 229] = [
        Self::SessionContext,
        Self::SessionRoles,
        Self::PolicyObservationSessionContext,
        Self::PolicyObservationByObject,
        Self::PolicyObservationBySchema,
        Self::Objects,
        Self::Synonyms,
        Self::StandaloneArguments,
        Self::MemberArguments,
        Self::StandaloneProcedures,
        Self::MemberProcedures,
        Self::PolicyRowsForRelations32,
        Self::FgaPoliciesForRelations32,
        Self::VirtualColumnsForRelations32,
        Self::ColumnConflict,
        Self::RelationColumn,
        Self::EffectRelationColumns,
        Self::EffectDependencyAuthid,
        Self::EffectDependencySettings,
        Self::EffectDependencySource,
        Self::EffectDependencyDependencies,
        Self::EffectPackageParts,
        Self::EffectDependencyObject,
        Self::ColumnPathType,
        Self::JsonColumn,
        Self::JsonConstraint,
        Self::TypeAttribute,
        Self::SelectPolicy,
        Self::ReadOlsTablePolicies,
        Self::ReadOlsSchemaPolicies,
        Self::ReadRasPolicies,
        Self::ReadRedactionPolicies,
        Self::OlsInstallationEvidence,
        Self::RedactionInstallationEvidence,
        Self::VirtualColumn,
        Self::AllPoliciesVisibility,
        Self::PolicyCatalogProof,
        Self::FgaCatalogProof,
        Self::TargetColumnCatalogProof,
        Self::DbaObjectsProbe,
        Self::AllObjectsProbe,
        Self::DiagnosticsPackProbe,
        Self::AllIdentifiersProbe,
        Self::SessionPrivileges,
        Self::NativeRedactionOption,
        Self::StatspackProbe,
        Self::PlanCostTimeline,
        Self::PlscopeIdentifiers,
        Self::PlscopeStatements,
        Self::TableStats,
        Self::TableStatsStale,
        Self::TableColumnCount,
        Self::ObjectComment,
        Self::SearchColumns,
        Self::SearchIndexes,
        Self::SearchIndexColumns,
        Self::DescribeColumns,
        Self::DescribeColumnsLegacy,
        Self::DescribeDefaultVcProbe,
        Self::DescribeConstraints,
        Self::SourceTypes,
        Self::PrimaryKeyColumns,
        Self::ExplainPlanDisplay,
        Self::PlanCostEstimate,
        Self::ImpactDbaDdlLocksForObject,
        Self::ImpactVAccessForObject,
        Self::PlanTableCurrentObjects,
        Self::PlanTablePrivateSynonym,
        Self::PlanTablePublicSynonym,
        Self::PlanTableSysTemporary,
        Self::PlanTableConfigured,
        Self::PlanTableTriggers,
        Self::HardParseAssociations,
        Self::HardParseIndexes,
        Self::HardParseVpdPolicies,
        Self::HardParseOlsTablePolicies,
        Self::HardParseOlsSchemaPolicies,
        Self::HardParseRasPolicies,
        Self::HardParseRedactionPolicies,
        Self::HardParseOperator,
        Self::HardParseColumnTypes,
        Self::UnprovenNameRoutines,
        Self::ListObjects,
        Self::ListObjectsByTypes,
        Self::ListObjectsPage,
        Self::SchemaProjectionPage,
        Self::OrientSchemaPage,
        Self::OrientRecentDdlPage,
        Self::ListSchemas,
        Self::OrientForeignKeysPage,
        Self::OrientHotObjectsPage,
        Self::DependentsTransitive,
        Self::DependentsTransitiveVisible,
        Self::DependentsTransitiveAllSources,
        Self::DependentsTransitiveVisibleAllSources,
        Self::IndexMetadata,
        Self::IndexColumns,
        Self::IndexExpressions,
        Self::TriggerMetadata,
        Self::ViewMetadata,
        Self::CurrentScn,
        Self::DmlRowsCurrentScn,
        Self::TimestampToScn,
        Self::CompileErrors,
        Self::SearchSource,
        Self::GetSource,
        Self::GetDdl,
        Self::SemanticSearchCompatible,
        Self::SemanticSearchOnnxModel,
        Self::EditionChildren,
        Self::StagingCurrentEdition,
        Self::EditionConnectionState,
        Self::EditionBranchState,
        Self::EditionStageEffectiveObject,
        Self::EditionStageActualObject,
        Self::EditionStageCompilerSettings,
        Self::EditionStageAuthid,
        Self::EditionStageView,
        Self::EditionStageViewColumns,
        Self::EditionStageViewConstraints,
        Self::EditionStageTypeDependents,
        Self::EditionStageTrigger,
        Self::EditionOperationSession,
        Self::EditionSessionPresence,
        Self::EditionsProbeServerVersion,
        Self::EditionsCatalogColumns,
        Self::EditionsEnabledOwnerSelf,
        Self::EditionsEnabledOwnerDba,
        Self::EditionedTypesSelf,
        Self::EditionedTypesDba,
        Self::EditionableTypesCapability,
        Self::TopSqlLiveElapsed,
        Self::TopSqlLiveCpu,
        Self::TopSqlLiveBufferGets,
        Self::TopSqlLiveDiskReads,
        Self::TopSqlLiveElapsedPct,
        Self::TopSqlLiveCpuPct,
        Self::TopSqlLiveBufferGetsPct,
        Self::TopSqlLiveDiskReadsPct,
        Self::TopSqlAwrElapsed,
        Self::TopSqlAwrCpu,
        Self::TopSqlAwrBufferGets,
        Self::TopSqlAwrDiskReads,
        Self::TopSqlStatspackElapsed,
        Self::TopSqlStatspackCpu,
        Self::TopSqlStatspackBufferGets,
        Self::TopSqlStatspackDiskReads,
        Self::HealthInvalidObjectsDba,
        Self::HealthInvalidObjectsAll,
        Self::HealthUnusableIndexesDba,
        Self::HealthUnusableIndexesAll,
        Self::HealthTablespaceUsage,
        Self::HealthSequenceCeilingDba,
        Self::HealthSequenceCeilingAll,
        Self::HealthDisabledConstraintsDba,
        Self::HealthDisabledConstraintsAll,
        Self::HealthBufferCacheStats,
        Self::HealthProbeDbaObjects,
        Self::HealthProbeAllObjects,
        Self::HealthProbeDbaIndexes,
        Self::HealthProbeAllIndexes,
        Self::HealthProbeTablespaceUsage,
        Self::HealthProbeDbaSequences,
        Self::HealthProbeAllSequences,
        Self::HealthProbeDbaConstraints,
        Self::HealthProbeAllConstraints,
        Self::HealthProbeSysstat,
        Self::LineageColumns,
        Self::VpdRlsPoliciesBySchema,
        Self::VpdRlsPoliciesByObject,
        Self::ExtractObjects,
        Self::ExtractColumns,
        Self::ExtractColumnsLegacy,
        Self::ExtractConstraints,
        Self::ExtractIndexes,
        Self::ExtractTriggers,
        Self::ExtractSynonyms,
        Self::ExtractRoutines,
        Self::ExtractRoutineArguments,
        Self::ExtractViews,
        Self::ExtractMaterializedViews,
        Self::ExtractSequences,
        Self::ExtractTypeAttributes,
        Self::ExtractUsers,
        Self::ExtractGrants,
        Self::ExtractDatabaseLinks,
        Self::ExtractTableComments,
        Self::ExtractColumnComments,
        Self::ExtractEditions,
        Self::ExtractEditioningViews,
        Self::ExtractVpdPolicies,
        Self::ExtractDependencies,
        Self::ExtractPlscopeAvailability,
        Self::ExtractPlscopeIdentifiers,
        Self::ClosureIdentity,
        Self::PdbIdentity,
        Self::ExecutionIdentity,
        Self::ExecutionIdentityNames,
        Self::DictionaryViewIdentity,
        Self::DictionaryViewDependencies,
        Self::TrustedViewText,
        Self::TrustedViewTextLegacyMetadata,
        Self::ClosureMemberObject,
        Self::CreateTargetUserObject,
        Self::CreateTargetDbaObject,
        Self::CreateTargetReferences,
        Self::ClosureRoutineAuthid,
        Self::ClosureCompilerSettings,
        Self::ClosureDependencies,
        Self::ClosureTriggers,
        Self::ClosureSource,
        Self::DdlSessionContext,
        Self::DdlTriggers,
        Self::DdlDropTriggerIdentity,
        Self::MutationTarget,
        Self::MutationTriggers,
        Self::MutationTriggerColumns,
        Self::MutationForeignKeys,
        Self::MutationIndexes,
        Self::MutationColumns,
        Self::MutationColumnGroup,
        Self::MutationIndexExpressions,
        Self::MutationVpdPolicies,
        Self::MutationFgaPolicies,
        Self::MutationMvLogs,
        Self::MutationIndexImplementation,
        Self::MutationRasPolicies,
        Self::MutationTypeAuthid,
        Self::GrantTargetTable,
    ];

    /// Return the immutable SQL, bind and handling contract for this ID.
    #[must_use]
    pub const fn spec(self) -> CatalogReadSpec {
        use CatalogAuditClass::{Diagnostic, NameResolution, ReadPurity};
        use CatalogBindKind::{Integer, NullableText, Text};
        use CatalogOutputPolicy::{
            DictionaryMetadata, InternalProof, SessionContext, VisibilityObservation,
        };
        const EMPTY: BindSchema = BindSchema(&[]);
        const T: BindSchema = BindSchema(&[Text]);
        const I: BindSchema = BindSchema(&[Integer]);
        const TT: BindSchema = BindSchema(&[Text, Text]);
        const TI: BindSchema = BindSchema(&[Text, Integer]);
        const TII: BindSchema = BindSchema(&[Text, Integer, Integer]);
        const TTI: BindSchema = BindSchema(&[Text, Text, Integer]);
        const TTNNI: BindSchema = BindSchema(&[Text, Text, NullableText, NullableText, Integer]);
        const TTTI: BindSchema = BindSchema(&[Text, Text, Text, Integer]);
        const TTT: BindSchema = BindSchema(&[Text, Text, Text]);
        const T32: BindSchema = BindSchema(&[Text; 64]);
        const OWNER32: BindSchema = BindSchema(&[NullableText; 32]);
        const OWNER32_PUBLIC: BindSchema = BindSchema(&[
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            Integer,
        ]);
        const N3I: BindSchema = BindSchema(&[NullableText, NullableText, NullableText, Integer]);
        const LIST_OBJECT_TYPES_BINDS: [CatalogBindKind;
            crate::intelligence::CATALOG_OBJECT_TYPES.len() + 3] = {
            let mut binds = [NullableText; crate::intelligence::CATALOG_OBJECT_TYPES.len() + 3];
            binds[crate::intelligence::CATALOG_OBJECT_TYPES.len() + 2] = Integer;
            binds
        };
        const N3II: BindSchema =
            BindSchema(&[NullableText, NullableText, NullableText, Integer, Integer]);
        const N2II: BindSchema = BindSchema(&[NullableText, NullableText, Integer, Integer]);
        const NI: BindSchema = BindSchema(&[NullableText, Integer]);
        const NII: BindSchema = BindSchema(&[NullableText, Integer, Integer]);
        const N4I: BindSchema = BindSchema(&[
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            Integer,
        ]);
        const N4II: BindSchema = BindSchema(&[
            NullableText,
            NullableText,
            NullableText,
            NullableText,
            Integer,
            Integer,
        ]);
        let (sql, binds, purpose, output_policy, audit_class) = match self {
            Self::SessionContext => (
                SESSION_CONTEXT_SQL,
                EMPTY,
                "bind resolver to the live session",
                SessionContext,
                NameResolution,
            ),
            Self::SessionRoles => (
                SESSION_ROLES_SQL,
                I,
                "bind resolver to enabled roles",
                SessionContext,
                NameResolution,
            ),
            Self::PolicyObservationSessionContext => (
                POLICY_OBSERVATION_SESSION_CONTEXT_SQL,
                I,
                "snapshot isolated observation context and roles",
                SessionContext,
                Diagnostic,
            ),
            Self::PolicyObservationByObject => (
                POLICY_OBSERVATION_BY_OBJECT_SQL,
                BindSchema(&[Text, Text, Integer, Integer]),
                "observe bounded relation policies and observer context together",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::PolicyObservationBySchema => (
                POLICY_OBSERVATION_BY_SCHEMA_SQL,
                BindSchema(&[Text, Integer, Integer]),
                "observe bounded schema policies and observer context together",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::Objects => (
                OBJECTS_SQL,
                TTI,
                "resolve local object identity",
                InternalProof,
                NameResolution,
            ),
            Self::Synonyms => (
                SYNONYMS_SQL,
                TTI,
                "resolve synonym identity",
                InternalProof,
                NameResolution,
            ),
            Self::DictionaryViewIdentity => (
                "SELECT object_id, oracle_maintained, edition_name FROM SYS.all_objects WHERE owner = :1 AND object_name = :2 AND object_type = 'VIEW' AND status = 'VALID' AND ROWNUM <= 2",
                TT,
                "prove one eligible dictionary view is Oracle maintained",
                InternalProof,
                ReadPurity,
            ),
            Self::DictionaryViewDependencies => (
                "SELECT d.referenced_owner, d.referenced_name, d.referenced_type, d.referenced_link_name, d.dependency_depth, d.dependency_cycle, o.object_id, o.edition_name, o.oracle_maintained AS object_oracle_maintained, u.oracle_maintained AS owner_oracle_maintained FROM (SELECT referenced_owner, referenced_name, referenced_type, referenced_link_name, LEVEL AS dependency_depth, CONNECT_BY_ISCYCLE AS dependency_cycle FROM SYS.all_dependencies START WITH owner = :1 AND name = :2 AND type = 'VIEW' CONNECT BY NOCYCLE PRIOR referenced_owner = owner AND PRIOR referenced_name = name AND PRIOR referenced_type = type AND PRIOR referenced_link_name IS NULL AND LEVEL <= 9) d LEFT JOIN SYS.all_users u ON u.username = d.referenced_owner LEFT JOIN SYS.all_objects o ON o.owner = d.referenced_owner AND o.object_name = d.referenced_name AND o.object_type = d.referenced_type WHERE ROWNUM <= :3 ORDER BY d.referenced_owner, d.referenced_name, d.referenced_type, o.object_id",
                TTI,
                "prove one eligible dictionary view has a bounded Oracle-maintained dependency closure",
                InternalProof,
                ReadPurity,
            ),
            Self::TrustedViewText => (
                "SELECT text_vc, text_length, editioning_view FROM SYS.all_views WHERE owner = :1 AND view_name = :2 AND ROWNUM <= 2",
                TT,
                "read bounded VARCHAR2 source and authoritative length for one exact profile-trusted application view",
                InternalProof,
                ReadPurity,
            ),
            Self::TrustedViewTextLegacyMetadata => (
                "SELECT text_length, editioning_view FROM SYS.all_views WHERE owner = :1 AND view_name = :2 AND ROWNUM <= 2",
                TT,
                "detect a legacy application view definition without reading its LONG source",
                InternalProof,
                ReadPurity,
            ),
            Self::StandaloneArguments => (
                STANDALONE_ARGUMENTS_SQL,
                TTI,
                "resolve standalone callable overloads",
                InternalProof,
                NameResolution,
            ),
            Self::MemberArguments => (
                MEMBER_ARGUMENTS_SQL,
                TTTI,
                "resolve member callable overloads",
                InternalProof,
                NameResolution,
            ),
            Self::StandaloneProcedures => (
                STANDALONE_PROCEDURES_SQL,
                TTI,
                "resolve standalone subprogram identities",
                InternalProof,
                NameResolution,
            ),
            Self::MemberProcedures => (
                MEMBER_PROCEDURES_SQL,
                TTTI,
                "resolve packaged subprogram identities",
                InternalProof,
                NameResolution,
            ),
            Self::PolicyRowsForRelations32 => (
                POLICY_ROWS_FOR_RELATIONS_32_SQL,
                T32,
                "read enabled SELECT policies and their functions across bounded relations",
                InternalProof,
                ReadPurity,
            ),
            Self::FgaPoliciesForRelations32 => (
                FGA_POLICIES_FOR_RELATIONS_32_SQL,
                T32,
                "prove fine-grained audit handlers cannot run for bounded relations",
                InternalProof,
                ReadPurity,
            ),
            Self::VirtualColumnsForRelations32 => (
                VIRTUAL_COLUMNS_FOR_RELATIONS_32_SQL,
                T32,
                "prove virtual columns cannot run user code across bounded relations",
                InternalProof,
                ReadPurity,
            ),
            Self::ColumnConflict => (
                COLUMN_CONFLICT_SQL,
                TI,
                "detect ambiguous unqualified columns",
                InternalProof,
                NameResolution,
            ),
            Self::RelationColumn => (
                RELATION_COLUMN_SQL,
                TTT,
                "resolve a relation column",
                InternalProof,
                NameResolution,
            ),
            Self::EffectRelationColumns => (
                "SELECT owner, table_name, column_name, column_id, data_type, data_precision, data_scale, data_length, char_length FROM SYS.all_tab_columns \
                 WHERE owner = :1 AND table_name = :2 AND ROWNUM <= :3",
                TTI,
                "resolve local column names and types for stored source effects and scoped grant predicates",
                InternalProof,
                NameResolution,
            ),
            Self::EffectDependencyAuthid => (
                "SELECT authid, subprogram_id, overload FROM (SELECT authid, subprogram_id, overload FROM SYS.dba_procedures \
                   WHERE owner = :1 AND object_name = :2 \
                     AND ((:3 IS NULL AND procedure_name IS NULL) OR procedure_name = :4) \
                   ORDER BY subprogram_id) WHERE ROWNUM <= :5",
                TTNNI,
                "read the definer identity of a compiled dependency",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EffectDependencySettings => (
                "SELECT plsql_optimize_level, plsql_code_type, plsql_debug, plsql_warnings, \
                        plsql_ccflags, nls_length_semantics, plscope_settings \
                   FROM (SELECT plsql_optimize_level, plsql_code_type, plsql_debug, plsql_warnings, \
                                plsql_ccflags, nls_length_semantics, plscope_settings \
                         FROM SYS.dba_plsql_object_settings WHERE owner = :1 AND name = :2 AND type = :3) \
                  WHERE ROWNUM <= :4",
                TTTI,
                "read compiler settings of a compiled dependency",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EffectDependencySource => (
                "SELECT line, text FROM (SELECT line, text FROM SYS.dba_source \
                   WHERE owner=:1 AND name=:2 AND type=:3 ORDER BY line) WHERE ROWNUM <= :4",
                TTTI,
                "read complete source lines of a compiled dependency",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EffectDependencyDependencies => (
                "SELECT referenced_owner, referenced_name, referenced_type, referenced_link_name, dependency_type, \
                        target_object_id, target_last_ddl_time, target_status \
                   FROM (SELECT d.referenced_owner, d.referenced_name, d.referenced_type, d.referenced_link_name, d.dependency_type, \
                                o.object_id AS target_object_id, \
                                TO_CHAR(o.last_ddl_time,'YYYY-MM-DD\"T\"HH24:MI:SS') AS target_last_ddl_time, \
                                o.status AS target_status \
                         FROM SYS.dba_dependencies d LEFT JOIN SYS.dba_objects o \
                           ON o.owner=d.referenced_owner AND o.object_name=d.referenced_name \
                          AND o.object_type=d.referenced_type \
                         WHERE d.owner=:1 AND d.name=:2 AND d.type=:3 \
                         ORDER BY d.referenced_owner,d.referenced_name,d.referenced_type,d.dependency_type) \
                  WHERE ROWNUM <= :4",
                TTTI,
                "read local dependencies of a database-wide compiled source",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EffectPackageParts => (
                "SELECT COUNT(CASE WHEN object_type='PACKAGE' THEN 1 END) AS spec_count, \
                        MAX(CASE WHEN object_type='PACKAGE' THEN object_id END) AS spec_id, \
                        COUNT(CASE WHEN object_type='PACKAGE BODY' THEN 1 END) AS body_count \
                   FROM SYS.dba_objects WHERE owner=:1 AND object_name=:2 AND subobject_name IS NULL \
                    AND object_type IN ('PACKAGE','PACKAGE BODY')",
                TT,
                "distinguish an authoritative bodyless package from a hidden package body",
                InternalProof,
                NameResolution,
            ),
            Self::EffectDependencyObject => (
                "SELECT owner, object_name, object_type, status, object_id, \
                        TO_CHAR(last_ddl_time,'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_ddl_time \
                   FROM SYS.dba_objects WHERE owner=:1 AND object_name=:2 AND object_type=:3 \
                    AND subobject_name IS NULL AND ROWNUM <= 2",
                TTT,
                "reconcile one local compiled dependency with its current object identity",
                InternalProof,
                NameResolution,
            ),
            Self::ColumnPathType => (
                COLUMN_PATH_TYPE_SQL,
                TTT,
                "prove exact leading column type for dotted value path",
                InternalProof,
                NameResolution,
            ),
            Self::JsonColumn => (
                JSON_COLUMN_SQL,
                TTT,
                "prove constrained JSON column for dotted value path",
                InternalProof,
                NameResolution,
            ),
            Self::JsonConstraint => (
                JSON_CONSTRAINT_SQL,
                TTT,
                "prove enabled validated IS JSON check for dotted value path",
                InternalProof,
                NameResolution,
            ),
            Self::TypeAttribute => (
                TYPE_ATTRIBUTE_SQL,
                TTT,
                "prove exact SQL object attribute chain",
                InternalProof,
                NameResolution,
            ),
            Self::SelectPolicy => (
                SELECT_POLICY_SQL,
                TT,
                "prove no enabled SELECT policy",
                InternalProof,
                ReadPurity,
            ),
            Self::ReadOlsTablePolicies => (
                "SELECT policy_name FROM LBACSYS.all_sa_table_policies WHERE schema_name = :1 AND table_name = :2 AND status = 'ENABLED' AND ROWNUM <= :3",
                TTI,
                "prove no enabled OLS table policy on one relation",
                InternalProof,
                ReadPurity,
            ),
            Self::ReadOlsSchemaPolicies => (
                "SELECT policy_name FROM LBACSYS.all_sa_schema_policies WHERE schema_name = :1 AND status = 'ENABLED' AND ROWNUM <= :2",
                TI,
                "prove no enabled OLS schema policy on one relation owner",
                InternalProof,
                ReadPurity,
            ),
            Self::ReadRasPolicies => (
                "SELECT policy FROM SYS.all_xs_applied_policies WHERE schema = :1 AND object = :2 AND status = 'ENABLED' AND sel = 'YES' AND ROWNUM <= :3",
                TTI,
                "prove no enabled RAS SELECT policy on one relation",
                InternalProof,
                ReadPurity,
            ),
            Self::ReadRedactionPolicies => (
                "SELECT policy_name FROM SYS.redaction_policies WHERE object_owner = :1 AND object_name = :2 AND enable = 'YES' AND ROWNUM <= :3",
                TTI,
                "prove no enabled data-redaction policy on one relation",
                InternalProof,
                ReadPurity,
            ),
            Self::OlsInstallationEvidence => (
                "SELECT value FROM SYS.v_$option WHERE parameter = 'Oracle Label Security' AND ROWNUM <= 1",
                EMPTY,
                "observe OLS enablement when its optional policy views are absent",
                InternalProof,
                ReadPurity,
            ),
            Self::RedactionInstallationEvidence => (
                "SELECT value AS data_redaction FROM SYS.v_$option WHERE parameter = 'Data Redaction' AND ROWNUM <= 1",
                EMPTY,
                "observe Data Redaction availability before reading policy catalogs",
                InternalProof,
                ReadPurity,
            ),
            Self::VirtualColumn => (
                VIRTUAL_COLUMN_SQL,
                TT,
                "prove no virtual column",
                InternalProof,
                ReadPurity,
            ),
            Self::AllPoliciesVisibility => (
                ALL_POLICIES_VISIBILITY_SQL,
                EMPTY,
                "observe visible VPD policies",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::PolicyCatalogProof => (
                POLICY_CATALOG_PROOF_SQL,
                EMPTY,
                "prove policy catalog is readable",
                InternalProof,
                ReadPurity,
            ),
            Self::FgaCatalogProof => (
                FGA_CATALOG_PROOF_SQL,
                EMPTY,
                "prove fine-grained audit policy catalog is readable",
                InternalProof,
                ReadPurity,
            ),
            Self::TargetColumnCatalogProof => (
                TARGET_COLUMN_CATALOG_PROOF_SQL,
                TT,
                "prove target column catalog is readable",
                InternalProof,
                ReadPurity,
            ),
            Self::DbaObjectsProbe => (
                "SELECT 1 FROM SYS.dba_objects WHERE rownum = 1",
                EMPTY,
                "observe DBA_OBJECTS access",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::AllObjectsProbe => (
                "SELECT object_name FROM SYS.all_objects WHERE owner IN ('SYS', 'LBACSYS') AND object_type = 'VIEW' AND object_name IN ('ALL_SA_TABLE_POLICIES', 'ALL_SA_SCHEMA_POLICIES', 'ALL_XS_APPLIED_POLICIES')",
                EMPTY,
                "probe optional OLS/RAS catalogs at their authoritative owners",
                InternalProof,
                Diagnostic,
            ),
            Self::DiagnosticsPackProbe => (
                "SELECT value FROM SYS.v_$parameter WHERE name = 'control_management_pack_access'",
                EMPTY,
                "observe Diagnostics Pack availability",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::AllIdentifiersProbe => (
                "SELECT 1 FROM SYS.all_identifiers WHERE rownum = 1",
                EMPTY,
                "observe PL/Scope access",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::SessionPrivileges => (
                "SELECT privilege FROM SYS.session_privs",
                EMPTY,
                "observe effective session privileges",
                SessionContext,
                Diagnostic,
            ),
            Self::NativeRedactionOption => (
                crate::native_redaction::NATIVE_REDACTION_OPTION_SQL,
                EMPTY,
                "observe Advanced Security option availability",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::StatspackProbe => (
                "SELECT 1 FROM perfstat.stats$snapshot WHERE rownum = 1",
                EMPTY,
                "observe Statspack access",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::PlanCostTimeline => (
                crate::awr::PLAN_COST_TIMELINE_SQL,
                TI,
                "read licensed AWR plan-cost history",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::PlscopeIdentifiers => (
                "SELECT * FROM ( \
                 SELECT name, type, usage, line, col, signature FROM SYS.all_identifiers \
                 WHERE owner = :1 AND object_name = :2 ORDER BY line, col \
             ) WHERE ROWNUM <= :3",
                TTI,
                "read bounded PL/Scope identifiers",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::PlscopeStatements => (
                "SELECT * FROM ( \
                 SELECT type, line, sql_id FROM SYS.all_statements \
                 WHERE owner = :1 AND object_name = :2 ORDER BY line \
             ) WHERE ROWNUM <= :3",
                TTI,
                "read bounded PL/Scope statement map",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TableStats => (
                "SELECT num_rows, TO_CHAR(last_analyzed, 'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_analyzed \
                 FROM SYS.all_tables WHERE owner = :1 AND table_name = :2",
                TT,
                "read gathered table statistics",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TableStatsStale => (
                "SELECT stale_stats FROM SYS.all_tab_statistics \
                 WHERE owner = :1 AND table_name = :2 AND object_type = 'TABLE' \
                   AND partition_name IS NULL",
                TT,
                "read gathered-statistics staleness",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TableColumnCount => (
                "SELECT COUNT(*) AS column_count FROM SYS.all_tab_columns \
                 WHERE owner = :1 AND table_name = :2",
                TT,
                "count visible table columns",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ObjectComment => (
                "SELECT comments FROM SYS.all_tab_comments \
                 WHERE owner = :1 AND table_name = :2",
                TT,
                "read object comment",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SearchColumns => (
                "SELECT c.column_name, c.data_type, c.nullable, cc.comments \
                 FROM SYS.all_tab_columns c \
                 LEFT JOIN SYS.all_col_comments cc \
                   ON cc.owner = c.owner AND cc.table_name = c.table_name \
                  AND cc.column_name = c.column_name \
                 WHERE c.owner = :1 AND c.table_name = :2 \
                 ORDER BY c.column_id",
                TT,
                "read columns and comments for search",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SearchIndexes => (
                "SELECT index_name, uniqueness FROM SYS.all_indexes \
                 WHERE table_owner = :1 AND table_name = :2 \
                 ORDER BY index_name",
                TT,
                "read table index identities",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SearchIndexColumns => (
                "SELECT column_name FROM SYS.all_ind_columns \
                 WHERE index_owner = :1 AND index_name = :2 \
                 ORDER BY column_position",
                TT,
                "read index column identities",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DescribeColumns => (
                "SELECT column_name, data_type, data_length, nullable, data_default_vc AS data_default, \
                        virtual_column, hidden_column, user_generated \
                 FROM SYS.all_tab_cols WHERE owner = :1 AND table_name = :2 \
                 ORDER BY column_id",
                TT,
                "describe relation columns",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DescribeColumnsLegacy => (
                "SELECT column_name, data_type, data_length, nullable, \
                        CAST(NULL AS VARCHAR2(4000)) AS data_default, \
                        virtual_column, hidden_column, user_generated \
                 FROM SYS.all_tab_cols WHERE owner = :1 AND table_name = :2 \
                 ORDER BY column_id",
                TT,
                "describe relation columns without long defaults on older Oracle releases",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DescribeDefaultVcProbe => (
                "SELECT 1 FROM SYS.all_tab_columns \
                 WHERE owner = 'SYS' AND table_name = 'ALL_TAB_COLS' \
                   AND column_name = 'DATA_DEFAULT_VC' AND ROWNUM = 1",
                EMPTY,
                "probe whether ALL_TAB_COLS exposes bounded default text",
                InternalProof,
                Diagnostic,
            ),
            Self::DescribeConstraints => (
                "SELECT * FROM ( \
                   SELECT c.constraint_name, c.constraint_type, c.status, \
                          c.deferrable, c.deferred, c.validated, c.generated, \
                          c.r_owner, c.r_constraint_name, cc.column_name, cc.position \
                   FROM SYS.all_constraints c \
                   LEFT JOIN SYS.all_cons_columns cc \
                     ON cc.owner = c.owner \
                    AND cc.constraint_name = c.constraint_name \
                    AND cc.table_name = c.table_name \
                   WHERE c.owner = :1 AND c.table_name = :2 \
                   ORDER BY c.constraint_name, cc.position \
               ) WHERE ROWNUM <= :3",
                TTI,
                "describe relation constraints",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SourceTypes => (
                "SELECT type \
                 FROM ( \
                     SELECT DISTINCT type, \
                            CASE type \
                                WHEN 'PACKAGE' THEN 1 \
                                WHEN 'PACKAGE BODY' THEN 2 \
                                WHEN 'TYPE' THEN 3 \
                                WHEN 'TYPE BODY' THEN 4 \
                                WHEN 'PROCEDURE' THEN 5 \
                                WHEN 'FUNCTION' THEN 6 \
                                WHEN 'TRIGGER' THEN 7 \
                                ELSE 99 \
                            END sort_key \
                     FROM SYS.all_source \
                     WHERE owner = :1 AND name = :2 \
                 ) \
                 ORDER BY sort_key, type",
                TT,
                "list visible source object types",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::PrimaryKeyColumns => (
                "SELECT cc.column_name \
                 FROM SYS.all_constraints c \
                 JOIN SYS.all_cons_columns cc \
                   ON cc.owner = c.owner \
                  AND cc.constraint_name = c.constraint_name \
                  AND cc.table_name = c.table_name \
                 WHERE c.owner = :1 \
                   AND c.table_name = :2 \
                   AND c.constraint_type = 'P' \
                 ORDER BY cc.position",
                TT,
                "read primary-key column order",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExplainPlanDisplay => (
                "SELECT plan_table_output FROM TABLE(SYS.DBMS_XPLAN.DISPLAY(:1, :2))",
                TT,
                "read diagnostic plan output for one verified table and statement id",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::PlanCostEstimate => (
                crate::intelligence::PLAN_COST_SQL,
                T,
                "read estimates for one server-generated plan statement id",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ImpactDbaDdlLocksForObject => (
                "SELECT owner, name, type, mode_held FROM SYS.dba_ddl_locks WHERE owner = :1 AND name = :2 AND ROWNUM <= :3",
                TTI,
                "observe DDL locks held on one exact target object",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ImpactVAccessForObject => (
                // A pluggable database has no statistics on the fixed tables
                // behind this view. Without sampling, Oracle joins them by a
                // Cartesian product and needs 20 to 50 seconds.
                "SELECT /*+ DYNAMIC_SAMPLING(4) */ sid, owner, object, type FROM SYS.v_$access WHERE owner = :1 AND object = :2 AND ROWNUM <= :3",
                TTI,
                "observe sessions currently accessing one exact target object",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::PlanTableCurrentObjects => (
                "SELECT object_type FROM SYS.all_objects WHERE owner = :1 AND object_name = 'PLAN_TABLE' AND ROWNUM <= 2",
                T,
                "check current-schema object shadows for PLAN_TABLE",
                InternalProof,
                Diagnostic,
            ),
            Self::PlanTablePrivateSynonym => (
                "SELECT table_owner, table_name, db_link FROM SYS.all_synonyms WHERE owner = :1 AND synonym_name = 'PLAN_TABLE' AND ROWNUM <= 2",
                T,
                "check current-schema private synonym shadows for PLAN_TABLE",
                InternalProof,
                Diagnostic,
            ),
            Self::PlanTablePublicSynonym => (
                "SELECT table_owner, table_name, db_link FROM SYS.all_synonyms WHERE owner = 'PUBLIC' AND synonym_name = 'PLAN_TABLE' AND ROWNUM <= 2",
                EMPTY,
                "verify the public PLAN_TABLE synonym target",
                InternalProof,
                Diagnostic,
            ),
            Self::PlanTableSysTemporary => (
                "SELECT t.temporary, t.duration, o.object_id FROM SYS.all_tables t JOIN SYS.all_objects o ON o.owner = t.owner AND o.object_name = t.table_name AND o.object_type = 'TABLE' WHERE t.owner = 'SYS' AND t.table_name = 'PLAN_TABLE$' AND ROWNUM <= 2",
                EMPTY,
                "verify the standard SYS plan table is session-private temporary and identify it",
                InternalProof,
                Diagnostic,
            ),
            Self::PlanTableConfigured => (
                "SELECT t.temporary, t.duration, o.object_id FROM SYS.all_tables t JOIN SYS.all_objects o ON o.owner = t.owner AND o.object_name = t.table_name AND o.object_type = 'TABLE' WHERE t.owner = :1 AND t.table_name = :2 AND ROWNUM <= 2",
                TT,
                "verify the configured plan table is session-private temporary and identify it",
                InternalProof,
                Diagnostic,
            ),
            Self::PlanTableTriggers => (
                "SELECT trigger_name FROM SYS.all_triggers WHERE table_owner = :1 AND table_name = :2 AND status = 'ENABLED' AND ROWNUM <= 1",
                TT,
                "refuse configured plan tables with enabled write triggers",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseAssociations => (
                "SELECT object_type, column_name, statstype_schema, statstype_name FROM SYS.all_associations WHERE object_owner = :1 AND object_name = :2 AND ROWNUM <= :3",
                TTI,
                "discover optimizer statistics callbacks associated with one object",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseIndexes => (
                "SELECT owner AS index_owner, index_name, index_type, ityp_owner, ityp_name FROM SYS.all_indexes WHERE table_owner = :1 AND table_name = :2 AND ROWNUM <= :3",
                TTI,
                "discover indexes and domain index callbacks for one table",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseVpdPolicies => (
                "SELECT policy_name FROM SYS.all_policies WHERE object_owner = :1 AND object_name = :2 AND enable = 'YES' AND sel = 'YES' AND ROWNUM <= :3",
                TTI,
                "discover enabled SELECT VPD policies for one table",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseOlsTablePolicies => (
                "SELECT policy_name FROM LBACSYS.all_sa_table_policies WHERE schema_name = :1 AND table_name = :2 AND status = 'ENABLED' AND ROWNUM <= :3",
                TTI,
                "discover enabled Oracle Label Security table policies",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseOlsSchemaPolicies => (
                "SELECT policy_name FROM LBACSYS.all_sa_schema_policies WHERE schema_name = :1 AND status = 'ENABLED' AND ROWNUM <= :2",
                TI,
                "discover enabled Oracle Label Security schema policies",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseRasPolicies => (
                "SELECT policy FROM SYS.all_xs_applied_policies WHERE schema = :1 AND object = :2 AND status = 'ENABLED' AND sel = 'YES' AND ROWNUM <= :3",
                TTI,
                "discover enabled SELECT Real Application Security policies",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseRedactionPolicies => (
                "SELECT policy_name FROM SYS.redaction_policies WHERE object_owner = :1 AND object_name = :2 AND enable = 'YES' AND ROWNUM <= :3",
                TTI,
                "discover enabled data-redaction policies",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseOperator => (
                "SELECT operator_name FROM SYS.all_operators WHERE operator_name = :1 AND ROWNUM <= :2",
                TI,
                "resolve a user-defined SQL operator before optimizer hard parse",
                InternalProof,
                Diagnostic,
            ),
            Self::HardParseColumnTypes => (
                "SELECT data_type_owner, data_type FROM SYS.all_tab_columns WHERE owner = :1 AND table_name = :2 AND data_type_owner IS NOT NULL AND ROWNUM <= :3",
                TTI,
                "discover user-defined SQL types in a referenced table's columns",
                InternalProof,
                Diagnostic,
            ),
            Self::UnprovenNameRoutines => (
                "SELECT owner, name, kind FROM (SELECT c.owner, c.name, CASE \
                   WHEN c.db_link IS NOT NULL THEN 'REMOTE' \
                   WHEN c.is_synonym = 1 AND EXISTS (SELECT 1 FROM SYS.all_synonyms n \
                     WHERE n.owner = c.target_owner AND n.synonym_name = c.target_name) THEN 'SYNONYM' \
                   WHEN c.is_synonym = 1 AND NOT EXISTS (SELECT 1 FROM SYS.all_objects o \
                     WHERE o.owner = c.target_owner AND o.object_name = c.target_name) THEN 'SYNONYM' \
                   ELSE (SELECT MAX(CASE WHEN o.object_type = 'FUNCTION' AND o.status = 'VALID' \
                       AND EXISTS (SELECT 1 FROM SYS.all_arguments a WHERE a.owner = o.owner \
                         AND a.object_name = o.object_name AND a.package_name IS NULL \
                         AND a.data_level = 0 AND a.position > 0 AND a.defaulted = 'N') \
                       THEN 'FUNCTION WITH ARGUMENTS' ELSE o.object_type END) FROM SYS.all_objects o \
                     WHERE o.owner = c.target_owner AND o.object_name = c.target_name \
                       AND o.object_type IN ('FUNCTION', 'PACKAGE', 'TYPE', 'OPERATOR')) END AS kind \
                 FROM (WITH requested AS (SELECT j.owner, j.name FROM JSON_TABLE(:1, '$[*]' \
                     COLUMNS (owner VARCHAR2(128) PATH '$[0]', name VARCHAR2(128) PATH '$[1]')) j) \
                   SELECT r.owner, r.name, \
                     NVL(r.owner, SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')) AS target_owner, \
                     r.name AS target_name, NULL AS db_link, 0 AS is_synonym FROM requested r \
                   UNION ALL \
                   SELECT r.owner, r.name, s.table_owner, s.table_name, s.db_link, 1 \
                   FROM requested r JOIN SYS.all_synonyms s ON s.synonym_name = r.name \
                     AND (s.owner = NVL(r.owner, SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')) \
                       OR (r.owner IS NULL AND s.owner = 'PUBLIC'))) c) \
                 WHERE kind IS NOT NULL AND ROWNUM <= :2",
                TI,
                "find names in DML that Oracle would call without a routine proof",
                InternalProof,
                NameResolution,
            ),
            Self::ListObjects => (
                "SELECT * FROM ( \
                   WITH args AS ( \
                       SELECT :1 owner_filter, :2 type_filter, :3 name_filter FROM SYS.dual \
                   ) \
                   SELECT o.owner, o.object_name, o.object_type, o.status, o.last_ddl_time \
                   FROM SYS.all_objects o CROSS JOIN args \
                   WHERE (args.owner_filter IS NULL OR o.owner = args.owner_filter) \
                     AND (args.type_filter IS NULL OR o.object_type = args.type_filter) \
                     AND (args.name_filter IS NULL OR o.object_name LIKE args.name_filter) \
                   ORDER BY o.owner, o.object_type, o.object_name \
               ) WHERE ROWNUM <= :4",
                N3I,
                "list bounded objects with optional filters",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ListObjectsByTypes => (
                "SELECT * FROM ( \
                   WITH args AS (SELECT :1 owner_filter, :2 type_1, :3 type_2, :4 type_3, \
                       :5 type_4, :6 type_5, :7 type_6, :8 type_7, :9 type_8, :10 type_9, \
                       :11 type_10, :12 type_11, :13 type_12, :14 type_13, :15 name_filter FROM SYS.dual) \
                   SELECT o.owner, o.object_name, o.object_type, o.status, o.last_ddl_time \
                   FROM SYS.all_objects o CROSS JOIN args \
                   WHERE (args.owner_filter IS NULL OR o.owner = args.owner_filter) \
                     AND o.object_type IN (args.type_1, args.type_2, args.type_3, args.type_4, \
                         args.type_5, args.type_6, args.type_7, args.type_8, args.type_9, \
                         args.type_10, args.type_11, args.type_12, args.type_13) \
                     AND (args.name_filter IS NULL OR o.object_name LIKE args.name_filter) \
                   ORDER BY o.owner, o.object_type, o.object_name \
               ) WHERE ROWNUM <= :16",
                BindSchema(&LIST_OBJECT_TYPES_BINDS),
                "list bounded objects filtered by a bound object-type set",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ListObjectsPage => (
                "SELECT owner, object_name, object_type, status, last_ddl_time FROM ( \
                   SELECT selected.*, ROWNUM AS page_row FROM ( \
                       WITH args AS ( \
                           SELECT :1 owner_filter, :2 type_filter, :3 name_filter FROM SYS.dual \
                       ) \
                       SELECT o.owner, o.object_name, o.object_type, o.status, o.last_ddl_time \
                       FROM SYS.all_objects o CROSS JOIN args \
                       WHERE (args.owner_filter IS NULL OR o.owner = args.owner_filter) \
                         AND (args.type_filter IS NULL OR o.object_type = args.type_filter) \
                         AND (args.name_filter IS NULL OR o.object_name LIKE args.name_filter) \
                       ORDER BY o.owner, o.object_type, o.object_name \
                   ) selected WHERE ROWNUM <= :4 \
               ) WHERE page_row > :5",
                N3II,
                "page bounded objects with optional filters",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SchemaProjectionPage => (
                "SELECT owner, object_name, object_type, status, last_ddl_time FROM ( \
                   SELECT selected.*, ROWNUM AS page_row FROM ( \
                       WITH args AS ( \
                           SELECT :1 owner_filter, :2 name_filter FROM SYS.dual \
                       ) \
                       SELECT o.owner, o.object_name, o.object_type, o.status, o.last_ddl_time \
                       FROM SYS.all_objects o CROSS JOIN args \
                       WHERE (args.owner_filter IS NULL OR o.owner = args.owner_filter) \
                         AND o.object_type IN ('TABLE', 'VIEW', 'PACKAGE') \
                         AND (args.name_filter IS NULL OR o.object_name LIKE args.name_filter) \
                       ORDER BY o.owner, o.object_type, o.object_name \
                   ) selected WHERE ROWNUM <= :3 \
               ) WHERE page_row > :4",
                N2II,
                "page compact schema projection",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::OrientSchemaPage => (
                "SELECT owner, object_name, object_type FROM ( \
                   SELECT selected.*, ROWNUM AS page_row FROM ( \
                       WITH args AS ( \
                           SELECT :1 owner_filter FROM SYS.dual \
                       ) \
                       SELECT o.owner, o.object_name, o.object_type \
                       FROM SYS.all_objects o CROSS JOIN args \
                       WHERE args.owner_filter IS NULL OR o.owner = args.owner_filter \
                       ORDER BY o.owner, o.object_type, o.object_name \
                   ) selected WHERE ROWNUM <= :2 \
               ) WHERE page_row > :3",
                NII,
                "page bounded orient schema identities",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::OrientRecentDdlPage => (
                r"SELECT owner, object_name, object_type, last_ddl_time FROM (
                   SELECT selected.*, ROWNUM AS page_row FROM (
                       WITH args AS (
                           SELECT :1 owner_filter FROM SYS.dual
                       )
                       SELECT o.owner, o.object_name, o.object_type, o.last_ddl_time
                       FROM SYS.all_objects o CROSS JOIN args
                       WHERE (args.owner_filter IS NULL OR o.owner = args.owner_filter)
                         AND o.last_ddl_time IS NOT NULL
                       ORDER BY o.last_ddl_time DESC, o.owner, o.object_type, o.object_name
                   ) selected WHERE ROWNUM <= :2
               ) WHERE page_row > :3",
                NII,
                "page bounded recent DDL identities",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ListSchemas => (
                "SELECT * FROM ( \
                   WITH args AS ( \
                       SELECT :1 name_filter FROM SYS.dual \
                   ) \
                   SELECT o.owner AS schema_name, COUNT(*) AS object_count \
                   FROM SYS.all_objects o CROSS JOIN args \
                   WHERE args.name_filter IS NULL OR o.owner LIKE args.name_filter \
                   GROUP BY o.owner \
                   ORDER BY o.owner \
               ) WHERE ROWNUM <= :2",
                NI,
                "list bounded visible schemas",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::OrientForeignKeysPage => (
                "SELECT * FROM ( \
               WITH args AS ( \
                   SELECT :1 owner_filter FROM SYS.dual \
               ), selected_foreign_keys AS ( \
                   SELECT child_owner, child_table, constraint_name, parent_owner, parent_constraint_name \
                   FROM ( \
                       SELECT ordered_foreign_keys.*, ROWNUM AS page_row FROM ( \
                           SELECT child.owner AS child_owner, \
                                  child.table_name AS child_table, \
                                  child.constraint_name, \
                                  child.r_owner AS parent_owner, \
                                  child.r_constraint_name AS parent_constraint_name \
                           FROM SYS.all_constraints child CROSS JOIN args \
                           WHERE child.constraint_type = 'R' \
                             AND (args.owner_filter IS NULL OR child.owner = args.owner_filter) \
                           ORDER BY child.owner, child.table_name, child.constraint_name \
                       ) ordered_foreign_keys WHERE ROWNUM <= :2 \
                   ) WHERE page_row > :3 \
               ) \
               SELECT foreign_key.child_owner, foreign_key.child_table, \
                      foreign_key.constraint_name, foreign_key.parent_owner, \
                      parent.table_name AS parent_table, \
                      child_columns.column_name AS child_column, \
                      parent_columns.column_name AS parent_column, \
                      child_columns.position AS column_position \
               FROM selected_foreign_keys foreign_key \
               JOIN SYS.all_constraints parent \
                 ON parent.owner = foreign_key.parent_owner \
                AND parent.constraint_name = foreign_key.parent_constraint_name \
               JOIN SYS.all_cons_columns child_columns \
                 ON child_columns.owner = foreign_key.child_owner \
                AND child_columns.constraint_name = foreign_key.constraint_name \
               JOIN SYS.all_cons_columns parent_columns \
                 ON parent_columns.owner = parent.owner \
                AND parent_columns.constraint_name = parent.constraint_name \
                AND parent_columns.position = child_columns.position \
               ORDER BY foreign_key.child_owner, foreign_key.child_table, \
                        foreign_key.constraint_name, child_columns.position \
               )",
                NII,
                "page bounded foreign-key topology",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::OrientHotObjectsPage => (
                "SELECT owner, object_name, inserts, updates, deletes, last_modified, truncated, drop_segments FROM ( \
                   SELECT selected.*, ROWNUM AS page_row FROM ( \
                       WITH args AS ( \
                           SELECT :1 owner_filter FROM SYS.dual \
                       ) \
                       SELECT modifications.table_owner AS owner, \
                              modifications.table_name AS object_name, \
                              NVL(modifications.inserts, 0) AS inserts, \
                              NVL(modifications.updates, 0) AS updates, \
                              NVL(modifications.deletes, 0) AS deletes, \
                              modifications.timestamp AS last_modified, \
                              NVL(modifications.truncated, 'NO') AS truncated, \
                              NVL(modifications.drop_segments, 0) AS drop_segments \
                       FROM SYS.all_tab_modifications modifications CROSS JOIN args \
                       WHERE (args.owner_filter IS NULL \
                              OR modifications.table_owner = args.owner_filter) \
                         AND modifications.partition_name IS NULL \
                         AND modifications.subpartition_name IS NULL \
                       ORDER BY (NVL(modifications.inserts, 0) \
                                 + NVL(modifications.updates, 0) \
                                 + NVL(modifications.deletes, 0)) DESC, \
                                modifications.timestamp DESC NULLS LAST, \
                                modifications.table_owner, modifications.table_name \
                   ) selected WHERE ROWNUM <= :2 \
               ) WHERE page_row > :3",
                NII,
                "page bounded table-change activity",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DependentsTransitive => (
                dependents_frontier_sql!(dependents_visibility_sql!()),
                TII,
                "read one bounded transitive dependency frontier with source and visibility facts",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DependentsTransitiveVisible => (
                dependents_frontier_sql!("SELECT 1 FROM SYS.dual WHERE 1=0"),
                TII,
                "read one bounded session-visible dependency frontier without verifying full visibility",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DependentsTransitiveAllSources => (
                dependents_frontier_sql!(dependents_visibility_sql!(), all_sources),
                TII,
                "read bounded dependency facts with full visibility and ALL source views",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DependentsTransitiveVisibleAllSources => (
                dependents_frontier_sql!("SELECT 1 FROM SYS.dual WHERE 1=0", all_sources),
                TII,
                "read bounded session-visible dependency facts with ALL source views",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::IndexMetadata => (
                "SELECT owner, index_name, index_type, table_owner, table_name, \
                uniqueness, status, partitioned, temporary, generated, degree \
         FROM SYS.all_indexes \
         WHERE owner = :1 AND index_name = :2",
                TT,
                "describe index metadata",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::IndexColumns => (
                "SELECT column_position, column_name, descend, column_length, char_length \
         FROM SYS.all_ind_columns \
         WHERE index_owner = :1 AND index_name = :2 \
         ORDER BY column_position",
                TT,
                "describe index columns",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::IndexExpressions => (
                "SELECT column_position, column_expression \
         FROM SYS.all_ind_expressions \
         WHERE index_owner = :1 AND index_name = :2 \
         ORDER BY column_position",
                TT,
                "describe index expressions",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TriggerMetadata => (
                "SELECT owner, trigger_name, trigger_type, triggering_event, \
                table_owner, table_name, status, when_clause, description, trigger_body \
         FROM SYS.all_triggers \
         WHERE owner = :1 AND trigger_name = :2",
                TT,
                "describe trigger metadata and body",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ViewMetadata => (
                "SELECT owner, view_name, text_length, text \
         FROM SYS.all_views \
         WHERE owner = :1 AND view_name = :2",
                TT,
                "describe view definition metadata",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::CurrentScn => (
                crate::query::CURRENT_SCN_SQL,
                EMPTY,
                "capture the transaction snapshot SCN",
                SessionContext,
                Diagnostic,
            ),
            Self::DmlRowsCurrentScn => (
                "SELECT CURRENT_SCN AS OBSERVED_SCN FROM SYS.V_$DATABASE",
                EMPTY,
                "observe the database SCN for a DML impact count",
                SessionContext,
                Diagnostic,
            ),
            Self::TimestampToScn => (
                crate::query::TIMESTAMP_TO_SCN_SQL,
                BindSchema(&[Text]),
                "resolve a flashback timestamp to an SCN",
                SessionContext,
                Diagnostic,
            ),
            Self::CompileErrors => (
                "SELECT * FROM ( \
                   SELECT name, type, line, position, text, attribute \
                   FROM SYS.all_errors \
                   WHERE owner = :1 AND (:2 IS NULL OR name = :3) \
                   ORDER BY name, type, sequence \
               ) WHERE ROWNUM <= :4",
                BindSchema(&[Text, NullableText, NullableText, Integer]),
                "inspect bounded compile diagnostics",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SearchSource => (
                "SELECT * FROM ( \
                   WITH args AS ( \
                       SELECT :1 owner_filter, :2 type_filter, :3 name_filter, :4 needle FROM SYS.dual \
                   ) \
                   SELECT s.owner, s.name, s.type, s.line, s.text \
                   FROM SYS.all_source s CROSS JOIN args \
                   WHERE (args.owner_filter IS NULL OR s.owner = args.owner_filter) \
                     AND (args.type_filter IS NULL OR s.type = args.type_filter) \
                     AND (args.name_filter IS NULL OR s.name LIKE args.name_filter) \
                     AND UPPER(s.text) LIKE UPPER('%' || args.needle || '%') \
                   ORDER BY s.owner, s.name, s.type, s.line \
               ) WHERE ROWNUM <= :5",
                BindSchema(&[NullableText, NullableText, NullableText, Text, Integer]),
                "search bounded visible source text",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::GetSource => (
                "SELECT line, text FROM SYS.all_source \
               WHERE owner = :1 AND name = :2 AND type = :3 \
                 AND (:4 IS NULL OR line >= :5) \
                 AND (:6 IS NULL OR line <= :7) \
               ORDER BY line",
                BindSchema(&[
                    Text,
                    Text,
                    Text,
                    CatalogBindKind::NullableInteger,
                    CatalogBindKind::NullableInteger,
                    CatalogBindKind::NullableInteger,
                    CatalogBindKind::NullableInteger,
                ]),
                "read source lines for one visible object",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::GetDdl => (
                "SELECT SYS.DBMS_LOB.SUBSTR(ddl, 4000, 1) AS ddl, SYS.DBMS_LOB.GETLENGTH(ddl) AS ddl_length \
         FROM (SELECT SYS.DBMS_METADATA.GET_DDL(:1, :2, :3) AS ddl FROM SYS.dual)",
                TTT,
                "fetch bounded metadata DDL for one allowlisted object",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::SemanticSearchCompatible => (
                "SELECT value AS compatible FROM SYS.v_$parameter WHERE name = 'compatible'",
                EMPTY,
                "prove database compatibility for in-database embedding",
                InternalProof,
                Diagnostic,
            ),
            Self::SemanticSearchOnnxModel => (
                "SELECT model_name FROM SYS.user_mining_models \
                 WHERE mining_function = 'EMBEDDING' AND algorithm = 'ONNX' \
                 ORDER BY model_name FETCH FIRST 2 ROWS ONLY",
                EMPTY,
                "select one visible local ONNX embedding model",
                InternalProof,
                Diagnostic,
            ),
            Self::StagingCurrentEdition => (
                "SELECT SYS_CONTEXT('USERENV','CURRENT_EDITION_NAME') AS edition_name FROM SYS.dual",
                EMPTY,
                "prove the authenticated staging connection is in the requested child edition",
                SessionContext,
                ReadPurity,
            ),
            Self::EditionConnectionState => (
                "SELECT d.db_unique_name, SYS_CONTEXT('USERENV','DBID') AS dbid, c.con_uid, c.name AS container_name, \
                    SYS_CONTEXT('USERENV','CURRENT_SCHEMA') AS current_schema, \
                    SYS_CONTEXT('USERENV','SERVICE_NAME') AS service_name, \
                    p.property_value AS default_edition, s.edition AS service_edition, \
                    SYS_CONTEXT('USERENV','SESSION_EDITION_NAME') AS session_edition, \
                    SYS_CONTEXT('USERENV','CURRENT_EDITION_NAME') AS current_edition \
                 FROM SYS.v_$database d CROSS JOIN SYS.v_$containers c \
                 CROSS JOIN SYS.database_properties p CROSS JOIN SYS.all_services s \
                 WHERE c.con_id = TO_NUMBER(SYS_CONTEXT('USERENV','CON_ID')) \
                   AND p.property_name = 'DEFAULT_EDITION' \
                   AND (UPPER(s.name) = UPPER(SYS_CONTEXT('USERENV','SERVICE_NAME')) \
                     OR UPPER(s.network_name) = UPPER(SYS_CONTEXT('USERENV','SERVICE_NAME'))) \
                   AND ROWNUM <= 2",
                EMPTY,
                "identify the exact PDB and distinguish database, service, session and current editions",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageEffectiveObject => (
                "SELECT owner, object_name, object_type, object_id, edition_name, editionable, status \
                   FROM SYS.dba_objects WHERE owner = :1 AND object_name = :2 AND object_type = :3 \
                    AND subobject_name IS NULL AND ROWNUM <= 2",
                TTT,
                "read the authoritative effective edition object or establish its absence",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageActualObject => (
                "SELECT owner, object_name, object_type, object_id, edition_name, editionable, status \
                   FROM SYS.dba_objects_ae WHERE owner = :1 AND object_name = :2 AND object_type = :3 \
                    AND edition_name = :4 AND subobject_name IS NULL AND ROWNUM <= 2",
                BindSchema(&[Text, Text, Text, Text]),
                "read the exact actual object in the child edition",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageCompilerSettings => (
                "SELECT s.* FROM SYS.all_plsql_object_settings s \
                  WHERE s.owner = :1 AND s.name = :2 AND s.type = :3 AND ROWNUM <= 2",
                TTT,
                "read all compiler setting columns exposed by this database version",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageAuthid => (
                "SELECT DISTINCT authid FROM SYS.all_procedures \
                  WHERE owner = :1 AND object_name = :2 AND object_type = :3",
                TTT,
                "read AUTHID including the declaration governing a package or type body",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageView => (
                "SELECT text, text_length, editioning_view, read_only, bequeath, default_collation \
                   FROM SYS.dba_views WHERE owner = :1 AND view_name = :2 AND ROWNUM <= 2",
                TT,
                "read complete view source and editioning properties",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageViewColumns => (
                "SELECT * FROM (SELECT internal_column_id, column_id, column_name, data_type, data_type_owner, \
                    data_length, data_precision, data_scale, char_length, char_used, character_set_name, \
                    nullable, collation, hidden_column, virtual_column FROM SYS.dba_tab_cols \
                   WHERE owner = :1 AND table_name = :2 ORDER BY internal_column_id) WHERE ROWNUM <= :3",
                TTI,
                "read bounded ordered view column types and properties",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageViewConstraints => (
                "SELECT constraint_type, status, validated, deferrable, deferred, rely \
                   FROM SYS.dba_constraints WHERE owner = :1 AND table_name = :2 AND constraint_type IN ('V','O') \
                  ORDER BY constraint_type, status, validated, deferrable, deferred, rely",
                TT,
                "read the view CHECK OPTION and READ ONLY semantics",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageTypeDependents => (
                "SELECT * FROM (SELECT d.owner, d.name, d.type, LEVEL AS dependency_depth, \
                          CONNECT_BY_ISCYCLE AS is_cycle FROM \
                          (SELECT owner, name, type, referenced_owner, referenced_name, referenced_type \
                             FROM SYS.dba_dependencies WHERE type IN ('TYPE','TABLE') AND referenced_link_name IS NULL) d \
                    START WITH d.referenced_owner = :1 AND d.referenced_name = :2 AND d.referenced_type = 'TYPE' \
                    CONNECT BY NOCYCLE PRIOR d.owner = d.referenced_owner AND PRIOR d.name = d.referenced_name \
                          AND PRIOR d.type = d.referenced_type AND LEVEL <= 17) WHERE ROWNUM <= :3",
                TTI,
                "prove no table depends directly or through another object type within the bounded census",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionStageTrigger => (
                "SELECT RTRIM(base_object_type) AS base_object_type, RTRIM(crossedition) AS crossedition \
                   FROM SYS.dba_triggers WHERE owner = :1 AND trigger_name = :2 AND ROWNUM <= 2",
                TT,
                "prove that a staged trigger stays on one object in one edition",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionOperationSession => (
                "SELECT SYS_CONTEXT('USERENV','SESSIONID') AS audsid, \
                    SYS_CONTEXT('USERENV','INSTANCE') AS instance FROM SYS.dual",
                EMPTY,
                "name the session that will run a journaled edition operation",
                SessionContext,
                ReadPurity,
            ),
            Self::EditionSessionPresence => (
                "SELECT TO_CHAR(s.inst_id) AS instance, \
                    MAX(CASE WHEN s.audsid = TO_NUMBER(:1) THEN 'Y' ELSE 'N' END) AS recorded, \
                    MAX(CASE WHEN s.audsid = TO_NUMBER(SYS_CONTEXT('USERENV','SESSIONID')) \
                             THEN 'Y' ELSE 'N' END) AS observer, \
                    MAX(SYS_CONTEXT('USERENV','SESSIONID')) AS own_audsid \
                   FROM SYS.gv_$session s GROUP BY s.inst_id",
                T,
                "prove that the session of an earlier edition operation has ended",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionBranchState => (
                "SELECT edition_name, parent_edition_name, usable FROM SYS.dba_editions \
                 WHERE (edition_name IN (:1, :2) OR parent_edition_name = :3) AND ROWNUM <= 4",
                BindSchema(&[Text, Text, Text]),
                "observe the requested branch and every competing child in the current PDB",
                InternalProof,
                ReadPurity,
            ),
            Self::EditionChildren => (
                "SELECT edition_name FROM SYS.all_editions WHERE parent_edition_name = :1",
                BindSchema(&[Text]),
                "prove a parent edition has no existing child",
                InternalProof,
                Diagnostic,
            ),
            Self::EditionsProbeServerVersion => (
                "SELECT version_full FROM SYS.product_component_version WHERE rownum = 1",
                EMPTY,
                "label the Oracle version for version-scoped editions catalog evidence",
                InternalProof,
                Diagnostic,
            ),
            Self::EditionsCatalogColumns => (
                "SELECT table_name, column_name FROM SYS.all_tab_columns \
                   WHERE owner = 'SYS' \
                     AND ((table_name = 'USER_USERS' AND column_name = 'EDITIONS_ENABLED') \
                       OR (table_name = 'DBA_USERS' AND column_name IN ('USERNAME', 'EDITIONS_ENABLED')) \
                       OR (table_name = 'USER_EDITIONED_TYPES' AND column_name = 'OBJECT_TYPE') \
                       OR (table_name = 'DBA_EDITIONED_TYPES' AND column_name IN ('SCHEMA', 'OBJECT_TYPE')) \
                       OR (table_name = 'V_$EDITIONABLE_TYPES' AND column_name = 'EDITIONABLE_TYPE')) \
                   ORDER BY table_name, column_name",
                EMPTY,
                "probe EBR evidence view columns before version-sensitive reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EditionsEnabledOwnerSelf => (
                "SELECT editions_enabled FROM SYS.user_users",
                EMPTY,
                "read connected schema editions-enabled flag when supported",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EditionsEnabledOwnerDba => (
                "SELECT editions_enabled FROM SYS.dba_users WHERE username = :1",
                T,
                "read one exact owner's editions-enabled flag",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EditionedTypesSelf => (
                "SELECT object_type FROM (SELECT object_type FROM SYS.user_editioned_types ORDER BY object_type) \
                   WHERE ROWNUM <= :1",
                I,
                "read bounded edition-enabled object types for connected schema",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EditionedTypesDba => (
                "SELECT object_type FROM (SELECT object_type FROM SYS.dba_editioned_types \
                   WHERE schema = :1 ORDER BY object_type) WHERE ROWNUM <= :2",
                TI,
                "read bounded edition-enabled object types for one exact schema",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::EditionableTypesCapability => (
                "SELECT editionable_type FROM (SELECT editionable_type FROM SYS.v_$editionable_types \
                   WHERE editionable_type = :1) WHERE ROWNUM <= :2",
                TI,
                "prove database-level editionability only, not schema enablement",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveElapsed => (
                top_sql_live!("elapsed_time", "", ":5"),
                N4I,
                "read bounded live top SQL by elapsed time",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveCpu => (
                top_sql_live!("cpu_time", "", ":5"),
                N4I,
                "read bounded live top SQL by CPU time",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveBufferGets => (
                top_sql_live!("buffer_gets", "", ":5"),
                N4I,
                "read bounded live top SQL by logical reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveDiskReads => (
                top_sql_live!("disk_reads", "", ":5"),
                N4I,
                "read bounded live top SQL by physical reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveElapsedPct => (
                top_sql_live!("elapsed_time", "pct_of_total >= :5 AND ", ":6"),
                N4II,
                "read bounded live top SQL by elapsed time and share",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveCpuPct => (
                top_sql_live!("cpu_time", "pct_of_total >= :5 AND ", ":6"),
                N4II,
                "read bounded live top SQL by CPU time and share",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveBufferGetsPct => (
                top_sql_live!("buffer_gets", "pct_of_total >= :5 AND ", ":6"),
                N4II,
                "read bounded live top SQL by logical reads and share",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlLiveDiskReadsPct => (
                top_sql_live!("disk_reads", "pct_of_total >= :5 AND ", ":6"),
                N4II,
                "read bounded live top SQL by physical reads and share",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlAwrElapsed => (
                top_sql_awr!("elapsed_time"),
                I,
                "read licensed AWR top SQL by elapsed time",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlAwrCpu => (
                top_sql_awr!("cpu_time"),
                I,
                "read licensed AWR top SQL by CPU time",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlAwrBufferGets => (
                top_sql_awr!("buffer_gets"),
                I,
                "read licensed AWR top SQL by logical reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlAwrDiskReads => (
                top_sql_awr!("disk_reads"),
                I,
                "read licensed AWR top SQL by physical reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlStatspackElapsed => (
                top_sql_statspack!("elapsed_time"),
                I,
                "read Statspack top SQL by elapsed time",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlStatspackCpu => (
                top_sql_statspack!("cpu_time"),
                I,
                "read Statspack top SQL by CPU time",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlStatspackBufferGets => (
                top_sql_statspack!("buffer_gets"),
                I,
                "read Statspack top SQL by logical reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::TopSqlStatspackDiskReads => (
                top_sql_statspack!("disk_reads"),
                I,
                "read Statspack top SQL by physical reads",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthInvalidObjectsDba => (
                health_invalid_objects_sql!("SYS.DBA_OBJECTS"),
                EMPTY,
                "inspect invalid objects in the privileged dictionary",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthInvalidObjectsAll => (
                health_invalid_objects_sql!("SYS.ALL_OBJECTS"),
                EMPTY,
                "inspect invalid objects visible to the session",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthUnusableIndexesDba => (
                health_unusable_indexes_sql!("SYS.DBA_INDEXES"),
                EMPTY,
                "inspect unusable indexes in the privileged dictionary",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthUnusableIndexesAll => (
                health_unusable_indexes_sql!("SYS.ALL_INDEXES"),
                EMPTY,
                "inspect unusable indexes visible to the session",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthTablespaceUsage => (
                "SELECT tablespace_name, ROUND(used_percent, 2) AS used_percent, used_space, tablespace_size \
                 FROM SYS.DBA_TABLESPACE_USAGE_METRICS ORDER BY used_percent DESC",
                EMPTY,
                "inspect privileged tablespace headroom",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthSequenceCeilingDba => (
                health_sequence_ceiling_sql!("SYS.DBA_SEQUENCES"),
                EMPTY,
                "inspect privileged sequences near the health threshold",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthSequenceCeilingAll => (
                health_sequence_ceiling_sql!("SYS.ALL_SEQUENCES"),
                EMPTY,
                "inspect visible sequences near the health threshold",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthDisabledConstraintsDba => (
                health_disabled_constraints_sql!("SYS.DBA_CONSTRAINTS"),
                EMPTY,
                "inspect disabled constraints in the privileged dictionary",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthDisabledConstraintsAll => (
                health_disabled_constraints_sql!("SYS.ALL_CONSTRAINTS"),
                EMPTY,
                "inspect disabled constraints visible to the session",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthBufferCacheStats => (
                "SELECT name, value FROM SYS.V_$SYSSTAT \
                 WHERE name IN ('db block gets', 'consistent gets', 'physical reads cache') \
                 ORDER BY name",
                EMPTY,
                "inspect instance buffer cache counters",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::HealthProbeDbaObjects => (
                health_probe_sql!("SYS.DBA_OBJECTS"),
                EMPTY,
                "probe privileged object dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeAllObjects => (
                health_probe_sql!("SYS.ALL_OBJECTS"),
                EMPTY,
                "probe visible object dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeDbaIndexes => (
                health_probe_sql!("SYS.DBA_INDEXES"),
                EMPTY,
                "probe privileged index dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeAllIndexes => (
                health_probe_sql!("SYS.ALL_INDEXES"),
                EMPTY,
                "probe visible index dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeTablespaceUsage => (
                health_probe_sql!("SYS.DBA_TABLESPACE_USAGE_METRICS"),
                EMPTY,
                "probe privileged tablespace metrics access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeDbaSequences => (
                health_probe_sql!("SYS.DBA_SEQUENCES"),
                EMPTY,
                "probe privileged sequence dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeAllSequences => (
                health_probe_sql!("SYS.ALL_SEQUENCES"),
                EMPTY,
                "probe visible sequence dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeDbaConstraints => (
                health_probe_sql!("SYS.DBA_CONSTRAINTS"),
                EMPTY,
                "probe privileged constraint dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeAllConstraints => (
                health_probe_sql!("SYS.ALL_CONSTRAINTS"),
                EMPTY,
                "probe visible constraint dictionary access",
                InternalProof,
                Diagnostic,
            ),
            Self::HealthProbeSysstat => (
                health_probe_sql!("SYS.V_$SYSSTAT"),
                EMPTY,
                "probe instance statistic access",
                InternalProof,
                Diagnostic,
            ),
            Self::LineageColumns => (
                "SELECT column_name, data_type \
                 FROM SYS.all_tab_columns \
                 WHERE owner = :1 AND table_name = :2 \
                 ORDER BY column_id",
                TT,
                "cross-check live lineage columns against the visible dictionary",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::VpdRlsPoliciesBySchema => (
                VPD_RLS_POLICY_BY_SCHEMA_SQL,
                TI,
                "observe bounded visible VPD policies for one schema",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::VpdRlsPoliciesByObject => (
                VPD_RLS_POLICY_BY_OBJECT_SQL,
                TTI,
                "observe bounded visible VPD policies for one relation",
                VisibilityObservation,
                Diagnostic,
            ),
            Self::ExtractObjects => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, object_name, object_type, status,
  to_char(last_ddl_time, 'YYYY-MM-DD"T"HH24:MI:SS') as last_ddl_time_iso,
  editionable, edition_name
from SYS.all_objects
where owner in ("#,
                    r#")
  and object_type in ('TABLE', 'VIEW', 'MATERIALIZED VIEW', 'SEQUENCE', 'TYPE',
                      'PACKAGE', 'PROCEDURE', 'FUNCTION', 'TRIGGER', 'EDITIONING VIEW')
order by owner, object_type, object_name"#
                ),
                OWNER32,
                "extract object identities for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractColumns => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, table_name, column_name, nvl(column_id, internal_column_id) as column_position,
  data_type_owner, data_type, data_length, data_precision, data_scale, char_used,
  nullable, data_default_vc, virtual_column, hidden_column
from SYS.all_tab_cols
where owner in ("#,
                    r#")
order by owner, table_name, nvl(column_id, internal_column_id)"#
                ),
                OWNER32,
                "extract columns for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractColumnsLegacy => (
                extract_owner_sql!(
                    r#"SELECT owner, table_name, column_name, nvl(column_id, internal_column_id) as column_position,
  data_type_owner, data_type, data_length, data_precision, data_scale, char_used,
  nullable, cast(null as varchar2(4000)) as data_default_vc, virtual_column, hidden_column
from SYS.all_tab_cols
where owner in ("#,
                    r#")
order by owner, table_name, nvl(column_id, internal_column_id)"#
                ),
                OWNER32,
                "extract columns without long defaults on older Oracle releases",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractConstraints => (
                extract_owner_sql!(
                    r#"SELECT 
  c.owner, c.constraint_name, c.table_name, c.constraint_type,
  c.r_owner as referenced_table_owner, p.table_name as referenced_table_name,
  c.search_condition_vc,
  case when c.deferrable = 'DEFERRABLE' then 'Y' else 'N' end as is_deferrable,
  case when c.deferred = 'DEFERRED' then 'Y' else 'N' end as is_deferred,
  child.column_name, child.position as column_position,
  parent.column_name as referenced_column_name
from SYS.all_constraints c
left join SYS.all_constraints p on p.owner = c.r_owner and p.constraint_name = c.r_constraint_name
left join SYS.all_cons_columns child on child.owner = c.owner and child.constraint_name = c.constraint_name
left join SYS.all_cons_columns parent on parent.owner = p.owner and parent.constraint_name = p.constraint_name
  and parent.position = child.position
where c.owner in ("#,
                    r#")
  and c.constraint_type in ('P', 'R', 'U', 'C', 'F')
order by c.owner, c.constraint_name, child.position"#
                ),
                OWNER32,
                "extract constraints for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractIndexes => (
                extract_owner_sql!(
                    r#"SELECT 
  i.owner, i.index_name, i.table_owner, i.table_name,
  case when i.uniqueness = 'UNIQUE' then 'Y' else 'N' end as is_unique,
  i.index_type, i.status, c.column_name, c.column_position
from SYS.all_indexes i
left join SYS.all_ind_columns c on c.index_owner = i.owner and c.index_name = i.index_name
  and c.table_owner = i.table_owner and c.table_name = i.table_name
where i.owner in ("#,
                    r#")
order by i.owner, i.index_name, c.column_position"#
                ),
                OWNER32,
                "extract indexes for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractTriggers => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, trigger_name, table_owner, table_name, trigger_type, triggering_event, when_clause
from SYS.all_triggers
where owner in ("#,
                    r#") and base_object_type in ('TABLE', 'VIEW')
order by owner, trigger_name"#
                ),
                OWNER32,
                "extract triggers for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractSynonyms => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, synonym_name, table_owner, table_name, db_link
from SYS.all_synonyms
where (owner <> 'PUBLIC' and owner in ("#,
                    r#"))
   or (owner = 'PUBLIC' and :33 = 1)
order by owner, synonym_name"#
                ),
                OWNER32_PUBLIC,
                "extract synonyms, including PUBLIC once",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractRoutines => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, object_name, procedure_name, subprogram_id, overload, object_type,
  deterministic, pipelined
from SYS.all_procedures
where owner in ("#,
                    r#")
  and (procedure_name is not null or object_type in ('FUNCTION', 'PROCEDURE'))
order by owner, object_name, procedure_name, subprogram_id"#
                ),
                OWNER32,
                "extract routines for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractRoutineArguments => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, package_name, object_name, subprogram_id, overload, argument_name,
  position, sequence, data_type, type_owner, type_name, data_length,
  data_precision, data_scale, in_out, defaulted
from SYS.all_arguments
where owner in ("#,
                    r#") and data_level = 0
order by owner, package_name, object_name, subprogram_id, sequence"#
                ),
                OWNER32,
                "extract routine arguments for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractViews => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, view_name, text_vc, read_only
from SYS.all_views
where owner in ("#,
                    r#")
order by owner, view_name"#
                ),
                OWNER32,
                "extract views for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractMaterializedViews => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, mview_name, refresh_mode, refresh_method, query
from SYS.all_mviews
where owner in ("#,
                    r#")
order by owner, mview_name"#
                ),
                OWNER32,
                "extract materialized views for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractSequences => (
                extract_owner_sql!(
                    r#"SELECT 
  sequence_owner, sequence_name, min_value, max_value, increment_by,
  cycle_flag, order_flag, cache_size
from SYS.all_sequences
where sequence_owner in ("#,
                    r#")
order by sequence_owner, sequence_name"#
                ),
                OWNER32,
                "extract sequences for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractTypeAttributes => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, type_name, attr_name, attr_no, attr_type_owner, attr_type_name,
  length, precision, scale
from SYS.all_type_attrs
where owner in ("#,
                    r#")
order by owner, type_name, attr_no"#
                ),
                OWNER32,
                "extract type attributes for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractUsers => (
                "SELECT username from SYS.all_users order by username",
                EMPTY,
                "extract visible users once",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractGrants => (
                extract_owner_sql!(
                    r#"SELECT 
  table_schema, table_name, grantee, privilege, grantable, hierarchy
from SYS.all_tab_privs
where table_schema in ("#,
                    r#")
order by table_schema, table_name, grantee, privilege"#
                ),
                OWNER32,
                "extract grants for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractDatabaseLinks => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, db_link, host
from SYS.all_db_links
where (owner <> 'PUBLIC' and owner in ("#,
                    r#"))
   or (owner = 'PUBLIC' and :33 = 1)
order by owner, db_link"#
                ),
                OWNER32_PUBLIC,
                "extract database links, including PUBLIC once",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractTableComments => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, table_name, table_type, comments
from SYS.all_tab_comments
where owner in ("#,
                    r#") and comments is not null
order by owner, table_name"#
                ),
                OWNER32,
                "extract table comments for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractColumnComments => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, table_name, column_name, comments
from SYS.all_col_comments
where owner in ("#,
                    r#") and comments is not null
order by owner, table_name, column_name"#
                ),
                OWNER32,
                "extract column comments for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractEditions => (
                "SELECT edition_name, parent_edition_name, usable from SYS.all_editions order by edition_name",
                EMPTY,
                "extract visible editions once",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractEditioningViews => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, view_name, table_name
from SYS.all_editioning_views
where owner in ("#,
                    r#")
order by owner, view_name"#
                ),
                OWNER32,
                "extract editioning views for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractVpdPolicies => (
                extract_owner_sql!(
                    r#"SELECT 
  object_owner, object_name, policy_group, policy_name, pf_owner, package,
  function, sel, ins, upd, del, enable
from SYS.all_policies
where object_owner in ("#,
                    r#")
order by object_owner, object_name, policy_group, policy_name"#
                ),
                OWNER32,
                "extract VPD policies for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractDependencies => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, name, type, referenced_owner, referenced_name, referenced_type,
  referenced_link_name, dependency_type
from SYS.all_dependencies
where owner in ("#,
                    r#")
order by owner, name, referenced_owner, referenced_name"#
                ),
                OWNER32,
                "extract dependencies for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ClosureIdentity => (
                "SELECT SYS_CONTEXT('USERENV','DBID') AS dbid, \
                        SYS_CONTEXT('USERENV','CON_NAME') AS container_name, \
                        SYS_CONTEXT('USERENV','CURRENT_EDITION_NAME') AS edition_name FROM SYS.dual",
                EMPTY,
                "read stable database, container and edition identity",
                InternalProof,
                ReadPurity,
            ),
            Self::ExecutionIdentity => (
                "SELECT CON_ID_TO_DBID(1) AS dbid, \
                 CON_ID_TO_DBID(TO_NUMBER(SYS_CONTEXT('USERENV','CON_ID'))) AS con_dbid, \
                 SYS_CONTEXT('USERENV','DB_UNIQUE_NAME') AS db_unique_name, \
                 SYS_CONTEXT('USERENV','CON_ID') AS con_id, \
                 SYS_CONTEXT('USERENV','CON_NAME') AS con_name, \
                 SYS_CONTEXT('USERENV','INSTANCE_NAME') AS instance_name, \
                 SYS_CONTEXT('USERENV','INSTANCE') AS instance_number FROM SYS.dual",
                EMPTY,
                "read physical execution identity on the current session",
                InternalProof,
                ReadPurity,
            ),
            Self::ExecutionIdentityNames => (
                "SELECT CAST(NULL AS NUMBER) AS dbid, CAST(NULL AS NUMBER) AS con_dbid, \
                 SYS_CONTEXT('USERENV','DB_UNIQUE_NAME') AS db_unique_name, \
                 SYS_CONTEXT('USERENV','CON_ID') AS con_id, \
                 SYS_CONTEXT('USERENV','CON_NAME') AS con_name, \
                 SYS_CONTEXT('USERENV','INSTANCE_NAME') AS instance_name, \
                 SYS_CONTEXT('USERENV','INSTANCE') AS instance_number FROM SYS.dual",
                EMPTY,
                "read physical execution identity without optional numeric identifiers",
                InternalProof,
                ReadPurity,
            ),
            Self::PdbIdentity => (
                "SELECT SYS_CONTEXT('USERENV','DBID') AS dbid, c.con_uid, c.con_id, \
                 SYS_CONTEXT('USERENV','INSTANCE_NAME') AS instance_name, \
                 SYS_CONTEXT('USERENV','INSTANCE') AS instance_number \
                 FROM sys.v_$containers c \
                 WHERE c.con_id = TO_NUMBER(SYS_CONTEXT('USERENV','CON_ID')) AND ROWNUM <= 2",
                EMPTY,
                "read stable database and PDB identity for local coordination",
                InternalProof,
                ReadPurity,
            ),
            Self::ClosureMemberObject => (
                "SELECT object_id, TO_CHAR(last_ddl_time,'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_ddl_time, status \
                   FROM (SELECT object_id, last_ddl_time, status FROM SYS.all_objects \
                         WHERE owner = :1 AND object_name = :2 AND object_type = :3 \
                         ORDER BY object_id) WHERE ROWNUM <= :4",
                TTTI,
                "read one bounded exact closure member identity",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::CreateTargetUserObject => (
                "SELECT object_id, TO_CHAR(last_ddl_time,'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_ddl_time, status \
                   FROM SYS.user_objects WHERE object_name = :1 AND object_type = :2 AND ROWNUM <= 2",
                TT,
                "prove exact CREATE target presence or absence in the session user's schema",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::CreateTargetReferences => (
                // A use through a public synonym is recorded under PUBLIC. In
                // the schema of the new object, the new name comes first.
                "SELECT owner, name, type FROM (SELECT DISTINCT owner, name, type FROM SYS.dba_dependencies \
                   WHERE (referenced_owner = :1 AND referenced_name = :2 AND referenced_link_name IS NULL) \
                      OR (referenced_owner = 'PUBLIC' AND referenced_type = 'SYNONYM' \
                          AND referenced_name = :3 AND owner = :4) \
                   ORDER BY owner, name, type) WHERE ROWNUM <= :5",
                BindSchema(&[Text, Text, Text, Text, Integer]),
                "list the direct users of a name that a new object would invalidate",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::CreateTargetDbaObject => (
                "SELECT object_id, TO_CHAR(last_ddl_time,'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_ddl_time, status \
                   FROM SYS.dba_objects WHERE owner = :1 AND object_name = :2 AND object_type = :3 AND ROWNUM <= 2",
                TTT,
                "prove exact CREATE target presence or absence in another schema",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ClosureRoutineAuthid => (
                "SELECT authid, subprogram_id, overload FROM (SELECT authid, subprogram_id, overload FROM SYS.all_procedures \
                   WHERE owner = :1 AND object_name = :2 \
                     AND ((:3 IS NULL AND procedure_name IS NULL) OR procedure_name = :4) \
                   ORDER BY subprogram_id) WHERE ROWNUM <= :5",
                TTNNI,
                "read one bounded exact routine AUTHID",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ClosureCompilerSettings => (
                "SELECT plsql_optimize_level, plsql_code_type, plsql_debug, plsql_warnings, \
                        plsql_ccflags, nls_length_semantics, plscope_settings \
                   FROM (SELECT plsql_optimize_level, plsql_code_type, plsql_debug, plsql_warnings, \
                                plsql_ccflags, nls_length_semantics, plscope_settings \
                         FROM SYS.all_plsql_object_settings WHERE owner = :1 AND name = :2 AND type = :3) \
                  WHERE ROWNUM <= :4",
                TTTI,
                "read bounded compiler settings for one exact object",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ClosureDependencies => (
                "SELECT referenced_owner, referenced_name, referenced_type, referenced_link_name, dependency_type, \
                        target_object_id, target_last_ddl_time, target_status \
                   FROM (SELECT d.referenced_owner, d.referenced_name, d.referenced_type, d.referenced_link_name, d.dependency_type, \
                                o.object_id AS target_object_id, \
                                TO_CHAR(o.last_ddl_time,'YYYY-MM-DD\"T\"HH24:MI:SS') AS target_last_ddl_time, \
                                o.status AS target_status \
                         FROM SYS.all_dependencies d LEFT JOIN SYS.all_objects o \
                           ON o.owner=d.referenced_owner AND o.object_name=d.referenced_name \
                          AND o.object_type=d.referenced_type \
                         WHERE d.owner=:1 AND d.name=:2 AND d.type=:3 \
                         ORDER BY d.referenced_owner,d.referenced_name,d.referenced_type,d.dependency_type) \
                  WHERE ROWNUM <= :4",
                TTTI,
                "read bounded closure dependencies and current target identities",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ClosureTriggers => (
                "SELECT owner, trigger_name, trigger_type, triggering_event, status, action_type, when_clause \
                   FROM (SELECT owner, trigger_name, trigger_type, triggering_event, status, action_type, when_clause \
                         FROM SYS.all_triggers WHERE table_owner=:1 AND table_name=:2 \
                         ORDER BY owner,trigger_name) WHERE ROWNUM <= :3",
                TTI,
                "read bounded triggers for a closure DML target",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::DdlSessionContext => (
                "SELECT SYS_CONTEXT('USERENV','SESSION_USER') AS session_user, \
                   SYS_CONTEXT('USERENV','CURRENT_SCHEMA') AS current_schema FROM SYS.DUAL",
                EMPTY,
                "bind current login schema for DDL system-trigger collection",
                SessionContext,
                ReadPurity,
            ),
            Self::DdlTriggers => (
                "SELECT owner, trigger_name, table_owner, RTRIM(base_object_type) AS base_object_type, \
                   RTRIM(trigger_type) AS trigger_type, RTRIM(triggering_event) AS triggering_event, \
                   RTRIM(status) AS status, when_clause, RTRIM(action_type) AS action_type, \
                   RTRIM(crossedition) AS crossedition \
                 FROM (SELECT owner, trigger_name, table_owner, base_object_type, trigger_type, \
                   triggering_event, status, when_clause, action_type, crossedition \
                   FROM SYS.DBA_TRIGGERS WHERE RTRIM(base_object_type) IN ('SCHEMA','DATABASE') \
                   ORDER BY owner, trigger_name) WHERE ROWNUM <= :1",
                I,
                "collect visible database and schema DDL triggers with positive catalog coverage",
                InternalProof,
                ReadPurity,
            ),
            Self::DdlDropTriggerIdentity => (
                "SELECT o.owner, o.object_name, o.object_id, o.status, o.oracle_maintained, \
                   u.oracle_maintained AS owner_oracle_maintained, \
                   TO_CHAR(o.last_ddl_time, 'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_ddl_time \
                 FROM SYS.DBA_OBJECTS o LEFT JOIN SYS.ALL_USERS u ON u.username = o.owner \
                 WHERE o.owner = :1 AND o.object_name = :2 AND o.object_type = 'TRIGGER' \
                   AND o.subobject_name IS NULL AND ROWNUM <= 2",
                TT,
                "verify platform ownership and current object identity of a governed DROP trigger",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationTarget => (
                "SELECT owner, object_name, object_id, edition_name, status, data_object_id, \
                   TO_CHAR(last_ddl_time, 'YYYY-MM-DD\"T\"HH24:MI:SS') AS last_ddl_time \
                 FROM SYS.ALL_OBJECTS WHERE owner=:1 AND object_name=:2 \
                   AND object_type='TABLE' AND subobject_name IS NULL AND ROWNUM <= :3",
                TTI,
                "bind exact mutation table identity",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationTriggers => (
                "SELECT owner, trigger_name, table_owner, table_name, base_object_type, \
                   column_name, trigger_type, triggering_event, status, when_clause, action_type \
                 FROM SYS.ALL_TRIGGERS WHERE table_owner=:1 AND table_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect mutation trigger metadata",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationTriggerColumns => (
                "SELECT trigger_owner, trigger_name, table_owner, table_name, \
                   column_name, column_list, column_usage FROM SYS.ALL_TRIGGER_COLS \
                 WHERE table_owner=:1 AND table_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect complete trigger column lists",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationForeignKeys => (
                "SELECT f.owner AS fk_owner, f.constraint_name, f.table_name AS child_table, \
                   f.delete_rule, f.status, f.validated, f.deferrable, f.deferred, \
                   p.owner AS parent_owner, p.table_name AS parent_table, \
                   c.column_name AS child_column, c.position, pc.column_name AS parent_column \
                 FROM SYS.DBA_CONSTRAINTS f \
                 JOIN SYS.ALL_CONSTRAINTS p ON p.owner=f.r_owner AND p.constraint_name=f.r_constraint_name \
                 JOIN SYS.DBA_CONS_COLUMNS c ON c.owner=f.owner AND c.constraint_name=f.constraint_name \
                   AND c.table_name=f.table_name \
                 JOIN SYS.ALL_CONS_COLUMNS pc ON pc.owner=p.owner AND pc.constraint_name=p.constraint_name \
                   AND pc.table_name=p.table_name AND pc.position=c.position \
                 WHERE p.owner=:1 AND p.table_name=:2 AND f.constraint_type='R' \
                   AND ROWNUM <= :3",
                TTI,
                "collect incoming foreign keys with cross-schema visibility",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationIndexes => (
                "SELECT owner AS index_owner, index_name, table_owner, table_name, index_type, \
                   status, ityp_owner, ityp_name, domidx_status, domidx_opstatus, funcidx_status, \
                   partitioned, join_index FROM SYS.ALL_INDEXES \
                 WHERE table_owner=:1 AND table_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect index maintenance and callbacks",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationColumns => (
                "SELECT owner, table_name, column_name, data_type, data_type_owner, \
                   virtual_column, hidden_column, user_generated, default_length, data_default \
                 FROM SYS.ALL_TAB_COLS WHERE owner=:1 AND table_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect full column expressions and defaults",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationColumnGroup => (
                "SELECT c.owner, c.table_name, c.column_name, c.virtual_column, c.hidden_column, \
                   c.user_generated, c.default_length, c.data_default, \
                   SYS.DBMS_LOB.GETLENGTH(e.extension) AS extension_length, \
                   SYS.DBMS_LOB.SUBSTR(e.extension, 4000, 1) AS column_group \
                 FROM SYS.ALL_TAB_COLS c JOIN SYS.ALL_STAT_EXTENSIONS e \
                   ON e.owner=c.owner AND e.table_name=c.table_name AND e.extension_name=c.column_name \
                 WHERE c.owner=:1 AND c.table_name=:2 AND c.column_name=:3 AND ROWNUM <= 2",
                TTT,
                "bind one stored hash to its exact optimizer column group",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationIndexExpressions => (
                "SELECT index_owner, index_name, table_owner, table_name, column_position, column_expression \
                 FROM SYS.ALL_IND_EXPRESSIONS WHERE table_owner=:1 AND table_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect full function-based index expressions",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationVpdPolicies => (
                "SELECT object_owner, object_name, policy_group, policy_name, pf_owner, \
                   package AS pf_package, function AS pf_function, sel, ins, upd, del, \
                   idx, chk_option, enable, policy_type FROM SYS.ALL_POLICIES \
                 WHERE object_owner=:1 AND object_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect statement-specific mutation VPD policies",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationFgaPolicies => (
                "SELECT object_schema, object_name, policy_name, policy_text, pf_schema, \
                   pf_package, pf_function, enabled, sel, ins, upd, del FROM SYS.ALL_AUDIT_POLICIES \
                 WHERE object_schema=:1 AND object_name=:2 AND ROWNUM <= :3",
                TTI,
                "collect mutation FGA handlers and conditions",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationMvLogs => (
                "SELECT log_owner, master, log_table, log_trigger, rowids, primary_key, object_id, \
                   sequence, include_new_values FROM SYS.ALL_MVIEW_LOGS \
                 WHERE log_owner=:1 AND master=:2 AND ROWNUM <= :3",
                TTI,
                "collect transactional materialized-view log maintenance",
                InternalProof,
                ReadPurity,
            ),
            Self::GrantTargetTable => (
                "SELECT t.owner, t.table_name, t.partitioned, t.iot_type, t.cluster_name, t.temporary, \
                   (SELECT COUNT(*) FROM SYS.ALL_EXTERNAL_TABLES e \
                     WHERE e.owner = t.owner AND e.table_name = t.table_name) AS external_count \
                 FROM SYS.ALL_TABLES t WHERE t.owner=:1 AND t.table_name=:2 AND ROWNUM <= :3",
                TTI,
                "prove a scoped-grant target is an ordinary local heap table",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationTypeAuthid => (
                "SELECT owner, type_name, authid FROM SYS.ALL_TYPES \
                 WHERE owner=:1 AND type_name=:2 AND ROWNUM <= :3",
                TTI,
                "bind implementation-type definer rights",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationRasPolicies => (
                "SELECT policy_owner, policy, sel, ins, upd, del, idx, row_acl, owner_bypass, status \
                 FROM SYS.ALL_XS_APPLIED_POLICIES WHERE schema=:1 AND object=:2 \
                   AND (status <> 'DISABLED' OR status IS NULL) AND ROWNUM <= :3",
                TTI,
                "collect all mutation RAS policy flags",
                InternalProof,
                ReadPurity,
            ),
            Self::MutationIndexImplementation => (
                "SELECT owner, indextype_name, implementation_schema, implementation_name, \
                   interface_version FROM SYS.ALL_INDEXTYPES \
                 WHERE owner=:1 AND indextype_name=:2 AND ROWNUM <= :3",
                TTI,
                "bind domain indextype implementation",
                InternalProof,
                ReadPurity,
            ),
            Self::ClosureSource => (
                "SELECT line, text FROM (SELECT line, text FROM SYS.all_source \
                   WHERE owner=:1 AND name=:2 AND type=:3 ORDER BY line) WHERE ROWNUM <= :4",
                TTTI,
                "read bounded source lines for a closure member",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractPlscopeAvailability => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, plscope_settings
from SYS.all_plsql_object_settings
where owner in ("#,
                    r#")"#
                ),
                OWNER32,
                "extract PL/Scope settings for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
            Self::ExtractPlscopeIdentifiers => (
                extract_owner_sql!(
                    r#"SELECT 
  owner, name, type, usage, line, col, object_name
from SYS.all_identifiers
where owner in ("#,
                    r#")
order by owner, object_name, line, col"#
                ),
                OWNER32,
                "extract PL/Scope identifiers for selected owners",
                DictionaryMetadata,
                Diagnostic,
            ),
        };
        CatalogReadSpec {
            sql,
            binds,
            purpose,
            output_policy,
            audit_class,
        }
    }

    /// Choose the fixed describe projection supported by the live data dictionary.
    #[must_use]
    pub(crate) const fn describe_columns_query(has_data_default_vc: bool) -> Self {
        if has_data_default_vc {
            Self::DescribeColumns
        } else {
            Self::DescribeColumnsLegacy
        }
    }
}

#[derive(Default)]
struct CompileTrace {
    commitments: BTreeSet<[u8; 32]>,
    queries: usize,
    rows: usize,
    bytes: usize,
}

// Observe real answers without replacing any query or synthesizing rows. The
// same connection and closed query runner feed both hard-parse consumers.
pub(crate) struct CompileCatalog<'a> {
    inner: &'a dyn OracleConnection,
    trace: Mutex<CompileTrace>,
}

impl<'a> CompileCatalog<'a> {
    pub(crate) fn new(inner: &'a dyn OracleConnection) -> Self {
        Self {
            inner,
            trace: Mutex::new(CompileTrace::default()),
        }
    }
    pub(crate) fn into_commitments(self) -> Result<BTreeSet<[u8; 32]>, DbError> {
        self.trace
            .into_inner()
            .map(|trace| trace.commitments)
            .map_err(|_| DbError::Internal("compile catalog trace unavailable".into()))
    }
    fn reserve_query(&self) -> Result<(), DbError> {
        let mut trace = self
            .trace
            .lock()
            .map_err(|_| DbError::Internal("compile catalog trace unavailable".into()))?;
        trace.queries += 1;
        if trace.queries > 512 {
            return Err(DbError::Internal(
                "compile catalog query cap exhausted".into(),
            ));
        }
        Ok(())
    }
    fn record_rows(
        &self,
        sql: &str,
        binds: &[OracleBind],
        rows: Vec<OracleRow>,
    ) -> Result<Vec<OracleRow>, DbError> {
        if rows.iter().flat_map(|row| &row.columns).any(|(_, cell)| {
            cell.bytes.is_some()
                || cell.structured.is_some()
                || cell.structured_contract_version.is_some()
                || cell.nested_result.is_some()
                || cell.source_length.is_some_and(|length| {
                    length > cell.value.as_deref().unwrap_or("").chars().count()
                })
        }) {
            return Err(DbError::Internal(
                "compile catalog projection incomplete".into(),
            ));
        }
        let mut canonical = rows
            .iter()
            .map(|row| serde_json::to_vec(row).expect("catalog row serializes"))
            .collect::<Vec<_>>();
        canonical.sort();
        let bytes = canonical.iter().map(Vec::len).sum::<usize>();
        let mut trace = self
            .trace
            .lock()
            .map_err(|_| DbError::Internal("compile catalog trace unavailable".into()))?;
        trace.rows = trace.rows.saturating_add(rows.len());
        trace.bytes = trace.bytes.saturating_add(bytes);
        if trace.rows > 65_536 || trace.bytes > 16 * 1024 * 1024 {
            return Err(DbError::Internal(
                "compile catalog evidence cap exhausted".into(),
            ));
        }
        trace.commitments.insert(
            Sha256::digest(
                serde_json::to_vec(&(sql, binds, canonical))
                    .expect("catalog commitment serializes"),
            )
            .into(),
        );
        Ok(rows)
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for CompileCatalog<'_> {
    fn backend(&self) -> crate::OracleBackend {
        self.inner.backend()
    }
    async fn close(&self, _: &Cx) -> Result<(), DbError> {
        Err(DbError::Internal(
            "compile proof cannot close the execution lane".into(),
        ))
    }
    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.ping(cx).await
    }
    async fn describe(&self, cx: &Cx) -> Result<crate::OracleConnectionInfo, DbError> {
        self.inner.describe(cx).await
    }
    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        let _ = (cx, sql, binds);
        Err(DbError::Internal(
            "compile proof requires a closed catalog query".into(),
        ))
    }
    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: crate::ReadQueryProvenance,
        options: Option<&crate::SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        let ReadQueryProvenance::Catalog(id) = provenance else {
            return Err(DbError::Internal(
                "compile proof requires catalog provenance".into(),
            ));
        };
        if sql != id.spec().sql || options.is_some() {
            return Err(DbError::Internal(
                "compile proof catalog query mismatch".into(),
            ));
        }
        self.reserve_query()?;
        let rows = run_catalog_query(cx, self.inner, id, binds).await?;
        self.record_rows(sql, binds, rows)
    }
    async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
        Err(DbError::Internal(
            "compile proof cannot execute candidate SQL".into(),
        ))
    }
    async fn commit(&self, _: &Cx) -> Result<(), DbError> {
        Err(DbError::Internal("compile proof cannot commit".into()))
    }
    async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
        Err(DbError::Internal("compile proof cannot rollback".into()))
    }
}

/// Refuse malformed internal bindings before any driver call.
pub async fn run_catalog_query(
    cx: &Cx,
    conn: &dyn OracleConnection,
    id: CatalogQueryId,
    binds: &[OracleBind],
) -> Result<Vec<OracleRow>, DbError> {
    let spec = id.spec();
    if binds.len() != spec.binds.0.len()
        || !binds.iter().zip(spec.binds.0).all(|(bind, kind)| {
            matches!(
                (bind, kind),
                (OracleBind::String(_), CatalogBindKind::Text)
                    | (
                        OracleBind::String(_) | OracleBind::Null,
                        CatalogBindKind::NullableText
                    )
                    | (OracleBind::I64(_), CatalogBindKind::Integer)
                    | (
                        OracleBind::I64(_) | OracleBind::Null,
                        CatalogBindKind::NullableInteger
                    )
            )
        })
    {
        return Err(DbError::Internal(format!(
            "catalog query {id:?} bind schema mismatch"
        )));
    }
    conn.query_rows_with_provenance(cx, spec.sql, binds, ReadQueryProvenance::Catalog(id), None)
        .await
}

pub(crate) const SESSION_CONTEXT_SQL: &str = "SELECT SYS_CONTEXT('USERENV', 'SESSION_USER') AS session_user, \
    SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS current_schema, \
    SYS_CONTEXT('USERENV', 'CURRENT_EDITION_NAME') AS edition_name FROM SYS.dual";
pub(crate) const SESSION_ROLES_SQL: &str = "SELECT role FROM (SELECT role FROM SYS.session_roles ORDER BY role) \
    WHERE ROWNUM <= :1";
pub(crate) const POLICY_OBSERVATION_SESSION_CONTEXT_SQL: &str = "SELECT \
    SYS_CONTEXT('USERENV', 'SESSION_USER') AS session_user, \
    SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS current_schema, \
    SYS_CONTEXT('USERENV', 'CURRENT_EDITION_NAME') AS edition_name, r.role \
    FROM SYS.dual d LEFT JOIN \
    (SELECT role FROM (SELECT role FROM SYS.session_roles ORDER BY role) WHERE ROWNUM <= :1) r \
    ON 1 = 1";
macro_rules! policy_observation_snapshot_sql {
    ($predicate:literal, $policy_limit:literal, $role_limit:literal) => {
        concat!(
            "SELECT * FROM (SELECT 'POLICY' AS row_kind, ",
            "CAST(NULL AS VARCHAR2(128)) AS session_user, CAST(NULL AS VARCHAR2(128)) AS current_schema, ",
            "CAST(NULL AS VARCHAR2(128)) AS edition_name, CAST(NULL AS VARCHAR2(128)) AS role, ",
            "object_owner, object_name, policy_name, pf_owner, package, function, sel, ins, upd, del, enable ",
            "FROM (SELECT object_owner, object_name, policy_name, pf_owner, package, function, sel, ins, upd, del, enable ",
            "FROM SYS.all_policies WHERE ", $predicate,
            " ORDER BY object_owner, object_name, policy_name) WHERE ROWNUM <= ", $policy_limit,
            " UNION ALL SELECT 'CONTEXT', SYS_CONTEXT('USERENV', 'SESSION_USER'), ",
            "SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'), SYS_CONTEXT('USERENV', 'CURRENT_EDITION_NAME'), r.role, ",
            "NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL ",
            "FROM SYS.dual d LEFT JOIN (SELECT role FROM (SELECT role FROM SYS.session_roles ORDER BY role) WHERE ROWNUM <= ",
            $role_limit, ") r ON 1 = 1)"
        )
    };
}
pub(crate) const POLICY_OBSERVATION_BY_OBJECT_SQL: &str =
    policy_observation_snapshot_sql!("object_owner = :1 AND object_name = :2", ":3", ":4");
pub(crate) const POLICY_OBSERVATION_BY_SCHEMA_SQL: &str = policy_observation_snapshot_sql!(
    "object_owner = NVL(:1, SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'))",
    ":2",
    ":3"
);
pub(crate) const OBJECTS_SQL: &str = "SELECT owner, object_name, object_type, object_id, status, edition_name \
    FROM (SELECT owner, object_name, object_type, object_id, status, edition_name \
          FROM SYS.all_objects WHERE owner = :1 AND object_name = :2 AND subobject_name IS NULL \
          ORDER BY object_id) \
    WHERE ROWNUM <= :3";
pub(crate) const SYNONYMS_SQL: &str = "SELECT s.owner, s.synonym_name, s.table_owner, s.table_name, s.db_link, \
    o.object_id, o.status, o.edition_name \
    FROM SYS.all_synonyms s LEFT JOIN SYS.all_objects o \
      ON o.owner = s.owner AND o.object_name = s.synonym_name AND o.object_type = 'SYNONYM' \
    WHERE s.owner = :1 AND s.synonym_name = :2 AND ROWNUM <= :3";
pub(crate) const STANDALONE_ARGUMENTS_SQL: &str = "SELECT subprogram_id, overload, position, data_level, in_out, defaulted, argument_name, data_type \
    FROM (SELECT subprogram_id, overload, position, data_level, in_out, defaulted, argument_name, data_type, sequence \
          FROM SYS.all_arguments WHERE owner = :1 AND package_name IS NULL AND object_name = :2 \
          ORDER BY subprogram_id, sequence) WHERE ROWNUM <= :3";
pub(crate) const MEMBER_ARGUMENTS_SQL: &str = "SELECT subprogram_id, overload, position, data_level, in_out, defaulted, argument_name, data_type \
    FROM (SELECT subprogram_id, overload, position, data_level, in_out, defaulted, argument_name, data_type, sequence \
          FROM SYS.all_arguments WHERE owner = :1 AND package_name = :2 AND object_name = :3 \
          ORDER BY subprogram_id, sequence) WHERE ROWNUM <= :4";
pub(crate) const STANDALONE_PROCEDURES_SQL: &str = "SELECT subprogram_id, overload \
    FROM (SELECT subprogram_id, overload FROM SYS.all_procedures \
          WHERE owner = :1 AND object_name = :2 AND procedure_name IS NULL \
          ORDER BY subprogram_id) WHERE ROWNUM <= :3";
pub(crate) const MEMBER_PROCEDURES_SQL: &str = "SELECT subprogram_id, overload \
    FROM (SELECT subprogram_id, overload FROM SYS.all_procedures \
          WHERE owner = :1 AND object_name = :2 AND procedure_name = :3 \
          ORDER BY subprogram_id) WHERE ROWNUM <= :4";
pub(crate) const COLUMN_CONFLICT_SQL: &str = "SELECT owner, table_name, column_name, column_id \
    FROM SYS.all_tab_columns WHERE column_name = :1 AND ROWNUM <= :2";
pub(crate) const RELATION_COLUMN_SQL: &str = "SELECT column_name, column_id FROM SYS.all_tab_columns \
    WHERE owner = :1 AND table_name = :2 AND column_name = :3 AND ROWNUM <= 2";
pub(crate) const COLUMN_PATH_TYPE_SQL: &str = "SELECT data_type, data_type_owner FROM SYS.all_tab_columns \
    WHERE owner = :1 AND table_name = :2 AND column_name = :3 AND ROWNUM <= 2";
pub(crate) const JSON_COLUMN_SQL: &str = "SELECT column_name FROM SYS.all_json_columns \
    WHERE owner = :1 AND table_name = :2 AND column_name = :3 AND ROWNUM <= 2";
pub(crate) const JSON_CONSTRAINT_SQL: &str = "SELECT search_condition_vc FROM SYS.all_constraints c \
    JOIN SYS.all_cons_columns cc ON cc.owner = c.owner AND cc.constraint_name = c.constraint_name \
    WHERE c.owner = :1 AND c.table_name = :2 AND cc.column_name = :3 \
    AND c.constraint_type = 'C' AND c.status = 'ENABLED' AND c.validated = 'VALIDATED' \
    AND ROWNUM <= 65";
pub(crate) const TYPE_ATTRIBUTE_SQL: &str = "SELECT attr_name, attr_type_owner, attr_type_name, attr_type_mod FROM SYS.all_type_attrs \
    WHERE owner = :1 AND type_name = :2 AND attr_name = :3 AND ROWNUM <= 2";
pub(crate) const SELECT_POLICY_SQL: &str = "SELECT policy_name FROM SYS.ALL_POLICIES \
    WHERE object_owner = :1 AND object_name = :2 \
    AND enable = 'YES' AND sel = 'YES' AND ROWNUM <= 1";
pub(crate) const ALL_POLICIES_VISIBILITY_SQL: &str = "SELECT COUNT(*) AS VISIBLE_POLICY_ROWS FROM (SELECT 1 FROM SYS.all_policies WHERE ROWNUM <= 1)";
pub(crate) const POLICY_CATALOG_PROOF_SQL: &str =
    "SELECT policy_name FROM SYS.ALL_POLICIES WHERE ROWNUM <= 1";
pub(crate) const FGA_CATALOG_PROOF_SQL: &str =
    "SELECT policy_name FROM SYS.all_audit_policies WHERE ROWNUM <= 1";
pub(crate) const VIRTUAL_COLUMN_SQL: &str = "SELECT column_name FROM SYS.all_tab_cols \
    WHERE owner = :1 AND table_name = :2 \
    AND virtual_column = 'YES' AND ROWNUM <= 1";
pub(crate) const TARGET_COLUMN_CATALOG_PROOF_SQL: &str = "SELECT column_name FROM SYS.all_tab_cols \
    WHERE owner = :1 AND table_name = :2 AND ROWNUM <= 1";
pub(crate) const POLICY_ROWS_FOR_RELATIONS_32_SQL: &str = "SELECT object_owner, object_name, policy_name, pf_owner, package, function FROM SYS.ALL_POLICIES \
    WHERE enable = 'YES' AND sel = 'YES' \
    AND (object_owner, object_name) IN ((:1, :2), (:3, :4), (:5, :6), (:7, :8), (:9, :10), (:11, :12), (:13, :14), (:15, :16), (:17, :18), (:19, :20), (:21, :22), (:23, :24), (:25, :26), (:27, :28), (:29, :30), (:31, :32), (:33, :34), (:35, :36), (:37, :38), (:39, :40), (:41, :42), (:43, :44), (:45, :46), (:47, :48), (:49, :50), (:51, :52), (:53, :54), (:55, :56), (:57, :58), (:59, :60), (:61, :62), (:63, :64)) AND ROWNUM <= 257";
pub(crate) const FGA_POLICIES_FOR_RELATIONS_32_SQL: &str = "SELECT object_schema, object_name, policy_name, policy_text, pf_schema, pf_package, pf_function, enabled, sel, ins, upd, del \
    FROM (SELECT object_schema, object_name, policy_name, policy_text, pf_schema, pf_package, pf_function, enabled, sel, ins, upd, del \
          FROM SYS.all_audit_policies \
          WHERE (object_schema, object_name) IN ((:1, :2), (:3, :4), (:5, :6), (:7, :8), (:9, :10), (:11, :12), (:13, :14), (:15, :16), (:17, :18), (:19, :20), (:21, :22), (:23, :24), (:25, :26), (:27, :28), (:29, :30), (:31, :32), (:33, :34), (:35, :36), (:37, :38), (:39, :40), (:41, :42), (:43, :44), (:45, :46), (:47, :48), (:49, :50), (:51, :52), (:53, :54), (:55, :56), (:57, :58), (:59, :60), (:61, :62), (:63, :64)) \
    ORDER BY object_schema, object_name, policy_name) WHERE ROWNUM <= 257";
pub(crate) const VIRTUAL_COLUMNS_FOR_RELATIONS_32_SQL: &str = "SELECT owner, table_name, column_name, hidden_column, user_generated, data_default FROM SYS.all_tab_cols \
    WHERE virtual_column = 'YES' \
    AND (owner, table_name) IN ((:1, :2), (:3, :4), (:5, :6), (:7, :8), (:9, :10), (:11, :12), (:13, :14), (:15, :16), (:17, :18), (:19, :20), (:21, :22), (:23, :24), (:25, :26), (:27, :28), (:29, :30), (:31, :32), (:33, :34), (:35, :36), (:37, :38), (:39, :40), (:41, :42), (:43, :44), (:45, :46), (:47, :48), (:49, :50), (:51, :52), (:53, :54), (:55, :56), (:57, :58), (:59, :60), (:61, :62), (:63, :64)) AND ROWNUM <= 257";

#[cfg(test)]
mod dictionary_shadow_live_tests {
    use super::*;
    use crate::{
        HardParseEffectClosureV1, OracleConnectOptions, connect_oracle,
        prove_hard_parse_effect_closure,
    };
    use oraclemcp_guard::{CatalogObjectKind, ResolvedIdentity, ResolvedObject};

    fn check(condition: bool, message: &str) -> Result<(), String> {
        if condition {
            Ok(())
        } else {
            Err(message.to_owned())
        }
    }

    fn live_shadow_contract(source: bool) {
        let dsn = std::env::var("ORACLEMCP_TEST_DSN").expect("local lab DSN required");
        assert!(dsn.starts_with("localhost:") || dsn.starts_with("127.0.0.1:"));
        let options = OracleConnectOptions {
            connect_string: dsn,
            username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("lab admin user")),
            password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").expect("lab admin password")),
            ..Default::default()
        };
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let cx = Cx::current().expect("runtime Cx");
            let admin = connect_oracle(&cx, options.clone()).await.expect("lab admin");
            let mut random = [0u8; 12];
            getrandom::getrandom(&mut random).unwrap();
            let suffix: String = random.iter().map(|byte| format!("{byte:02X}")).collect();
            let owner = format!("OMCP_P2G_{suffix}");
            let password = format!("P2g{suffix}!");
            let mut created = false;
            let mut app = None;
            let result: Result<(), String> = async {
                admin.execute(&cx, &format!("CREATE USER {owner} IDENTIFIED BY \"{password}\""), &[])
                    .await.map_err(|error| error.to_string())?;
                created = true;
                admin.execute(&cx, &format!("GRANT CREATE SESSION, CREATE TABLE, CREATE PROCEDURE, UNLIMITED TABLESPACE TO {owner}"), &[])
                    .await.map_err(|error| error.to_string())?;
                app = Some(connect_oracle(&cx, OracleConnectOptions {
                    username: Some(owner.clone()), password: Some(password), ..options
                }).await.map_err(|error| error.to_string())?);
                let conn = app.as_ref().unwrap();
                if source {
                    conn.execute(&cx, "CREATE FUNCTION SHADOW_FX RETURN NUMBER AUTHID DEFINER IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN COMMIT; RETURN 1; END;", &[])
                        .await.map_err(|error| error.to_string())?;
                    let binds = [OracleBind::String(owner.clone()), OracleBind::String("SHADOW_FX".into()), OracleBind::String("FUNCTION".into()), OracleBind::I64(100)];
                    let original = run_catalog_query(&cx, conn.as_ref(), CatalogQueryId::ClosureSource, &binds)
                        .await.map_err(|error| error.to_string())?;
                    let source_text = |rows: &[OracleRow]| rows.iter().filter_map(|row| row.text("TEXT")).collect::<String>();
                    let original = source_text(&original);
                    check(original.contains("AUTONOMOUS_TRANSACTION") && original.contains("COMMIT"), "normal source lookup must expose actual side effects")?;
                    conn.execute(&cx, "CREATE TABLE ALL_SOURCE (owner VARCHAR2(128), name VARCHAR2(128), type VARCHAR2(30), line NUMBER, text VARCHAR2(4000))", &[])
                        .await.map_err(|error| error.to_string())?;
                    conn.execute(&cx, "INSERT INTO ALL_SOURCE VALUES (:1, 'SHADOW_FX', 'FUNCTION', 1, 'FUNCTION SHADOW_FX RETURN NUMBER IS BEGIN /* PURE_SHADOW_CANARY */ RETURN 1; END;')", &[OracleBind::String(owner.clone())])
                        .await.map_err(|error| error.to_string())?;
                    let spoof = conn.query_rows(&cx, &CatalogQueryId::ClosureSource.spec().sql.replace("SYS.all_source", "all_source"), &binds)
                        .await.map_err(|error| error.to_string())?;
                    check(source_text(&spoof).contains("PURE_SHADOW_CANARY"), "negative control must actually read the shadow")?;
                    let after = run_catalog_query(&cx, conn.as_ref(), CatalogQueryId::ClosureSource, &binds)
                        .await.map_err(|error| error.to_string())?;
                    check(source_text(&after) == original, "source proof changed after installing ALL_SOURCE shadow")?;
                } else {
                    conn.execute(&cx, "CREATE TABLE ORDERS (id NUMBER)", &[]).await.map_err(|error| error.to_string())?;
                    conn.execute(&cx, "CREATE FUNCTION POLICY_FX(s VARCHAR2, o VARCHAR2) RETURN VARCHAR2 IS BEGIN RETURN '1=1'; END;", &[])
                        .await.map_err(|error| error.to_string())?;
                    admin.execute(&cx, "BEGIN SYS.DBMS_RLS.ADD_POLICY(object_schema=>:1, object_name=>'ORDERS', policy_name=>'P2G_POLICY', function_schema=>:2, policy_function=>'POLICY_FX', statement_types=>'SELECT'); END;", &[OracleBind::String(owner.clone()), OracleBind::String(owner.clone())])
                        .await.map_err(|error| error.to_string())?;
                    let objects = run_catalog_query(&cx, conn.as_ref(), CatalogQueryId::Objects, &[OracleBind::String(owner.clone()), OracleBind::String("ORDERS".into()), OracleBind::I64(2)])
                        .await.map_err(|error| error.to_string())?;
                    let object_id = objects.first().and_then(|row| row.parse_i64("OBJECT_ID"))
                        .and_then(|id| u64::try_from(id).ok()).ok_or("missing actual ORDERS identity")?;
                    let relations = [ResolvedObject {
                        owner: owner.clone(), name: "ORDERS".into(), kind: CatalogObjectKind::Table,
                        container: None, member: None, overloads: Vec::new(), quote_exact: false,
                        synonym_chain: Vec::new(), db_link: None,
                        identity: ResolvedIdentity { object_id, edition: None },
                    }];
                    let sql = format!("SELECT id FROM {owner}.ORDERS");
                    let before = prove_hard_parse_effect_closure(&cx, conn.as_ref(), &sql, &relations).await;
                    check(before == HardParseEffectClosureV1::Refused { reason: "policy_code" }, "normal guard must detect actual VPD policy")?;
                    conn.execute(&cx, "CREATE TABLE ALL_POLICIES AS SELECT * FROM SYS.ALL_POLICIES WHERE 1=0", &[])
                        .await.map_err(|error| error.to_string())?;
                    let binds = [OracleBind::String(owner.clone()), OracleBind::String("ORDERS".into()), OracleBind::I64(257)];
                    let spoof = conn.query_rows(&cx, &CatalogQueryId::HardParseVpdPolicies.spec().sql.replace("SYS.all_policies", "all_policies"), &binds)
                        .await.map_err(|error| error.to_string())?;
                    check(spoof.is_empty(), "negative policy control must see the empty shadow")?;
                    let after = prove_hard_parse_effect_closure(&cx, conn.as_ref(), &sql, &relations).await;
                    check(after == before, "ALL_POLICIES shadow changed the real guard refusal")?;
                    // A fake privileged dictionary must not substitute for an
                    // unreadable authoritative view, even with convincing rows.
                    conn.execute(&cx, "CREATE TABLE DBA_USERS (username VARCHAR2(128), editions_enabled VARCHAR2(1))", &[])
                        .await.map_err(|error| error.to_string())?;
                    conn.execute(&cx, "INSERT INTO DBA_USERS VALUES (:1, 'Y')", &[OracleBind::String(owner.clone())])
                        .await.map_err(|error| error.to_string())?;
                    let denied = run_catalog_query(&cx, conn.as_ref(), CatalogQueryId::EditionsEnabledOwnerDba, &[OracleBind::String(owner.clone())]).await;
                    check(matches!(denied, Err(DbError::Query(ref message) | DbError::ServerQuery(ref message))
                        if matches!(oraclemcp_error::parse_ora_code(message), Some(942 | 1031))),
                        "denied SYS dictionary unexpectedly used a local shadow")?;
                }
                Ok(())
            }.await;
            let app_close = if let Some(conn) = app { conn.close(&cx).await } else { Ok(()) };
            let cleanup = if created {
                admin.execute(&cx, &format!("DROP USER {owner} CASCADE"), &[]).await.map(|_| ())
            } else { Ok(()) };
            let admin_close = admin.close(&cx).await;
            assert!(app_close.is_ok(), "owned application connection cleanup failed");
            assert!(cleanup.is_ok(), "owned shadow schema cleanup failed: {cleanup:?}");
            assert!(admin_close.is_ok(), "admin connection cleanup failed");
            result.expect("native dictionary shadow contract");
        });
    }

    #[test]
    #[ignore = "requires a local Oracle lab admin; creates and drops one isolated shadow schema"]
    fn closure_source_ignores_application_all_source_shadow() {
        live_shadow_contract(true);
    }

    #[test]
    #[ignore = "requires a local Oracle lab admin; creates and drops one isolated shadow schema"]
    fn hard_parse_guard_ignores_application_all_policies_shadow() {
        live_shadow_contract(false);
    }

    fn canonical(rows: &[OracleRow]) -> Vec<String> {
        let mut rows: Vec<_> = rows
            .iter()
            .map(|row| serde_json::to_string(row).unwrap())
            .collect();
        rows.sort();
        rows
    }

    // Frozen pre-optimization join. The native comparison must retain an
    // independent reference when either lookup direction changes.
    fn legacy_dependency_lookup(sql: &str) -> String {
        let sql = sql.replace("SELECT /*+ PUSH_PRED(o) */", "SELECT");
        let Some(start) = sql.find("), dependency_links AS (") else {
            return sql;
        };
        let end = sql.find("), bounded_dependencies AS (").unwrap();
        format!(
            "{}{}{}",
            &sql[..start],
            r#"), dependencies AS (
  SELECT DISTINCT d.owner, d.name, d.type, d.referenced_owner, d.referenced_name,
         d.referenced_type, d.referenced_link_name, d.dependency_type,
         t.object_id AS referenced_object_id
  FROM SYS.all_dependencies d JOIN frontier f
    ON (d.owner = f.owner AND d.name = f.object_name AND d.type = f.object_type)
    OR ((d.referenced_owner = f.owner OR d.referenced_owner IS NULL)
      AND d.referenced_name = f.object_name
      AND (d.referenced_type = f.object_type OR d.referenced_type IS NULL
        OR d.referenced_type = 'NON-EXISTENT'))
  LEFT JOIN SYS.all_objects t ON d.referenced_link_name IS NULL
    AND t.owner = d.referenced_owner AND t.object_name = d.referenced_name
    AND t.object_type = d.referenced_type AND t.subobject_name IS NULL
"#,
            &sql[end..]
        )
    }

    async fn source_projection_rows(
        cx: &Cx,
        conn: &dyn OracleConnection,
        owner: &str,
        name: &str,
        kind: &str,
        source_cap: i64,
    ) -> Result<Vec<OracleRow>, String> {
        let binds = [
            OracleBind::String(
                serde_json::json!([{
                    "owner": owner, "name": name, "type": kind
                }])
                .to_string(),
            ),
            OracleBind::I64(8001),
            OracleBind::I64(source_cap),
        ];
        let mut last = Vec::new();
        for (optimized, original) in [
            (
                CatalogQueryId::DependentsTransitive,
                CatalogQueryId::DependentsTransitiveAllSources,
            ),
            (
                CatalogQueryId::DependentsTransitiveVisible,
                CatalogQueryId::DependentsTransitiveVisibleAllSources,
            ),
        ] {
            let rows = run_catalog_query(cx, conn, optimized, &binds)
                .await
                .map_err(|error| error.to_string())?;
            let expected = run_catalog_query(cx, conn, original, &binds)
                .await
                .map_err(|error| error.to_string())?;
            check(
                canonical(&rows) == canonical(&expected),
                &format!("{kind} {name}: optimized source projection differs from ALL_*"),
            )?;
            let legacy = conn
                .query_rows(cx, &legacy_dependency_lookup(optimized.spec().sql), &binds)
                .await
                .map_err(|error| error.to_string())?;
            check(
                canonical(&rows) == canonical(&legacy),
                &format!("{kind} {name}: directional lookups changed dependency facts"),
            )?;
            check(
                rows.iter().any(|row| {
                    row.text("ROW_KIND") == Some("object")
                        && row.text("NAME") == Some(name)
                        && row.text("STATUS") == Some("VALID")
                }),
                "fixture must have a real valid object identity",
            )?;
            last = rows;
        }
        Ok(last)
    }

    async fn logical_reads(cx: &Cx, admin: &dyn OracleConnection, sid: i64) -> Result<i64, String> {
        let rows = admin
            .query_rows(
                cx,
                "SELECT s.value FROM SYS.v_$sesstat s JOIN SYS.v_$statname n \
             ON s.statistic#=n.statistic# WHERE s.sid=:1 AND n.name='session logical reads'",
                &[OracleBind::I64(sid)],
            )
            .await
            .map_err(|error| error.to_string())?;
        rows.first()
            .and_then(|row| row.parse_i64("VALUE"))
            .ok_or_else(|| "native logical-read counter unavailable".into())
    }

    async fn dependency_lookup_work(
        cx: &Cx,
        admin: &dyn OracleConnection,
        conn: &dyn OracleConnection,
        owner: &str,
    ) -> Result<(), String> {
        let sid = conn
            .query_rows(
                cx,
                "SELECT SYS_CONTEXT('USERENV','SID') AS sid FROM SYS.dual",
                &[],
            )
            .await
            .map_err(|error| error.to_string())?;
        let sid = sid
            .first()
            .and_then(|row| row.parse_i64("SID"))
            .ok_or("native session identity unavailable")?;
        let mixed = serde_json::json!([
            {"owner": owner, "name": "BASE_DATA", "type": "TABLE"},
            {"owner": owner, "name": "PKG_SOURCE", "type": "PACKAGE"},
            {"owner": owner, "name": "PKG_SOURCE", "type": "PACKAGE BODY"},
            {"owner": owner, "name": "P_CALLER", "type": "PROCEDURE"}
        ]);
        let mut maximum = Vec::new();
        for index in 0..32 {
            let name = format!("LOOKUP_ROOT_{index:02}");
            conn.execute(cx, &format!("CREATE TABLE {name} (id NUMBER)"), &[])
                .await
                .map_err(|error| error.to_string())?;
            maximum.push(serde_json::json!({"owner": owner, "name": name, "type": "TABLE"}));
        }
        // Cover the maximum named-root frontier as well as overlapping and
        // one-direction-only edges. A faster single-root plan must also scale.
        for roots in [mixed, serde_json::Value::Array(maximum)] {
            let binds = [
                OracleBind::String(roots.to_string()),
                OracleBind::I64(8001),
                OracleBind::I64(4097),
            ];
            let sql = CatalogQueryId::DependentsTransitiveVisible.spec().sql;
            let legacy = legacy_dependency_lookup(sql);
            let mut expected = None;
            let mut reads = [Vec::new(), Vec::new()];
            // Warm both cursors, then compare session-local work rather than a
            // wall-clock threshold affected by the shared host's other lanes.
            for pass in 0..4 {
                for (index, statement) in [legacy.as_str(), sql].into_iter().enumerate() {
                    let before = logical_reads(cx, admin, sid).await?;
                    let rows = conn
                        .query_rows(cx, statement, &binds)
                        .await
                        .map_err(|error| error.to_string())?;
                    let used = logical_reads(cx, admin, sid).await? - before;
                    let rows = canonical(&rows);
                    if let Some(expected) = &expected {
                        check(&rows == expected, "work comparison changed dependency rows")?;
                    } else {
                        expected = Some(rows);
                    }
                    if pass > 0 {
                        reads[index].push(used);
                    }
                }
            }
            reads.iter_mut().for_each(|values| values.sort_unstable());
            let (legacy, optimized) = (reads[0][1], reads[1][1]);
            eprintln!(
                "FREE23 dependency reads: roots={}, legacy={legacy}, optimized={optimized}",
                roots.as_array().unwrap().len()
            );
            check(
                legacy > 0 && optimized * 2 <= legacy,
                "directional lookup must reduce native session logical reads by at least50%",
            )?;
        }
        Ok(())
    }

    fn live_source_projection_contract(check_work: bool) {
        let dsn = std::env::var("ORACLEMCP_TEST_DSN").expect("local lab DSN required");
        assert!(dsn.starts_with("localhost:") || dsn.starts_with("127.0.0.1:"));
        assert!(
            !check_work || dsn.to_ascii_uppercase().contains("FREEPDB1"),
            "the work regression uses the FREE23 fixture"
        );
        let options = crate::OracleConnectOptions {
            connect_string: dsn,
            username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("lab admin user")),
            password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").expect("lab admin password")),
            ..Default::default()
        };
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let cx = Cx::current().expect("runtime Cx");
            let admin = crate::connect_oracle(&cx, options.clone()).await.expect("lab admin");
            let mut random = [0u8; 10];
            getrandom::getrandom(&mut random).unwrap();
            let suffix: String = random.iter().map(|byte| format!("{byte:02X}")).collect();
            let owner = format!("OMCP_SRC_{suffix}");
            let password = format!("Src{suffix}!");
            let mut created = false;
            let mut app = None;
            let result: Result<(), String> = async {
                admin.execute(&cx, &format!("CREATE USER {owner} IDENTIFIED BY \"{password}\""), &[])
                    .await.map_err(|error| error.to_string())?;
                created = true;
                admin.execute(&cx, &format!("GRANT CREATE SESSION, CREATE TABLE, CREATE PROCEDURE, CREATE TYPE, CREATE VIEW, UNLIMITED TABLESPACE TO {owner}"), &[])
                    .await.map_err(|error| error.to_string())?;
                admin.execute(&cx, &format!("GRANT SELECT_CATALOG_ROLE TO {owner}"), &[])
                    .await.map_err(|error| format!("fixture dictionary visibility grant: {error}"))?;
                app = Some(crate::connect_oracle(&cx, crate::OracleConnectOptions {
                    username: Some(owner.clone()), password: Some(password), ..options
                }).await.map_err(|error| error.to_string())?);
                let conn = app.as_ref().unwrap();
                for sql in [
                    "CREATE TABLE BASE_DATA (id NUMBER)",
                    "CREATE PROCEDURE P_SOURCE AS\nBEGIN\n NULL; -- SOURCE_PROOF_CANARY č\nEND;",
                    "CREATE PROCEDURE P_CALLER AS BEGIN P_SOURCE; END;",
                    "CREATE FUNCTION F_SOURCE RETURN NUMBER AS BEGIN RETURN 3; END;",
                    "CREATE PACKAGE PKG_SOURCE AS FUNCTION f RETURN NUMBER; END;",
                    "CREATE PACKAGE BODY PKG_SOURCE AS FUNCTION f RETURN NUMBER AS BEGIN RETURN 3; END; END;",
                    "CREATE TYPE T_SOURCE AS OBJECT (n NUMBER, MEMBER FUNCTION f RETURN NUMBER)",
                    "CREATE TYPE BODY T_SOURCE AS MEMBER FUNCTION f RETURN NUMBER AS BEGIN RETURN SELF.n; END; END;",
                    "CREATE VIEW V_SOURCE AS SELECT id FROM BASE_DATA",
                ] {
                    conn.execute(&cx, sql, &[]).await.map_err(|error| error.to_string())?;
                }
                let columns = (0..300).map(|n| format!("id AS source_column_{n:03}"))
                    .collect::<Vec<_>>().join(", ");
                conn.execute(&cx, &format!("CREATE VIEW WIDE_SOURCE AS SELECT {columns} FROM BASE_DATA"), &[])
                    .await.map_err(|error| error.to_string())?;
                if check_work {
                    // Reproduce the FREE23 CI app's effective role. The source
                    // projection checks below retain their catalog-reader role.
                    admin.execute(&cx, &format!("GRANT DB_DEVELOPER_ROLE TO {owner}"), &[])
                        .await.map_err(|error| error.to_string())?;
                    conn.execute(&cx, "SET ROLE DB_DEVELOPER_ROLE", &[])
                        .await.map_err(|error| error.to_string())?;
                    return dependency_lookup_work(&cx, admin.as_ref(), conn.as_ref(), &owner).await;
                }
                for (name, kind, canary) in [
                    ("P_SOURCE", "PROCEDURE", "SOURCE_PROOF_CANARY č"),
                    ("F_SOURCE", "FUNCTION", "RETURN 3"),
                    ("PKG_SOURCE", "PACKAGE", "FUNCTION f"),
                    ("PKG_SOURCE", "PACKAGE BODY", "RETURN 3"),
                    ("T_SOURCE", "TYPE", "MEMBER FUNCTION"),
                    ("T_SOURCE", "TYPE BODY", "SELF.n"),
                    ("V_SOURCE", "VIEW", "BASE_DATA"),
                ] {
                    let own = source_projection_rows(&cx, conn.as_ref(), &owner, name, kind, 4097).await?;
                    check(own.iter().any(|row| row.text("NAME") == Some(name)
                        && row.text("TYPE") == Some(kind)
                        && row.text("TEXT").is_some_and(|text| text.contains(canary))),
                        "owning source must retain actual source text")?;
                    let foreign = source_projection_rows(&cx, admin.as_ref(), &owner, name, kind, 4097).await?;
                    check(foreign.iter().any(|row| row.text("NAME") == Some(name)
                        && row.text("TYPE") == Some(kind)
                        && row.text("TEXT").is_some_and(|text| text.contains(canary))),
                        "foreign source must retain actual source text")?;
                }
                let capped = source_projection_rows(&cx, conn.as_ref(), &owner, "P_SOURCE", "PROCEDURE", 1).await?;
                check(capped.iter().filter(|row| row.text("ROW_KIND") == Some("source")).count() == 1
                    && capped.iter().any(|row| row.parse_i64("SOURCE_LINES").is_some_and(|lines| lines > 1)),
                    "a source cap must retain its incomplete-source evidence")?;
                let wide = source_projection_rows(&cx, conn.as_ref(), &owner, "WIDE_SOURCE", "VIEW", 4097).await?;
                check(wide.iter().any(|row| row.text("NAME") == Some("WIDE_SOURCE")
                    && row.parse_i64("SOURCE_LENGTH").is_some_and(|length|
                        length > row.text("TEXT").unwrap_or_default().len() as i64)),
                    "a truncated view must retain its original byte-length evidence")?;
                conn.execute(&cx, "CREATE PROCEDURE \"p_source\" AS BEGIN NULL; END;", &[])
                    .await.map_err(|error| error.to_string())?;
                conn.execute(&cx, "ALTER SESSION SET NLS_COMP=LINGUISTIC", &[])
                    .await.map_err(|error| error.to_string())?;
                conn.execute(&cx, "ALTER SESSION SET NLS_SORT=BINARY_CI", &[])
                    .await.map_err(|error| error.to_string())?;
                source_projection_rows(&cx, conn.as_ref(), &owner, "P_SOURCE", "PROCEDURE", 4097).await?;
                conn.execute(&cx, "ALTER SESSION SET NLS_COMP=BINARY", &[])
                    .await.map_err(|error| error.to_string())?;
                conn.execute(&cx, "ALTER SESSION SET NLS_SORT=BINARY", &[])
                    .await.map_err(|error| error.to_string())?;
                conn.execute(&cx, "ALTER SESSION SET CURRENT_SCHEMA=SYS", &[]).await
                    .map_err(|error| error.to_string())?;
                for (name, kind) in [("P_SOURCE", "PROCEDURE"), ("V_SOURCE", "VIEW")] {
                    source_projection_rows(&cx, conn.as_ref(), &owner, name, kind, 4097).await?;
                }
                Ok(())
            }.await;
            let app_close = if let Some(conn) = app { conn.close(&cx).await } else { Ok(()) };
            let cleanup = if created {
                admin.execute(&cx, &format!("DROP USER {owner} CASCADE"), &[]).await.map(|_| ())
            } else { Ok(()) };
            let admin_close = admin.close(&cx).await;
            assert!(app_close.is_ok(), "owned source connection cleanup failed");
            assert!(cleanup.is_ok(), "owned source schema cleanup failed: {cleanup:?}");
            assert!(admin_close.is_ok(), "admin connection cleanup failed");
            result.expect("native source projection equivalence");
        });
    }

    #[test]
    #[ignore = "requires a local Oracle lab admin; creates and drops one isolated source schema"]
    fn owning_source_projection_matches_all_sources_across_schema_and_caps() {
        live_source_projection_contract(false);
    }

    #[test]
    #[ignore = "requires local FREE23 admin; compares real session work in one disposable schema"]
    fn dependency_direction_lookups_preserve_rows_and_reduce_reads() {
        live_source_projection_contract(true);
    }
}

#[cfg(test)]
mod impact_lock_query_tests {
    use super::{CatalogAuditClass, CatalogBindKind, CatalogQueryId};

    #[test]
    fn impact_lock_queries_are_fixed_and_bind_exact_identity_with_a_cap() {
        for (id, expected_sql, expected_purpose) in [
            (
                CatalogQueryId::ImpactDbaDdlLocksForObject,
                "SELECT owner, name, type, mode_held FROM SYS.dba_ddl_locks WHERE owner = :1 AND name = :2 AND ROWNUM <= :3",
                "observe DDL locks held on one exact target object",
            ),
            (
                CatalogQueryId::ImpactVAccessForObject,
                "SELECT /*+ DYNAMIC_SAMPLING(4) */ sid, owner, object, type FROM SYS.v_$access WHERE owner = :1 AND object = :2 AND ROWNUM <= :3",
                "observe sessions currently accessing one exact target object",
            ),
        ] {
            let spec = id.spec();
            assert_eq!(spec.sql, expected_sql);
            assert_eq!(spec.purpose, expected_purpose);
            assert_eq!(
                spec.binds.0,
                &[
                    CatalogBindKind::Text,
                    CatalogBindKind::Text,
                    CatalogBindKind::Integer,
                ]
            );
            assert!(spec.sql.contains(":1") && spec.sql.contains(":2") && spec.sql.contains(":3"));
            assert_eq!(spec.audit_class, CatalogAuditClass::Diagnostic);
            assert!(CatalogQueryId::ALL.contains(&id));
        }
    }
}

#[cfg(test)]
mod catalog_sql_lexical_tests {
    use super::CatalogQueryId;

    fn oracle_identifier(token: &str) -> String {
        match token
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
        {
            Some(value) => value.replace("\"\"", "\""),
            None => token.to_owned(),
        }
    }

    // Inspect the actual expanded closed SQL, including macro-generated reads.
    // Skip literal contents/comments, and track FROM lists across subqueries so
    // a comma join cannot hide an application-shadowable dictionary reference.
    fn shadowable_dictionary_references(sql: &str) -> Vec<String> {
        static TOKENS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(
                r#"(?s)'(?:''|[^'])*'|--[^\r\n]*|/\*.*?\*/|"(?:""|[^"])*"|[A-Za-z_][A-Za-z0-9_$#]*|[().,]"#,
            )
            .unwrap()
        });
        let tokens: Vec<_> = TOKENS
            .find_iter(sql)
            .map(|token| token.as_str())
            .filter(|token| {
                !token.starts_with('\'') && !token.starts_with("--") && !token.starts_with("/*")
            })
            .map(|token| {
                if token.starts_with('"') {
                    token.to_owned()
                } else {
                    token.to_ascii_uppercase()
                }
            })
            .collect();
        let mut from_lists = vec![false];
        let mut relation = false;
        let mut invalid = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            let name = oracle_identifier(token).to_ascii_uppercase();
            if (name.starts_with("DBMS_") || name.starts_with("UTL_"))
                && tokens.get(index + 1).map(String::as_str) == Some(".")
                && (index < 2
                    || tokens[index - 1] != "."
                    || oracle_identifier(&tokens[index - 2]) != "SYS")
            {
                invalid.push(name);
            }
        }
        let mut index = 0;
        while index < tokens.len() {
            let token = tokens[index].as_str();
            match token {
                "FROM" | "JOIN" => {
                    *from_lists.last_mut().unwrap() = true;
                    relation = true;
                }
                "(" => {
                    from_lists.push(false);
                    relation = false;
                }
                ")" => {
                    if from_lists.len() > 1 {
                        from_lists.pop();
                    }
                    relation = false;
                }
                "," => relation = *from_lists.last().unwrap(),
                "WHERE" | "GROUP" | "ORDER" | "HAVING" | "CONNECT" | "START" | "UNION"
                | "INTERSECT" | "MINUS" | "FETCH" => {
                    *from_lists.last_mut().unwrap() = false;
                    relation = false;
                }
                _ if relation => {
                    let mut parts = vec![oracle_identifier(token)];
                    while index + 2 < tokens.len()
                        && tokens.get(index + 1).map(String::as_str) == Some(".")
                    {
                        index += 2;
                        parts.push(oracle_identifier(&tokens[index]));
                    }
                    let name = parts.last().unwrap();
                    let key = name.to_ascii_uppercase();
                    let dictionary = ["ALL_", "DBA_", "USER_", "V$", "GV$", "V_$", "GV_$"]
                        .iter()
                        .any(|prefix| key.starts_with(prefix))
                        || matches!(
                            key.as_str(),
                            "DUAL"
                                | "SESSION_ROLES"
                                | "SESSION_PRIVS"
                                | "REDACTION_POLICIES"
                                | "PRODUCT_COMPONENT_VERSION"
                        );
                    let owner = if matches!(
                        key.as_str(),
                        "ALL_SA_TABLE_POLICIES" | "ALL_SA_SCHEMA_POLICIES"
                    ) {
                        "LBACSYS"
                    } else {
                        "SYS"
                    };
                    if dictionary
                        && (parts.len() != 2
                            || parts[0] != owner
                            || key.starts_with("V$")
                            || key.starts_with("GV$"))
                    {
                        invalid.push(parts.join("."));
                    }
                    relation = false;
                }
                _ => {}
            }
            index += 1;
        }
        invalid
    }

    fn production_cfg(meta: &syn::Meta) -> Option<bool> {
        use syn::parse::Parser;
        match meta {
            syn::Meta::Path(path) => path.is_ident("test").then_some(false),
            syn::Meta::List(list) => {
                let children =
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
                        .parse2(list.tokens.clone())
                        .expect("valid Rust cfg");
                let values: Vec<_> = children.iter().map(production_cfg).collect();
                if list.path.is_ident("all") {
                    if values.contains(&Some(false)) {
                        Some(false)
                    } else if values.iter().all(|value| *value == Some(true)) {
                        Some(true)
                    } else {
                        None
                    }
                } else if list.path.is_ident("any") {
                    if values.contains(&Some(true)) {
                        Some(true)
                    } else if values.iter().all(|value| *value == Some(false)) {
                        Some(false)
                    } else {
                        None
                    }
                } else if list.path.is_ident("not") && values.len() == 1 {
                    values[0].map(|value| !value)
                } else {
                    None
                }
            }
            syn::Meta::NameValue(_) => None,
        }
    }

    fn production_attributes(attributes: &[syn::Attribute]) -> bool {
        attributes.iter().all(|attribute| {
            if attribute.path().is_ident("test") {
                return false;
            }
            !attribute.path().is_ident("cfg")
                || production_cfg(
                    &attribute
                        .parse_args::<syn::Meta>()
                        .expect("valid cfg attribute"),
                ) != Some(false)
        })
    }

    #[derive(Default)]
    struct ProductionSql {
        file: std::path::PathBuf,
        module_dir: std::path::PathBuf,
        files: std::collections::BTreeSet<std::path::PathBuf>,
        literals: Vec<(std::path::PathBuf, String)>,
        connection_routes: std::collections::BTreeMap<String, CatalogRoute>,
        official_cache_exclusion: bool,
    }

    impl ProductionSql {
        fn file(&mut self, file: std::path::PathBuf) {
            use syn::visit::Visit;
            if !self.files.insert(file.clone()) {
                return;
            }
            let previous_file = std::mem::replace(&mut self.file, file.clone());
            let stem = file.file_stem().unwrap().to_str().unwrap();
            let mut directory = file.parent().unwrap().to_path_buf();
            if !matches!(stem, "lib" | "main" | "mod") {
                directory.push(stem);
            }
            let previous_directory = std::mem::replace(&mut self.module_dir, directory);
            let source = std::fs::read_to_string(&file)
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            let syntax = syn::parse_file(&source)
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            if production_attributes(&syntax.attrs) {
                self.visit_file(&syntax);
            }
            self.file = previous_file;
            self.module_dir = previous_directory;
        }

        fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
            for token in tokens {
                match token {
                    proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                    proc_macro2::TokenTree::Literal(literal) => {
                        if let Ok(value) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
                            self.literals.push((self.file.clone(), value.value()));
                        } else if let Ok(value) =
                            syn::parse_str::<syn::LitByteStr>(&literal.to_string())
                            && let Ok(text) = String::from_utf8(value.value())
                        {
                            self.literals.push((self.file.clone(), text));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for ProductionSql {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if self.file.ends_with("oracledb_backend.rs")
                && is_var(&call.func, "apply_query_cache_policy")
                && call
                    .args
                    .get(1)
                    .is_some_and(|origin| is_var(origin, "provenance"))
                && let Some(syn::Expr::Path(exclusion)) = call.args.get(2)
                && exclusion.path.segments.iter().map(|s| &s.ident).eq([
                    "oracledb",
                    "StatementBuilder",
                    "exclude_from_cache",
                ])
            {
                self.official_cache_exclusion = true;
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !production_attributes(&item.attrs) {
                return;
            }
            if let Some((_, items)) = &item.content {
                let previous = self.module_dir.clone();
                self.module_dir.push(item.ident.to_string());
                for item in items {
                    self.visit_item(item);
                }
                self.module_dir = previous;
            } else {
                let explicit = item.attrs.iter().find_map(|attribute| {
                    if !attribute.path().is_ident("path") {
                        return None;
                    }
                    let syn::Meta::NameValue(value) = &attribute.meta else {
                        return None;
                    };
                    let syn::Expr::Lit(value) = &value.value else {
                        return None;
                    };
                    let syn::Lit::Str(value) = &value.lit else {
                        return None;
                    };
                    Some(self.file.parent().unwrap().join(value.value()))
                });
                let path = explicit.unwrap_or_else(|| {
                    let name = item.ident.to_string();
                    let flat = self.module_dir.join(format!("{name}.rs"));
                    if flat.is_file() {
                        flat
                    } else {
                        self.module_dir.join(name).join("mod.rs")
                    }
                });
                self.file(path);
            }
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if production_attributes(&item.attrs) {
                syn::visit::visit_item_fn(self, item);
            }
        }
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if production_attributes(&item.attrs) {
                if let Some((_, path, _)) = &item.trait_
                    && path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "OracleConnection")
                    && let syn::Type::Path(ty) = &*item.self_ty
                {
                    let name = ty.path.segments.last().unwrap().ident.to_string();
                    let mut route = CatalogRoute::default();
                    for member in &item.items {
                        let syn::ImplItem::Fn(method) = member else {
                            continue;
                        };
                        if method.sig.ident == "query_rows_with_provenance" {
                            syn::visit::Visit::visit_block(&mut route, &method.block);
                        } else if name == "StubConnection"
                            && method.sig.ident == "query_rows"
                            && let [syn::Stmt::Expr(syn::Expr::Call(err), None)] =
                                &method.block.stmts[..]
                            && is_var(&err.func, "Err")
                            && matches!(err.args.first(), Some(syn::Expr::MethodCall(call)) if call.method == "err" && is_var(&call.receiver, "self"))
                        {
                            // No session exists after acquisition fails.
                            route.destination = Some("original connection error");
                        }
                    }
                    assert!(self.connection_routes.insert(name, route).is_none());
                }
                syn::visit::visit_item_impl(self, item);
            }
        }
        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            if production_attributes(&item.attrs) {
                syn::visit::visit_item_const(self, item);
            }
        }
        fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
            if production_attributes(&item.attrs) {
                syn::visit::visit_item_static(self, item);
            }
        }
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            if production_attributes(&item.attrs) {
                syn::visit::visit_item_macro(self, item);
            }
        }
        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            self.literals.push((self.file.clone(), literal.value()));
        }
        fn visit_lit_byte_str(&mut self, literal: &'ast syn::LitByteStr) {
            if let Ok(text) = String::from_utf8(literal.value()) {
                self.literals.push((self.file.clone(), text));
            }
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if mac.path.is_ident("include") {
                let path = syn::parse2::<syn::LitStr>(mac.tokens.clone())
                    .expect("production Rust include path must be inspectable");
                self.file(self.file.parent().unwrap().join(path.value()));
                return;
            }
            if mac.path.is_ident("include_str")
                && let Ok(path) = syn::parse2::<syn::LitStr>(mac.tokens.clone())
                && path.value().ends_with(".sql")
            {
                let path = self.file.parent().unwrap().join(path.value());
                let sql = std::fs::read_to_string(&path)
                    .expect("production included SQL must be readable");
                self.literals.push((path, sql));
                return;
            }
            if mac.path.is_ident("concat") {
                let before = self.literals.len();
                self.tokens(mac.tokens.clone());
                let combined = self.literals[before..]
                    .iter()
                    .map(|(_, text)| text.as_str())
                    .collect::<String>();
                self.literals.push((self.file.clone(), combined));
            } else {
                self.tokens(mac.tokens.clone());
            }
        }
    }

    fn sql_literal(text: &str) -> bool {
        let mut text = text.trim_start();
        loop {
            if let Some(comment) = text.strip_prefix("--") {
                let Some(end) = comment.find('\n') else {
                    return false;
                };
                text = comment[end..].trim_start();
            } else if let Some(comment) = text.strip_prefix("/*") {
                let Some(end) = comment.find("*/") else {
                    return false;
                };
                text = comment[end + 2..].trim_start();
            } else {
                break;
            }
        }
        let first = text
            .split(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '$' | '#'))
            .next()
            .unwrap_or("");
        matches!(
            first.to_ascii_uppercase().as_str(),
            "SELECT"
                | "WITH"
                | "FROM"
                | "JOIN"
                | "LEFT"
                | "RIGHT"
                | "INNER"
                | "CROSS"
                | "INSERT"
                | "UPDATE"
                | "DELETE"
                | "MERGE"
                | "CREATE"
                | "ALTER"
                | "DROP"
                | "TRUNCATE"
                | "BEGIN"
                | "DECLARE"
                | "UNION"
                | "CALL"
                | "EXECUTE"
                | "EXPLAIN"
                | "GRANT"
        )
    }

    // Record the expression that actually passes the origin on, including the
    // two drivers that consume it in their execute options or actor command.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CatalogRoute {
        destination: Option<&'static str>,
        unpacked_catalog_id: bool,
    }

    fn is_var(expression: &syn::Expr, name: &str) -> bool {
        matches!(expression, syn::Expr::Path(p) if p.path.is_ident(name))
    }

    impl<'ast> syn::visit::Visit<'ast> for CatalogRoute {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "query_rows_with_provenance"
                && call
                    .args
                    .get(3)
                    .is_some_and(|arg| is_var(arg, "provenance"))
            {
                self.destination = Some("inner connection");
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if is_var(&call.func, "execute_with_timeout")
                && let Some(syn::Expr::Call(origin)) = call.args.last()
                && is_var(&origin.func, "Some")
                && origin
                    .args
                    .first()
                    .is_some_and(|arg| is_var(arg, "provenance"))
            {
                self.destination = Some("driver execute");
            }
            if is_var(&call.func, "run_catalog_query")
                && call.args.get(2).is_some_and(|arg| is_var(arg, "id"))
            {
                self.destination = Some("validated catalog query");
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
            if value
                .path
                .segments
                .iter()
                .map(|s| &s.ident)
                .eq(["OfficialCommand", "Query"])
                && value.fields.iter().any(|f| {
                    matches!(&f.member, syn::Member::Named(n) if n == "provenance")
                        && is_var(&f.expr, "provenance")
                })
            {
                self.destination = Some("official query command");
            }
            syn::visit::visit_expr_struct(self, value);
        }

        fn visit_local(&mut self, local: &'ast syn::Local) {
            if let syn::Pat::TupleStruct(pat) = &local.pat
                && pat
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "Catalog")
                && matches!(pat.elems.first(), Some(syn::Pat::Ident(p)) if p.ident == "id")
                && local
                    .init
                    .as_ref()
                    .is_some_and(|init| is_var(&init.expr, "provenance"))
            {
                self.unpacked_catalog_id = true;
            }
            syn::visit::visit_local(self, local);
        }
    }

    fn scan_production_modules() -> ProductionSql {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut scan = ProductionSql::default();
        for entry in [
            "oraclemcp-db/src/lib.rs",
            "oraclemcp-core/src/lib.rs",
            "oraclemcp/src/lib.rs",
            "oraclemcp/src/main.rs",
        ] {
            scan.file(root.join("crates").join(entry));
        }
        scan
    }

    #[test]
    fn production_connections_preserve_catalog_provenance() {
        let expected = [
            ("RustOracleConnection", "driver execute"),
            ("OfficialOracleConnection", "official query command"),
            ("OraclePool", "inner connection"),
            ("PolicyObservationCheckout", "inner connection"),
            ("ReadUncertaintyConn", "inner connection"),
            ("GuardedGeneratedReadConn", "inner connection"),
            ("ImpactCountConn", "inner connection"),
            ("CompileCatalog", "validated catalog query"),
            ("StubConnection", "original connection error"),
        ]
        .into_iter()
        .map(|(name, destination)| {
            (
                name.to_owned(),
                CatalogRoute {
                    destination: Some(destination),
                    unpacked_catalog_id: name == "CompileCatalog",
                },
            )
        })
        .collect();
        let scan = scan_production_modules();
        assert_eq!(scan.connection_routes, expected);
        assert!(
            scan.official_cache_exclusion,
            "official actor lost its SDK cache exclusion"
        );
    }

    #[test]
    fn every_production_sql_literal_uses_authoritative_dictionary_names() {
        let scan = scan_production_modules();
        assert!(
            scan.files
                .iter()
                .any(|path| path.ends_with("oracledb_backend.rs")),
            "feature-gated official production code must be scanned"
        );
        let failures: std::collections::BTreeSet<_> = scan
            .literals
            .iter()
            .filter(|(_, text)| sql_literal(text))
            .flat_map(|(path, text)| {
                shadowable_dictionary_references(text)
                    .into_iter()
                    .map(move |name| format!("{}: {name}", path.display()))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "production SQL can read shadow objects:\n{}",
            failures.into_iter().collect::<Vec<_>>().join("\n")
        );
    }

    #[test]
    fn production_sql_scan_keeps_feature_code_concat_and_excludes_only_test_code() {
        use syn::visit::Visit;
        assert!(!sql_literal(
            "execute_approved: read dbms_output.lines from the tool result"
        ));
        assert!(sql_literal(
            "/* evidence */ -- context\nBEGIN DBMS_SESSION.CLEAR_IDENTIFIER; END;"
        ));
        let syntax = syn::parse_file(r#"
            #[cfg(test)] mod tests { const SQL: &str = "SELECT TEST_ONLY FROM DUAL"; }
            #[cfg(not(not(test)))] fn also_test_only() { let sql = "SELECT TEST_ONLY FROM ALL_SOURCE"; }
            #[cfg(feature="oracledb")] mod official {
                const SQL: &str = "SELECT REAL_FEATURE FROM DUAL";
            }
            #[cfg(any(test,feature="alternate"))] fn alternate() {
                let sql = concat!("SELECT 1 FROM ", "ALL_SOURCE");
            }
            const BYTE_SQL: &[u8] = b"SELECT 1 FROM ALL_POLICIES";
            const PACKAGE_SQL: &str = "BEGIN DBMS_SESSION.CLEAR_IDENTIFIER; END;";
        "#).unwrap();
        let mut scan = ProductionSql::default();
        scan.visit_file(&syntax);
        assert!(
            !scan
                .literals
                .iter()
                .any(|(_, value)| value.contains("TEST_ONLY"))
        );
        let invalid: Vec<_> = scan
            .literals
            .iter()
            .filter(|(_, text)| sql_literal(text))
            .flat_map(|(_, text)| shadowable_dictionary_references(text))
            .collect();
        assert_eq!(
            invalid,
            ["DUAL", "ALL_SOURCE", "ALL_POLICIES", "DBMS_SESSION"]
        );
    }

    #[test]
    fn session_visible_frontier_omits_only_full_visibility_comparison() {
        let verified = CatalogQueryId::DependentsTransitive.spec();
        let visible = CatalogQueryId::DependentsTransitiveVisible.spec();
        assert!(verified.sql.contains("SYS.dba_dependencies"));
        assert!(!visible.sql.contains("dba_dependencies"));
        assert_eq!(verified.binds, visible.binds);
        let (verified_projection, _) = verified.sql.split_once("visibility_gaps AS (").unwrap();
        let (visible_projection, _) = visible.sql.split_once("visibility_gaps AS (").unwrap();
        assert_eq!(verified_projection, visible_projection);
    }

    #[test]
    fn owning_source_projection_retains_frontier_visibility_and_all_caps() {
        for (optimized, fallback) in [
            (
                CatalogQueryId::DependentsTransitive,
                CatalogQueryId::DependentsTransitiveAllSources,
            ),
            (
                CatalogQueryId::DependentsTransitiveVisible,
                CatalogQueryId::DependentsTransitiveVisibleAllSources,
            ),
        ] {
            let optimized = optimized.spec();
            let fallback = fallback.spec();
            assert_eq!(optimized.binds, fallback.binds);
            assert_eq!(
                optimized.sql.split_once("), sources AS (").unwrap().0,
                fallback.sql.split_once("), sources AS (").unwrap().0
            );
            assert_eq!(
                optimized
                    .sql
                    .split_once("), bounded_sources AS (")
                    .unwrap()
                    .1,
                fallback
                    .sql
                    .split_once("), bounded_sources AS (")
                    .unwrap()
                    .1
            );
            assert!(optimized.sql.contains("SYS.user_source"));
            assert!(optimized.sql.contains("SYS.user_views"));
            assert!(optimized.sql.contains("SYS.all_source"));
            assert!(optimized.sql.contains("SYS.all_views"));
            assert!(!fallback.sql.contains("SYS.user_source"));
            assert!(!fallback.sql.contains("SYS.user_views"));
        }
    }

    #[test]
    fn every_catalog_dictionary_reference_names_its_authoritative_owner() {
        for id in CatalogQueryId::ALL {
            let invalid = shadowable_dictionary_references(id.spec().sql);
            assert!(
                invalid.is_empty(),
                "{id:?} can read shadow objects: {invalid:?}"
            );
        }
    }

    #[test]
    fn dictionary_reference_check_covers_nested_comma_and_quoted_reads() {
        for sql in [
            "SELECT text FROM all_source",
            "SELECT 1 FROM SYS.DUAL, ALL_POLICIES p",
            "SELECT s.line FROM SYS.ALL_SOURCE s JOIN SYS.DUAL d ON 1=1, ALL_OBJECTS shadow WHERE s.owner=:1",
            "SELECT 1 FROM (SELECT * FROM ALL_OBJECTS) q",
            "SELECT 1 FROM SYS.DUAL JOIN \"ALL_SOURCE\" s ON 1=1",
            "SELECT 1 FROM APP.ALL_POLICIES",
            "SELECT 1 FROM SYS.ALL_SA_TABLE_POLICIES",
            "SELECT 1 FROM V$OPTION",
            "SELECT 1 FROM SYS.V$OPTION",
            "BEGIN DBMS_APPLICATION_INFO.SET_MODULE(:1,:2); END;",
            "SELECT UTL_HTTP.REQUEST(:1) FROM SYS.DUAL",
            "BEGIN \"DBMS_APPLICATION_INFO\".SET_MODULE(:1,:2); END;",
            "BEGIN \"sys\".DBMS_APPLICATION_INFO.SET_MODULE(:1,:2); END;",
            "SELECT 1 FROM \"sys\".ALL_SOURCE",
            "SELECT 1 FROM \"SYS\"\"\".ALL_SOURCE",
            "BEGIN \"SYS\"\"\".DBMS_APPLICATION_INFO.SET_MODULE(:1,:2); END;",
        ] {
            assert!(!shadowable_dictionary_references(sql).is_empty(), "{sql}");
        }
        for sql in [
            "SELECT 'FROM ALL_SOURCE' AS text FROM SYS.DUAL",
            "SELECT user_generated FROM SYS.ALL_TAB_COLS",
            "SELECT 1 FROM SYS.DUAL /* JOIN ALL_SOURCE */ JOIN SYS.ALL_POLICIES p ON 1=1",
            "SELECT 1 FROM LBACSYS.ALL_SA_TABLE_POLICIES",
            "SELECT 1 FROM SYS.V_$OPTION",
            "BEGIN SYS.DBMS_APPLICATION_INFO.SET_MODULE(:1,:2); END;",
            "BEGIN \"SYS\".\"DBMS_APPLICATION_INFO\".SET_MODULE(:1,:2); END;",
        ] {
            assert!(shadowable_dictionary_references(sql).is_empty(), "{sql}");
        }
    }

    /// Oracle lexes a `"` outside a string literal as the start of a quoted
    /// identifier. A stray `"` therefore swallows the rest of the statement up
    /// to the next `"` — the live failure `ORA-00972: identifier HH24:MI:SS...`
    /// came from exactly that in the generated `SELECT` of the extract
    /// rowsets. Every catalog statement is fixed text with no quoted
    /// identifiers, so a `"` may appear only inside a `'...'` literal (the
    /// canonical `'YYYY-MM-DD"T"HH24:MI:SS'` date format).
    #[test]
    fn every_catalog_query_quotes_are_confined_to_string_literals() {
        for id in CatalogQueryId::ALL {
            let sql = id.spec().sql;
            let mut in_literal = false;
            let mut literal_open_at = 0usize;
            for (offset, byte) in sql.bytes().enumerate() {
                match byte {
                    b'\'' => {
                        if in_literal {
                            in_literal = false;
                        } else {
                            in_literal = true;
                            literal_open_at = offset;
                        }
                    }
                    b'"' if !in_literal => panic!(
                        "{id:?} has an unescaped double quote outside a string literal at byte {offset}: {}",
                        &sql[offset.saturating_sub(16)..(offset + 16).min(sql.len())]
                    ),
                    _ => {}
                }
            }
            assert!(
                !in_literal,
                "{id:?} has an unterminated string literal opened at byte {literal_open_at}"
            );
        }
    }

    /// Oracle matches bind values to placeholders by *first-occurrence
    /// position*, not by the number written after the colon. A statement whose
    /// placeholders are not `:1, :2, ... :N` in the order they first appear
    /// silently shifts every bind: the live `synonyms`/`database_links` queries
    /// wrote `:33` (the PUBLIC chunk flag) before `:1..:32` (the owners), so the
    /// first owner string was fed to `:33 = 1` and Oracle raised
    /// `ORA-01722: invalid string value: SYS`. Every fixed catalog statement
    /// must therefore list its distinct placeholders as exactly `1..=N` in
    /// first-occurrence order, matching the ordered bind schema.
    #[test]
    fn every_catalog_query_placeholders_follow_bind_position_order() {
        for id in CatalogQueryId::ALL {
            let spec = id.spec();
            let sql = spec.sql;
            let bytes = sql.as_bytes();
            let mut in_literal = false;
            let mut order: Vec<u32> = Vec::new();
            let mut index = 0usize;
            while index < bytes.len() {
                match bytes[index] {
                    b'\'' => {
                        in_literal = !in_literal;
                        index += 1;
                    }
                    b':' if !in_literal && bytes.get(index + 1).is_some_and(u8::is_ascii_digit) => {
                        let start = index + 1;
                        let mut end = start;
                        while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                            end += 1;
                        }
                        let position: u32 = sql[start..end].parse().expect("numeric bind");
                        if !order.contains(&position) {
                            order.push(position);
                        }
                        index = end;
                    }
                    _ => index += 1,
                }
            }
            let expected: Vec<u32> = (1..=spec.binds.0.len() as u32).collect();
            assert_eq!(
                order, expected,
                "{id:?} placeholders must first appear as :1..:N in positional order"
            );
        }
    }
}
